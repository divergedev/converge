package auth

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMemoryWebBFFStore_CRUDAtomicGetDelExpiryAndValidation(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	store := NewMemoryWebBFFStore()
	store.Now = func() time.Time { return now }

	if err := store.Ping(t.Context()); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	// Invalid keys rejected.
	for _, badKey := range []string{"", "a\rb", "a\nb", "a\x00b"} {
		if err := store.Set(t.Context(), badKey, []byte("v"), time.Minute); !errors.Is(err, ErrInvalidStoreKey) {
			t.Fatalf("Set(%q): expected ErrInvalidStoreKey, got %v", badKey, err)
		}
		if _, _, err := store.Get(t.Context(), badKey); !errors.Is(err, ErrInvalidStoreKey) {
			t.Fatalf("Get(%q): expected ErrInvalidStoreKey, got %v", badKey, err)
		}
		if _, _, err := store.GetDel(t.Context(), badKey); !errors.Is(err, ErrInvalidStoreKey) {
			t.Fatalf("GetDel(%q): expected ErrInvalidStoreKey, got %v", badKey, err)
		}
		if err := store.Del(t.Context(), badKey); !errors.Is(err, ErrInvalidStoreKey) {
			t.Fatalf("Del(%q): expected ErrInvalidStoreKey, got %v", badKey, err)
		}
	}

	if err := store.Set(t.Context(), "k1", []byte("v1"), 0); err == nil {
		t.Fatal("expected error for zero TTL")
	}

	if err := store.Set(t.Context(), "k1", []byte("val-1"), 30*time.Second); err != nil {
		t.Fatalf("Set: %v", err)
	}
	got, ok, err := store.Get(t.Context(), "k1")
	if err != nil || !ok || string(got) != "val-1" {
		t.Fatalf("Get(k1): got=%q ok=%v err=%v", got, ok, err)
	}

	// Atomic GetDel returns once and removes key.
	got, ok, err = store.GetDel(t.Context(), "k1")
	if err != nil || !ok || string(got) != "val-1" {
		t.Fatalf("GetDel(k1): got=%q ok=%v err=%v", got, ok, err)
	}
	got, ok, err = store.GetDel(t.Context(), "k1")
	if err != nil || ok || got != nil {
		t.Fatalf("second GetDel(k1) should miss: got=%q ok=%v err=%v", got, ok, err)
	}

	// TTL expiration.
	if err := store.Set(t.Context(), "exp", []byte("temp"), 10*time.Second); err != nil {
		t.Fatal(err)
	}
	now = now.Add(11 * time.Second)
	if _, ok, err := store.Get(t.Context(), "exp"); err != nil || ok {
		t.Fatalf("expected expired key miss, got ok=%v err=%v", ok, err)
	}

	// Close causes operations to fail closed.
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := store.Ping(t.Context()); !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("expected ErrStoreClosed after Close, got %v", err)
	}
}

type mockRESPServer struct {
	ln           net.Listener
	mu           sync.Mutex
	data         map[string][]byte
	requireUser  string
	requirePass  string
	clientCNs    []string
	tlsVersions  []uint16
	dropNextIdle bool
	wg           sync.WaitGroup
}

func startMockRESPServer(t *testing.T, tlsCfg *tls.Config, user, pass string) *mockRESPServer {
	t.Helper()
	var (
		ln  net.Listener
		err error
	)
	if tlsCfg != nil {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatalf("listen mock RESP server: %v", err)
	}
	s := &mockRESPServer{
		ln:          ln,
		data:        make(map[string][]byte),
		requireUser: user,
		requirePass: pass,
	}
	s.wg.Add(1)
	go s.acceptLoop()
	t.Cleanup(func() {
		_ = ln.Close()
		s.wg.Wait()
	})
	return s
}

func (s *mockRESPServer) addr() string { return s.ln.Addr().String() }

func (s *mockRESPServer) setPassword(pass string) {
	s.mu.Lock()
	s.requirePass = pass
	s.mu.Unlock()
}

func (s *mockRESPServer) setDropNextIdle(v bool) {
	s.mu.Lock()
	s.dropNextIdle = v
	s.mu.Unlock()
}

func (s *mockRESPServer) recordedClientCNs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.clientCNs...)
}

func (s *mockRESPServer) recordedTLSVersions() []uint16 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]uint16(nil), s.tlsVersions...)
}

func (s *mockRESPServer) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer func() { _ = c.Close() }()
			s.serveConn(c)
		}(conn)
	}
}

func (s *mockRESPServer) serveConn(c net.Conn) {
	if tc, ok := c.(*tls.Conn); ok {
		if err := tc.Handshake(); err != nil {
			return
		}
		cs := tc.ConnectionState()
		s.mu.Lock()
		s.tlsVersions = append(s.tlsVersions, cs.Version)
		if len(cs.PeerCertificates) > 0 {
			s.clientCNs = append(s.clientCNs, cs.PeerCertificates[0].Subject.CommonName)
		}
		s.mu.Unlock()
	}

	br := bufio.NewReader(c)
	bw := bufio.NewWriter(c)

	s.mu.Lock()
	authed := s.requirePass == ""
	s.mu.Unlock()

	for {
		args, err := readMockRESPArray(br)
		if err != nil {
			return
		}
		if len(args) == 0 {
			continue
		}
		cmd := strings.ToUpper(string(args[0]))

		if cmd == "AUTH" {
			s.mu.Lock()
			wantUser, wantPass := s.requireUser, s.requirePass
			s.mu.Unlock()
			ok := false
			if wantUser != "" && len(args) == 3 {
				ok = string(args[1]) == wantUser && string(args[2]) == wantPass
			} else if wantUser == "" && len(args) == 2 {
				ok = string(args[1]) == wantPass
			}
			if ok {
				authed = true
				_, _ = bw.WriteString("+OK\r\n")
			} else {
				_, _ = bw.WriteString("-WRONGPASS invalid credentials\r\n")
			}
			_ = bw.Flush()
			continue
		}

		if !authed {
			_, _ = bw.WriteString("-NOAUTH Authentication required.\r\n")
			_ = bw.Flush()
			continue
		}

		switch cmd {
		case "PING":
			_, _ = bw.WriteString("+PONG\r\n")
		case "SET":
			if len(args) < 5 || !strings.EqualFold(string(args[3]), "EX") {
				_, _ = bw.WriteString("-ERR syntax error\r\n")
			} else {
				s.mu.Lock()
				cp := append([]byte(nil), args[2]...)
				s.data[string(args[1])] = cp
				s.mu.Unlock()
				_, _ = bw.WriteString("+OK\r\n")
			}
		case "GET":
			s.mu.Lock()
			v, ok := s.data[string(args[1])]
			s.mu.Unlock()
			if !ok {
				_, _ = bw.WriteString("$-1\r\n")
			} else {
				_, _ = fmt.Fprintf(bw, "$%d\r\n", len(v))
				_, _ = bw.Write(v)
				_, _ = bw.WriteString("\r\n")
			}
		case "GETDEL":
			s.mu.Lock()
			v, ok := s.data[string(args[1])]
			delete(s.data, string(args[1]))
			s.mu.Unlock()
			if !ok {
				_, _ = bw.WriteString("$-1\r\n")
			} else {
				_, _ = fmt.Fprintf(bw, "$%d\r\n", len(v))
				_, _ = bw.Write(v)
				_, _ = bw.WriteString("\r\n")
			}
		case "DEL":
			s.mu.Lock()
			_, existed := s.data[string(args[1])]
			delete(s.data, string(args[1]))
			s.mu.Unlock()
			if existed {
				_, _ = bw.WriteString(":1\r\n")
			} else {
				_, _ = bw.WriteString(":0\r\n")
			}
		default:
			_, _ = bw.WriteString("-ERR unknown command\r\n")
		}
		if err := bw.Flush(); err != nil {
			return
		}

		s.mu.Lock()
		drop := s.dropNextIdle
		if drop {
			s.dropNextIdle = false
		}
		s.mu.Unlock()
		if drop {
			return
		}
	}
}

func readMockRESPArray(r *bufio.Reader) ([][]byte, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	if len(line) < 3 || line[0] != '*' {
		return nil, errors.New("expected array")
	}
	n, err := strconv.Atoi(strings.TrimSuffix(line[1:], "\r\n"))
	if err != nil {
		return nil, err
	}
	out := make([][]byte, n)
	for i := 0; i < n; i++ {
		hdr, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		if len(hdr) < 3 || hdr[0] != '$' {
			return nil, errors.New("expected bulk string")
		}
		blen, err := strconv.Atoi(strings.TrimSuffix(hdr[1:], "\r\n"))
		if err != nil {
			return nil, err
		}
		buf := make([]byte, blen+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		out[i] = buf[:blen]
	}
	return out, nil
}

type testPKI struct {
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caPEM  []byte
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-valkey-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testPKI{
		caCert: cert,
		caKey:  key,
		caPEM:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}
}

func (p *testPKI) issueCert(t *testing.T, serial int64, cn string, isServer bool) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if isServer {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		tmpl.DNSNames = []string{"valkey.test.internal"}
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func TestValkeyWebBFFStore_TLS13_mTLS_CertRotation_PasswordReload_AndStaleRetry(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	pki := newTestPKI(t)

	caFile := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caFile, pki.caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	srvCertPEM, srvKeyPEM := pki.issueCert(t, 2, "valkey.test.internal", true)
	srvCert, err := tls.X509KeyPair(srvCertPEM, srvKeyPEM)
	if err != nil {
		t.Fatal(err)
	}

	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(pki.caPEM)
	srvTLS := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{srvCert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}

	srv := startMockRESPServer(t, srvTLS, "bff-user", "pass-v1")

	clientCertFile := filepath.Join(dir, "client.crt")
	clientKeyFile := filepath.Join(dir, "client.key")
	c1Cert, c1Key := pki.issueCert(t, 10, "client-v1", false)
	if err := os.WriteFile(clientCertFile, c1Cert, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(clientKeyFile, c1Key, 0o600); err != nil {
		t.Fatal(err)
	}

	passFile := filepath.Join(dir, "valkey-pass")
	if err := os.WriteFile(passFile, []byte("pass-v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	store, err := NewValkeyWebBFFStore(ValkeyConfig{
		Addr:              srv.addr(),
		Username:          "bff-user",
		PasswordFile:      passFile,
		TLSEnabled:        true,
		TLSCAFile:         caFile,
		TLSClientCertFile: clientCertFile,
		TLSClientKeyFile:  clientKeyFile,
		TLSServerName:     "valkey.test.internal",
		MaxIdleConns:      4,
	})
	if err != nil {
		t.Fatalf("NewValkeyWebBFFStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := t.Context()
	if err := store.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	// Verify TLS 1.3 and client-v1 cert presented.
	vers := srv.recordedTLSVersions()
	if len(vers) == 0 || vers[0] != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3, got %v", vers)
	}
	cns := srv.recordedClientCNs()
	if len(cns) == 0 || cns[0] != "client-v1" {
		t.Fatalf("expected client-v1 CN, got %v", cns)
	}

	// SET / GET / GETDEL / DEL round-trip including binary data with CRLF.
	payload := []byte("line1\r\nline2\x00binary")
	if err := store.Set(ctx, "converge:bff:sess:abc", payload, 5*time.Minute); err != nil {
		t.Fatalf("Set: %v", err)
	}
	got, ok, err := store.Get(ctx, "converge:bff:sess:abc")
	if err != nil || !ok || string(got) != string(payload) {
		t.Fatalf("Get: got=%q ok=%v err=%v", got, ok, err)
	}
	got, ok, err = store.GetDel(ctx, "converge:bff:sess:abc")
	if err != nil || !ok || string(got) != string(payload) {
		t.Fatalf("GetDel: got=%q ok=%v err=%v", got, ok, err)
	}
	if _, ok, err := store.Get(ctx, "converge:bff:sess:abc"); err != nil || ok {
		t.Fatalf("expected missing after GetDel, got ok=%v err=%v", ok, err)
	}

	if err := store.Set(ctx, "converge:bff:sess:delme", []byte("x"), time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := store.Del(ctx, "converge:bff:sess:delme"); err != nil {
		t.Fatalf("Del: %v", err)
	}
	if _, ok, err := store.Get(ctx, "converge:bff:sess:delme"); err != nil || ok {
		t.Fatalf("expected missing after Del, got ok=%v err=%v", ok, err)
	}

	// Key validation rejects CR/LF/NUL before touching network.
	for _, bad := range []string{"", "bad\rkey", "bad\nkey", "bad\x00key"} {
		if err := store.Set(ctx, bad, []byte("v"), time.Minute); !errors.Is(err, ErrInvalidStoreKey) {
			t.Fatalf("Set(%q): expected ErrInvalidStoreKey, got %v", bad, err)
		}
	}

	// Rotate client cert + password file and force server to drop the existing idle conn
	// after the next command so the subsequent command hits stale EOF and retries once
	// with the rotated client cert and password.
	srv.setDropNextIdle(true)
	if err := store.Ping(ctx); err != nil {
		t.Fatalf("Ping before drop: %v", err)
	}

	c2Cert, c2Key := pki.issueCert(t, 20, "client-v2", false)
	if err := os.WriteFile(clientCertFile, c2Cert, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(clientKeyFile, c2Key, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(passFile, []byte("pass-v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv.setPassword("pass-v2")

	time.Sleep(20 * time.Millisecond)

	if err := store.Ping(ctx); err != nil {
		t.Fatalf("expected Ping to recover via retry-once with rotated cert & password, got %v", err)
	}

	cns = srv.recordedClientCNs()
	if len(cns) < 2 || cns[len(cns)-1] != "client-v2" {
		t.Fatalf("expected rotated client-v2 CN on new connection, got %v", cns)
	}
}

func TestValkeyWebBFFStore_RejectsTLS12Server(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	pki := newTestPKI(t)

	caFile := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caFile, pki.caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	srvCertPEM, srvKeyPEM := pki.issueCert(t, 3, "valkey.test.internal", true)
	srvCert, err := tls.X509KeyPair(srvCertPEM, srvKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	srv := startMockRESPServer(t, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{srvCert},
	}, "", "")

	store, err := NewValkeyWebBFFStore(ValkeyConfig{
		Addr:          srv.addr(),
		TLSEnabled:    true,
		TLSCAFile:     caFile,
		TLSServerName: "valkey.test.internal",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	if err := store.Ping(t.Context()); err == nil {
		t.Fatal("expected TLS 1.3 client to reject TLS 1.2-only server")
	}
}
