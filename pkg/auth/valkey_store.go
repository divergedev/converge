package auth

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	defaultValkeyDialTimeout  = 5 * time.Second
	defaultValkeyIOTimeout    = 5 * time.Second
	defaultValkeyMaxIdleConns = 16
	maxRESPBulkBytes          = 16 << 20 // 16 MiB
	maxRESPArrayDepth         = 8
)

var (
	// ErrInvalidStoreKey is returned when a store key is empty or contains CR, LF, or NUL.
	ErrInvalidStoreKey = errors.New("valkey: invalid key")
	// ErrStoreClosed is returned when an operation is attempted on a closed WebBFFStore.
	ErrStoreClosed = errors.New("valkey: store closed")
)

// WebBFFStore persists ephemeral Web BFF OIDC transactions, step-up challenges, and
// server-side sessions with atomic single-use GetDel semantics.
type WebBFFStore interface {
	Get(ctx context.Context, key string) ([]byte, bool, error)
	Set(ctx context.Context, key string, value []byte, ttl time.Duration) error
	GetDel(ctx context.Context, key string) ([]byte, bool, error)
	Del(ctx context.Context, key string) error
	Ping(ctx context.Context) error
	Close() error
}

func validateStoreKey(key string) error {
	if key == "" {
		return fmt.Errorf("%w: key must not be empty", ErrInvalidStoreKey)
	}
	if strings.ContainsAny(key, "\r\n\x00") {
		return fmt.Errorf("%w: key must not contain CR, LF, or NUL", ErrInvalidStoreKey)
	}
	return nil
}

type memoryStoreEntry struct {
	value     []byte
	expiresAt time.Time
}

// MemoryWebBFFStore is a concurrency-safe in-memory WebBFFStore for development and tests.
type MemoryWebBFFStore struct {
	Now func() time.Time

	mu      sync.Mutex
	closed  bool
	entries map[string]memoryStoreEntry
}

var _ WebBFFStore = (*MemoryWebBFFStore)(nil)

// NewMemoryWebBFFStore constructs an empty in-memory WebBFFStore.
func NewMemoryWebBFFStore() *MemoryWebBFFStore {
	return &MemoryWebBFFStore{
		Now:     time.Now,
		entries: make(map[string]memoryStoreEntry),
	}
}

func (m *MemoryWebBFFStore) now() time.Time {
	if m != nil && m.Now != nil {
		return m.Now().UTC()
	}
	return time.Now().UTC()
}

// Get retrieves the non-expired value for key.
func (m *MemoryWebBFFStore) Get(_ context.Context, key string) ([]byte, bool, error) {
	if err := validateStoreKey(key); err != nil {
		return nil, false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, false, ErrStoreClosed
	}
	entry, ok := m.entries[key]
	if !ok {
		return nil, false, nil
	}
	if !entry.expiresAt.IsZero() && !m.now().Before(entry.expiresAt) {
		delete(m.entries, key)
		return nil, false, nil
	}
	out := make([]byte, len(entry.value))
	copy(out, entry.value)
	return out, true, nil
}

// Set stores value under key with a positive expiration TTL.
func (m *MemoryWebBFFStore) Set(_ context.Context, key string, value []byte, ttl time.Duration) error {
	if err := validateStoreKey(key); err != nil {
		return err
	}
	if ttl <= 0 {
		return errors.New("valkey: ttl must be positive")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrStoreClosed
	}
	if m.entries == nil {
		m.entries = make(map[string]memoryStoreEntry)
	}
	cp := make([]byte, len(value))
	copy(cp, value)
	m.entries[key] = memoryStoreEntry{
		value:     cp,
		expiresAt: m.now().Add(ttl),
	}
	return nil
}

// GetDel atomically retrieves and deletes key.
func (m *MemoryWebBFFStore) GetDel(_ context.Context, key string) ([]byte, bool, error) {
	if err := validateStoreKey(key); err != nil {
		return nil, false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, false, ErrStoreClosed
	}
	entry, ok := m.entries[key]
	if !ok {
		return nil, false, nil
	}
	delete(m.entries, key)
	if !entry.expiresAt.IsZero() && !m.now().Before(entry.expiresAt) {
		return nil, false, nil
	}
	out := make([]byte, len(entry.value))
	copy(out, entry.value)
	return out, true, nil
}

// Del removes key if present.
func (m *MemoryWebBFFStore) Del(_ context.Context, key string) error {
	if err := validateStoreKey(key); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrStoreClosed
	}
	delete(m.entries, key)
	return nil
}

// Ping reports store liveness.
func (m *MemoryWebBFFStore) Ping(context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrStoreClosed
	}
	return nil
}

// Close marks the store closed and clears stored entries.
func (m *MemoryWebBFFStore) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	clear(m.entries)
	return nil
}

// ValkeyConfig configures a pure-stdlib RESP2 Valkey client with optional TLS 1.3 mTLS
// and hot-reloading certificate and password files.
type ValkeyConfig struct {
	Addr              string
	Username          string
	Password          string
	PasswordFile      string
	TLSEnabled        bool
	TLSCAFile         string
	TLSClientCertFile string
	TLSClientKeyFile  string
	TLSServerName     string
	DialTimeout       time.Duration
	IOTimeout         time.Duration
	MaxIdleConns      int
}

// ValkeyWebBFFStore implements WebBFFStore over RESP2 using pure Go stdlib networking.
type ValkeyWebBFFStore struct {
	cfg        ValkeyConfig
	tlsConfig  *tls.Config
	certLoader *reloadingClientCert
	passLoader *reloadingPassword

	mu     sync.Mutex
	closed bool
	idle   []*valkeyConn
}

var _ WebBFFStore = (*ValkeyWebBFFStore)(nil)

type valkeyConn struct {
	netConn net.Conn
	br      *bufio.Reader
	bw      *bufio.Writer
}

func (c *valkeyConn) close() {
	if c != nil && c.netConn != nil {
		_ = c.netConn.Close()
	}
}

type reloadingClientCert struct {
	certFile string
	keyFile  string

	mu        sync.RWMutex
	cert      *tls.Certificate
	certMtime time.Time
	certSize  int64
	keyMtime  time.Time
	keySize   int64
	certRaw   []byte
	keyRaw    []byte
}

func newReloadingClientCert(certFile, keyFile string) (*reloadingClientCert, error) {
	loader := &reloadingClientCert{
		certFile: strings.TrimSpace(certFile),
		keyFile:  strings.TrimSpace(keyFile),
	}
	if _, err := loader.get(nil); err != nil {
		return nil, err
	}
	return loader, nil
}

func (r *reloadingClientCert) get(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	cStat, err := os.Stat(r.certFile)
	if err != nil {
		return nil, fmt.Errorf("valkey: stat client cert %q: %w", r.certFile, err)
	}
	kStat, err := os.Stat(r.keyFile)
	if err != nil {
		return nil, fmt.Errorf("valkey: stat client key %q: %w", r.keyFile, err)
	}

	cBytes, err := os.ReadFile(r.certFile) // #nosec G304 -- operator-configured TLS cert path
	if err != nil {
		return nil, fmt.Errorf("valkey: read client cert %q: %w", r.certFile, err)
	}
	kBytes, err := os.ReadFile(r.keyFile) // #nosec G304 -- operator-configured TLS key path
	if err != nil {
		return nil, fmt.Errorf("valkey: read client key %q: %w", r.keyFile, err)
	}

	r.mu.RLock()
	if r.cert != nil &&
		cStat.ModTime().Equal(r.certMtime) && cStat.Size() == r.certSize &&
		kStat.ModTime().Equal(r.keyMtime) && kStat.Size() == r.keySize &&
		bytes.Equal(cBytes, r.certRaw) && bytes.Equal(kBytes, r.keyRaw) {
		cert := r.cert
		r.mu.RUnlock()
		return cert, nil
	}
	r.mu.RUnlock()

	parsed, err := tls.X509KeyPair(cBytes, kBytes)
	if err != nil {
		return nil, fmt.Errorf("valkey: parse client keypair: %w", err)
	}

	r.mu.Lock()
	r.cert = &parsed
	r.certMtime = cStat.ModTime()
	r.certSize = cStat.Size()
	r.keyMtime = kStat.ModTime()
	r.keySize = kStat.Size()
	r.certRaw = cBytes
	r.keyRaw = kBytes
	r.mu.Unlock()
	return &parsed, nil
}

type reloadingPassword struct {
	file   string
	static string
}

func newReloadingPassword(staticPass, passFile string) (*reloadingPassword, error) {
	rp := &reloadingPassword{
		file:   strings.TrimSpace(passFile),
		static: staticPass,
	}
	if rp.file != "" {
		if _, err := rp.get(); err != nil {
			return nil, err
		}
	}
	return rp, nil
}

func (p *reloadingPassword) get() (string, error) {
	if p == nil {
		return "", nil
	}
	if p.file == "" {
		return p.static, nil
	}
	raw, err := os.ReadFile(p.file) // #nosec G304 -- operator-configured Valkey password file
	if err != nil {
		return "", fmt.Errorf("valkey: read password file: %w", err)
	}
	pw := strings.TrimRight(string(raw), "\r\n")
	if pw == "" {
		return "", errors.New("valkey: password file is empty")
	}
	return pw, nil
}

// NewValkeyWebBFFStore validates cfg and creates a pooled RESP2 Valkey client.
func NewValkeyWebBFFStore(cfg ValkeyConfig) (*ValkeyWebBFFStore, error) {
	cfg.Addr = strings.TrimSpace(cfg.Addr)
	if cfg.Addr == "" {
		return nil, errors.New("valkey: Addr is required")
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = defaultValkeyDialTimeout
	}
	if cfg.IOTimeout <= 0 {
		cfg.IOTimeout = defaultValkeyIOTimeout
	}
	if cfg.MaxIdleConns <= 0 {
		cfg.MaxIdleConns = defaultValkeyMaxIdleConns
	}

	passLoader, err := newReloadingPassword(cfg.Password, cfg.PasswordFile)
	if err != nil {
		return nil, err
	}

	var (
		tlsCfg     *tls.Config
		certLoader *reloadingClientCert
	)
	if cfg.TLSEnabled {
		tlsCfg = &tls.Config{
			MinVersion: tls.VersionTLS13,
			ServerName: strings.TrimSpace(cfg.TLSServerName),
		}
		if caFile := strings.TrimSpace(cfg.TLSCAFile); caFile != "" {
			caPEM, err := os.ReadFile(caFile) // #nosec G304 -- operator-configured CA bundle path
			if err != nil {
				return nil, fmt.Errorf("valkey: read TLS CA file: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caPEM) {
				return nil, errors.New("valkey: failed to parse any certificates from TLS CA file")
			}
			tlsCfg.RootCAs = pool
		}
		certFile := strings.TrimSpace(cfg.TLSClientCertFile)
		keyFile := strings.TrimSpace(cfg.TLSClientKeyFile)
		if (certFile != "") != (keyFile != "") {
			return nil, errors.New("valkey: TLSClientCertFile and TLSClientKeyFile must both be set for mTLS")
		}
		if certFile != "" {
			certLoader, err = newReloadingClientCert(certFile, keyFile)
			if err != nil {
				return nil, err
			}
			tlsCfg.GetClientCertificate = certLoader.get
		}
	}

	return &ValkeyWebBFFStore{
		cfg:        cfg,
		tlsConfig:  tlsCfg,
		certLoader: certLoader,
		passLoader: passLoader,
		idle:       make([]*valkeyConn, 0, cfg.MaxIdleConns),
	}, nil
}

// Get runs RESP2 GET key.
func (s *ValkeyWebBFFStore) Get(ctx context.Context, key string) ([]byte, bool, error) {
	if err := validateStoreKey(key); err != nil {
		return nil, false, err
	}
	rep, err := s.exec(ctx, "GET", key)
	if err != nil {
		return nil, false, err
	}
	if rep.kind == '$' && rep.isNull {
		return nil, false, nil
	}
	if rep.kind == '$' {
		return rep.bytes, true, nil
	}
	return nil, false, fmt.Errorf("valkey: unexpected GET reply type %q", rep.kind)
}

// Set runs RESP2 SET key value EX seconds.
func (s *ValkeyWebBFFStore) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if err := validateStoreKey(key); err != nil {
		return err
	}
	if ttl <= 0 {
		return errors.New("valkey: ttl must be positive")
	}
	secs := int64(math.Ceil(ttl.Seconds()))
	if secs < 1 {
		secs = 1
	}
	rep, err := s.execBytes(ctx, [][]byte{
		[]byte("SET"),
		[]byte(key),
		value,
		[]byte("EX"),
		[]byte(strconv.FormatInt(secs, 10)),
	})
	if err != nil {
		return err
	}
	if rep.kind == '+' && strings.EqualFold(rep.str, "OK") {
		return nil
	}
	return fmt.Errorf("valkey: unexpected SET reply %q (%q)", rep.kind, rep.str)
}

// GetDel runs atomic RESP2 GETDEL key.
func (s *ValkeyWebBFFStore) GetDel(ctx context.Context, key string) ([]byte, bool, error) {
	if err := validateStoreKey(key); err != nil {
		return nil, false, err
	}
	rep, err := s.exec(ctx, "GETDEL", key)
	if err != nil {
		return nil, false, err
	}
	if rep.kind == '$' && rep.isNull {
		return nil, false, nil
	}
	if rep.kind == '$' {
		return rep.bytes, true, nil
	}
	return nil, false, fmt.Errorf("valkey: unexpected GETDEL reply type %q", rep.kind)
}

// Del runs RESP2 DEL key.
func (s *ValkeyWebBFFStore) Del(ctx context.Context, key string) error {
	if err := validateStoreKey(key); err != nil {
		return err
	}
	rep, err := s.exec(ctx, "DEL", key)
	if err != nil {
		return err
	}
	if rep.kind == ':' {
		return nil
	}
	return fmt.Errorf("valkey: unexpected DEL reply type %q", rep.kind)
}

// Ping runs RESP2 PING.
func (s *ValkeyWebBFFStore) Ping(ctx context.Context) error {
	rep, err := s.exec(ctx, "PING")
	if err != nil {
		return err
	}
	if (rep.kind == '+' && strings.EqualFold(rep.str, "PONG")) ||
		(rep.kind == '$' && !rep.isNull && strings.EqualFold(string(rep.bytes), "PONG")) {
		return nil
	}
	return fmt.Errorf("valkey: unexpected PING reply %q (%q)", rep.kind, rep.str)
}

// Close closes all idle pooled connections and marks the store closed.
func (s *ValkeyWebBFFStore) Close() error {
	s.mu.Lock()
	s.closed = true
	conns := s.idle
	s.idle = nil
	s.mu.Unlock()
	for _, c := range conns {
		c.close()
	}
	return nil
}

func (s *ValkeyWebBFFStore) exec(ctx context.Context, args ...string) (respValue, error) {
	raw := make([][]byte, len(args))
	for i, a := range args {
		raw[i] = []byte(a)
	}
	return s.execBytes(ctx, raw)
}

func (s *ValkeyWebBFFStore) execBytes(ctx context.Context, args [][]byte) (respValue, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return respValue{}, err
	}

	c, fromPool, err := s.acquireConn(ctx)
	if err != nil {
		return respValue{}, err
	}

	rep, protoErr, ioErr := s.roundTrip(ctx, c, args)
	if ioErr != nil {
		c.close()
		if fromPool && ctx.Err() == nil && isRetryableStaleConnErr(ioErr) {
			fresh, dialErr := s.dialConn(ctx)
			if dialErr != nil {
				return respValue{}, dialErr
			}
			rep, protoErr, ioErr = s.roundTrip(ctx, fresh, args)
			if ioErr != nil {
				fresh.close()
				return respValue{}, ioErr
			}
			s.releaseConn(fresh)
			if protoErr != nil {
				return respValue{}, protoErr
			}
			return rep, nil
		}
		return respValue{}, ioErr
	}
	s.releaseConn(c)
	if protoErr != nil {
		return respValue{}, protoErr
	}
	return rep, nil
}

func (s *ValkeyWebBFFStore) acquireConn(ctx context.Context) (*valkeyConn, bool, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, false, ErrStoreClosed
	}
	if n := len(s.idle); n > 0 {
		c := s.idle[n-1]
		s.idle[n-1] = nil
		s.idle = s.idle[:n-1]
		s.mu.Unlock()
		return c, true, nil
	}
	s.mu.Unlock()

	c, err := s.dialConn(ctx)
	if err != nil {
		return nil, false, err
	}
	return c, false, nil
}

func (s *ValkeyWebBFFStore) releaseConn(c *valkeyConn) {
	if c == nil {
		return
	}
	s.mu.Lock()
	if s.closed || len(s.idle) >= s.cfg.MaxIdleConns {
		s.mu.Unlock()
		c.close()
		return
	}
	s.idle = append(s.idle, c)
	s.mu.Unlock()
}

func (s *ValkeyWebBFFStore) dialConn(ctx context.Context) (*valkeyConn, error) {
	netDialer := &net.Dialer{
		Timeout:   s.cfg.DialTimeout,
		KeepAlive: 30 * time.Second,
	}

	var (
		nc  net.Conn
		err error
	)
	if s.cfg.TLSEnabled {
		td := &tls.Dialer{
			NetDialer: netDialer,
			Config:    s.tlsConfig.Clone(),
		}
		nc, err = td.DialContext(ctx, "tcp", s.cfg.Addr)
	} else {
		nc, err = netDialer.DialContext(ctx, "tcp", s.cfg.Addr)
	}
	if err != nil {
		return nil, fmt.Errorf("valkey: dial %s: %w", s.cfg.Addr, err)
	}

	c := &valkeyConn{
		netConn: nc,
		br:      bufio.NewReaderSize(nc, 16*1024),
		bw:      bufio.NewWriterSize(nc, 16*1024),
	}

	pw, err := s.passLoader.get()
	if err != nil {
		c.close()
		return nil, err
	}
	username := strings.TrimSpace(s.cfg.Username)
	if pw != "" {
		var authArgs [][]byte
		if username != "" {
			authArgs = [][]byte{[]byte("AUTH"), []byte(username), []byte(pw)}
		} else {
			authArgs = [][]byte{[]byte("AUTH"), []byte(pw)}
		}
		rep, protoErr, ioErr := s.roundTrip(ctx, c, authArgs)
		if ioErr != nil {
			c.close()
			return nil, fmt.Errorf("valkey: auth io: %w", ioErr)
		}
		if protoErr != nil {
			c.close()
			return nil, fmt.Errorf("valkey: auth failed: %w", protoErr)
		}
		if rep.kind != '+' || !strings.EqualFold(rep.str, "OK") {
			c.close()
			return nil, fmt.Errorf("valkey: unexpected AUTH reply %q (%q)", rep.kind, rep.str)
		}
	}

	return c, nil
}

func (s *ValkeyWebBFFStore) roundTrip(ctx context.Context, c *valkeyConn, args [][]byte) (respValue, error, error) {
	deadline := time.Now().Add(s.cfg.IOTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := c.netConn.SetDeadline(deadline); err != nil {
		return respValue{}, nil, err
	}
	defer func() { _ = c.netConn.SetDeadline(time.Time{}) }()

	if err := writeRESPCommand(c.bw, args); err != nil {
		return respValue{}, nil, err
	}
	if err := c.bw.Flush(); err != nil {
		return respValue{}, nil, err
	}

	rep, err := readRESPReply(c.br, 0)
	if err != nil {
		return respValue{}, nil, err
	}
	if rep.kind == '-' {
		return respValue{}, &valkeyServerError{msg: rep.str}, nil
	}
	return rep, nil, nil
}

func isRetryableStaleConnErr(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNRESET)
}

type valkeyServerError struct {
	msg string
}

func (e *valkeyServerError) Error() string {
	return "valkey: " + e.msg
}

type respValue struct {
	kind   byte
	str    string
	num    int64
	bytes  []byte
	isNull bool
	items  []respValue
}

func writeRESPCommand(w *bufio.Writer, args [][]byte) error {
	if _, err := fmt.Fprintf(w, "*%d\r\n", len(args)); err != nil {
		return err
	}
	for _, arg := range args {
		if _, err := fmt.Fprintf(w, "$%d\r\n", len(arg)); err != nil {
			return err
		}
		if _, err := w.Write(arg); err != nil {
			return err
		}
		if _, err := w.WriteString("\r\n"); err != nil {
			return err
		}
	}
	return nil
}

func readRESPLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	if len(line) < 2 || line[len(line)-2] != '\r' {
		return "", errors.New("valkey: malformed RESP line terminator")
	}
	return line[:len(line)-2], nil
}

func readRESPReply(r *bufio.Reader, depth int) (respValue, error) {
	if depth > maxRESPArrayDepth {
		return respValue{}, errors.New("valkey: RESP array nesting depth exceeded")
	}
	prefix, err := r.ReadByte()
	if err != nil {
		return respValue{}, err
	}
	switch prefix {
	case '+', '-':
		line, err := readRESPLine(r)
		if err != nil {
			return respValue{}, err
		}
		return respValue{kind: prefix, str: line}, nil

	case ':':
		line, err := readRESPLine(r)
		if err != nil {
			return respValue{}, err
		}
		n, err := strconv.ParseInt(line, 10, 64)
		if err != nil {
			return respValue{}, fmt.Errorf("valkey: invalid RESP integer %q: %w", line, err)
		}
		return respValue{kind: ':', num: n}, nil

	case '$':
		line, err := readRESPLine(r)
		if err != nil {
			return respValue{}, err
		}
		n, err := strconv.Atoi(line)
		if err != nil {
			return respValue{}, fmt.Errorf("valkey: invalid RESP bulk length %q: %w", line, err)
		}
		if n == -1 {
			return respValue{kind: '$', isNull: true}, nil
		}
		if n < -1 || n > maxRESPBulkBytes {
			return respValue{}, fmt.Errorf("valkey: RESP bulk length %d out of bounds", n)
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return respValue{}, err
		}
		if buf[n] != '\r' || buf[n+1] != '\n' {
			return respValue{}, errors.New("valkey: malformed RESP bulk string terminator")
		}
		return respValue{kind: '$', bytes: buf[:n]}, nil

	case '*':
		line, err := readRESPLine(r)
		if err != nil {
			return respValue{}, err
		}
		n, err := strconv.Atoi(line)
		if err != nil {
			return respValue{}, fmt.Errorf("valkey: invalid RESP array length %q: %w", line, err)
		}
		if n == -1 {
			return respValue{kind: '*', isNull: true}, nil
		}
		if n < -1 || n > 1024 {
			return respValue{}, fmt.Errorf("valkey: RESP array length %d out of bounds", n)
		}
		items := make([]respValue, n)
		for i := 0; i < n; i++ {
			item, err := readRESPReply(r, depth+1)
			if err != nil {
				return respValue{}, err
			}
			items[i] = item
		}
		return respValue{kind: '*', items: items}, nil

	default:
		return respValue{}, fmt.Errorf("valkey: unknown RESP reply prefix %q", prefix)
	}
}
