package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestGatewaySigningProxy_RoundTripAndTamperDetection(t *testing.T) {
	t.Parallel()
	const secret = "test-gateway-hmac-secret-value"
	now := time.Date(2026, 12, 28, 1, 0, 0, 0, time.UTC)
	authTime := "2026-12-28T00:45:00Z"

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Auth-Request-Email", "alice@example.com")
		w.Header().Set("X-Auth-Request-User", "user-42")
		w.Header().Set("X-Auth-Request-Preferred-Username", "alice")
		w.Header().Set("X-Auth-Request-Groups", "platform-admin,developer")
		w.Header().Set("X-Auth-Request-Regions", "us,eu")
		w.Header().Set("X-Auth-Request-Auth-Time", authTime)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer upstream.Close()

	proxy, err := NewGatewaySigningProxy(GatewaySigningProxyConfig{
		UpstreamURL: upstream.URL,
		HMACSecret:  secret,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewGatewaySigningProxy: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://signer.internal/oauth2/auth", nil)
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", rec.Code)
	}
	if gotTS := rec.Header().Get("X-Converge-Proxy-Timestamp"); gotTS != now.Format(time.RFC3339) {
		t.Fatalf("unexpected timestamp header: %q", gotTS)
	}
	if gotSig := rec.Header().Get("X-Converge-Proxy-Signature"); !strings.HasPrefix(gotSig, "sha256=") {
		t.Fatalf("unexpected signature header: %q", gotSig)
	}

	gwAuth, err := NewGatewayHeaderAuthenticator(GatewayHeaderConfig{
		HMACSecret: secret,
		Now:        func() time.Time { return now.Add(5 * time.Second) },
	})
	if err != nil {
		t.Fatalf("NewGatewayHeaderAuthenticator: %v", err)
	}

	buildAppReq := func() *http.Request {
		appReq := httptest.NewRequest(http.MethodGet, "https://app.example.com/api/v1/whoami", nil)
		for _, hdr := range []string{
			"X-Auth-Request-Email",
			"X-Auth-Request-User",
			"X-Auth-Request-Preferred-Username",
			"X-Auth-Request-Groups",
			"X-Auth-Request-Regions",
			"X-Auth-Request-Auth-Time",
			"X-Converge-Proxy-Timestamp",
			"X-Converge-Proxy-Signature",
		} {
			if v := rec.Header().Get(hdr); v != "" {
				appReq.Header.Set(hdr, v)
			}
		}
		return appReq
	}

	p, err := gwAuth.Authenticate(t.Context(), buildAppReq())
	if err != nil {
		t.Fatalf("Authenticate valid signed headers: %v", err)
	}
	if p.ID != "alice@example.com" || p.Name != "alice" {
		t.Fatalf("unexpected principal identity: %+v", p)
	}
	if !reflect.DeepEqual(p.GlobalRoles, []string{"platform-admin", "developer"}) {
		t.Fatalf("unexpected roles: %+v", p.GlobalRoles)
	}
	if !reflect.DeepEqual(p.AllowedRegions, []string{"us", "eu"}) {
		t.Fatalf("unexpected regions: %+v", p.AllowedRegions)
	}
	if p.AuthTime.Format(time.RFC3339) != authTime {
		t.Fatalf("unexpected authTime: %v", p.AuthTime)
	}

	tamperCases := []struct {
		header string
		value  string
	}{
		{"X-Auth-Request-Email", "bob@example.com"},
		{"X-Auth-Request-User", "user-99"},
		{"X-Auth-Request-Groups", "superadmin"},
		{"X-Auth-Request-Regions", "ap"},
		{"X-Auth-Request-Auth-Time", "2026-12-28T00:59:59Z"},
		{"X-Converge-Proxy-Timestamp", now.Add(1 * time.Second).Format(time.RFC3339)},
	}
	for _, tc := range tamperCases {
		t.Run("tamper_"+tc.header, func(t *testing.T) {
			tampered := buildAppReq()
			tampered.Header.Set(tc.header, tc.value)
			if _, err := gwAuth.Authenticate(t.Context(), tampered); !errors.Is(err, ErrUntrustedGateway) {
				t.Fatalf("expected ErrUntrustedGateway when tampering %s, got %v", tc.header, err)
			}
		})
	}
}

func TestGatewaySigningProxy_Non2xxPassThroughWithoutSigning(t *testing.T) {
	t.Parallel()
	const secret = "test-gateway-hmac-secret-value"

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			w.Header().Set("Location", "https://auth.example.com/oauth2/start")
			w.Header().Add("Set-Cookie", "session=abc; Path=/; HttpOnly")
			w.Header().Set("X-Converge-Proxy-Signature", "sha256=upstream-bogus")
			w.WriteHeader(http.StatusFound)
		case "/deny":
			w.Header().Set("X-Auth-Request-Email", "alice@example.com")
			w.Header().Set("X-Converge-Proxy-Signature", "sha256=upstream-bogus")
			w.Header().Set("X-Converge-Proxy-Timestamp", "2026-12-28T01:00:00Z")
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer upstream.Close()

	proxy, err := NewGatewaySigningProxy(GatewaySigningProxyConfig{
		UpstreamURL: upstream.URL,
		HMACSecret:  secret,
	})
	if err != nil {
		t.Fatalf("NewGatewaySigningProxy: %v", err)
	}

	// 302 redirect preserved without following and without signature headers.
	redirRec := httptest.NewRecorder()
	proxy.ServeHTTP(redirRec, httptest.NewRequest(http.MethodGet, "http://signer.internal/redirect", nil))
	if redirRec.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d", redirRec.Code)
	}
	if redirRec.Header().Get("Location") != "https://auth.example.com/oauth2/start" {
		t.Fatalf("unexpected Location: %q", redirRec.Header().Get("Location"))
	}
	if !strings.Contains(redirRec.Header().Get("Set-Cookie"), "session=abc") {
		t.Fatalf("expected Set-Cookie preserved, got %q", redirRec.Header().Get("Set-Cookie"))
	}
	if redirRec.Header().Get("X-Converge-Proxy-Signature") != "" || redirRec.Header().Get("X-Converge-Proxy-Timestamp") != "" {
		t.Fatalf("expected no signature headers on 302, got %v", redirRec.Header())
	}

	// 401 strips bogus upstream signature headers and never signs.
	denyRec := httptest.NewRecorder()
	proxy.ServeHTTP(denyRec, httptest.NewRequest(http.MethodGet, "http://signer.internal/deny", nil))
	if denyRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", denyRec.Code)
	}
	if denyRec.Header().Get("X-Converge-Proxy-Signature") != "" || denyRec.Header().Get("X-Converge-Proxy-Timestamp") != "" {
		t.Fatalf("expected no signature headers on 401, got %v", denyRec.Header())
	}
}

func TestGatewaySigningProxy_HeaderHygieneAndIdentitylessResponse(t *testing.T) {
	t.Parallel()
	const secret = "test-gateway-hmac-secret-value"

	var gotHeaders http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeaders = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	proxy, err := NewGatewaySigningProxy(GatewaySigningProxyConfig{
		UpstreamURL: upstream.URL,
		HMACSecret:  secret,
	})
	if err != nil {
		t.Fatalf("NewGatewaySigningProxy: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://signer.internal/ping", nil)
	req.Header.Set("X-Auth-Request-Email", "spoof@example.com")
	req.Header.Set("X-Auth-Request-User", "spoof-user")
	req.Header.Set("X-Auth-Request-Groups", "admin")
	req.Header.Set("X-Auth-Request-Preferred-Username", "spoof")
	req.Header.Set("X-Converge-Proxy-Signature", "sha256=deadbeef")
	req.Header.Set("X-Converge-Proxy-Timestamp", "2026-12-28T01:00:00Z")
	req.Header.Set("X-Auth-Request-Redirect", "https://app.example.com/dashboard")
	req.Header.Set("X-Forwarded-Host", "app.example.com")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	req.Header.Set("Cookie", "_oauth2_proxy=xyz")
	req.Header.Set("Authorization", "Bearer tok")

	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	for _, stripped := range []string{
		"X-Auth-Request-Email",
		"X-Auth-Request-User",
		"X-Auth-Request-Groups",
		"X-Auth-Request-Preferred-Username",
		"X-Converge-Proxy-Signature",
		"X-Converge-Proxy-Timestamp",
	} {
		if v := gotHeaders.Get(stripped); v != "" {
			t.Fatalf("expected inbound header %s stripped before upstream, got %q", stripped, v)
		}
	}
	for hdr, want := range map[string]string{
		"X-Auth-Request-Redirect": "https://app.example.com/dashboard",
		"X-Forwarded-Host":        "app.example.com",
		"X-Forwarded-Proto":       "https",
		"X-Forwarded-For":         "203.0.113.9",
		"Cookie":                  "_oauth2_proxy=xyz",
		"Authorization":           "Bearer tok",
	} {
		if got := gotHeaders.Get(hdr); got != want {
			t.Fatalf("expected forwarded header %s=%q, got %q", hdr, want, got)
		}
	}
	if rec.Header().Get("X-Converge-Proxy-Signature") != "" || rec.Header().Get("X-Converge-Proxy-Timestamp") != "" {
		t.Fatalf("expected identity-less 200 OK to remain unsigned, got %v", rec.Header())
	}
}

func TestGatewaySigningProxy_FileSecretHotReloadAndFailClosed(t *testing.T) {
	t.Parallel()
	secretPath := filepath.Join(t.TempDir(), "hmac-secret")
	if err := os.WriteFile(secretPath, []byte("secret-v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	provider, err := NewFileSecretProvider(secretPath, 1*time.Millisecond)
	if err != nil {
		t.Fatalf("NewFileSecretProvider: %v", err)
	}

	now := time.Date(2026, 12, 28, 1, 0, 0, 0, time.UTC)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Auth-Request-Email", "alice@example.com")
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	proxy, err := NewGatewaySigningProxy(GatewaySigningProxyConfig{
		UpstreamURL:    upstream.URL,
		SecretProvider: provider,
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewGatewaySigningProxy: %v", err)
	}

	verifyWith := func(secret string, rec *httptest.ResponseRecorder) error {
		gw, gErr := NewGatewayHeaderAuthenticator(GatewayHeaderConfig{
			HMACSecret: secret,
			Now:        func() time.Time { return now },
		})
		if gErr != nil {
			t.Fatal(gErr)
		}
		r := httptest.NewRequest(http.MethodGet, "https://app.example.com/", nil)
		r.Header.Set("X-Auth-Request-Email", rec.Header().Get("X-Auth-Request-Email"))
		r.Header.Set("X-Converge-Proxy-Timestamp", rec.Header().Get("X-Converge-Proxy-Timestamp"))
		r.Header.Set("X-Converge-Proxy-Signature", rec.Header().Get("X-Converge-Proxy-Signature"))
		_, err := gw.Authenticate(context.Background(), r)
		return err
	}

	rec1 := httptest.NewRecorder()
	proxy.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "http://signer.internal/auth", nil))
	if err := verifyWith("secret-v1", rec1); err != nil {
		t.Fatalf("expected v1 signature valid, got %v", err)
	}

	// Rotate to secret-v2-rotated (different size and advanced mtime).
	time.Sleep(5 * time.Millisecond)
	if err := os.WriteFile(secretPath, []byte("secret-v2-rotated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(secretPath, future, future)

	rec2 := httptest.NewRecorder()
	proxy.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "http://signer.internal/auth", nil))
	if err := verifyWith("secret-v2-rotated", rec2); err != nil {
		t.Fatalf("expected rotated v2 signature valid, got %v", err)
	}
	if err := verifyWith("secret-v1", rec2); !errors.Is(err, ErrUntrustedGateway) {
		t.Fatalf("expected old v1 verifier to reject rotated signature, got %v", err)
	}

	// Truncate secret file -> proxy must fail closed with 502 and zero signature headers.
	time.Sleep(5 * time.Millisecond)
	if err := os.WriteFile(secretPath, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	rec3 := httptest.NewRecorder()
	proxy.ServeHTTP(rec3, httptest.NewRequest(http.MethodGet, "http://signer.internal/auth", nil))
	if rec3.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on empty secret file, got %d", rec3.Code)
	}
	if rec3.Header().Get("X-Converge-Proxy-Signature") != "" || rec3.Header().Get("X-Auth-Request-Email") != "" {
		t.Fatalf("expected sensitive headers stripped on 502, got %v", rec3.Header())
	}
	if strings.Contains(rec3.Body.String(), "secret") && !strings.Contains(rec3.Body.String(), "gateway auth signer unavailable") {
		t.Fatalf("unexpected error body: %q", rec3.Body.String())
	}
}

func TestGatewaySigningProxy_ConfigValidation(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		cfg  GatewaySigningProxyConfig
	}{
		{name: "empty upstream", cfg: GatewaySigningProxyConfig{HMACSecret: "s"}},
		{name: "ftp upstream", cfg: GatewaySigningProxyConfig{UpstreamURL: "ftp://example.com", HMACSecret: "s"}},
		{name: "userinfo in upstream", cfg: GatewaySigningProxyConfig{UpstreamURL: "https://u:p@example.com", HMACSecret: "s"}},
		{name: "query in upstream", cfg: GatewaySigningProxyConfig{UpstreamURL: "https://example.com?a=1", HMACSecret: "s"}},
		{name: "fragment in upstream", cfg: GatewaySigningProxyConfig{UpstreamURL: "https://example.com#frag", HMACSecret: "s"}},
		{name: "missing secret", cfg: GatewaySigningProxyConfig{UpstreamURL: "http://auth.internal:8080"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewGatewaySigningProxy(tc.cfg); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}
