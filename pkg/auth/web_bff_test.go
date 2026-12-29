package auth

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type mockOIDCIdP struct {
	server *httptest.Server
	rsaKey *rsa.PrivateKey
	kid    string

	mu            sync.Mutex
	clientID      string
	clientSecret  string
	authCodes     map[string]mockAuthCode
	nextIDClaims  func(code mockAuthCode) map[string]any
	userInfoReply map[string]any
}

type mockAuthCode struct {
	nonce         string
	codeChallenge string
	redirectURI   string
	acrValues     string
	prompt        string
	maxAge        string
	loginHint     string
}

func newMockOIDCIdP(t *testing.T, clientID, clientSecret string) *mockOIDCIdP {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := &mockOIDCIdP{
		rsaKey:       rsaKey,
		kid:          "idp-rsa-1",
		clientID:     clientID,
		clientSecret: clientSecret,
		authCodes:    make(map[string]mockAuthCode),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 idp.server.URL,
			"authorization_endpoint": idp.server.URL + "/authorize",
			"token_endpoint":         idp.server.URL + "/token",
			"userinfo_endpoint":      idp.server.URL + "/userinfo",
			"jwks_uri":               idp.server.URL + "/jwks.json",
		})
	})
	mux.HandleFunc("/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{
					"kty": "RSA",
					"kid": idp.kid,
					"use": "sig",
					"alg": "RS256",
					"n":   base64.RawURLEncoding.EncodeToString(idp.rsaKey.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(idp.rsaKey.E)).Bytes()),
				},
			},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != idp.clientID || p != idp.clientSecret {
			http.Error(w, "invalid_client", http.StatusUnauthorized)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		code := r.Form.Get("code")
		verifier := r.Form.Get("code_verifier")
		redirectURI := r.Form.Get("redirect_uri")

		idp.mu.Lock()
		rec, exists := idp.authCodes[code]
		delete(idp.authCodes, code)
		claimsFn := idp.nextIDClaims
		idp.mu.Unlock()

		if !exists {
			http.Error(w, "invalid_grant", http.StatusBadRequest)
			return
		}
		if rec.redirectURI != redirectURI {
			http.Error(w, "redirect_uri_mismatch", http.StatusBadRequest)
			return
		}
		if pkceS256Challenge(verifier) != rec.codeChallenge {
			http.Error(w, "invalid_pkce", http.StatusBadRequest)
			return
		}

		claims := claimsFn(rec)
		idToken := idp.signRS256(t, claims)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "idp-access-token-123",
			"id_token":      idToken,
			"refresh_token": "super-secret-refresh-token-xyz",
			"token_type":    "Bearer",
			"expires_in":    3600,
		})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer idp-access-token-123" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		idp.mu.Lock()
		reply := idp.userInfoReply
		idp.mu.Unlock()
		_ = json.NewEncoder(w).Encode(reply)
	})

	idp.server = httptest.NewServer(mux)
	t.Cleanup(idp.server.Close)
	return idp
}

func (idp *mockOIDCIdP) registerAuthCodeFromURL(t *testing.T, authzURL string) (code, state string, parsed *url.URL) {
	t.Helper()
	u, err := url.Parse(authzURL)
	if err != nil {
		t.Fatalf("parse authorize URL: %v", err)
	}
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		t.Fatalf("expected PKCE S256 in authorize URL: %s", authzURL)
	}
	code = "code-" + q.Get("state")
	idp.mu.Lock()
	idp.authCodes[code] = mockAuthCode{
		nonce:         q.Get("nonce"),
		codeChallenge: q.Get("code_challenge"),
		redirectURI:   q.Get("redirect_uri"),
		acrValues:     q.Get("acr_values"),
		prompt:        q.Get("prompt"),
		maxAge:        q.Get("max_age"),
		loginHint:     q.Get("login_hint"),
	}
	idp.mu.Unlock()
	return code, q.Get("state"), u
}

func (idp *mockOIDCIdP) signRS256(t *testing.T, claims map[string]any) string {
	t.Helper()
	hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": idp.kid, "typ": "JWT"})
	pld, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pld)
	h := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, idp.rsaKey, crypto.SHA256, h[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func findCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, c := range cookies {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func assertHostOnlyCookie(t *testing.T, c *http.Cookie, wantName string) {
	t.Helper()
	if c == nil {
		t.Fatalf("missing cookie %s", wantName)
	}
	if c.Name != wantName {
		t.Fatalf("expected cookie %s, got %s", wantName, c.Name)
	}
	if c.Domain != "" {
		t.Fatalf("cookie %s must be host-only (empty Domain), got %q", wantName, c.Domain)
	}
	if c.Path != "/" {
		t.Fatalf("cookie %s must have Path=/, got %q", wantName, c.Path)
	}
	if !c.HttpOnly {
		t.Fatalf("cookie %s must be HttpOnly", wantName)
	}
	if !c.Secure {
		t.Fatalf("cookie %s must be Secure", wantName)
	}
	if c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("cookie %s must be SameSite=Lax, got %v", wantName, c.SameSite)
	}
}

func TestWebBFF_EndToEndLoginStepUpProxyAndLogout(t *testing.T) {
	t.Parallel()
	const (
		publicOrigin = "https://converge.example.com"
		clientID     = "converge-web-client"
		clientSecret = "oidc-secret-123"
		hmacSecret   = "gateway-hmac-v2-secret"
		encKeyHex    = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	)

	now := time.Date(2026, 12, 28, 15, 0, 0, 0, time.UTC)
	store := NewMemoryWebBFFStore()
	store.Now = func() time.Time { return now }

	idp := newMockOIDCIdP(t, clientID, clientSecret)
	idp.userInfoReply = map[string]any{
		"sub":                "sub-alice",
		"email":              "alice@example.com",
		"preferred_username": "alice",
		"groups":             []string{"platform-admin", "engineer"},
	}
	idp.nextIDClaims = func(code mockAuthCode) map[string]any {
		return map[string]any{
			"iss":       idp.server.URL,
			"aud":       clientID,
			"sub":       "sub-alice",
			"nonce":     code.nonce,
			"auth_time": now.Add(-10 * time.Minute).Unix(),
			"amr":       []string{"pwd", "mfa"},
			"exp":       now.Add(time.Hour).Unix(),
			// Omit email & groups here to exercise UserInfo fallback.
		}
	}

	var uiSeenHeaders http.Header
	uiUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uiSeenHeaders = r.Header.Clone()
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ui-shell:" + r.URL.Path))
	}))
	defer uiUpstream.Close()

	gwAuth, err := NewGatewayHeaderAuthenticator(GatewayHeaderConfig{
		HMACSecret:         hmacSecret,
		RequireSignatureV2: true,
		Now:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	var apiSeenHeaders http.Header
	var apiVerifiedPrincipal Principal
	apiUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiSeenHeaders = r.Header.Clone()
		p, authErr := gwAuth.Authenticate(r.Context(), r)
		if authErr != nil {
			http.Error(w, "gateway verify failed: "+authErr.Error(), http.StatusUnauthorized)
			return
		}
		apiVerifiedPrincipal = p
		if r.URL.Path == "/converge.v1.ConvergeService/WatchRun" {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			_, _ = w.Write([]byte("chunk-1\n"))
			if fl != nil {
				fl.Flush()
			}
			_, _ = w.Write([]byte("chunk-2\n"))
			if fl != nil {
				fl.Flush()
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer apiUpstream.Close()

	bff, err := NewWebBFF(WebBFFConfig{
		Store:                    store,
		Issuer:                   idp.server.URL,
		ClientID:                 clientID,
		ClientSecret:             clientSecret,
		PublicOrigin:             publicOrigin,
		DefaultRegions:           []string{"us"},
		UIUpstreamURL:            uiUpstream.URL,
		APIUpstreamURL:           apiUpstream.URL,
		HMACSecret:               hmacSecret,
		TokenEncKey:              encKeyHex,
		ExtraStripHeaderPrefixes: []string{"X-Custom-"},
		Now:                      func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewWebBFF: %v", err)
	}

	// ReadyzCheck passes.
	if err := bff.ReadyzCheck(t.Context()); err != nil {
		t.Fatalf("ReadyzCheck: %v", err)
	}

	// 1. GET / and GET /ui redirect to /ui/.
	for _, p := range []string{"/", "/ui"} {
		rec := httptest.NewRecorder()
		bff.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, publicOrigin+p, nil))
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/ui/" {
			t.Fatalf("GET %s: expected 302 /ui/, got %d %q", p, rec.Code, rec.Header().Get("Location"))
		}
	}

	// 2. Unauthenticated /ui/* redirects to /auth/web/login?return_to=...
	uiUnauth := httptest.NewRecorder()
	bff.ServeHTTP(uiUnauth, httptest.NewRequest(http.MethodGet, publicOrigin+"/ui/missions?tab=2", nil))
	if uiUnauth.Code != http.StatusFound || uiUnauth.Header().Get("Location") != "/auth/web/login?return_to=%2Fui%2Fmissions%3Ftab%3D2" {
		t.Fatalf("unauthenticated /ui/missions: got %d %q", uiUnauth.Code, uiUnauth.Header().Get("Location"))
	}

	// 3. Unauthenticated API routes return 401 JSON with Cache-Control: no-store.
	for _, apiPath := range []string{
		"/converge.v1.ConvergeService/ListMissions",
		"/ext/status",
		"/api/v1/workorders",
		"/mcp",
	} {
		rec := httptest.NewRecorder()
		bff.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, publicOrigin+apiPath, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated %s: expected 401, got %d", apiPath, rec.Code)
		}
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("expected Cache-Control: no-store on 401, got %q", rec.Header().Get("Cache-Control"))
		}
		var body map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["code"] != "UNAUTHENTICATED" {
			t.Fatalf("unexpected 401 JSON body for %s: %q", apiPath, rec.Body.String())
		}
	}

	// 4. Unknown path returns 404.
	notFoundRec := httptest.NewRecorder()
	bff.ServeHTTP(notFoundRec, httptest.NewRequest(http.MethodGet, publicOrigin+"/unknown/path", nil))
	if notFoundRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown path, got %d", notFoundRec.Code)
	}

	// 5. GET /auth/web/login rejects malicious return_to values.
	for _, bad := range []string{
		"//evil.com/ui/",
		"https://evil.com/ui/",
		"/ui/../etc/passwd",
		"/ui/%2e%2e/secret",
		"/ui/%2fother",
		`/ui/\evil`,
		"/ui/%5cevil",
		"/other",
		"/ui/bad\r\n",
	} {
		rec := httptest.NewRecorder()
		bff.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, publicOrigin+"/auth/web/login?return_to="+url.QueryEscape(bad), nil))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("return_to=%q: expected 400, got %d", bad, rec.Code)
		}
	}

	// 6. Full OIDC login flow (auto-discovered from /.well-known/openid-configuration).
	loginRec := httptest.NewRecorder()
	bff.ServeHTTP(loginRec, httptest.NewRequest(http.MethodGet, publicOrigin+"/auth/web/login?return_to=%2Fui%2Fmissions", nil))
	if loginRec.Code != http.StatusFound {
		t.Fatalf("login expected 302, got %d (%s)", loginRec.Code, loginRec.Body.String())
	}
	txCookie := findCookie(loginRec.Result().Cookies(), WebBFFOIDCTxCookieName)
	assertHostOnlyCookie(t, txCookie, WebBFFOIDCTxCookieName)
	if txCookie.MaxAge != 300 {
		t.Fatalf("expected oidc_tx MaxAge 300, got %d", txCookie.MaxAge)
	}

	authCode, state, _ := idp.registerAuthCodeFromURL(t, loginRec.Header().Get("Location"))

	cbReq := httptest.NewRequest(http.MethodGet, publicOrigin+"/auth/web/callback?code="+url.QueryEscape(authCode)+"&state="+url.QueryEscape(state), nil)
	cbReq.AddCookie(&http.Cookie{Name: WebBFFOIDCTxCookieName, Value: txCookie.Value})
	cbRec := httptest.NewRecorder()
	bff.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusFound || cbRec.Header().Get("Location") != "/ui/missions" {
		t.Fatalf("callback expected 302 /ui/missions, got %d %q (%s)", cbRec.Code, cbRec.Header().Get("Location"), cbRec.Body.String())
	}

	sessCookie := findCookie(cbRec.Result().Cookies(), WebBFFSessionCookieName)
	assertHostOnlyCookie(t, sessCookie, WebBFFSessionCookieName)
	if sessCookie.MaxAge != 43200 {
		t.Fatalf("expected session MaxAge 43200, got %d", sessCookie.MaxAge)
	}
	clearedTx := findCookie(cbRec.Result().Cookies(), WebBFFOIDCTxCookieName)
	if clearedTx == nil || clearedTx.MaxAge >= 0 {
		t.Fatalf("expected %s to be cleared, got %+v", WebBFFOIDCTxCookieName, clearedTx)
	}

	// Verify refresh_token is encrypted (not plaintext) in Valkey and decrypts cleanly.
	rawSess, found, err := store.Get(t.Context(), webBFFKeyPrefixSession+sha256HexString(sessCookie.Value))
	if err != nil || !found {
		t.Fatalf("session not stored in Valkey: found=%v err=%v", found, err)
	}
	if strings.Contains(string(rawSess), "super-secret-refresh-token-xyz") {
		t.Fatal("refresh_token must be AES-256-GCM encrypted in Valkey, not stored in plaintext")
	}
	var storedSess bffSessionRecord
	if err := json.Unmarshal(rawSess, &storedSess); err != nil {
		t.Fatal(err)
	}
	decryptedRT, err := bff.decryptRefreshToken(t.Context(), "sub-alice", storedSess.EncRefreshToken)
	if err != nil || decryptedRT != "super-secret-refresh-token-xyz" {
		t.Fatalf("decryptRefreshToken failed: got=%q err=%v", decryptedRT, err)
	}
	if _, err := bff.decryptRefreshToken(t.Context(), "sub-other", storedSess.EncRefreshToken); err == nil {
		t.Fatal("expected AAD mismatch when decrypting with different sub")
	}

	// Replaying callback with same state must fail (consumed by GetDel).
	replayRec := httptest.NewRecorder()
	bff.ServeHTTP(replayRec, cbReq)
	if replayRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on callback state replay, got %d", replayRec.Code)
	}

	// 7. Authenticated /ui/* strips cookies/auth/spoof headers and preserves upstream security headers.
	uiReq := httptest.NewRequest(http.MethodGet, publicOrigin+"/ui/missions", nil)
	uiReq.AddCookie(sessCookie)
	uiReq.Header.Set("Authorization", "Bearer leaked")
	uiReq.Header.Set("X-Auth-Request-Email", "spoof@evil.com")
	uiReq.Header.Set("X-Converge-Proxy-Signature", "sha256=deadbeef")
	uiReq.Header.Set("X-Verified-Principal", "spoof")
	uiReq.Header.Set("X-Remote-Channel", "spoof")
	uiReq.Header.Set("X-Custom-Header", "spoof")
	uiRec := httptest.NewRecorder()
	bff.ServeHTTP(uiRec, uiReq)
	if uiRec.Code != http.StatusOK || uiRec.Body.String() != "ui-shell:/ui/missions" {
		t.Fatalf("authenticated /ui/missions: got %d %q", uiRec.Code, uiRec.Body.String())
	}
	for _, stripped := range []string{
		"Cookie",
		"Authorization",
		"X-Auth-Request-Email",
		"X-Converge-Proxy-Signature",
		"X-Verified-Principal",
		"X-Remote-Channel",
		"X-Custom-Header",
	} {
		if v := uiSeenHeaders.Get(stripped); v != "" {
			t.Fatalf("expected UI proxy to strip %s, got %q", stripped, v)
		}
	}
	if uiRec.Header().Get("Content-Security-Policy") != "default-src 'self'" ||
		uiRec.Header().Get("Cross-Origin-Opener-Policy") != "same-origin" ||
		uiRec.Header().Get("Cross-Origin-Resource-Policy") != "same-origin" {
		t.Fatalf("expected UI upstream security headers preserved, got %v", uiRec.Header())
	}

	// 8. Authenticated API proxy enforces strict same-origin CSRF on non-GET/HEAD.
	apiBadCSRF := httptest.NewRequest(http.MethodPost, publicOrigin+"/converge.v1.ConvergeService/ListMissions", strings.NewReader(`{}`))
	apiBadCSRF.AddCookie(sessCookie)
	apiBadCSRF.Header.Set("Origin", "https://evil.example.com")
	apiBadCSRF.Header.Set("Sec-Fetch-Site", "cross-site")
	apiBadRec := httptest.NewRecorder()
	bff.ServeHTTP(apiBadRec, apiBadCSRF)
	if apiBadRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 CSRF on cross-site API POST, got %d", apiBadRec.Code)
	}

	// Valid same-origin API POST stamps v2 HMAC headers verified by GatewayHeaderAuthenticator.
	apiReq := httptest.NewRequest(http.MethodPost, publicOrigin+"/converge.v1.ConvergeService/ListMissions", strings.NewReader(`{}`))
	apiReq.AddCookie(sessCookie)
	apiReq.Header.Set("Origin", publicOrigin)
	apiReq.Header.Set("Sec-Fetch-Site", "same-origin")
	apiReq.Header.Set("Authorization", "Bearer should-be-stripped")
	apiReq.Header.Set("X-Auth-Request-Email", "spoof@evil.com")
	apiReq.Header.Set("X-Auth-Request-AMR", "hwk")
	apiRec := httptest.NewRecorder()
	bff.ServeHTTP(apiRec, apiReq)
	if apiRec.Code != http.StatusOK {
		t.Fatalf("authenticated API POST failed: %d %s", apiRec.Code, apiRec.Body.String())
	}
	if apiSeenHeaders.Get("Cookie") != "" || apiSeenHeaders.Get("Authorization") != "" {
		t.Fatalf("expected Cookie/Authorization stripped on API proxy, got %v", apiSeenHeaders)
	}
	if apiSeenHeaders.Get("X-Converge-Proxy-Signature-Version") != "v2" {
		t.Fatalf("expected v2 signature version header, got %q", apiSeenHeaders.Get("X-Converge-Proxy-Signature-Version"))
	}
	if apiVerifiedPrincipal.Email != "alice@example.com" || apiVerifiedPrincipal.Name != "alice" ||
		!reflect.DeepEqual(apiVerifiedPrincipal.GlobalRoles, []string{"platform-admin", "engineer"}) ||
		!reflect.DeepEqual(apiVerifiedPrincipal.AllowedRegions, []string{"us"}) ||
		!reflect.DeepEqual(apiVerifiedPrincipal.AMR, []string{"pwd", "mfa"}) ||
		apiVerifiedPrincipal.AuthTime.Unix() != now.Add(-10*time.Minute).Unix() {
		t.Fatalf("unexpected verified principal from API upstream: %+v", apiVerifiedPrincipal)
	}

	// Streaming API endpoint works cleanly.
	streamReq := httptest.NewRequest(http.MethodPost, publicOrigin+"/converge.v1.ConvergeService/WatchRun", strings.NewReader(`{}`))
	streamReq.AddCookie(sessCookie)
	streamReq.Header.Set("Origin", publicOrigin)
	streamReq.Header.Set("Sec-Fetch-Site", "same-origin")
	streamRec := httptest.NewRecorder()
	bff.ServeHTTP(streamRec, streamReq)
	if streamRec.Code != http.StatusOK || streamRec.Body.String() != "chunk-1\nchunk-2\n" {
		t.Fatalf("streaming API failed: %d %q", streamRec.Code, streamRec.Body.String())
	}

	// 9. POST /auth/web/step-up validation checks (CSRF, Content-Type, body size > 4 KiB, returnTo).
	badCTReq := httptest.NewRequest(http.MethodPost, publicOrigin+"/auth/web/step-up", strings.NewReader(`{}`))
	badCTReq.AddCookie(sessCookie)
	badCTReq.Header.Set("Origin", publicOrigin)
	badCTReq.Header.Set("Sec-Fetch-Site", "same-origin")
	badCTReq.Header.Set("Content-Type", "text/plain")
	badCTRec := httptest.NewRecorder()
	bff.ServeHTTP(badCTRec, badCTReq)
	if badCTRec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for text/plain Content-Type, got %d", badCTRec.Code)
	}

	oversizedReq := httptest.NewRequest(http.MethodPost, publicOrigin+"/auth/web/step-up", strings.NewReader(`{"returnTo":"/ui/`+strings.Repeat("a", 5000)+`"}`))
	oversizedReq.AddCookie(sessCookie)
	oversizedReq.Header.Set("Origin", publicOrigin)
	oversizedReq.Header.Set("Sec-Fetch-Site", "same-origin")
	oversizedReq.Header.Set("Content-Type", "application/json; charset=utf-8")
	oversizedRec := httptest.NewRecorder()
	bff.ServeHTTP(oversizedRec, oversizedReq)
	if oversizedRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for >4 KiB step-up body, got %d", oversizedRec.Code)
	}

	// Valid POST /auth/web/step-up with amr=passkey.
	stepUpReq := httptest.NewRequest(http.MethodPost, publicOrigin+"/auth/web/step-up", strings.NewReader(`{"returnTo":"/ui/approvals/1","amr":"passkey"}`))
	stepUpReq.AddCookie(sessCookie)
	stepUpReq.Header.Set("Origin", publicOrigin)
	stepUpReq.Header.Set("Sec-Fetch-Site", "same-origin")
	stepUpReq.Header.Set("Content-Type", "application/json; charset=utf-8")
	stepUpRec := httptest.NewRecorder()
	bff.ServeHTTP(stepUpRec, stepUpReq)
	if stepUpRec.Code != http.StatusOK {
		t.Fatalf("POST /auth/web/step-up failed: %d %s", stepUpRec.Code, stepUpRec.Body.String())
	}
	stepUpTxCookie := findCookie(stepUpRec.Result().Cookies(), WebBFFStepUpTxCookieName)
	assertHostOnlyCookie(t, stepUpTxCookie, WebBFFStepUpTxCookieName)
	var stepUpBody struct {
		AuthorizationURL string `json:"authorizationUrl"`
		Nonce            string `json:"nonce"`
	}
	if err := json.Unmarshal(stepUpRec.Body.Bytes(), &stepUpBody); err != nil {
		t.Fatal(err)
	}
	stepUpCode, stepUpState, stepUpURL := idp.registerAuthCodeFromURL(t, stepUpBody.AuthorizationURL)
	sq := stepUpURL.Query()
	if sq.Get("prompt") != "login" || sq.Get("max_age") != "0" || sq.Get("login_hint") != "alice@example.com" ||
		sq.Get("redirect_uri") != publicOrigin+"/auth/web/step-up/callback" ||
		sq.Get("acr_values") != defaultWebBFFPasskeyACRValues {
		t.Fatalf("unexpected step-up authorize URL params: %s", stepUpBody.AuthorizationURL)
	}

	// Step-up callback succeeds with fresh auth_time and hardware passkey AMR, rotating session ID.
	now = now.Add(5 * time.Second)
	stepUpAuthTime := now.Unix()
	idp.nextIDClaims = func(code mockAuthCode) map[string]any {
		return map[string]any{
			"iss":       idp.server.URL,
			"aud":       clientID,
			"sub":       "sub-alice",
			"email":     "alice@example.com",
			"nonce":     code.nonce,
			"auth_time": stepUpAuthTime,
			"amr":       []string{"hwk", "user"},
			"exp":       now.Add(time.Hour).Unix(),
		}
	}

	stepUpCBReq := httptest.NewRequest(http.MethodGet, publicOrigin+"/auth/web/step-up/callback?code="+url.QueryEscape(stepUpCode)+"&state="+url.QueryEscape(stepUpState), nil)
	stepUpCBReq.AddCookie(sessCookie)
	stepUpCBReq.AddCookie(stepUpTxCookie)
	stepUpCBRec := httptest.NewRecorder()
	bff.ServeHTTP(stepUpCBRec, stepUpCBReq)
	if stepUpCBRec.Code != http.StatusOK {
		t.Fatalf("step-up callback failed: %d %s", stepUpCBRec.Code, stepUpCBRec.Body.String())
	}

	// Verify strict security headers on step-up callback HTML.
	wantHeaders := map[string]string{
		"Cache-Control":              "no-store",
		"Referrer-Policy":            "no-referrer",
		"X-Content-Type-Options":     "nosniff",
		"X-Frame-Options":            "DENY",
		"Cross-Origin-Opener-Policy": "same-origin",
		"Content-Security-Policy":    "default-src 'none'; script-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
	}
	for k, want := range wantHeaders {
		if got := stepUpCBRec.Header().Get(k); got != want {
			t.Fatalf("step-up callback header %s: want %q, got %q", k, want, got)
		}
	}
	cbHTML := stepUpCBRec.Body.String()
	if !strings.Contains(cbHTML, `<meta name="stepup-nonce" content="`+stepUpBody.Nonce+`">`) ||
		!strings.Contains(cbHTML, `<meta name="stepup-return-to" content="/ui/approvals/1">`) ||
		!strings.Contains(cbHTML, `<script src="/auth/web/step-up/callback.js"></script>`) ||
		!strings.Contains(cbHTML, `<a href="/ui/approvals/1">`) {
		t.Fatalf("unexpected step-up callback HTML: %s", cbHTML)
	}

	rotatedSessCookie := findCookie(stepUpCBRec.Result().Cookies(), WebBFFSessionCookieName)
	assertHostOnlyCookie(t, rotatedSessCookie, WebBFFSessionCookieName)
	if rotatedSessCookie.Value == sessCookie.Value {
		t.Fatal("expected step-up callback to rotate session ID")
	}

	// Replay of step-up callback must fail.
	stepUpReplayRec := httptest.NewRecorder()
	bff.ServeHTTP(stepUpReplayRec, stepUpCBReq)
	if stepUpReplayRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on step-up replay, got %d", stepUpReplayRec.Code)
	}

	// Rotated session propagates updated auth_time and passkey AMR through GatewayHeaderAuthenticator.
	apiAfterStepUp := httptest.NewRequest(http.MethodGet, publicOrigin+"/api/v1/workorders", nil)
	apiAfterStepUp.AddCookie(rotatedSessCookie)
	apiAfterRec := httptest.NewRecorder()
	bff.ServeHTTP(apiAfterRec, apiAfterStepUp)
	if apiAfterRec.Code != http.StatusOK {
		t.Fatalf("API call with rotated session failed: %d %s", apiAfterRec.Code, apiAfterRec.Body.String())
	}
	if apiVerifiedPrincipal.AuthTime.Unix() != stepUpAuthTime || !reflect.DeepEqual(apiVerifiedPrincipal.AMR, []string{"hwk", "user"}) {
		t.Fatalf("expected updated AuthTime=%d and AMR=[hwk user], got %+v", stepUpAuthTime, apiVerifiedPrincipal)
	}

	// Old session remains valid during 5s grace window, then expires.
	oldGraceReq := httptest.NewRequest(http.MethodGet, publicOrigin+"/api/v1/workorders", nil)
	oldGraceReq.AddCookie(sessCookie)
	oldGraceRec := httptest.NewRecorder()
	bff.ServeHTTP(oldGraceRec, oldGraceReq)
	if oldGraceRec.Code != http.StatusOK {
		t.Fatalf("expected old session to work within 5s rotation grace window, got %d", oldGraceRec.Code)
	}
	now = now.Add(6 * time.Second)
	oldExpiredRec := httptest.NewRecorder()
	bff.ServeHTTP(oldExpiredRec, oldGraceReq)
	if oldExpiredRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected old rotated session to expire after 5s grace window, got %d", oldExpiredRec.Code)
	}

	// 10. GET /auth/web/step-up/callback.js serves strict-CSP JS.
	jsRec := httptest.NewRecorder()
	bff.ServeHTTP(jsRec, httptest.NewRequest(http.MethodGet, publicOrigin+"/auth/web/step-up/callback.js", nil))
	if jsRec.Code != http.StatusOK ||
		jsRec.Header().Get("Cache-Control") != "no-store" ||
		jsRec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("unexpected callback.js response: code=%d headers=%v", jsRec.Code, jsRec.Header())
	}
	jsBody := jsRec.Body.String()
	for _, token := range []string{"remote-web-stepup-v1", "step_up_complete", "BroadcastChannel", "window.close"} {
		if !strings.Contains(jsBody, token) {
			t.Fatalf("expected callback.js to contain %q", token)
		}
	}

	// 11. POST /auth/web/logout enforces CSRF, deletes session, clears cookie.
	badLogout := httptest.NewRequest(http.MethodPost, publicOrigin+"/auth/web/logout", nil)
	badLogout.AddCookie(rotatedSessCookie)
	badLogoutRec := httptest.NewRecorder()
	bff.ServeHTTP(badLogoutRec, badLogout)
	if badLogoutRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on logout without CSRF headers, got %d", badLogoutRec.Code)
	}

	logoutReq := httptest.NewRequest(http.MethodPost, publicOrigin+"/auth/web/logout", nil)
	logoutReq.AddCookie(rotatedSessCookie)
	logoutReq.Header.Set("Origin", publicOrigin)
	logoutReq.Header.Set("Sec-Fetch-Site", "same-origin")
	logoutRec := httptest.NewRecorder()
	bff.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusOK || logoutRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("logout failed: %d headers=%v body=%s", logoutRec.Code, logoutRec.Header(), logoutRec.Body.String())
	}
	var logoutBody map[string]string
	if err := json.Unmarshal(logoutRec.Body.Bytes(), &logoutBody); err != nil || logoutBody["status"] != "signed_out" {
		t.Fatalf("unexpected logout body: %s", logoutRec.Body.String())
	}
	clearedSess := findCookie(logoutRec.Result().Cookies(), WebBFFSessionCookieName)
	if clearedSess == nil || clearedSess.MaxAge >= 0 {
		t.Fatalf("expected session cookie cleared on logout, got %+v", clearedSess)
	}

	// Session is deleted in Valkey; subsequent API call returns 401.
	postLogoutAPI := httptest.NewRequest(http.MethodGet, publicOrigin+"/api/v1/workorders", nil)
	postLogoutAPI.AddCookie(rotatedSessCookie)
	postLogoutRec := httptest.NewRecorder()
	bff.ServeHTTP(postLogoutRec, postLogoutAPI)
	if postLogoutRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", postLogoutRec.Code)
	}
}

func TestWebBFF_StepUpRejections_SubMismatch_StaleAuthTime_NonPasskeyAMR(t *testing.T) {
	t.Parallel()
	const (
		publicOrigin = "https://converge.example.com"
		clientID     = "converge-web-client"
		clientSecret = "oidc-secret-123"
		hmacSecret   = "gateway-hmac-v2-secret"
		encKeyHex    = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	)
	now := time.Date(2026, 12, 28, 16, 0, 0, 0, time.UTC)
	store := NewMemoryWebBFFStore()
	store.Now = func() time.Time { return now }

	idp := newMockOIDCIdP(t, clientID, clientSecret)
	dummyUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer dummyUpstream.Close()

	bff, err := NewWebBFF(WebBFFConfig{
		Store:          store,
		Issuer:         idp.server.URL,
		ClientID:       clientID,
		ClientSecret:   clientSecret,
		PublicOrigin:   publicOrigin,
		UIUpstreamURL:  dummyUpstream.URL,
		APIUpstreamURL: dummyUpstream.URL,
		HMACSecret:     hmacSecret,
		TokenEncKey:    encKeyHex,
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Seed active session directly for sub-alice.
	sessionID := "active-session-id-123"
	rawSess, _ := json.Marshal(bffSessionRecord{
		Sub:               "sub-alice",
		Email:             "alice@example.com",
		PreferredUsername: "alice",
		AuthTime:          now.Add(-30 * time.Minute).Unix(),
		AMR:               []string{"pwd"},
		CreatedAt:         now.Add(-30 * time.Minute).Unix(),
		LastActiveAt:      now.Unix(),
		ExpiresAt:         now.Add(11 * time.Hour).Unix(),
	})
	if err := store.Set(t.Context(), webBFFKeyPrefixSession+sha256HexString(sessionID), rawSess, time.Hour); err != nil {
		t.Fatal(err)
	}
	sessCookie := &http.Cookie{Name: WebBFFSessionCookieName, Value: sessionID}

	startStepUp := func(body string) (code, state string, txCookie *http.Cookie) {
		req := httptest.NewRequest(http.MethodPost, publicOrigin+"/auth/web/step-up", strings.NewReader(body))
		req.AddCookie(sessCookie)
		req.Header.Set("Origin", publicOrigin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		bff.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("startStepUp failed: %d %s", rec.Code, rec.Body.String())
		}
		var out struct {
			AuthorizationURL string `json:"authorizationUrl"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		c, st, _ := idp.registerAuthCodeFromURL(t, out.AuthorizationURL)
		return c, st, findCookie(rec.Result().Cookies(), WebBFFStepUpTxCookieName)
	}

	cases := []struct {
		name       string
		stepUpBody string
		claims     func(code mockAuthCode) map[string]any
		wantStatus int
	}{
		{
			name:       "sub_mismatch",
			stepUpBody: `{"returnTo":"/ui/"}`,
			claims: func(code mockAuthCode) map[string]any {
				return map[string]any{
					"iss":       idp.server.URL,
					"aud":       clientID,
					"sub":       "sub-bob",
					"nonce":     code.nonce,
					"auth_time": now.Unix(),
					"amr":       []string{"hwk"},
					"exp":       now.Add(time.Hour).Unix(),
				}
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "stale_auth_time",
			stepUpBody: `{"returnTo":"/ui/"}`,
			claims: func(code mockAuthCode) map[string]any {
				return map[string]any{
					"iss":       idp.server.URL,
					"aud":       clientID,
					"sub":       "sub-alice",
					"nonce":     code.nonce,
					"auth_time": now.Add(-10 * time.Second).Unix(),
					"amr":       []string{"hwk"},
					"exp":       now.Add(time.Hour).Unix(),
				}
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "future_auth_time",
			stepUpBody: `{"returnTo":"/ui/"}`,
			claims: func(code mockAuthCode) map[string]any {
				return map[string]any{
					"iss":       idp.server.URL,
					"aud":       clientID,
					"sub":       "sub-alice",
					"nonce":     code.nonce,
					"auth_time": now.Add(120 * time.Second).Unix(),
					"amr":       []string{"hwk"},
					"exp":       now.Add(time.Hour).Unix(),
				}
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "non_passkey_amr_when_passkey_required",
			stepUpBody: `{"returnTo":"/ui/","amr":"passkey"}`,
			claims: func(code mockAuthCode) map[string]any {
				return map[string]any{
					"iss":       idp.server.URL,
					"aud":       clientID,
					"sub":       "sub-alice",
					"nonce":     code.nonce,
					"auth_time": now.Unix(),
					"amr":       []string{"pwd", "otp"},
					"exp":       now.Add(time.Hour).Unix(),
				}
			},
			wantStatus: http.StatusForbidden,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, state, txCookie := startStepUp(tc.stepUpBody)
			idp.nextIDClaims = tc.claims
			cbReq := httptest.NewRequest(http.MethodGet, publicOrigin+"/auth/web/step-up/callback?code="+url.QueryEscape(code)+"&state="+url.QueryEscape(state), nil)
			cbReq.AddCookie(sessCookie)
			cbReq.AddCookie(txCookie)
			cbRec := httptest.NewRecorder()
			bff.ServeHTTP(cbRec, cbReq)
			if cbRec.Code != tc.wantStatus {
				t.Fatalf("%s: expected %d, got %d (%s)", tc.name, tc.wantStatus, cbRec.Code, cbRec.Body.String())
			}
		})
	}
}

func TestWebBFF_ReadyzCheckFailureModes(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	hmacFile := filepath.Join(dir, "hmac")
	clientSecFile := filepath.Join(dir, "client-sec")
	encKeyFile := filepath.Join(dir, "enc-key")

	if err := os.WriteFile(hmacFile, []byte("hmac-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(clientSecFile, []byte("client-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(encKeyFile, []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	store := NewMemoryWebBFFStore()
	bff, err := NewWebBFF(WebBFFConfig{
		Store:            store,
		Issuer:           "https://idp.example.com",
		ClientID:         "cid",
		ClientSecretFile: clientSecFile,
		PublicOrigin:     "https://converge.example.com",
		UIUpstreamURL:    "http://ui.internal:3000",
		APIUpstreamURL:   "http://api.internal:8080",
		HMACSecretFile:   hmacFile,
		TokenEncKeyFile:  encKeyFile,
		ReloadInterval:   time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewWebBFF: %v", err)
	}

	if err := bff.ReadyzCheck(t.Context()); err != nil {
		t.Fatalf("expected ReadyzCheck healthy, got %v", err)
	}

	// Emptying encryption key file makes ReadyzCheck fail.
	time.Sleep(5 * time.Millisecond)
	if err := os.WriteFile(encKeyFile, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := bff.ReadyzCheck(t.Context()); err == nil {
		t.Fatal("expected ReadyzCheck to fail when encryption key becomes invalid")
	}

	// Restoring key file restores ReadyzCheck; closing store makes it fail again.
	time.Sleep(5 * time.Millisecond)
	if err := os.WriteFile(encKeyFile, []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := bff.ReadyzCheck(t.Context()); err != nil {
		t.Fatalf("expected ReadyzCheck recovered, got %v", err)
	}

	_ = store.Close()
	if err := bff.ReadyzCheck(t.Context()); !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("expected ReadyzCheck to fail with ErrStoreClosed when store is closed, got %v", err)
	}
}

func TestValidateWebBFFServerConfig_AndNoRedirectHTTPClient(t *testing.T) {
	t.Parallel()
	valid := WebBFFServerConfig{
		PublicOrigin:   "https://converge.example.com",
		Issuer:         "https://idp.example.com",
		ClientID:       "cid",
		ClientSecret:   "csec",
		UIUpstreamURL:  "http://ui.internal:3000",
		APIUpstreamURL: "http://api.internal:8080",
		HMACSecret:     "hmac-secret",
		TokenEncKey:    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Valkey: ValkeyConfig{
			Addr: "valkey.internal:6379",
		},
	}
	if err := ValidateWebBFFServerConfig(valid); err != nil {
		t.Fatalf("expected valid WebBFFServerConfig, got %v", err)
	}

	// Non-HTTPS PublicOrigin without InsecureLoopbackCookies fails closed.
	badOrigin := valid
	badOrigin.PublicOrigin = "http://converge.example.com"
	if err := ValidateWebBFFServerConfig(badOrigin); err == nil {
		t.Fatal("expected error for non-HTTPS PublicOrigin")
	}

	// Ensure HTTP client helper disables redirects.
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	}))
	defer redirSrv.Close()
	cl := buildNoRedirectHTTPClient(nil)
	resp, err := cl.Get(redirSrv.URL)
	if err != nil {
		t.Fatalf("no-redirect GET failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 without following redirect, got %d (%s)", resp.StatusCode, fmt.Sprint(resp.Header))
	}
}
