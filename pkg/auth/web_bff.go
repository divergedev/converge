package auth

import (
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	// WebBFFSessionCookieName is the host-only session cookie issued by WebBFF.
	WebBFFSessionCookieName = "__Host-converge_session"
	// WebBFFOIDCTxCookieName binds an OIDC login callback to the initiating browser.
	WebBFFOIDCTxCookieName = "__Host-converge_oidc_tx"
	// WebBFFStepUpTxCookieName binds a step-up callback to the initiating browser.
	WebBFFStepUpTxCookieName = "__Host-converge_stepup_tx"

	webBFFKeyPrefixSession = "converge:bff:sess:"
	webBFFKeyPrefixOIDCTx  = "converge:bff:oidc:"
	webBFFKeyPrefixStepUp  = "converge:bff:stepup:"

	defaultWebBFFListenAddr        = ":8080"
	defaultWebBFFHealthAddr        = ":8081"
	defaultWebBFFPasskeyACRValues  = "urn:ietf:params:oauth:acr:phishing-resistant"
	defaultWebBFFRolesClaim        = "groups"
	defaultWebBFFSessionMaxTTL     = 12 * time.Hour
	defaultWebBFFSessionIdleTTL    = 2 * time.Hour
	defaultWebBFFTxTTL             = 5 * time.Minute
	defaultWebBFFRotationGraceTTL  = 5 * time.Second
	defaultWebBFFStepUpMaxBodySize = 4096
	defaultWebBFFOIDCHTTPTimeout   = 10 * time.Second
	defaultWebBFFMaxAuthTimeSkew   = 60 * time.Second
)

var (
	defaultWebBFFScopes = []string{"openid", "profile", "email", "offline_access"}
	stepUpContentTypeRe = regexp.MustCompile(`(?i)^application/json(?:\s*;\s*charset=utf-8)?$`)
	passkeyAMRValues    = map[string]struct{}{
		"hwk":      {},
		"fido":     {},
		"passkey":  {},
		"webauthn": {},
	}
)

// KeyProvider returns a 32-byte AES-256 key, failing closed if missing or malformed.
type KeyProvider func(ctx context.Context) ([]byte, error)

func parseStrictAES256Key(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("web bff: 32-byte AES-GCM encryption key must not be empty")
	}
	if b, ok := parseEncoded32ByteKey(trimmed); ok {
		return b, nil
	}
	if len(trimmed) == 32 {
		out := make([]byte, 32)
		copy(out, trimmed)
		return out, nil
	}
	return nil, errors.New("web bff: token encryption key must be exactly 32 bytes (raw, 64-char hex, or base64)")
}

// StaticKeyProvider builds a KeyProvider from a static 32-byte (raw, hex, or base64) key string.
func StaticKeyProvider(raw string) (KeyProvider, error) {
	key, err := parseStrictAES256Key(raw)
	if err != nil {
		return nil, err
	}
	return func(context.Context) ([]byte, error) {
		cp := make([]byte, len(key))
		copy(cp, key)
		return cp, nil
	}, nil
}

// NewFileKeyProvider builds a hot-reloading KeyProvider backed by a file containing a 32-byte key.
func NewFileKeyProvider(path string, reloadInterval time.Duration) (KeyProvider, error) {
	sp, err := newLabeledFileSecretProvider(path, reloadInterval, "web bff token encryption key file")
	if err != nil {
		return nil, err
	}
	raw, err := sp(context.Background())
	if err != nil {
		return nil, err
	}
	if _, err := parseStrictAES256Key(raw); err != nil {
		return nil, err
	}
	return func(ctx context.Context) ([]byte, error) {
		val, err := sp(ctx)
		if err != nil {
			return nil, err
		}
		return parseStrictAES256Key(val)
	}, nil
}

func newLabeledFileSecretProvider(path string, reloadInterval time.Duration, label string) (SecretProvider, error) {
	cleanPath := strings.TrimSpace(path)
	if cleanPath == "" {
		return nil, fmt.Errorf("%s path must not be empty", label)
	}
	if reloadInterval <= 0 {
		reloadInterval = defaultSecretReloadInterval
	}
	readFn := func() (string, error) {
		data, err := os.ReadFile(cleanPath) // #nosec G304 -- operator-configured secret file path
		if err != nil {
			return "", fmt.Errorf("read %s: %w", label, err)
		}
		secret := strings.TrimSpace(string(data))
		if secret == "" {
			return "", fmt.Errorf("%s is empty", label)
		}
		return secret, nil
	}
	initial, err := readFn()
	if err != nil {
		return nil, err
	}
	var (
		mu          sync.RWMutex
		cached      = initial
		lastChecked = time.Now()
	)
	return func(context.Context) (string, error) {
		now := time.Now()
		mu.RLock()
		if now.Sub(lastChecked) < reloadInterval && cached != "" {
			s := cached
			mu.RUnlock()
			return s, nil
		}
		mu.RUnlock()

		mu.Lock()
		defer mu.Unlock()
		now = time.Now()
		if now.Sub(lastChecked) < reloadInterval && cached != "" {
			return cached, nil
		}
		fresh, err := readFn()
		if err != nil {
			cached = ""
			return "", err
		}
		cached = fresh
		lastChecked = now
		return cached, nil
	}, nil
}

// WebBFFConfig configures the host-only OIDC Web BFF and signing reverse proxy.
type WebBFFConfig struct {
	Store WebBFFStore

	Issuer               string
	AuthorizationURL     string
	TokenURL             string
	UserInfoURL          string
	JWKSURL              string
	ClientID             string
	ClientSecret         string
	ClientSecretFile     string
	ClientSecretProvider SecretProvider
	Scopes               []string

	PublicOrigin     string
	PasskeyACRValues string
	RolesClaim       string
	RegionsClaim     string
	DefaultRegions   []string
	SessionMaxTTL    time.Duration
	SessionIdleTTL   time.Duration

	UIUpstreamURL  string
	APIUpstreamURL string

	HMACSecret         string
	HMACSecretFile     string
	HMACSecretProvider SecretProvider

	TokenEncKey         string
	TokenEncKeyFile     string
	TokenEncKeyProvider KeyProvider

	ExtraStripHeaderPrefixes []string
	ReloadInterval           time.Duration

	HTTPClient              *http.Client
	UITransport             http.RoundTripper
	APITransport            http.RoundTripper
	StaticJWKSKeys          map[string]crypto.PublicKey
	Now                     func() time.Time
	InsecureLoopbackCookies bool
}

// WebBFF implements a host-only (__Host-) OIDC Backend-For-Frontend with Valkey-backed
// sessions, PKCE S256 login and step-up flows, strict same-origin CSRF enforcement,
// and v2 HMAC-signed identity forwarding to API upstreams.
type WebBFF struct {
	cfg                WebBFFConfig
	store              WebBFFStore
	publicOrigin       string
	uiUpstream         *url.URL
	apiUpstream        *url.URL
	scopes             []string
	passkeyACRValues   string
	rolesClaim         string
	regionsClaim       string
	defaultRegions     []string
	sessionMaxTTL      time.Duration
	sessionIdleTTL     time.Duration
	extraStripPrefixes []string
	httpClient         *http.Client
	clientSecretProv   SecretProvider
	hmacSecretProv     SecretProvider
	tokenEncKeyProv    KeyProvider
	now                func() time.Time

	uiProxy  *httputil.ReverseProxy
	apiProxy *httputil.ReverseProxy

	oidcMu    sync.RWMutex
	oidcReady bool
	authzURL  string
	tokenURL  string
	userInfo  string
	jwksURL   string
	jwtAuth   *OIDCJWTAuthenticator
}

// NewWebBFF validates cfg and constructs a ready-to-serve WebBFF handler.
func NewWebBFF(cfg WebBFFConfig) (*WebBFF, error) {
	if cfg.Store == nil {
		return nil, errors.New("web bff: Store is required")
	}

	publicOrigin, err := normalizePublicOrigin(cfg.PublicOrigin, cfg.InsecureLoopbackCookies)
	if err != nil {
		return nil, err
	}

	issuer := strings.TrimSpace(cfg.Issuer)
	if !isValidWebBFFHTTPURL(issuer, true) {
		return nil, errors.New("web bff: Issuer must be a valid http(s) URL")
	}
	for name, raw := range map[string]string{
		"AuthorizationURL": cfg.AuthorizationURL,
		"TokenURL":         cfg.TokenURL,
		"UserInfoURL":      cfg.UserInfoURL,
		"JWKSURL":          cfg.JWKSURL,
	} {
		if strings.TrimSpace(raw) != "" && !isValidWebBFFHTTPURL(raw, false) {
			return nil, fmt.Errorf("web bff: %s must be a valid http(s) URL", name)
		}
	}

	clientID := strings.TrimSpace(cfg.ClientID)
	if clientID == "" {
		return nil, errors.New("web bff: ClientID is required")
	}

	uiUpstream, err := parseWebBFFUpstreamURL("UIUpstreamURL", cfg.UIUpstreamURL)
	if err != nil {
		return nil, err
	}
	apiUpstream, err := parseWebBFFUpstreamURL("APIUpstreamURL", cfg.APIUpstreamURL)
	if err != nil {
		return nil, err
	}

	clientSecretProv := cfg.ClientSecretProvider
	if clientSecretProv == nil {
		if f := strings.TrimSpace(cfg.ClientSecretFile); f != "" {
			clientSecretProv, err = newLabeledFileSecretProvider(f, cfg.ReloadInterval, "web bff OIDC client secret file")
		} else {
			secret := strings.TrimSpace(cfg.ClientSecret)
			if secret == "" {
				err = errors.New("web bff: ClientSecret or ClientSecretFile is required")
			} else {
				clientSecretProv = func(context.Context) (string, error) { return secret, nil }
			}
		}
		if err != nil {
			return nil, err
		}
	}

	hmacSecretProv := cfg.HMACSecretProvider
	if hmacSecretProv == nil {
		if f := strings.TrimSpace(cfg.HMACSecretFile); f != "" {
			hmacSecretProv, err = newLabeledFileSecretProvider(f, cfg.ReloadInterval, "web bff HMAC secret file")
		} else {
			hmacSecretProv, err = StaticSecretProvider(cfg.HMACSecret)
		}
		if err != nil {
			return nil, err
		}
	}

	tokenEncKeyProv := cfg.TokenEncKeyProvider
	if tokenEncKeyProv == nil {
		if f := strings.TrimSpace(cfg.TokenEncKeyFile); f != "" {
			tokenEncKeyProv, err = NewFileKeyProvider(f, cfg.ReloadInterval)
		} else {
			tokenEncKeyProv, err = StaticKeyProvider(cfg.TokenEncKey)
		}
		if err != nil {
			return nil, err
		}
	}

	scopes := normalizeNonEmptyList(cfg.Scopes)
	if len(scopes) == 0 {
		scopes = append([]string(nil), defaultWebBFFScopes...)
	}

	passkeyACR := strings.TrimSpace(cfg.PasskeyACRValues)
	if passkeyACR == "" {
		passkeyACR = defaultWebBFFPasskeyACRValues
	}

	rolesClaim := strings.TrimSpace(cfg.RolesClaim)
	if rolesClaim == "" {
		rolesClaim = defaultWebBFFRolesClaim
	}

	regionsClaim := strings.TrimSpace(cfg.RegionsClaim)
	defaultRegions := normalizeNonEmptyList(cfg.DefaultRegions)

	maxTTL := cfg.SessionMaxTTL
	if maxTTL <= 0 {
		maxTTL = defaultWebBFFSessionMaxTTL
	}
	idleTTL := cfg.SessionIdleTTL
	if idleTTL <= 0 {
		idleTTL = defaultWebBFFSessionIdleTTL
	}
	if idleTTL > maxTTL {
		idleTTL = maxTTL
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	oidcHTTPClient := buildNoRedirectHTTPClient(cfg.HTTPClient)

	extraPrefixes := make([]string, 0, len(cfg.ExtraStripHeaderPrefixes))
	for _, p := range cfg.ExtraStripHeaderPrefixes {
		if trimmed := strings.ToLower(strings.TrimSpace(p)); trimmed != "" {
			extraPrefixes = append(extraPrefixes, trimmed)
		}
	}

	cfg.Issuer = issuer
	cfg.ClientID = clientID

	b := &WebBFF{
		cfg:                cfg,
		store:              cfg.Store,
		publicOrigin:       publicOrigin,
		uiUpstream:         uiUpstream,
		apiUpstream:        apiUpstream,
		scopes:             scopes,
		passkeyACRValues:   passkeyACR,
		rolesClaim:         rolesClaim,
		regionsClaim:       regionsClaim,
		defaultRegions:     defaultRegions,
		sessionMaxTTL:      maxTTL,
		sessionIdleTTL:     idleTTL,
		extraStripPrefixes: extraPrefixes,
		httpClient:         oidcHTTPClient,
		clientSecretProv:   clientSecretProv,
		hmacSecretProv:     hmacSecretProv,
		tokenEncKeyProv:    tokenEncKeyProv,
		now:                nowFn,
		authzURL:           strings.TrimSpace(cfg.AuthorizationURL),
		tokenURL:           strings.TrimSpace(cfg.TokenURL),
		userInfo:           strings.TrimSpace(cfg.UserInfoURL),
		jwksURL:            strings.TrimSpace(cfg.JWKSURL),
	}

	if b.authzURL != "" && b.tokenURL != "" && (b.jwksURL != "" || len(cfg.StaticJWKSKeys) > 0) {
		b.oidcReady = true
		b.jwtAuth = b.newJWTVerifier(b.jwksURL)
	}

	b.uiProxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(b.uiUpstream)
			stripBFFProxyHeaders(pr.Out.Header, b.extraStripPrefixes)
		},
		Transport:    cfg.UITransport,
		ErrorHandler: b.proxyErrorHandler,
	}

	b.apiProxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(b.apiUpstream)
			stripBFFProxyHeaders(pr.Out.Header, b.extraStripPrefixes)
			if stamped, ok := pr.In.Context().Value(apiStampedHeadersKey{}).(http.Header); ok {
				for k, vals := range stamped {
					pr.Out.Header[k] = append([]string(nil), vals...)
				}
			}
		},
		Transport:     cfg.APITransport,
		FlushInterval: -1,
		ErrorHandler:  b.proxyErrorHandler,
	}

	return b, nil
}

func (b *WebBFF) newJWTVerifier(jwksURL string) *OIDCJWTAuthenticator {
	return NewOIDCJWTAuthenticator(OIDCJWTConfig{
		Issuer:     b.cfg.Issuer,
		Audience:   b.cfg.ClientID,
		JWKSURL:    jwksURL,
		StaticKeys: b.cfg.StaticJWKSKeys,
		HTTPClient: b.httpClient,
		ClockSkew:  time.Minute,
		Now:        b.now,
	})
}

func (b *WebBFF) proxyErrorHandler(w http.ResponseWriter, _ *http.Request, _ error) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusBadGateway)
	_, _ = w.Write([]byte(`{"code":"UPSTREAM_UNAVAILABLE","message":"upstream unavailable"}`))
}

// ReadyzCheck verifies Valkey store liveness and that HMAC secret, OIDC client secret,
// and the 32-byte AES-GCM encryption key are currently readable and valid.
func (b *WebBFF) ReadyzCheck(ctx context.Context) error {
	if b == nil {
		return errors.New("web bff unavailable")
	}
	if err := b.store.Ping(ctx); err != nil {
		return fmt.Errorf("store ping: %w", err)
	}
	if secret, err := b.hmacSecretProv(ctx); err != nil || strings.TrimSpace(secret) == "" {
		return errors.New("hmac secret unavailable")
	}
	if secret, err := b.clientSecretProv(ctx); err != nil || strings.TrimSpace(secret) == "" {
		return errors.New("oidc client secret unavailable")
	}
	if key, err := b.tokenEncKeyProv(ctx); err != nil || len(key) != 32 {
		return errors.New("token encryption key unavailable")
	}
	return nil
}

// ServeHTTP dispatches BFF auth routes, UI proxy routes, and signed API proxy routes.
func (b *WebBFF) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if b == nil || r == nil {
		http.Error(w, "web bff unavailable", http.StatusInternalServerError)
		return
	}
	path := r.URL.Path
	switch {
	case path == "/" || path == "/ui":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, "/ui/", http.StatusFound)
		return

	case path == "/auth/web/login":
		b.handleLogin(w, r)
		return

	case path == "/auth/web/callback":
		b.handleCallback(w, r)
		return

	case path == "/auth/web/logout":
		b.handleLogout(w, r)
		return

	case path == "/auth/web/step-up":
		b.handleStepUp(w, r)
		return

	case path == "/auth/web/step-up/callback":
		b.handleStepUpCallback(w, r)
		return

	case path == "/auth/web/step-up/callback.js":
		b.handleStepUpCallbackJS(w, r)
		return

	case path == "/ui/" || strings.HasPrefix(path, "/ui/"):
		b.handleUIProxy(w, r)
		return

	case isWebBFFAPIPath(path):
		b.handleAPIProxy(w, r)
		return

	default:
		http.NotFound(w, r)
		return
	}
}

func isWebBFFAPIPath(path string) bool {
	return strings.HasPrefix(path, "/converge.v1.ConvergeService/") ||
		path == "/ext" || strings.HasPrefix(path, "/ext/") ||
		path == "/api/v1" || strings.HasPrefix(path, "/api/v1/") ||
		path == "/mcp" || strings.HasPrefix(path, "/mcp/")
}

type oidcEndpoints struct {
	authzURL string
	tokenURL string
	userInfo string
	jwksURL  string
	jwtAuth  *OIDCJWTAuthenticator
}

func (b *WebBFF) resolveOIDCEndpoints(ctx context.Context) (oidcEndpoints, error) {
	b.oidcMu.RLock()
	if b.oidcReady && b.jwtAuth != nil {
		ep := oidcEndpoints{
			authzURL: b.authzURL,
			tokenURL: b.tokenURL,
			userInfo: b.userInfo,
			jwksURL:  b.jwksURL,
			jwtAuth:  b.jwtAuth,
		}
		b.oidcMu.RUnlock()
		return ep, nil
	}
	b.oidcMu.RUnlock()

	b.oidcMu.Lock()
	defer b.oidcMu.Unlock()
	if b.oidcReady && b.jwtAuth != nil {
		return oidcEndpoints{
			authzURL: b.authzURL,
			tokenURL: b.tokenURL,
			userInfo: b.userInfo,
			jwksURL:  b.jwksURL,
			jwtAuth:  b.jwtAuth,
		}, nil
	}

	discURL := strings.TrimRight(b.cfg.Issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discURL, nil)
	if err != nil {
		return oidcEndpoints{}, fmt.Errorf("web bff: build oidc discovery request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := b.httpClient.Do(req)
	if err != nil {
		return oidcEndpoints{}, fmt.Errorf("web bff: oidc discovery request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return oidcEndpoints{}, fmt.Errorf("web bff: oidc discovery HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return oidcEndpoints{}, fmt.Errorf("web bff: read oidc discovery: %w", err)
	}
	var doc struct {
		Issuer                string `json:"issuer"`
		AuthorizationEndpoint string `json:"authorization_endpoint"`
		TokenEndpoint         string `json:"token_endpoint"`
		UserInfoEndpoint      string `json:"userinfo_endpoint"`
		JWKSURI               string `json:"jwks_uri"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return oidcEndpoints{}, fmt.Errorf("web bff: decode oidc discovery: %w", err)
	}
	if strings.TrimSpace(doc.Issuer) != b.cfg.Issuer {
		return oidcEndpoints{}, fmt.Errorf("web bff: oidc discovery issuer mismatch %q != %q", doc.Issuer, b.cfg.Issuer)
	}

	authzURL := b.authzURL
	if authzURL == "" {
		authzURL = strings.TrimSpace(doc.AuthorizationEndpoint)
	}
	tokenURL := b.tokenURL
	if tokenURL == "" {
		tokenURL = strings.TrimSpace(doc.TokenEndpoint)
	}
	userInfo := b.userInfo
	if userInfo == "" {
		userInfo = strings.TrimSpace(doc.UserInfoEndpoint)
	}
	jwksURL := b.jwksURL
	if jwksURL == "" {
		jwksURL = strings.TrimSpace(doc.JWKSURI)
	}

	if !isValidWebBFFHTTPURL(authzURL, false) {
		return oidcEndpoints{}, errors.New("web bff: missing valid authorization_endpoint")
	}
	if !isValidWebBFFHTTPURL(tokenURL, false) {
		return oidcEndpoints{}, errors.New("web bff: missing valid token_endpoint")
	}
	if userInfo != "" && !isValidWebBFFHTTPURL(userInfo, false) {
		return oidcEndpoints{}, errors.New("web bff: invalid userinfo_endpoint")
	}
	if len(b.cfg.StaticJWKSKeys) == 0 && !isValidWebBFFHTTPURL(jwksURL, false) {
		return oidcEndpoints{}, errors.New("web bff: missing valid jwks_uri")
	}

	b.authzURL = authzURL
	b.tokenURL = tokenURL
	b.userInfo = userInfo
	b.jwksURL = jwksURL
	b.jwtAuth = b.newJWTVerifier(jwksURL)
	b.oidcReady = true

	return oidcEndpoints{
		authzURL: b.authzURL,
		tokenURL: b.tokenURL,
		userInfo: b.userInfo,
		jwksURL:  b.jwksURL,
		jwtAuth:  b.jwtAuth,
	}, nil
}

type oidcTxRecord struct {
	TxHash       string `json:"tx_hash"`
	Nonce        string `json:"nonce"`
	CodeVerifier string `json:"code_verifier"`
	ReturnTo     string `json:"return_to"`
	CreatedAt    int64  `json:"created_at"`
}

type stepUpTxRecord struct {
	TxHash         string `json:"tx_hash"`
	SessionIDHash  string `json:"session_id_hash"`
	Sub            string `json:"sub"`
	Nonce          string `json:"nonce"`
	CodeVerifier   string `json:"code_verifier"`
	IssuedAt       int64  `json:"issued_at"`
	RequirePasskey bool   `json:"require_passkey"`
	ReturnTo       string `json:"return_to"`
}

type bffSessionRecord struct {
	Sub               string   `json:"sub"`
	Email             string   `json:"email,omitempty"`
	PreferredUsername string   `json:"preferred_username,omitempty"`
	Groups            []string `json:"groups,omitempty"`
	Regions           []string `json:"regions,omitempty"`
	AuthTime          int64    `json:"auth_time"`
	AMR               []string `json:"amr,omitempty"`
	EncRefreshToken   string   `json:"enc_refresh_token,omitempty"`
	CreatedAt         int64    `json:"created_at"`
	LastActiveAt      int64    `json:"last_active_at"`
	ExpiresAt         int64    `json:"expires_at"`
	Rotated           bool     `json:"rotated,omitempty"`
}

func (b *WebBFF) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	returnTo, ok := validateWebBFFReturnTo(r.URL.Query().Get("return_to"))
	if !ok {
		writeBFFJSON(w, http.StatusBadRequest, map[string]string{
			"code":    "INVALID_RETURN_TO",
			"message": "return_to must be a safe relative /ui/ path",
		})
		return
	}

	ep, err := b.resolveOIDCEndpoints(r.Context())
	if err != nil {
		writeBFFJSON(w, http.StatusBadGateway, map[string]string{
			"code":    "OIDC_UNAVAILABLE",
			"message": "identity provider discovery failed",
		})
		return
	}

	state, err := randomURLToken(24)
	if err != nil {
		http.Error(w, "entropy unavailable", http.StatusInternalServerError)
		return
	}
	nonce, err := randomURLToken(24)
	if err != nil {
		http.Error(w, "entropy unavailable", http.StatusInternalServerError)
		return
	}
	txTok, err := randomURLToken(24)
	if err != nil {
		http.Error(w, "entropy unavailable", http.StatusInternalServerError)
		return
	}
	codeVerifier, err := randomURLToken(32)
	if err != nil {
		http.Error(w, "entropy unavailable", http.StatusInternalServerError)
		return
	}

	txRec := oidcTxRecord{
		TxHash:       sha256HexString(txTok),
		Nonce:        nonce,
		CodeVerifier: codeVerifier,
		ReturnTo:     returnTo,
		CreatedAt:    b.now().UTC().Unix(),
	}
	rawRec, err := json.Marshal(txRec)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if err := b.store.Set(r.Context(), webBFFKeyPrefixOIDCTx+sha256HexString(state), rawRec, defaultWebBFFTxTTL); err != nil {
		writeBFFJSON(w, http.StatusServiceUnavailable, map[string]string{
			"code":    "STORE_UNAVAILABLE",
			"message": "session store unavailable",
		})
		return
	}

	authzURL, err := buildOIDCAuthorizeURL(ep.authzURL, oidcAuthorizeParams{
		clientID:      b.cfg.ClientID,
		redirectURI:   b.publicOrigin + "/auth/web/callback",
		scopes:        b.scopes,
		state:         state,
		nonce:         nonce,
		codeChallenge: pkceS256Challenge(codeVerifier),
	})
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	b.setHostCookie(w, WebBFFOIDCTxCookieName, txTok, int(defaultWebBFFTxTTL.Seconds()))
	http.Redirect(w, r, authzURL, http.StatusFound)
}

func (b *WebBFF) handleCallback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	q := r.URL.Query()
	if idpErr := strings.TrimSpace(q.Get("error")); idpErr != "" {
		b.clearHostCookie(w, WebBFFOIDCTxCookieName)
		writeBFFJSON(w, http.StatusUnauthorized, map[string]string{
			"code":    "OIDC_ERROR",
			"message": "identity provider rejected authentication",
		})
		return
	}

	code := strings.TrimSpace(q.Get("code"))
	state := strings.TrimSpace(q.Get("state"))
	txCookie, cookieErr := r.Cookie(WebBFFOIDCTxCookieName)
	b.clearHostCookie(w, WebBFFOIDCTxCookieName)
	if code == "" || state == "" || cookieErr != nil || strings.TrimSpace(txCookie.Value) == "" {
		writeBFFJSON(w, http.StatusUnauthorized, map[string]string{
			"code":    "INVALID_CALLBACK",
			"message": "missing authentication callback state",
		})
		return
	}

	rawTx, found, err := b.store.GetDel(r.Context(), webBFFKeyPrefixOIDCTx+sha256HexString(state))
	if err != nil {
		writeBFFJSON(w, http.StatusServiceUnavailable, map[string]string{
			"code":    "STORE_UNAVAILABLE",
			"message": "session store unavailable",
		})
		return
	}
	if !found {
		writeBFFJSON(w, http.StatusUnauthorized, map[string]string{
			"code":    "INVALID_STATE",
			"message": "authentication transaction expired or already used",
		})
		return
	}

	var tx oidcTxRecord
	if err := json.Unmarshal(rawTx, &tx); err != nil {
		writeBFFJSON(w, http.StatusUnauthorized, map[string]string{
			"code":    "INVALID_STATE",
			"message": "corrupted authentication transaction",
		})
		return
	}
	if !constantTimeEquals(sha256HexString(txCookie.Value), tx.TxHash) {
		writeBFFJSON(w, http.StatusUnauthorized, map[string]string{
			"code":    "TX_BINDING_MISMATCH",
			"message": "authentication transaction binding mismatch",
		})
		return
	}

	ep, err := b.resolveOIDCEndpoints(r.Context())
	if err != nil {
		writeBFFJSON(w, http.StatusBadGateway, map[string]string{
			"code":    "OIDC_UNAVAILABLE",
			"message": "identity provider discovery failed",
		})
		return
	}

	tokResp, err := b.exchangeAuthorizationCode(r.Context(), ep.tokenURL, code, tx.CodeVerifier, b.publicOrigin+"/auth/web/callback")
	if err != nil || strings.TrimSpace(tokResp.IDToken) == "" {
		writeBFFJSON(w, http.StatusUnauthorized, map[string]string{
			"code":    "TOKEN_EXCHANGE_FAILED",
			"message": "failed to exchange authorization code",
		})
		return
	}

	claims, err := b.verifyIDToken(r.Context(), ep.jwtAuth, tokResp.IDToken, tx.Nonce)
	if err != nil {
		writeBFFJSON(w, http.StatusUnauthorized, map[string]string{
			"code":    "INVALID_ID_TOKEN",
			"message": "id token verification failed",
		})
		return
	}

	sub, _ := claims["sub"].(string)
	sub = strings.TrimSpace(sub)
	authTimeUnix, hasAT := numericClaim(claims["auth_time"])
	now := b.now().UTC()
	if sub == "" || !hasAT || authTimeUnix <= 0 || time.Unix(authTimeUnix, 0).UTC().After(now.Add(defaultWebBFFMaxAuthTimeSkew)) {
		writeBFFJSON(w, http.StatusUnauthorized, map[string]string{
			"code":    "INVALID_ID_TOKEN",
			"message": "id token missing required subject or auth_time",
		})
		return
	}

	email := strings.TrimSpace(firstStringClaim(claims["email"]))
	prefUser := strings.TrimSpace(firstStringClaim(claims["preferred_username"], claims["name"]))
	groups := b.extractGroups(claims)
	regions := b.extractRegions(claims)
	amr := stringSliceClaim(claims["amr"])

	if (email == "" || len(groups) == 0) && ep.userInfo != "" && strings.TrimSpace(tokResp.AccessToken) != "" {
		if uiClaims, uiErr := b.fetchUserInfo(r.Context(), ep.userInfo, tokResp.AccessToken, sub); uiErr == nil {
			if email == "" {
				email = strings.TrimSpace(firstStringClaim(uiClaims["email"]))
			}
			if prefUser == "" {
				prefUser = strings.TrimSpace(firstStringClaim(uiClaims["preferred_username"], uiClaims["name"]))
			}
			if len(groups) == 0 {
				groups = b.extractGroups(uiClaims)
			}
			if len(regions) == 0 {
				regions = b.extractRegions(uiClaims)
			}
		}
	}
	if len(regions) == 0 && len(b.defaultRegions) > 0 {
		regions = append([]string(nil), b.defaultRegions...)
	}
	if prefUser == "" {
		prefUser = email
	}
	if prefUser == "" {
		prefUser = sub
	}

	var encRefresh string
	if rt := strings.TrimSpace(tokResp.RefreshToken); rt != "" {
		encRefresh, err = b.encryptRefreshToken(r.Context(), sub, rt)
		if err != nil {
			writeBFFJSON(w, http.StatusInternalServerError, map[string]string{
				"code":    "TOKEN_ENCRYPTION_FAILED",
				"message": "failed to protect session token",
			})
			return
		}
	}

	sessionID, err := randomURLToken(24)
	if err != nil {
		http.Error(w, "entropy unavailable", http.StatusInternalServerError)
		return
	}
	expiresAt := now.Add(b.sessionMaxTTL)
	sess := bffSessionRecord{
		Sub:               sub,
		Email:             email,
		PreferredUsername: prefUser,
		Groups:            groups,
		Regions:           regions,
		AuthTime:          authTimeUnix,
		AMR:               amr,
		EncRefreshToken:   encRefresh,
		CreatedAt:         now.Unix(),
		LastActiveAt:      now.Unix(),
		ExpiresAt:         expiresAt.Unix(),
	}
	rawSess, err := json.Marshal(sess)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	storeTTL := minDuration(b.sessionIdleTTL, b.sessionMaxTTL)
	if err := b.store.Set(r.Context(), webBFFKeyPrefixSession+sha256HexString(sessionID), rawSess, storeTTL); err != nil {
		writeBFFJSON(w, http.StatusServiceUnavailable, map[string]string{
			"code":    "STORE_UNAVAILABLE",
			"message": "session store unavailable",
		})
		return
	}

	b.setHostCookie(w, WebBFFSessionCookieName, sessionID, int(b.sessionMaxTTL.Seconds()))
	returnTo, ok := validateWebBFFReturnTo(tx.ReturnTo)
	if !ok {
		returnTo = "/ui/"
	}
	http.Redirect(w, r, returnTo, http.StatusFound)
}

func (b *WebBFF) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if err := b.checkStrictSameOrigin(r); err != nil {
		writeBFFJSON(w, http.StatusForbidden, map[string]string{
			"code":    "CSRF_FAILED",
			"message": "same-origin check failed",
		})
		return
	}

	if c, err := r.Cookie(WebBFFSessionCookieName); err == nil && strings.TrimSpace(c.Value) != "" {
		_ = b.store.Del(r.Context(), webBFFKeyPrefixSession+sha256HexString(c.Value))
	}
	b.clearHostCookie(w, WebBFFSessionCookieName)
	b.clearHostCookie(w, WebBFFOIDCTxCookieName)
	b.clearHostCookie(w, WebBFFStepUpTxCookieName)
	writeBFFJSON(w, http.StatusOK, map[string]string{"status": "signed_out"})
}

func (b *WebBFF) handleStepUp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if err := b.checkStrictSameOrigin(r); err != nil {
		writeBFFJSON(w, http.StatusForbidden, map[string]string{
			"code":    "CSRF_FAILED",
			"message": "same-origin check failed",
		})
		return
	}
	if !stepUpContentTypeRe.MatchString(strings.TrimSpace(r.Header.Get("Content-Type"))) {
		writeBFFJSON(w, http.StatusUnsupportedMediaType, map[string]string{
			"code":    "UNSUPPORTED_MEDIA_TYPE",
			"message": "Content-Type must be application/json",
		})
		return
	}

	sess, sessHash, ok, storeErr := b.loadActiveSession(r.Context(), r)
	if storeErr != nil {
		writeBFFJSON(w, http.StatusServiceUnavailable, map[string]string{
			"code":    "STORE_UNAVAILABLE",
			"message": "session store unavailable",
		})
		return
	}
	if !ok {
		writeBFFJSON(w, http.StatusUnauthorized, map[string]string{
			"code":    "UNAUTHENTICATED",
			"message": "authentication required",
		})
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, defaultWebBFFStepUpMaxBodySize+1))
	if err != nil {
		writeBFFJSON(w, http.StatusBadRequest, map[string]string{
			"code":    "INVALID_BODY",
			"message": "failed to read request body",
		})
		return
	}
	if len(body) > defaultWebBFFStepUpMaxBodySize {
		writeBFFJSON(w, http.StatusRequestEntityTooLarge, map[string]string{
			"code":    "BODY_TOO_LARGE",
			"message": "request body exceeds 4 KiB limit",
		})
		return
	}

	var req struct {
		ReturnTo string `json:"returnTo"`
		AMR      string `json:"amr"`
	}
	if len(strings.TrimSpace(string(body))) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			writeBFFJSON(w, http.StatusBadRequest, map[string]string{
				"code":    "INVALID_JSON",
				"message": "malformed json request body",
			})
			return
		}
	}

	returnTo, validReturn := validateWebBFFReturnTo(req.ReturnTo)
	if !validReturn {
		writeBFFJSON(w, http.StatusBadRequest, map[string]string{
			"code":    "INVALID_RETURN_TO",
			"message": "returnTo must be a safe relative /ui/ path",
		})
		return
	}

	ep, err := b.resolveOIDCEndpoints(r.Context())
	if err != nil {
		writeBFFJSON(w, http.StatusBadGateway, map[string]string{
			"code":    "OIDC_UNAVAILABLE",
			"message": "identity provider discovery failed",
		})
		return
	}

	state, err := randomURLToken(24)
	if err != nil {
		http.Error(w, "entropy unavailable", http.StatusInternalServerError)
		return
	}
	nonce, err := randomURLToken(24)
	if err != nil {
		http.Error(w, "entropy unavailable", http.StatusInternalServerError)
		return
	}
	txTok, err := randomURLToken(24)
	if err != nil {
		http.Error(w, "entropy unavailable", http.StatusInternalServerError)
		return
	}
	codeVerifier, err := randomURLToken(32)
	if err != nil {
		http.Error(w, "entropy unavailable", http.StatusInternalServerError)
		return
	}

	requirePasskey := strings.EqualFold(strings.TrimSpace(req.AMR), "passkey")
	issuedAt := b.now().UTC().Truncate(time.Second)

	ch := stepUpTxRecord{
		TxHash:         sha256HexString(txTok),
		SessionIDHash:  sessHash,
		Sub:            sess.Sub,
		Nonce:          nonce,
		CodeVerifier:   codeVerifier,
		IssuedAt:       issuedAt.Unix(),
		RequirePasskey: requirePasskey,
		ReturnTo:       returnTo,
	}
	rawCh, err := json.Marshal(ch)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if err := b.store.Set(r.Context(), webBFFKeyPrefixStepUp+sha256HexString(state), rawCh, defaultWebBFFTxTTL); err != nil {
		writeBFFJSON(w, http.StatusServiceUnavailable, map[string]string{
			"code":    "STORE_UNAVAILABLE",
			"message": "session store unavailable",
		})
		return
	}

	loginHint := sess.Email
	if loginHint == "" {
		loginHint = sess.PreferredUsername
	}
	if loginHint == "" {
		loginHint = sess.Sub
	}
	var acrValues string
	if requirePasskey {
		acrValues = b.passkeyACRValues
	}

	authzURL, err := buildOIDCAuthorizeURL(ep.authzURL, oidcAuthorizeParams{
		clientID:      b.cfg.ClientID,
		redirectURI:   b.publicOrigin + "/auth/web/step-up/callback",
		scopes:        b.scopes,
		state:         state,
		nonce:         nonce,
		codeChallenge: pkceS256Challenge(codeVerifier),
		prompt:        "login",
		maxAge:        "0",
		loginHint:     loginHint,
		acrValues:     acrValues,
	})
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	b.setHostCookie(w, WebBFFStepUpTxCookieName, txTok, int(defaultWebBFFTxTTL.Seconds()))
	writeBFFJSON(w, http.StatusOK, map[string]string{
		"authorizationUrl": authzURL,
		"nonce":            nonce,
	})
}

func (b *WebBFF) handleStepUpCallback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")

	q := r.URL.Query()
	if idpErr := strings.TrimSpace(q.Get("error")); idpErr != "" {
		b.clearHostCookie(w, WebBFFStepUpTxCookieName)
		writeBFFJSON(w, http.StatusUnauthorized, map[string]string{
			"code":    "STEP_UP_DENIED",
			"message": "identity provider rejected step-up authentication",
		})
		return
	}

	code := strings.TrimSpace(q.Get("code"))
	state := strings.TrimSpace(q.Get("state"))
	txCookie, txCookieErr := r.Cookie(WebBFFStepUpTxCookieName)
	b.clearHostCookie(w, WebBFFStepUpTxCookieName)
	if code == "" || state == "" || txCookieErr != nil || strings.TrimSpace(txCookie.Value) == "" {
		writeBFFJSON(w, http.StatusUnauthorized, map[string]string{
			"code":    "INVALID_STEP_UP_CALLBACK",
			"message": "missing step-up callback parameters",
		})
		return
	}

	rawCh, found, err := b.store.GetDel(r.Context(), webBFFKeyPrefixStepUp+sha256HexString(state))
	if err != nil {
		writeBFFJSON(w, http.StatusServiceUnavailable, map[string]string{
			"code":    "STORE_UNAVAILABLE",
			"message": "session store unavailable",
		})
		return
	}
	if !found {
		writeBFFJSON(w, http.StatusUnauthorized, map[string]string{
			"code":    "INVALID_STEP_UP_STATE",
			"message": "step-up challenge expired or already consumed",
		})
		return
	}

	var ch stepUpTxRecord
	if err := json.Unmarshal(rawCh, &ch); err != nil {
		writeBFFJSON(w, http.StatusUnauthorized, map[string]string{
			"code":    "INVALID_STEP_UP_STATE",
			"message": "corrupted step-up challenge",
		})
		return
	}
	if !constantTimeEquals(sha256HexString(txCookie.Value), ch.TxHash) {
		writeBFFJSON(w, http.StatusUnauthorized, map[string]string{
			"code":    "STEP_UP_TX_MISMATCH",
			"message": "step-up transaction binding mismatch",
		})
		return
	}

	sess, sessHash, active, storeErr := b.loadActiveSession(r.Context(), r)
	if storeErr != nil {
		writeBFFJSON(w, http.StatusServiceUnavailable, map[string]string{
			"code":    "STORE_UNAVAILABLE",
			"message": "session store unavailable",
		})
		return
	}
	if !active || !constantTimeEquals(sessHash, ch.SessionIDHash) || !constantTimeEquals(sess.Sub, ch.Sub) {
		writeBFFJSON(w, http.StatusUnauthorized, map[string]string{
			"code":    "STEP_UP_SESSION_MISMATCH",
			"message": "active session does not match step-up challenge",
		})
		return
	}

	ep, err := b.resolveOIDCEndpoints(r.Context())
	if err != nil {
		writeBFFJSON(w, http.StatusBadGateway, map[string]string{
			"code":    "OIDC_UNAVAILABLE",
			"message": "identity provider discovery failed",
		})
		return
	}

	tokResp, err := b.exchangeAuthorizationCode(r.Context(), ep.tokenURL, code, ch.CodeVerifier, b.publicOrigin+"/auth/web/step-up/callback")
	if err != nil || strings.TrimSpace(tokResp.IDToken) == "" {
		writeBFFJSON(w, http.StatusUnauthorized, map[string]string{
			"code":    "STEP_UP_TOKEN_EXCHANGE_FAILED",
			"message": "failed to exchange step-up authorization code",
		})
		return
	}

	claims, err := b.verifyIDToken(r.Context(), ep.jwtAuth, tokResp.IDToken, ch.Nonce)
	if err != nil {
		writeBFFJSON(w, http.StatusUnauthorized, map[string]string{
			"code":    "INVALID_STEP_UP_TOKEN",
			"message": "step-up id token verification failed",
		})
		return
	}

	sub, _ := claims["sub"].(string)
	sub = strings.TrimSpace(sub)
	if sub == "" || !constantTimeEquals(sub, sess.Sub) {
		writeBFFJSON(w, http.StatusForbidden, map[string]string{
			"code":    "STEP_UP_SUBJECT_MISMATCH",
			"message": "step-up identity does not match active session",
		})
		return
	}

	now := b.now().UTC()
	authTimeUnix, hasAT := numericClaim(claims["auth_time"])
	if !hasAT || authTimeUnix <= 0 {
		writeBFFJSON(w, http.StatusForbidden, map[string]string{
			"code":    "STALE_AUTH_TIME",
			"message": "step-up token missing auth_time",
		})
		return
	}
	authTime := time.Unix(authTimeUnix, 0).UTC()
	issuedAt := time.Unix(ch.IssuedAt, 0).UTC()
	if authTime.Before(issuedAt) || authTime.After(now.Add(defaultWebBFFMaxAuthTimeSkew)) {
		writeBFFJSON(w, http.StatusForbidden, map[string]string{
			"code":    "STALE_AUTH_TIME",
			"message": "step-up authentication time is stale or invalid",
		})
		return
	}

	amr := stringSliceClaim(claims["amr"])
	if ch.RequirePasskey && !hasPasskeyAMR(amr) {
		writeBFFJSON(w, http.StatusForbidden, map[string]string{
			"code":    "PASSKEY_REQUIRED",
			"message": "phishing-resistant hardware passkey authentication required",
		})
		return
	}

	// Rotate session ID in Valkey; retain old session key briefly for in-flight requests.
	newSessionID, err := randomURLToken(24)
	if err != nil {
		http.Error(w, "entropy unavailable", http.StatusInternalServerError)
		return
	}

	updated := sess
	updated.AuthTime = authTimeUnix
	updated.AMR = amr
	updated.LastActiveAt = now.Unix()
	updated.Rotated = false
	if em := strings.TrimSpace(firstStringClaim(claims["email"])); em != "" {
		updated.Email = em
	}
	if pu := strings.TrimSpace(firstStringClaim(claims["preferred_username"], claims["name"])); pu != "" {
		updated.PreferredUsername = pu
	}
	if grp := b.extractGroups(claims); len(grp) > 0 {
		updated.Groups = grp
	}
	if reg := b.extractRegions(claims); len(reg) > 0 {
		updated.Regions = reg
	}
	if rt := strings.TrimSpace(tokResp.RefreshToken); rt != "" {
		if encRT, encErr := b.encryptRefreshToken(r.Context(), sub, rt); encErr == nil {
			updated.EncRefreshToken = encRT
		}
	}

	remaining := time.Unix(updated.ExpiresAt, 0).UTC().Sub(now)
	if remaining <= 0 {
		remaining = b.sessionMaxTTL
		updated.ExpiresAt = now.Add(b.sessionMaxTTL).Unix()
	}
	newTTL := minDuration(b.sessionIdleTTL, remaining)
	if newTTL < time.Second {
		newTTL = time.Second
	}

	rawUpdated, err := json.Marshal(updated)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if err := b.store.Set(r.Context(), webBFFKeyPrefixSession+sha256HexString(newSessionID), rawUpdated, newTTL); err != nil {
		writeBFFJSON(w, http.StatusServiceUnavailable, map[string]string{
			"code":    "STORE_UNAVAILABLE",
			"message": "session store unavailable",
		})
		return
	}

	// Retain previous session key for 5s grace period marked Rotated=true.
	graceSess := sess
	graceSess.Rotated = true
	if rawGrace, gErr := json.Marshal(graceSess); gErr == nil {
		_ = b.store.Set(r.Context(), webBFFKeyPrefixSession+sessHash, rawGrace, defaultWebBFFRotationGraceTTL)
	}

	b.setHostCookie(w, WebBFFSessionCookieName, newSessionID, int(remaining.Seconds()))

	returnTo, ok := validateWebBFFReturnTo(ch.ReturnTo)
	if !ok {
		returnTo = "/ui/"
	}
	escapedNonce := html.EscapeString(ch.Nonce)
	escapedReturnTo := html.EscapeString(returnTo)

	h.Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="stepup-nonce" content="%s">
  <meta name="stepup-return-to" content="%s">
  <title>Authentication Confirmed</title>
</head>
<body>
  <p>Authentication confirmed. You may close this window or <a href="%s">return to the application</a>.</p>
  <script src="/auth/web/step-up/callback.js"></script>
</body>
</html>
`, escapedNonce, escapedReturnTo, escapedReturnTo)
}

const stepUpCallbackJSBody = `(function () {
  "use strict";
  var nonceEl = document.querySelector('meta[name="stepup-nonce"]');
  var returnEl = document.querySelector('meta[name="stepup-return-to"]');
  var nonce = nonceEl ? (nonceEl.getAttribute("content") || "") : "";
  var rawReturn = returnEl ? (returnEl.getAttribute("content") || "/ui/") : "/ui/";

  function safeReturnTo(target) {
    if (typeof target !== "string" || !target) return "/ui/";
    var lower = target.toLowerCase();
    if (
      (target !== "/ui" && target.indexOf("/ui/") !== 0) ||
      target.indexOf("//") !== -1 ||
      target.indexOf("..") !== -1 ||
      target.indexOf("\\") !== -1 ||
      target.indexOf("://") !== -1 ||
      lower.indexOf("%2e") !== -1 ||
      lower.indexOf("%2f") !== -1 ||
      lower.indexOf("%5c") !== -1 ||
      /[\x00-\x1f\x7f]/.test(target)
    ) {
      return "/ui/";
    }
    return target;
  }

  var returnTo = safeReturnTo(rawReturn);
  try {
    if (typeof BroadcastChannel === "function" && nonce) {
      var ch = new BroadcastChannel("remote-web-stepup-v1");
      ch.postMessage({ type: "step_up_complete", nonce: nonce });
      ch.close();
    }
  } catch (_e) {
    // Ignore BroadcastChannel errors in restricted browser contexts.
  }

  try {
    window.close();
  } catch (_e) {
    // Ignore window.close errors when not opened by script.
  }

  window.setTimeout(function () {
    if (!window.closed) {
      window.location.replace(returnTo);
    }
  }, 400);
})();
`

func (b *WebBFF) handleStepUpCallbackJS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/javascript; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write([]byte(stepUpCallbackJSBody))
}

func (b *WebBFF) handleUIProxy(w http.ResponseWriter, r *http.Request) {
	_, _, active, storeErr := b.loadActiveSession(r.Context(), r)
	if storeErr != nil {
		writeBFFJSON(w, http.StatusServiceUnavailable, map[string]string{
			"code":    "STORE_UNAVAILABLE",
			"message": "session store unavailable",
		})
		return
	}
	if !active {
		returnTo, ok := validateWebBFFReturnTo(r.URL.RequestURI())
		if !ok {
			returnTo = "/ui/"
		}
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, "/auth/web/login?return_to="+url.QueryEscape(returnTo), http.StatusFound)
		return
	}
	b.uiProxy.ServeHTTP(w, r)
}

type apiStampedHeadersKey struct{}

func (b *WebBFF) handleAPIProxy(w http.ResponseWriter, r *http.Request) {
	sess, _, active, storeErr := b.loadActiveSession(r.Context(), r)
	if storeErr != nil {
		writeBFFJSON(w, http.StatusServiceUnavailable, map[string]string{
			"code":    "STORE_UNAVAILABLE",
			"message": "session store unavailable",
		})
		return
	}
	if !active {
		writeBFFJSON(w, http.StatusUnauthorized, map[string]string{
			"code":    "UNAUTHENTICATED",
			"message": "authentication required",
		})
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		if err := b.checkStrictSameOrigin(r); err != nil {
			writeBFFJSON(w, http.StatusForbidden, map[string]string{
				"code":    "CSRF_FAILED",
				"message": "same-origin check failed",
			})
			return
		}
	}

	secret, err := b.hmacSecretProv(r.Context())
	secret = strings.TrimSpace(secret)
	if err != nil || secret == "" {
		writeBFFJSON(w, http.StatusBadGateway, map[string]string{
			"code":    "SIGNER_UNAVAILABLE",
			"message": "gateway signing secret unavailable",
		})
		return
	}

	ts := b.now().UTC().Format(time.RFC3339)
	groupsCSV := strings.Join(sess.Groups, ",")
	regionsCSV := strings.Join(sess.Regions, ",")
	authTimeStr := ""
	if sess.AuthTime > 0 {
		authTimeStr = time.Unix(sess.AuthTime, 0).UTC().Format(time.RFC3339)
	}
	amrCSV := strings.Join(sess.AMR, ",")

	sig := SignGatewayHeadersV2(secret, GatewaySignedHeaders{
		Timestamp: ts,
		Email:     sess.Email,
		Subject:   sess.Sub,
		Groups:    groupsCSV,
		Regions:   regionsCSV,
		AuthTime:  authTimeStr,
		AMR:       amrCSV,
	})

	stamped := make(http.Header)
	if sess.Email != "" {
		stamped.Set("X-Auth-Request-Email", sess.Email)
	}
	if sess.Sub != "" {
		stamped.Set("X-Auth-Request-User", sess.Sub)
	}
	if sess.PreferredUsername != "" {
		stamped.Set("X-Auth-Request-Preferred-Username", sess.PreferredUsername)
	}
	if groupsCSV != "" {
		stamped.Set("X-Auth-Request-Groups", groupsCSV)
	}
	if regionsCSV != "" {
		stamped.Set("X-Auth-Request-Regions", regionsCSV)
	}
	if authTimeStr != "" {
		stamped.Set("X-Auth-Request-Auth-Time", authTimeStr)
	}
	if amrCSV != "" {
		stamped.Set("X-Auth-Request-AMR", amrCSV)
	}
	stamped.Set("X-Converge-Proxy-Timestamp", ts)
	stamped.Set("X-Converge-Proxy-Signature-Version", "v2")
	stamped.Set("X-Converge-Proxy-Signature", sig)

	ctx := context.WithValue(r.Context(), apiStampedHeadersKey{}, stamped)
	b.apiProxy.ServeHTTP(w, r.WithContext(ctx))
}

func (b *WebBFF) loadActiveSession(ctx context.Context, r *http.Request) (bffSessionRecord, string, bool, error) {
	cookie, err := r.Cookie(WebBFFSessionCookieName)
	if err != nil || strings.TrimSpace(cookie.Value) == "" {
		return bffSessionRecord{}, "", false, nil
	}
	sessHash := sha256HexString(cookie.Value)
	key := webBFFKeyPrefixSession + sessHash
	raw, found, err := b.store.Get(ctx, key)
	if err != nil {
		return bffSessionRecord{}, "", false, err
	}
	if !found {
		return bffSessionRecord{}, "", false, nil
	}
	var sess bffSessionRecord
	if err := json.Unmarshal(raw, &sess); err != nil {
		_ = b.store.Del(ctx, key)
		return bffSessionRecord{}, "", false, nil
	}
	now := b.now().UTC()
	if sess.ExpiresAt > 0 && !now.Before(time.Unix(sess.ExpiresAt, 0).UTC()) {
		_ = b.store.Del(ctx, key)
		return bffSessionRecord{}, "", false, nil
	}
	if b.sessionIdleTTL > 0 && sess.LastActiveAt > 0 && now.Sub(time.Unix(sess.LastActiveAt, 0).UTC()) > b.sessionIdleTTL {
		_ = b.store.Del(ctx, key)
		return bffSessionRecord{}, "", false, nil
	}

	// Refresh sliding idle TTL on active non-rotated sessions when at least 1 minute has elapsed.
	if !sess.Rotated && b.sessionIdleTTL > 0 && now.Sub(time.Unix(sess.LastActiveAt, 0).UTC()) >= time.Minute {
		remaining := time.Unix(sess.ExpiresAt, 0).UTC().Sub(now)
		if remaining > 0 {
			sess.LastActiveAt = now.Unix()
			if updatedRaw, mErr := json.Marshal(sess); mErr == nil {
				_ = b.store.Set(ctx, key, updatedRaw, minDuration(b.sessionIdleTTL, remaining))
			}
		}
	}
	return sess, sessHash, true, nil
}

func (b *WebBFF) checkStrictSameOrigin(r *http.Request) error {
	if r == nil {
		return ErrCSRFFailed
	}
	sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	if sfs != "same-origin" {
		return fmt.Errorf("%w: Sec-Fetch-Site must be same-origin", ErrCSRFFailed)
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" || origin != b.publicOrigin {
		return fmt.Errorf("%w: Origin %q does not match %q", ErrCSRFFailed, origin, b.publicOrigin)
	}
	return nil
}

func (b *WebBFF) setHostCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   !b.cfg.InsecureLoopbackCookies,
		SameSite: http.SameSiteLaxMode,
	})
}

func (b *WebBFF) clearHostCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
		HttpOnly: true,
		Secure:   !b.cfg.InsecureLoopbackCookies,
		SameSite: http.SameSiteLaxMode,
	})
}

type oidcTokenResponse struct {
	AccessToken  string `json:"access_token"`
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
}

func (b *WebBFF) exchangeAuthorizationCode(ctx context.Context, tokenURL, code, codeVerifier, redirectURI string) (oidcTokenResponse, error) {
	clientSecret, err := b.clientSecretProv(ctx)
	clientSecret = strings.TrimSpace(clientSecret)
	if err != nil || clientSecret == "" {
		return oidcTokenResponse{}, errors.New("oidc client secret unavailable")
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("code_verifier", codeVerifier)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return oidcTokenResponse{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.SetBasicAuth(b.cfg.ClientID, clientSecret)

	resp, err := b.httpClient.Do(req)
	if err != nil {
		return oidcTokenResponse{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return oidcTokenResponse{}, fmt.Errorf("token endpoint HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return oidcTokenResponse{}, err
	}
	var out oidcTokenResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return oidcTokenResponse{}, err
	}
	return out, nil
}

func (b *WebBFF) verifyIDToken(ctx context.Context, verifier *OIDCJWTAuthenticator, rawIDToken, expectedNonce string) (map[string]any, error) {
	if verifier == nil {
		return nil, errors.New("jwt verifier unavailable")
	}
	claims, err := verifier.verifyJWTClaims(ctx, rawIDToken)
	if err != nil {
		return nil, err
	}
	// Per OIDC Core 1.0 §3.1.3.7, if aud contains multiple values, azp must equal ClientID.
	if audSlice, ok := claims["aud"].([]any); ok && len(audSlice) > 1 {
		azp, _ := claims["azp"].(string)
		if strings.TrimSpace(azp) != b.cfg.ClientID {
			return nil, fmt.Errorf("%w: azp mismatch on multi-audience id_token", ErrInvalidToken)
		}
	}
	gotNonce, _ := claims["nonce"].(string)
	if expectedNonce == "" || !constantTimeEquals(gotNonce, expectedNonce) {
		return nil, fmt.Errorf("%w: nonce mismatch", ErrInvalidToken)
	}
	return claims, nil
}

func (b *WebBFF) fetchUserInfo(ctx context.Context, userInfoURL, accessToken, expectedSub string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, userInfoURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	resp, err := b.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("userinfo HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var claims map[string]any
	if err := json.Unmarshal(body, &claims); err != nil {
		return nil, err
	}
	sub, _ := claims["sub"].(string)
	if !constantTimeEquals(strings.TrimSpace(sub), expectedSub) {
		return nil, errors.New("userinfo sub mismatch")
	}
	return claims, nil
}

func (b *WebBFF) extractGroups(claims map[string]any) []string {
	groups := stringSliceClaim(claims[b.rolesClaim])
	if len(groups) == 0 && b.rolesClaim != "groups" {
		groups = stringSliceClaim(claims["groups"])
	}
	return groups
}

func (b *WebBFF) extractRegions(claims map[string]any) []string {
	if b.regionsClaim == "" {
		return nil
	}
	return stringSliceClaim(claims[b.regionsClaim])
}

func (b *WebBFF) encryptRefreshToken(ctx context.Context, sub, refreshToken string) (string, error) {
	key, err := b.tokenEncKeyProv(ctx)
	if err != nil {
		return "", err
	}
	if len(key) != 32 {
		return "", errors.New("token encryption key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	aad := []byte("converge:bff:refresh:v1\x00" + sub)
	sealed := gcm.Seal(nonce, nonce, []byte(refreshToken), aad)
	return base64.RawStdEncoding.EncodeToString(sealed), nil
}

func (b *WebBFF) decryptRefreshToken(ctx context.Context, sub, encoded string) (string, error) {
	key, err := b.tokenEncKeyProv(ctx)
	if err != nil {
		return "", err
	}
	if len(key) != 32 {
		return "", errors.New("token encryption key must be 32 bytes")
	}
	raw, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("ciphertext too short")
	}
	nonce, ct := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	aad := []byte("converge:bff:refresh:v1\x00" + sub)
	plain, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

type oidcAuthorizeParams struct {
	clientID      string
	redirectURI   string
	scopes        []string
	state         string
	nonce         string
	codeChallenge string
	prompt        string
	maxAge        string
	loginHint     string
	acrValues     string
}

func buildOIDCAuthorizeURL(base string, p oidcAuthorizeParams) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("client_id", p.clientID)
	q.Set("response_type", "code")
	q.Set("redirect_uri", p.redirectURI)
	q.Set("scope", strings.Join(p.scopes, " "))
	q.Set("state", p.state)
	q.Set("nonce", p.nonce)
	q.Set("code_challenge", p.codeChallenge)
	q.Set("code_challenge_method", "S256")
	if p.prompt != "" {
		q.Set("prompt", p.prompt)
	}
	if p.maxAge != "" {
		q.Set("max_age", p.maxAge)
	}
	if p.loginHint != "" {
		q.Set("login_hint", p.loginHint)
	}
	if p.acrValues != "" {
		q.Set("acr_values", p.acrValues)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func validateWebBFFReturnTo(raw string) (string, bool) {
	if raw == "" {
		return "/ui/", true
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return "", false
		}
	}
	lower := strings.ToLower(raw)
	for _, bad := range []string{"//", "..", "\\", "://", "%2e", "%2f", "%5c"} {
		if strings.Contains(lower, bad) {
			return "", false
		}
	}
	if raw != "/ui" && !strings.HasPrefix(raw, "/ui/") {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil {
		return "", false
	}
	if u.Path != "/ui" && !strings.HasPrefix(u.Path, "/ui/") {
		return "", false
	}
	return raw, true
}

func hasPasskeyAMR(amr []string) bool {
	for _, v := range amr {
		if _, ok := passkeyAMRValues[strings.ToLower(strings.TrimSpace(v))]; ok {
			return true
		}
	}
	return false
}

func stripBFFProxyHeaders(h http.Header, extraPrefixes []string) {
	if h == nil {
		return
	}
	for k := range h {
		kl := strings.ToLower(k)
		if kl == "cookie" ||
			kl == "authorization" ||
			kl == "x-forwarded-user" ||
			kl == "x-forwarded-email" ||
			kl == "x-forwarded-groups" ||
			kl == "x-forwarded-preferred-username" ||
			strings.HasPrefix(kl, "x-auth-request-") ||
			strings.HasPrefix(kl, "x-converge-proxy-") ||
			strings.HasPrefix(kl, "x-verified-") ||
			strings.HasPrefix(kl, "x-remote-") {
			h.Del(k)
			continue
		}
		for _, prefix := range extraPrefixes {
			if strings.HasPrefix(kl, prefix) {
				h.Del(k)
				break
			}
		}
	}
}

func normalizePublicOrigin(raw string, allowLoopbackHTTP bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("web bff: PublicOrigin is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("web bff: parse PublicOrigin: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" {
		if !(allowLoopbackHTTP && scheme == "http" && isLoopbackHost(u.Hostname())) {
			return "", errors.New("web bff: PublicOrigin must use https:// (http:// only allowed on loopback with InsecureLoopbackCookies)")
		}
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("web bff: PublicOrigin must be a bare scheme://host[:port] origin without path, query, or userinfo")
	}
	return scheme + "://" + strings.ToLower(u.Host), nil
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func parseWebBFFUpstreamURL(field, raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("web bff: %s is required", field)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("web bff: parse %s: %w", field, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("web bff: %s must be an http:// or https:// URL", field)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("web bff: %s must not contain userinfo, query, or fragment", field)
	}
	return u, nil
}

func isValidWebBFFHTTPURL(raw string, allowQuery bool) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	if !allowQuery && u.RawQuery != "" {
		return false
	}
	return true
}

func buildNoRedirectHTTPClient(base *http.Client) *http.Client {
	c := &http.Client{
		Timeout: defaultWebBFFOIDCHTTPTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	if base != nil {
		c.Transport = base.Transport
		if base.Timeout > 0 {
			c.Timeout = base.Timeout
		}
	}
	return c
}

func sha256HexString(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func pkceS256Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func normalizeNonEmptyList(items []string) []string {
	out := make([]string, 0, len(items))
	for _, it := range items {
		if t := strings.TrimSpace(it); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

func writeBFFJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// WebBFFServerConfig configures the standalone Valkey-backed Web BFF server process.
type WebBFFServerConfig struct {
	ListenAddr               string
	HealthAddr               string
	PublicOrigin             string
	Issuer                   string
	AuthorizationURL         string
	TokenURL                 string
	UserInfoURL              string
	JWKSURL                  string
	ClientID                 string
	ClientSecret             string
	ClientSecretFile         string
	Scopes                   []string
	PasskeyACRValues         string
	RolesClaim               string
	RegionsClaim             string
	DefaultRegions           []string
	SessionMaxTTL            time.Duration
	SessionIdleTTL           time.Duration
	UIUpstreamURL            string
	APIUpstreamURL           string
	HMACSecret               string
	HMACSecretFile           string
	TokenEncKey              string
	TokenEncKeyFile          string
	ExtraStripHeaderPrefixes []string
	ReloadInterval           time.Duration
	Valkey                   ValkeyConfig
	InsecureLoopbackCookies  bool
}

// ValidateWebBFFServerConfig validates all WebBFF and Valkey settings without
// binding network listeners or connecting to remote services.
func ValidateWebBFFServerConfig(cfg WebBFFServerConfig) error {
	store, err := NewValkeyWebBFFStore(cfg.Valkey)
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()

	_, err = NewWebBFF(webBFFConfigFromServer(cfg, store))
	return err
}

func webBFFConfigFromServer(cfg WebBFFServerConfig, store WebBFFStore) WebBFFConfig {
	return WebBFFConfig{
		Store:                    store,
		Issuer:                   cfg.Issuer,
		AuthorizationURL:         cfg.AuthorizationURL,
		TokenURL:                 cfg.TokenURL,
		UserInfoURL:              cfg.UserInfoURL,
		JWKSURL:                  cfg.JWKSURL,
		ClientID:                 cfg.ClientID,
		ClientSecret:             cfg.ClientSecret,
		ClientSecretFile:         cfg.ClientSecretFile,
		Scopes:                   cfg.Scopes,
		PublicOrigin:             cfg.PublicOrigin,
		PasskeyACRValues:         cfg.PasskeyACRValues,
		RolesClaim:               cfg.RolesClaim,
		RegionsClaim:             cfg.RegionsClaim,
		DefaultRegions:           cfg.DefaultRegions,
		SessionMaxTTL:            cfg.SessionMaxTTL,
		SessionIdleTTL:           cfg.SessionIdleTTL,
		UIUpstreamURL:            cfg.UIUpstreamURL,
		APIUpstreamURL:           cfg.APIUpstreamURL,
		HMACSecret:               cfg.HMACSecret,
		HMACSecretFile:           cfg.HMACSecretFile,
		TokenEncKey:              cfg.TokenEncKey,
		TokenEncKeyFile:          cfg.TokenEncKeyFile,
		ExtraStripHeaderPrefixes: cfg.ExtraStripHeaderPrefixes,
		ReloadInterval:           cfg.ReloadInterval,
		InsecureLoopbackCookies:  cfg.InsecureLoopbackCookies,
	}
}

// RunWebBFFServer runs the Web BFF listener on ListenAddr (with WriteTimeout: 0 to
// keep ConnectRPC streaming alive) and dedicated /healthz + /readyz probes on HealthAddr.
func RunWebBFFServer(ctx context.Context, cfg WebBFFServerConfig) error {
	listenAddr := strings.TrimSpace(cfg.ListenAddr)
	if listenAddr == "" {
		listenAddr = defaultWebBFFListenAddr
	}
	healthAddr := strings.TrimSpace(cfg.HealthAddr)
	if healthAddr == "" {
		healthAddr = defaultWebBFFHealthAddr
	}

	store, err := NewValkeyWebBFFStore(cfg.Valkey)
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()

	bff, err := NewWebBFF(webBFFConfigFromServer(cfg, store))
	if err != nil {
		return err
	}

	healthMux := http.NewServeMux()
	healthMux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	healthMux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		checkCtx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if err := bff.ReadyzCheck(checkCtx); err != nil {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready\n"))
	})

	mainSrv := &http.Server{
		Addr:              listenAddr,
		Handler:           bff,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      0, // Required so ConnectRPC server streams stay open.
		IdleTimeout:       120 * time.Second,
	}
	healthSrv := &http.Server{
		Addr:              healthAddr,
		Handler:           healthMux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 2)
	go func() {
		if srvErr := mainSrv.ListenAndServe(); srvErr != nil && !errors.Is(srvErr, http.ErrServerClosed) {
			errCh <- fmt.Errorf("web bff server: %w", srvErr)
		}
	}()
	go func() {
		if srvErr := healthSrv.ListenAndServe(); srvErr != nil && !errors.Is(srvErr, http.ErrServerClosed) {
			errCh <- fmt.Errorf("web bff health server: %w", srvErr)
		}
	}()

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errCh:
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := mainSrv.Shutdown(shutdownCtx); err != nil {
		_ = mainSrv.Close()
		if runErr == nil {
			runErr = err
		}
	}
	if err := healthSrv.Shutdown(shutdownCtx); err != nil {
		_ = healthSrv.Close()
		if runErr == nil {
			runErr = err
		}
	}
	return runErr
}
