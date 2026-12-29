package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	defaultSecretReloadInterval   = 10 * time.Second
	defaultSignerListenAddr       = ":8080"
	defaultSignerHealthAddr       = ":8081"
	defaultSignerRespTimeout      = 10 * time.Second
	defaultSignerReadTimeout      = 10 * time.Second
	defaultSignerWriteTimeout     = 15 * time.Second
	defaultHeaderPreferredUser    = "X-Auth-Request-Preferred-Username"
	defaultHeaderAMR              = "X-Auth-Request-AMR"
	defaultSignatureVersionHeader = "X-Converge-Proxy-Signature-Version"
)

// SecretProvider returns the current HMAC signing secret, failing closed with a
// non-nil error whenever the secret cannot be read or is empty.
type SecretProvider func(ctx context.Context) (string, error)

// StaticSecretProvider returns a SecretProvider backed by an immutable in-memory secret.
func StaticSecretProvider(secret string) (SecretProvider, error) {
	trimmed := strings.TrimSpace(secret)
	if trimmed == "" {
		return nil, errors.New("gateway signer HMAC secret must not be empty")
	}
	return func(context.Context) (string, error) {
		return trimmed, nil
	}, nil
}

// NewFileSecretProvider returns a SecretProvider backed by a secret file with bounded
// stat-based hot-reloading suitable for mounted secret rotations (including atomic
// symlink swaps). Fails closed if the file is missing, unreadable, or empty.
func NewFileSecretProvider(path string, reloadInterval time.Duration) (SecretProvider, error) {
	cleanPath := strings.TrimSpace(path)
	if cleanPath == "" {
		return nil, errors.New("gateway signer HMAC secret file path must not be empty")
	}
	if reloadInterval <= 0 {
		reloadInterval = defaultSecretReloadInterval
	}

	raw, err := readSecretFile(cleanPath)
	if err != nil {
		return nil, err
	}

	p := &fileSecretProvider{
		path:           cleanPath,
		reloadInterval: reloadInterval,
		secret:         raw,
		lastChecked:    time.Now(),
	}
	return p.get, nil
}

type fileSecretProvider struct {
	path           string
	reloadInterval time.Duration

	mu          sync.RWMutex
	secret      string
	lastChecked time.Time
}

func (p *fileSecretProvider) get(context.Context) (string, error) {
	now := time.Now()

	p.mu.RLock()
	if now.Sub(p.lastChecked) < p.reloadInterval && p.secret != "" {
		secret := p.secret
		p.mu.RUnlock()
		return secret, nil
	}
	p.mu.RUnlock()

	p.mu.Lock()
	defer p.mu.Unlock()

	now = time.Now()
	if now.Sub(p.lastChecked) < p.reloadInterval && p.secret != "" {
		return p.secret, nil
	}

	raw, err := readSecretFile(p.path)
	if err != nil {
		p.secret = ""
		return "", err
	}
	p.secret = raw
	p.lastChecked = now
	return p.secret, nil
}

func readSecretFile(path string) (string, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- operator-configured secret file path
	if err != nil {
		return "", fmt.Errorf("read gateway signer secret file: %w", err)
	}
	secret := strings.TrimSpace(string(data))
	if secret == "" {
		return "", errors.New("gateway signer secret file is empty")
	}
	return secret, nil
}

// GatewaySigningProxyConfig configures a reverse proxy placed in front of an
// ext_authz identity provider (such as oauth2-proxy) to emit canonical
// X-Converge-Proxy-Timestamp and X-Converge-Proxy-Signature headers matching
// GatewayHeaderAuthenticator.
type GatewaySigningProxyConfig struct {
	UpstreamURL     string
	SecretProvider  SecretProvider
	HMACSecret      string
	HeaderEmail     string
	HeaderSubject   string
	HeaderGroups    string
	HeaderRegions   string
	HeaderAuthTime  string
	SignatureHeader string
	TimestampHeader string
	Transport       http.RoundTripper
	RequestTimeout  time.Duration
	Now             func() time.Time
}

// GatewaySigningProxy forwards ext_authz checks to an upstream authorizer and
// signs successful responses containing identity headers.
type GatewaySigningProxy struct {
	cfg            GatewaySigningProxyConfig
	secretProvider SecretProvider
	proxy          *httputil.ReverseProxy
	requestTimeout time.Duration
	now            func() time.Time
}

// NewGatewaySigningProxy validates config and builds a fail-closed signing reverse proxy.
func NewGatewaySigningProxy(cfg GatewaySigningProxyConfig) (*GatewaySigningProxy, error) {
	upstream, err := parseGatewaySignerUpstreamURL(cfg.UpstreamURL)
	if err != nil {
		return nil, err
	}

	provider := cfg.SecretProvider
	if provider == nil {
		provider, err = StaticSecretProvider(cfg.HMACSecret)
		if err != nil {
			return nil, err
		}
	}

	if cfg.HeaderEmail == "" {
		cfg.HeaderEmail = "X-Auth-Request-Email"
	}
	if cfg.HeaderSubject == "" {
		cfg.HeaderSubject = "X-Auth-Request-User"
	}
	if cfg.HeaderGroups == "" {
		cfg.HeaderGroups = "X-Auth-Request-Groups"
	}
	if cfg.HeaderRegions == "" {
		cfg.HeaderRegions = "X-Auth-Request-Regions"
	}
	if cfg.HeaderAuthTime == "" {
		cfg.HeaderAuthTime = "X-Auth-Request-Auth-Time"
	}
	if cfg.SignatureHeader == "" {
		cfg.SignatureHeader = "X-Converge-Proxy-Signature"
	}
	if cfg.TimestampHeader == "" {
		cfg.TimestampHeader = "X-Converge-Proxy-Timestamp"
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	reqTimeout := cfg.RequestTimeout
	if reqTimeout <= 0 {
		reqTimeout = defaultSignerRespTimeout
	}

	transport := cfg.Transport
	if transport == nil {
		base, ok := http.DefaultTransport.(*http.Transport)
		if ok {
			cloned := base.Clone()
			cloned.ResponseHeaderTimeout = reqTimeout
			transport = cloned
		} else {
			transport = http.DefaultTransport
		}
	}

	p := &GatewaySigningProxy{
		cfg:            cfg,
		secretProvider: provider,
		requestTimeout: reqTimeout,
		now:            cfg.Now,
	}

	p.proxy = &httputil.ReverseProxy{
		Rewrite:        p.rewriteRequest(upstream),
		Transport:      transport,
		ModifyResponse: p.modifyResponse,
		ErrorHandler:   p.errorHandler,
	}
	return p, nil
}

// ServeHTTP proxies an ext_authz check request and signs identity headers on 2xx responses.
func (p *GatewaySigningProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if p == nil || p.proxy == nil {
		http.Error(w, "gateway auth signer unavailable", http.StatusBadGateway)
		return
	}
	timeout := p.requestTimeout
	if timeout <= 0 {
		timeout = defaultSignerRespTimeout
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	p.proxy.ServeHTTP(w, r.WithContext(ctx))
}

func (p *GatewaySigningProxy) rewriteRequest(upstream *url.URL) func(*httputil.ProxyRequest) {
	return func(pr *httputil.ProxyRequest) {
		pr.SetURL(upstream)
		nominated := connectionNominatedHeaders(pr.In.Header)
		// Preserve proxy forwarding headers needed by upstream OIDC authorizers,
		// skipping any header nominated as hop-by-hop in the inbound Connection header.
		for _, hdr := range []string{
			"X-Forwarded-For",
			"X-Forwarded-Host",
			"X-Forwarded-Proto",
			"X-Auth-Request-Redirect",
		} {
			if _, skip := nominated[strings.ToLower(hdr)]; skip {
				continue
			}
			if vals := pr.In.Header.Values(hdr); len(vals) > 0 {
				pr.Out.Header[hdr] = append([]string(nil), vals...)
			}
		}
		// Strip any client-supplied identity or signature headers before reaching upstream.
		p.deleteSensitiveHeaders(pr.Out.Header)
	}
}

func connectionNominatedHeaders(h http.Header) map[string]struct{} {
	vals := h.Values("Connection")
	if len(vals) == 0 {
		return nil
	}
	out := make(map[string]struct{})
	for _, raw := range vals {
		for _, tok := range strings.Split(raw, ",") {
			if trimmed := strings.ToLower(strings.TrimSpace(tok)); trimmed != "" {
				out[trimmed] = struct{}{}
			}
		}
	}
	return out
}

func (p *GatewaySigningProxy) modifyResponse(resp *http.Response) error {
	// Always clear any upstream-emitted signature headers so only this proxy signs.
	resp.Header.Del(p.cfg.SignatureHeader)
	resp.Header.Del(defaultSignatureVersionHeader)
	resp.Header.Del(p.cfg.TimestampHeader)

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil
	}

	email := strings.TrimSpace(resp.Header.Get(p.cfg.HeaderEmail))
	subject := strings.TrimSpace(resp.Header.Get(p.cfg.HeaderSubject))
	if email == "" && subject == "" {
		return nil
	}

	ctx := context.Background()
	if resp.Request != nil {
		ctx = resp.Request.Context()
	}
	secret, err := p.secretProvider(ctx)
	secret = strings.TrimSpace(secret)
	if err != nil {
		return err
	}
	if secret == "" {
		return errors.New("gateway signer HMAC secret is empty")
	}

	ts := p.now().UTC().Format(time.RFC3339)
	sig := SignGatewayHeaders(secret, GatewaySignedHeaders{
		Timestamp: ts,
		Email:     email,
		Subject:   subject,
		Groups:    strings.TrimSpace(resp.Header.Get(p.cfg.HeaderGroups)),
		Regions:   strings.TrimSpace(resp.Header.Get(p.cfg.HeaderRegions)),
		AuthTime:  strings.TrimSpace(resp.Header.Get(p.cfg.HeaderAuthTime)),
	})
	resp.Header.Set(p.cfg.TimestampHeader, ts)
	resp.Header.Set(p.cfg.SignatureHeader, sig)
	resp.Header.Set("Cache-Control", "no-store")
	return nil
}

func (p *GatewaySigningProxy) errorHandler(w http.ResponseWriter, _ *http.Request, _ error) {
	p.deleteSensitiveHeaders(w.Header())
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusBadGateway)
	_, _ = w.Write([]byte("gateway auth signer unavailable\n"))
}

func (p *GatewaySigningProxy) deleteSensitiveHeaders(h http.Header) {
	h.Del(p.cfg.HeaderEmail)
	h.Del(p.cfg.HeaderSubject)
	h.Del(p.cfg.HeaderGroups)
	h.Del(p.cfg.HeaderRegions)
	h.Del(p.cfg.HeaderAuthTime)
	h.Del(defaultHeaderAMR)
	h.Del(defaultHeaderPreferredUser)
	h.Del(p.cfg.SignatureHeader)
	h.Del(defaultSignatureVersionHeader)
	h.Del(p.cfg.TimestampHeader)
}

func parseGatewaySignerUpstreamURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("gateway signer upstream URL must not be empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("parse gateway signer upstream URL: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("gateway signer upstream URL must be an http:// or https:// URL with a non-empty host")
	}
	if u.User != nil {
		return nil, errors.New("gateway signer upstream URL must not contain userinfo")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("gateway signer upstream URL must not contain query parameters or fragments")
	}
	return u, nil
}

// GatewaySignerServerConfig configures the standalone HMAC gateway signing proxy server.
type GatewaySignerServerConfig struct {
	ListenAddr     string
	HealthAddr     string
	UpstreamURL    string
	HMACSecret     string
	HMACSecretFile string
	ReloadInterval time.Duration
}

// ValidateGatewaySignerServerConfig checks signer upstream URL and secret configuration
// without binding any network listeners.
func ValidateGatewaySignerServerConfig(cfg GatewaySignerServerConfig) error {
	_, _, err := buildGatewaySignerComponents(cfg)
	return err
}

func buildGatewaySignerComponents(cfg GatewaySignerServerConfig) (*GatewaySigningProxy, SecretProvider, error) {
	var (
		provider SecretProvider
		err      error
	)
	if file := strings.TrimSpace(cfg.HMACSecretFile); file != "" {
		provider, err = NewFileSecretProvider(file, cfg.ReloadInterval)
	} else {
		provider, err = StaticSecretProvider(cfg.HMACSecret)
	}
	if err != nil {
		return nil, nil, err
	}

	proxy, err := NewGatewaySigningProxy(GatewaySigningProxyConfig{
		UpstreamURL:    cfg.UpstreamURL,
		SecretProvider: provider,
	})
	if err != nil {
		return nil, nil, err
	}
	return proxy, provider, nil
}

// RunGatewaySignerServer starts the signing reverse proxy on ListenAddr and dedicated
// /healthz and /readyz probes on HealthAddr until ctx is cancelled.
func RunGatewaySignerServer(ctx context.Context, cfg GatewaySignerServerConfig) error {
	listenAddr := strings.TrimSpace(cfg.ListenAddr)
	if listenAddr == "" {
		listenAddr = defaultSignerListenAddr
	}
	healthAddr := strings.TrimSpace(cfg.HealthAddr)
	if healthAddr == "" {
		healthAddr = defaultSignerHealthAddr
	}

	proxy, provider, err := buildGatewaySignerComponents(cfg)
	if err != nil {
		return err
	}

	healthMux := http.NewServeMux()
	healthMux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	healthMux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		secret, pErr := provider(r.Context())
		if pErr != nil || strings.TrimSpace(secret) == "" {
			http.Error(w, "signing secret unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready\n"))
	})

	proxySrv := &http.Server{
		Addr:              listenAddr,
		Handler:           proxy,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       defaultSignerReadTimeout,
		WriteTimeout:      defaultSignerWriteTimeout,
		IdleTimeout:       60 * time.Second,
	}
	healthSrv := &http.Server{
		Addr:              healthAddr,
		Handler:           healthMux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       defaultSignerReadTimeout,
		WriteTimeout:      defaultSignerWriteTimeout,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 2)
	go func() {
		if srvErr := proxySrv.ListenAndServe(); srvErr != nil && !errors.Is(srvErr, http.ErrServerClosed) {
			errCh <- fmt.Errorf("gateway signer proxy server: %w", srvErr)
		}
	}()
	go func() {
		if srvErr := healthSrv.ListenAndServe(); srvErr != nil && !errors.Is(srvErr, http.ErrServerClosed) {
			errCh <- fmt.Errorf("gateway signer health server: %w", srvErr)
		}
	}()

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errCh:
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := proxySrv.Shutdown(shutdownCtx); err != nil {
		_ = proxySrv.Close()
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
