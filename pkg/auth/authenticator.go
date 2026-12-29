package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	// ErrNoCredentials indicates the request carried no credentials for a particular Authenticator.
	ErrNoCredentials = errors.New("no credentials present")
	// ErrUnauthenticated indicates authentication failed across all configured authenticators.
	ErrUnauthenticated = errors.New("unauthenticated")
	// ErrInvalidToken indicates a malformed, expired, wrong-audience, or untrusted token.
	ErrInvalidToken = errors.New("invalid token")
	// ErrUntrustedGateway indicates gateway identity headers lacked valid proxy verification.
	ErrUntrustedGateway = errors.New("untrusted gateway headers")
	// ErrCSRFFailed indicates a state-changing cookie-authenticated request failed same-origin validation.
	ErrCSRFFailed = errors.New("same-origin csrf check failed")
)

// StripUntrustedGatewayHeaders unconditionally removes inbound X-Verified-*,
// X-Remote-Module-*, and X-Remote-Channel headers so callers cannot spoof verified proxy attributes.
func StripUntrustedGatewayHeaders(r *http.Request) {
	if r == nil || r.Header == nil {
		return
	}
	for k := range r.Header {
		kl := strings.ToLower(k)
		if strings.HasPrefix(kl, "x-verified-") ||
			strings.HasPrefix(kl, "x-remote-module-") ||
			kl == "x-remote-channel" {
			r.Header.Del(k)
		}
	}
}

// ChainAuthenticator tries multiple Authenticators in order until one authenticates
// the request or returns a hard verification error.
type ChainAuthenticator struct {
	Authenticators []Authenticator
}

// Authenticate strips spoofable X-Verified-* headers and runs each Authenticator in order.
func (c *ChainAuthenticator) Authenticate(ctx context.Context, r *http.Request) (Principal, error) {
	StripUntrustedGatewayHeaders(r)
	if r == nil {
		return Principal{}, ErrUnauthenticated
	}
	for _, a := range c.Authenticators {
		if a == nil {
			continue
		}
		p, err := a.Authenticate(ctx, r)
		if err == nil {
			return p, nil
		}
		if errors.Is(err, ErrNoCredentials) {
			continue
		}
		return Principal{}, err
	}
	return Principal{}, ErrUnauthenticated
}

// StaticTokenAuthenticator authenticates static bearer or X-Converge-Token/X-Factory-Token
// credentials as SERVICE principals using constant-time comparison.
type StaticTokenAuthenticator struct {
	Token    string
	Template *Principal
	Tokens   map[string]Principal
}

// NewStaticTokenAuthenticator builds a backward-compatible static service-token authenticator.
func NewStaticTokenAuthenticator(token string) *StaticTokenAuthenticator {
	return &StaticTokenAuthenticator{Token: strings.TrimSpace(token)}
}

// Authenticate validates static bearer/header tokens.
func (s *StaticTokenAuthenticator) Authenticate(_ context.Context, r *http.Request) (Principal, error) {
	if s == nil || r == nil {
		return Principal{}, ErrNoCredentials
	}
	raw, ok := extractStaticToken(r.Header)
	if !ok {
		return Principal{}, ErrNoCredentials
	}

	if len(s.Tokens) > 0 {
		for tok, tmpl := range s.Tokens {
			if tok != "" && constantTimeEquals(raw, tok) {
				return normalizeStaticPrincipal(tmpl), nil
			}
		}
	}
	if expected := strings.TrimSpace(s.Token); expected != "" && constantTimeEquals(raw, expected) {
		var tmpl Principal
		if s.Template != nil {
			tmpl = *s.Template
		}
		return normalizeStaticPrincipal(tmpl), nil
	}
	return Principal{}, ErrInvalidToken
}

func normalizeStaticPrincipal(p Principal) Principal {
	if strings.TrimSpace(p.ID) == "" {
		p.ID = "static-service"
	}
	if p.Kind == "" {
		p.Kind = PrincipalService
	}
	if p.Channel == "" {
		p.Channel = ChannelService
	}
	if p.AuthMode == "" {
		p.AuthMode = "static-token"
	}
	if len(p.GlobalRoles) == 0 {
		p.GlobalRoles = []string{"platform-admin"}
	}
	return p
}

func extractStaticToken(h http.Header) (string, bool) {
	if h == nil {
		return "", false
	}
	if authz := strings.TrimSpace(h.Get("Authorization")); strings.HasPrefix(authz, "Bearer ") {
		tok := strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
		return tok, tok != ""
	}
	if tok := strings.TrimSpace(h.Get("X-Converge-Token")); tok != "" {
		return tok, true
	}
	if tok := strings.TrimSpace(h.Get("X-Factory-Token")); tok != "" {
		return tok, true
	}
	return "", false
}

func constantTimeEquals(a, b string) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// GatewayHeaderConfig configures trusted reverse-proxy SSO header authentication.
type GatewayHeaderConfig struct {
	HeaderEmail            string
	HeaderGroups           string
	HeaderName             string
	HeaderSubject          string
	HeaderRegions          string
	HeaderAuthTime         string
	HeaderAMR              string
	SignatureHeader        string
	SignatureVersionHeader string
	TimestampHeader        string
	HMACSecret             string
	RequireSignatureV2     bool
	MaxSkew                time.Duration
	TrustedCIDRs           []string
	VerifyProxy            func(*http.Request) error
	SessionRefreshURL      string
	DefaultRegions         []string
	GroupRoleMap           map[string]string
	// FallbackAuthTimeToNow, when true and AuthTimeHeader is absent, sets Principal.AuthTime
	// to the verified proxy timestamp (when present) or Now() after proxy trust verification
	// succeeds. Break-glass and step-up deployments should forward X-Auth-Request-Auth-Time
	// directly from the IdP and leave this false.
	FallbackAuthTimeToNow bool
	Now                   func() time.Time
}

// GatewayHeaderAuthenticator authenticates human WEB_INTERACTIVE sessions forwarded by a
// verified ingress proxy (e.g., oauth2-proxy or Envoy), failing closed unless HMAC, CIDR,
// or VerifyProxy trust verification succeeds.
type GatewayHeaderAuthenticator struct {
	cfg           GatewayHeaderConfig
	trustedPrefix []netip.Prefix
	parseErr      error
}

// NewGatewayHeaderAuthenticator constructs a GatewayHeaderAuthenticator and parses TrustedCIDRs.
func NewGatewayHeaderAuthenticator(cfg GatewayHeaderConfig) (*GatewayHeaderAuthenticator, error) {
	if cfg.HeaderEmail == "" {
		cfg.HeaderEmail = "X-Auth-Request-Email"
	}
	if cfg.HeaderGroups == "" {
		cfg.HeaderGroups = "X-Auth-Request-Groups"
	}
	if cfg.HeaderName == "" {
		cfg.HeaderName = "X-Auth-Request-Preferred-Username"
	}
	if cfg.HeaderSubject == "" {
		cfg.HeaderSubject = "X-Auth-Request-User"
	}
	if cfg.HeaderRegions == "" {
		cfg.HeaderRegions = "X-Auth-Request-Regions"
	}
	if cfg.HeaderAuthTime == "" {
		cfg.HeaderAuthTime = "X-Auth-Request-Auth-Time"
	}
	if cfg.HeaderAMR == "" {
		cfg.HeaderAMR = "X-Auth-Request-AMR"
	}
	if cfg.SignatureHeader == "" {
		cfg.SignatureHeader = "X-Converge-Proxy-Signature"
	}
	if cfg.SignatureVersionHeader == "" {
		cfg.SignatureVersionHeader = "X-Converge-Proxy-Signature-Version"
	}
	if cfg.TimestampHeader == "" {
		cfg.TimestampHeader = "X-Converge-Proxy-Timestamp"
	}
	if cfg.MaxSkew <= 0 {
		cfg.MaxSkew = 5 * time.Minute
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	prefixes := make([]netip.Prefix, 0, len(cfg.TrustedCIDRs))
	for _, raw := range cfg.TrustedCIDRs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		p, err := netip.ParsePrefix(trimmed)
		if err != nil {
			if addr, addrErr := netip.ParseAddr(trimmed); addrErr == nil {
				p = netip.PrefixFrom(addr, addr.BitLen())
			} else {
				return nil, fmt.Errorf("invalid trusted CIDR %q: %w", trimmed, err)
			}
		}
		prefixes = append(prefixes, p)
	}
	return &GatewayHeaderAuthenticator{cfg: cfg, trustedPrefix: prefixes}, nil
}

// GatewaySignedHeaders carries the canonical set of proxy identity headers covered
// by SignGatewayHeaders and SignGatewayHeadersV2.
type GatewaySignedHeaders struct {
	Timestamp string
	Email     string
	Subject   string
	Groups    string
	Regions   string
	AuthTime  string
	AMR       string
}

// SignGatewayHeaders computes the canonical, length-prefixed HMAC-SHA256 signature
// ("sha256=<hex>") expected by GatewayHeaderAuthenticator over legacy v1 identity headers.
func SignGatewayHeaders(secret string, h GatewaySignedHeaders) string {
	mac := hmac.New(sha256.New, []byte(secret))
	for _, field := range []string{h.Timestamp, h.Email, h.Subject, h.Groups, h.Regions, h.AuthTime} {
		_, _ = fmt.Fprintf(mac, "%d:%s\x00", len(field), field)
	}
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// SignGatewayHeadersV2 computes the domain-separated, length-prefixed v2 HMAC-SHA256
// signature ("sha256=<hex>") covering Timestamp, Email, Subject, Groups, Regions,
// AuthTime, and AMR.
func SignGatewayHeadersV2(secret string, h GatewaySignedHeaders) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte("v2\x00"))
	for _, field := range []string{h.Timestamp, h.Email, h.Subject, h.Groups, h.Regions, h.AuthTime, h.AMR} {
		_, _ = fmt.Fprintf(mac, "%d:%s\x00", len(field), field)
	}
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// Authenticate verifies proxy trust and extracts a HUMAN WEB_INTERACTIVE Principal.
func (g *GatewayHeaderAuthenticator) Authenticate(_ context.Context, r *http.Request) (Principal, error) {
	if g == nil || r == nil {
		return Principal{}, ErrNoCredentials
	}
	if g.parseErr != nil {
		return Principal{}, g.parseErr
	}
	StripUntrustedGatewayHeaders(r)

	email := strings.TrimSpace(r.Header.Get(g.cfg.HeaderEmail))
	subject := strings.TrimSpace(r.Header.Get(g.cfg.HeaderSubject))
	groupsRaw := strings.TrimSpace(r.Header.Get(g.cfg.HeaderGroups))
	regionsRaw := strings.TrimSpace(r.Header.Get(g.cfg.HeaderRegions))
	authTimeRaw := strings.TrimSpace(r.Header.Get(g.cfg.HeaderAuthTime))
	amrRaw := strings.TrimSpace(r.Header.Get(g.cfg.HeaderAMR))
	sigRaw := strings.TrimSpace(r.Header.Get(g.cfg.SignatureHeader))
	verRaw := strings.ToLower(strings.TrimSpace(r.Header.Get(g.cfg.SignatureVersionHeader)))

	if email == "" && subject == "" && sigRaw == "" {
		return Principal{}, ErrNoCredentials
	}
	if email == "" && subject == "" {
		return Principal{}, ErrUntrustedGateway
	}
	if verRaw != "" && verRaw != "v1" && verRaw != "v2" {
		return Principal{}, fmt.Errorf("%w: unsupported proxy signature version %q", ErrUntrustedGateway, verRaw)
	}

	hasVerifier := g.cfg.VerifyProxy != nil || strings.TrimSpace(g.cfg.HMACSecret) != "" || len(g.trustedPrefix) > 0
	if !hasVerifier {
		return Principal{}, fmt.Errorf("%w: no proxy trust verifier configured", ErrUntrustedGateway)
	}

	if g.cfg.VerifyProxy != nil {
		if err := g.cfg.VerifyProxy(r); err != nil {
			return Principal{}, fmt.Errorf("%w: %v", ErrUntrustedGateway, err)
		}
	}

	var verifiedTimestamp time.Time
	if secret := strings.TrimSpace(g.cfg.HMACSecret); secret != "" {
		if sigRaw == "" {
			return Principal{}, fmt.Errorf("%w: missing proxy signature", ErrUntrustedGateway)
		}
		tsRaw := strings.TrimSpace(r.Header.Get(g.cfg.TimestampHeader))
		if tsRaw == "" {
			return Principal{}, fmt.Errorf("%w: missing proxy timestamp", ErrUntrustedGateway)
		}
		tsVal, err := parseTimeClaim(tsRaw)
		if err != nil {
			return Principal{}, fmt.Errorf("%w: invalid proxy timestamp", ErrUntrustedGateway)
		}
		delta := g.cfg.Now().UTC().Sub(tsVal)
		if delta < 0 {
			delta = -delta
		}
		if delta > g.cfg.MaxSkew {
			return Principal{}, fmt.Errorf("%w: proxy signature expired", ErrUntrustedGateway)
		}
		verifiedTimestamp = tsVal

		useV2 := g.cfg.RequireSignatureV2 || verRaw == "v2" || amrRaw != ""
		if useV2 && verRaw == "v1" {
			return Principal{}, fmt.Errorf("%w: proxy signature v1 rejected", ErrUntrustedGateway)
		}
		signed := GatewaySignedHeaders{
			Timestamp: tsRaw,
			Email:     email,
			Subject:   subject,
			Groups:    groupsRaw,
			Regions:   regionsRaw,
			AuthTime:  authTimeRaw,
			AMR:       amrRaw,
		}
		var want string
		if useV2 {
			want = SignGatewayHeadersV2(secret, signed)
		} else {
			want = SignGatewayHeaders(secret, signed)
		}
		gotHex := strings.TrimPrefix(strings.ToLower(sigRaw), "sha256=")
		wantHex := strings.TrimPrefix(strings.ToLower(want), "sha256=")
		gotBytes, err1 := hex.DecodeString(gotHex)
		wantBytes, err2 := hex.DecodeString(wantHex)
		if err1 != nil || err2 != nil || !hmac.Equal(gotBytes, wantBytes) {
			return Principal{}, fmt.Errorf("%w: signature mismatch", ErrUntrustedGateway)
		}
	}

	if len(g.trustedPrefix) > 0 {
		addr, err := parseRemoteAddr(r.RemoteAddr)
		if err != nil {
			return Principal{}, fmt.Errorf("%w: unparseable remote addr", ErrUntrustedGateway)
		}
		matched := false
		for _, prefix := range g.trustedPrefix {
			if prefix.Contains(addr) {
				matched = true
				break
			}
		}
		if !matched {
			return Principal{}, fmt.Errorf("%w: untrusted source IP %s", ErrUntrustedGateway, addr)
		}
	}

	id := email
	if id == "" {
		id = subject
	}
	name := strings.TrimSpace(r.Header.Get(g.cfg.HeaderName))
	if name == "" {
		name = subject
	}
	if name == "" {
		name = id
	}

	roles := splitCSV(groupsRaw)
	if len(g.cfg.GroupRoleMap) > 0 {
		mapped := make([]string, 0, len(roles))
		for _, grp := range roles {
			if rName, ok := g.cfg.GroupRoleMap[grp]; ok && strings.TrimSpace(rName) != "" {
				mapped = append(mapped, strings.TrimSpace(rName))
			} else {
				mapped = append(mapped, grp)
			}
		}
		roles = mapped
	}

	regions := splitCSV(regionsRaw)
	if len(regions) == 0 && len(g.cfg.DefaultRegions) > 0 {
		regions = append([]string(nil), g.cfg.DefaultRegions...)
	}

	var authTime time.Time
	if authTimeRaw != "" {
		if parsed, err := parseTimeClaim(authTimeRaw); err == nil {
			authTime = parsed
		}
	} else if g.cfg.FallbackAuthTimeToNow {
		if !verifiedTimestamp.IsZero() {
			authTime = verifiedTimestamp
		} else {
			authTime = g.cfg.Now().UTC()
		}
	}

	return Principal{
		ID:                id,
		Email:             email,
		Name:              name,
		Kind:              PrincipalHuman,
		Channel:           ChannelWebInteractive,
		AMR:               splitCSV(amrRaw),
		AuthMode:          "gateway-sso",
		AuthTime:          authTime,
		GlobalRoles:       roles,
		AllowedRegions:    regions,
		SessionRefreshURL: g.cfg.SessionRefreshURL,
	}, nil
}

// OIDCJWTConfig configures stdlib-only RS256/ES256 JWKS JWT authentication.
type OIDCJWTConfig struct {
	Issuer            string
	Audience          string
	JWKSURL           string
	StaticKeys        map[string]crypto.PublicKey
	HTTPClient        *http.Client
	CacheTTL          time.Duration
	ClockSkew         time.Duration
	EmailClaim        string
	NameClaim         string
	RolesClaim        string
	RegionsClaim      string
	MobileClientIDs   []string
	RequireAuthTime   bool
	SessionRefreshURL string
	Now               func() time.Time
}

// OIDCJWTAuthenticator verifies OIDC JWTs using RS256/ES256/ES384/ES512 and JWKS/StaticKeys.
type OIDCJWTAuthenticator struct {
	cfg OIDCJWTConfig

	mu         sync.RWMutex
	cachedKeys map[string]crypto.PublicKey
	fetchedAt  time.Time
}

// NewOIDCJWTAuthenticator constructs a minimal stdlib-only OIDC JWT authenticator.
func NewOIDCJWTAuthenticator(cfg OIDCJWTConfig) *OIDCJWTAuthenticator {
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = 5 * time.Minute
	}
	if cfg.ClockSkew <= 0 {
		cfg.ClockSkew = 1 * time.Minute
	}
	if cfg.EmailClaim == "" {
		cfg.EmailClaim = "email"
	}
	if cfg.NameClaim == "" {
		cfg.NameClaim = "name"
	}
	if cfg.RolesClaim == "" {
		cfg.RolesClaim = "roles"
	}
	if cfg.RegionsClaim == "" {
		cfg.RegionsClaim = "regions"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &OIDCJWTAuthenticator{
		cfg:        cfg,
		cachedKeys: make(map[string]crypto.PublicKey),
	}
}

// Authenticate extracts a Bearer JWT and verifies signature, issuer, audience, and timestamps.
func (o *OIDCJWTAuthenticator) Authenticate(ctx context.Context, r *http.Request) (Principal, error) {
	if o == nil || r == nil {
		return Principal{}, ErrNoCredentials
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(authz, "Bearer ") {
		return Principal{}, ErrNoCredentials
	}
	token := strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
	if token == "" {
		return Principal{}, ErrNoCredentials
	}
	return o.VerifyToken(ctx, token, ChannelCLIJWT, "oidc-jwt")
}

// OIDCBFFCookieAuthenticator verifies an HttpOnly SameSite=Strict session cookie holding an OIDC JWT.
type OIDCBFFCookieAuthenticator struct {
	CookieName string
	Verifier   *OIDCJWTAuthenticator
}

// Authenticate reads the session cookie and verifies it as a WEB_INTERACTIVE oidc-cookie session.
func (c *OIDCBFFCookieAuthenticator) Authenticate(ctx context.Context, r *http.Request) (Principal, error) {
	if c == nil || c.Verifier == nil || r == nil {
		return Principal{}, ErrNoCredentials
	}
	name := strings.TrimSpace(c.CookieName)
	if name == "" {
		name = "converge_session"
	}
	cookie, err := r.Cookie(name)
	if err != nil || strings.TrimSpace(cookie.Value) == "" {
		return Principal{}, ErrNoCredentials
	}
	return c.Verifier.VerifyToken(ctx, strings.TrimSpace(cookie.Value), ChannelWebInteractive, "oidc-cookie")
}

// VerifyToken parses and validates a compact JWS JWT string.
func (o *OIDCJWTAuthenticator) VerifyToken(ctx context.Context, rawToken string, defaultChannel CallerChannel, authMode string) (Principal, error) {
	claims, err := o.verifyJWTClaims(ctx, rawToken)
	if err != nil {
		return Principal{}, err
	}

	var authTime time.Time
	if at, hasAT := numericClaim(claims["auth_time"]); hasAT {
		authTime = time.Unix(at, 0).UTC()
	} else if o.cfg.RequireAuthTime {
		return Principal{}, fmt.Errorf("%w: missing auth_time", ErrInvalidToken)
	}

	sub, _ := claims["sub"].(string)
	email, _ := claims[o.cfg.EmailClaim].(string)
	name, _ := claims[o.cfg.NameClaim].(string)
	id := strings.TrimSpace(email)
	if id == "" {
		id = strings.TrimSpace(sub)
	}
	if id == "" {
		return Principal{}, fmt.Errorf("%w: missing sub/email", ErrInvalidToken)
	}
	if name == "" {
		name = id
	}

	roles := stringSliceClaim(claims[o.cfg.RolesClaim])
	if len(roles) == 0 && o.cfg.RolesClaim != "groups" {
		roles = stringSliceClaim(claims["groups"])
	}
	regions := stringSliceClaim(claims[o.cfg.RegionsClaim])
	clientID := strings.TrimSpace(firstStringClaim(claims["azp"], claims["client_id"]))
	amr := stringSliceClaim(claims["amr"])

	channel := defaultChannel
	if channel == "" {
		channel = ChannelCLIJWT
	}
	delegatedBy := extractActorClaim(claims["act"])
	switch {
	case delegatedBy != "":
		channel = ChannelAgentOBO
	case channel == ChannelCLIJWT && clientID != "" && matchesClientID(o.cfg.MobileClientIDs, clientID):
		channel = ChannelMobileInteractive
		authMode = "oidc-mobile-pkce"
	}

	return Principal{
		ID:                id,
		Email:             email,
		Name:              name,
		Kind:              PrincipalHuman,
		Channel:           channel,
		ClientID:          clientID,
		AMR:               amr,
		DelegatedByAgent:  delegatedBy,
		AuthMode:          authMode,
		AuthTime:          authTime,
		GlobalRoles:       roles,
		AllowedRegions:    regions,
		SessionRefreshURL: o.cfg.SessionRefreshURL,
	}, nil
}

func (o *OIDCJWTAuthenticator) verifyJWTClaims(ctx context.Context, rawToken string) (map[string]any, error) {
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: malformed jwt", ErrInvalidToken)
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid header encoding", ErrInvalidToken)
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, fmt.Errorf("%w: invalid header json", ErrInvalidToken)
	}
	switch hdr.Alg {
	case "RS256", "ES256", "ES384", "ES512":
	default:
		return nil, fmt.Errorf("%w: unsupported alg %q", ErrInvalidToken, hdr.Alg)
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid payload encoding", ErrInvalidToken)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid signature encoding", ErrInvalidToken)
	}

	key, err := o.resolveKey(ctx, hdr.Kid)
	if err != nil {
		return nil, err
	}
	signingInput := []byte(parts[0] + "." + parts[1])
	if err := verifyJWTSignature(hdr.Alg, key, signingInput, sigBytes); err != nil {
		return nil, err
	}

	var claims map[string]any
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("%w: invalid claims json", ErrInvalidToken)
	}

	now := o.cfg.Now().UTC()
	if o.cfg.Issuer != "" {
		iss, _ := claims["iss"].(string)
		if iss != o.cfg.Issuer {
			return nil, fmt.Errorf("%w: issuer mismatch", ErrInvalidToken)
		}
	}
	if o.cfg.Audience != "" && !claimMatchesAudience(claims["aud"], o.cfg.Audience) {
		return nil, fmt.Errorf("%w: audience mismatch", ErrInvalidToken)
	}

	exp, ok := numericClaim(claims["exp"])
	if !ok {
		return nil, fmt.Errorf("%w: missing exp", ErrInvalidToken)
	}
	if now.After(time.Unix(exp, 0).UTC().Add(o.cfg.ClockSkew)) {
		return nil, fmt.Errorf("%w: token expired", ErrInvalidToken)
	}
	if nbf, hasNBF := numericClaim(claims["nbf"]); hasNBF {
		if now.Add(o.cfg.ClockSkew).Before(time.Unix(nbf, 0).UTC()) {
			return nil, fmt.Errorf("%w: token not yet valid", ErrInvalidToken)
		}
	}
	return claims, nil
}

func (o *OIDCJWTAuthenticator) resolveKey(ctx context.Context, kid string) (crypto.PublicKey, error) {
	if len(o.cfg.StaticKeys) > 0 {
		if kid != "" {
			if k, ok := o.cfg.StaticKeys[kid]; ok {
				return k, nil
			}
		} else if len(o.cfg.StaticKeys) == 1 {
			for _, k := range o.cfg.StaticKeys {
				return k, nil
			}
		}
	}

	if strings.TrimSpace(o.cfg.JWKSURL) == "" {
		return nil, fmt.Errorf("%w: unknown signing key %q", ErrInvalidToken, kid)
	}

	now := o.cfg.Now().UTC()
	o.mu.RLock()
	fresh := !o.fetchedAt.IsZero() && now.Sub(o.fetchedAt) < o.cfg.CacheTTL
	var found crypto.PublicKey
	if fresh {
		if kid != "" {
			found = o.cachedKeys[kid]
		} else if len(o.cachedKeys) == 1 {
			for _, k := range o.cachedKeys {
				found = k
			}
		}
	}
	o.mu.RUnlock()
	if found != nil {
		return found, nil
	}

	keys, err := o.fetchJWKS(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: fetch jwks: %v", ErrInvalidToken, err)
	}
	o.mu.Lock()
	o.cachedKeys = keys
	o.fetchedAt = now
	o.mu.Unlock()

	if kid != "" {
		if k, ok := keys[kid]; ok {
			return k, nil
		}
	} else if len(keys) == 1 {
		for _, k := range keys {
			return k, nil
		}
	}
	return nil, fmt.Errorf("%w: key %q not found in jwks", ErrInvalidToken, kid)
}

func (o *OIDCJWTAuthenticator) fetchJWKS(ctx context.Context) (map[string]crypto.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, o.cfg.JWKSURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := o.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var doc struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			Crv string `json:"crv"`
			N   string `json:"n"`
			E   string `json:"e"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	out := make(map[string]crypto.PublicKey, len(doc.Keys))
	for i, jwk := range doc.Keys {
		kid := jwk.Kid
		if kid == "" {
			kid = fmt.Sprintf("key-%d", i)
		}
		switch jwk.Kty {
		case "RSA":
			nBytes, err1 := base64.RawURLEncoding.DecodeString(jwk.N)
			eBytes, err2 := base64.RawURLEncoding.DecodeString(jwk.E)
			if err1 != nil || err2 != nil || len(nBytes) == 0 || len(eBytes) == 0 {
				continue
			}
			n := new(big.Int).SetBytes(nBytes)
			e := int(new(big.Int).SetBytes(eBytes).Int64())
			if e <= 0 {
				continue
			}
			out[kid] = &rsa.PublicKey{N: n, E: e}
		case "EC":
			var (
				curve      elliptic.Curve
				coordBytes int
			)
			switch jwk.Crv {
			case "P-256":
				curve = elliptic.P256()
				coordBytes = 32
			case "P-384":
				curve = elliptic.P384()
				coordBytes = 48
			case "P-521":
				curve = elliptic.P521()
				coordBytes = 66
			default:
				continue
			}
			xBytes, err1 := base64.RawURLEncoding.DecodeString(jwk.X)
			yBytes, err2 := base64.RawURLEncoding.DecodeString(jwk.Y)
			if err1 != nil || err2 != nil || len(xBytes) > coordBytes || len(yBytes) > coordBytes {
				continue
			}
			uncompressed := make([]byte, 1+2*coordBytes)
			uncompressed[0] = 0x04
			copy(uncompressed[1+coordBytes-len(xBytes):1+coordBytes], xBytes)
			copy(uncompressed[1+2*coordBytes-len(yBytes):1+2*coordBytes], yBytes)
			pub, parseErr := ecdsa.ParseUncompressedPublicKey(curve, uncompressed)
			if parseErr != nil {
				continue
			}
			out[kid] = pub
		}
	}
	return out, nil
}

func verifyJWTSignature(alg string, key crypto.PublicKey, signingInput, sig []byte) error {
	switch alg {
	case "RS256":
		pub, ok := key.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("%w: expected RSA public key", ErrInvalidToken)
		}
		digest := sha256.Sum256(signingInput)
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
			return fmt.Errorf("%w: invalid RS256 signature", ErrInvalidToken)
		}
		return nil

	case "ES256", "ES384", "ES512":
		pub, ok := key.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("%w: expected ECDSA public key", ErrInvalidToken)
		}
		var h hash.Hash
		var coordBytes int
		switch alg {
		case "ES256":
			h = sha256.New()
			coordBytes = 32
		case "ES384":
			h = sha512.New384()
			coordBytes = 48
		case "ES512":
			h = sha512.New()
			coordBytes = 66
		}
		_, _ = h.Write(signingInput)
		digest := h.Sum(nil)

		if len(sig) == 2*coordBytes {
			r := new(big.Int).SetBytes(sig[:coordBytes])
			s := new(big.Int).SetBytes(sig[coordBytes:])
			if !ecdsa.Verify(pub, digest, r, s) {
				return fmt.Errorf("%w: invalid %s signature", ErrInvalidToken, alg)
			}
			return nil
		}
		if ecdsa.VerifyASN1(pub, digest, sig) {
			return nil
		}
		return fmt.Errorf("%w: invalid %s signature", ErrInvalidToken, alg)

	default:
		return fmt.Errorf("%w: unsupported alg %q", ErrInvalidToken, alg)
	}
}

// CheckSameOriginCSRF enforces Origin / Sec-Fetch-Site same-origin validation for
// state-changing browser requests.
func CheckSameOriginCSRF(r *http.Request, allowedOrigins []string) error {
	if r == nil {
		return ErrCSRFFailed
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return nil
	}

	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" {
		if sfs != "same-origin" && sfs != "none" {
			return fmt.Errorf("%w: Sec-Fetch-Site=%q", ErrCSRFFailed, sfs)
		}
	}

	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
			if u, err := url.Parse(ref); err == nil && u.Scheme != "" && u.Host != "" {
				origin = u.Scheme + "://" + u.Host
			}
		}
	}
	if origin == "" {
		if strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))) == "same-origin" {
			return nil
		}
		return fmt.Errorf("%w: missing Origin", ErrCSRFFailed)
	}

	normOrigin := strings.TrimRight(strings.ToLower(origin), "/")
	for _, allowed := range allowedOrigins {
		if strings.TrimRight(strings.ToLower(strings.TrimSpace(allowed)), "/") == normOrigin {
			return nil
		}
	}

	u, err := url.Parse(normOrigin)
	if err == nil && u.Host != "" && strings.EqualFold(u.Host, r.Host) {
		return nil
	}
	return fmt.Errorf("%w: untrusted Origin %q", ErrCSRFFailed, origin)
}

func parseRemoteAddr(remoteAddr string) (netip.Addr, error) {
	trimmed := strings.TrimSpace(remoteAddr)
	if trimmed == "" {
		return netip.Addr{}, errors.New("empty remote addr")
	}
	if host, _, err := net.SplitHostPort(trimmed); err == nil {
		trimmed = host
	}
	return netip.ParseAddr(trimmed)
}

func parseTimeClaim(raw string) (time.Time, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return time.Time{}, errors.New("empty timestamp")
	}
	if unixSec, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
		return time.Unix(unixSec, 0).UTC(), nil
	}
	return time.Parse(time.RFC3339, trimmed)
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func claimMatchesAudience(audClaim any, required string) bool {
	switch v := audClaim.(type) {
	case string:
		return v == required
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s == required {
				return true
			}
		}
	}
	return false
}

func numericClaim(val any) (int64, bool) {
	switch v := val.(type) {
	case float64:
		return int64(v), true
	case int64:
		return v, true
	case json.Number:
		n, err := v.Int64()
		return n, err == nil
	}
	return 0, false
}

func stringSliceClaim(val any) []string {
	switch v := val.(type) {
	case string:
		return splitCSV(v)
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	}
	return nil
}

func extractActorClaim(val any) string {
	switch v := val.(type) {
	case string:
		return strings.TrimSpace(v)
	case map[string]any:
		if sub, ok := v["sub"].(string); ok {
			return strings.TrimSpace(sub)
		}
	}
	return ""
}

func firstStringClaim(vals ...any) string {
	for _, val := range vals {
		if s, ok := val.(string); ok {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}

func matchesClientID(allowed []string, clientID string) bool {
	if clientID == "" {
		return false
	}
	for _, candidate := range allowed {
		if trimmed := strings.TrimSpace(candidate); trimmed != "" && trimmed == clientID {
			return true
		}
	}
	return false
}
