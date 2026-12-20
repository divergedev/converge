package auth

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
)

const (
	defaultOAuthTxTTL        = 10 * time.Minute
	defaultOAuthHTTPTimeout  = 30 * time.Second
	maxOAuthTokenRespBytes   = 1 << 20
	oauthTxCookieVersion     = 1
	oauthTxAADPrefix         = "converge-oauth-tx-v1\x00"
	defaultOAuthReturnToPath = "/ui/"
)

var (
	// ErrOAuthProviderNotFound is returned when the requested connector has no configured OAuth provider.
	ErrOAuthProviderNotFound = errors.New("auth: oauth provider not found")
	// ErrOAuthRegionDenied is returned when a provider is disallowed for the cell's data region.
	ErrOAuthRegionDenied = errors.New("auth: oauth provider not allowed in data region")
	// ErrOAuthStateInvalid is returned when the encrypted OAuth transaction cookie or state check fails.
	ErrOAuthStateInvalid = errors.New("auth: invalid oauth transaction state")
	// ErrOAuthStateExpired is returned when the OAuth authorization transaction has expired.
	ErrOAuthStateExpired = errors.New("auth: oauth transaction expired")
	// ErrOAuthExchangeFailed is returned when the upstream token exchange fails.
	ErrOAuthExchangeFailed = errors.New("auth: oauth token exchange failed")
	// ErrOAuthRefreshFailed is returned when an upstream OAuth2 token refresh fails.
	ErrOAuthRefreshFailed = errors.New("auth: oauth token refresh failed")
	// ErrOAuthRefreshInvalidGrant is returned when an upstream OAuth2 provider rejects a refresh grant as invalid or revoked.
	ErrOAuthRefreshInvalidGrant = errors.New("auth: oauth refresh grant invalid or revoked")
)

var reservedOAuthAuthParams = map[string]struct{}{
	"response_type":         {},
	"client_id":             {},
	"redirect_uri":          {},
	"scope":                 {},
	"state":                 {},
	"code_challenge":        {},
	"code_challenge_method": {},
}

// OAuthProviderConfig defines an upstream OAuth2 authorization-code + PKCE provider
// for a single delegated connector ID.
type OAuthProviderConfig struct {
	ConnectorID     string
	DisplayName     string
	Kind            string
	AuthURL         string
	TokenURL        string
	ClientID        string
	ClientSecret    string
	UseBasicAuth    bool
	Scopes          []string
	ExtraAuthParams map[string]string
	AllowedRegions  []string
}

// OAuthBrokerConfig configures a stateless AES-256-GCM PKCE OAuthBroker.
type OAuthBrokerConfig struct {
	CallbackURL string
	StateKey    []byte
	TxTTL       time.Duration
	HTTPClient  *http.Client
	Now         func() time.Time
	Providers   []OAuthProviderConfig
}

// OAuthBroker executes stateless OAuth2 authorization-code + PKCE (S256) flows
// using AES-256-GCM encrypted transaction envelopes bound to (principal_id, data_region).
type OAuthBroker struct {
	callbackURL   string
	callbackHTTPS bool
	aead          cipher.AEAD
	txTTL         time.Duration
	httpClient    *http.Client
	now           func() time.Time
	providers     map[string]OAuthProviderConfig
}

type oauthTxEnvelope struct {
	V           int    `json:"v"`
	State       string `json:"state"`
	Verifier    string `json:"verifier"`
	Connector   string `json:"connector"`
	PrincipalID string `json:"principal_id"`
	DataRegion  string `json:"data_region"`
	ReturnTo    string `json:"return_to"`
	Exp         int64  `json:"exp"`
}

// NewOAuthBroker validates cfg and builds a stateless fail-closed OAuthBroker.
func NewOAuthBroker(cfg OAuthBrokerConfig) (*OAuthBroker, error) {
	cb := strings.TrimSpace(cfg.CallbackURL)
	cbURL, err := parseStrictHTTPURL(cb)
	if err != nil {
		return nil, fmt.Errorf("auth: invalid callback URL: %w", err)
	}
	if len(cfg.StateKey) != 32 {
		return nil, fmt.Errorf("%w: oauth state key must be 32 bytes", ErrInvalidVaultKey)
	}
	block, err := aes.NewCipher(cfg.StateKey)
	if err != nil {
		return nil, fmt.Errorf("auth: init oauth state cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("auth: init oauth state gcm: %w", err)
	}

	txTTL := cfg.TxTTL
	if txTTL <= 0 {
		txTTL = defaultOAuthTxTTL
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	var hc http.Client
	if cfg.HTTPClient != nil {
		hc = *cfg.HTTPClient
	}
	if hc.Timeout <= 0 {
		hc.Timeout = defaultOAuthHTTPTimeout
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	providers := make(map[string]OAuthProviderConfig, len(cfg.Providers))
	for _, raw := range cfg.Providers {
		p := cloneOAuthProvider(raw)
		if p.ConnectorID == "" || strings.ContainsRune(p.ConnectorID, 0) {
			return nil, errors.New("auth: oauth provider connector_id is required and must not contain NUL")
		}
		if _, dup := providers[p.ConnectorID]; dup {
			return nil, fmt.Errorf("auth: duplicate oauth provider connector_id %q", p.ConnectorID)
		}
		if _, err := parseStrictHTTPURL(p.AuthURL); err != nil {
			return nil, fmt.Errorf("auth: oauth provider %q invalid auth_url: %w", p.ConnectorID, err)
		}
		if _, err := parseStrictHTTPURL(p.TokenURL); err != nil {
			return nil, fmt.Errorf("auth: oauth provider %q invalid token_url: %w", p.ConnectorID, err)
		}
		if p.ClientID == "" {
			return nil, fmt.Errorf("auth: oauth provider %q client_id is required", p.ConnectorID)
		}
		if len(p.Scopes) == 0 {
			return nil, fmt.Errorf("auth: oauth provider %q requires at least one scope", p.ConnectorID)
		}
		if p.DisplayName == "" {
			p.DisplayName = p.ConnectorID
		}
		providers[p.ConnectorID] = p
	}

	return &OAuthBroker{
		callbackURL:   cb,
		callbackHTTPS: strings.EqualFold(cbURL.Scheme, "https"),
		aead:          aead,
		txTTL:         txTTL,
		httpClient:    &hc,
		now:           nowFn,
		providers:     providers,
	}, nil
}

// CallbackIsHTTPS reports whether the configured callback URL uses HTTPS.
func (b *OAuthBroker) CallbackIsHTTPS() bool {
	return b != nil && b.callbackHTTPS
}

// TxTTL returns the configured lifetime of an encrypted OAuth transaction cookie.
func (b *OAuthBroker) TxTTL() time.Duration {
	if b == nil {
		return defaultOAuthTxTTL
	}
	return b.txTTL
}

// Now returns the broker's current UTC timestamp.
func (b *OAuthBroker) Now() time.Time {
	if b == nil || b.now == nil {
		return time.Now().UTC()
	}
	return b.now().UTC()
}

// AvailableForRegion returns a deterministically sorted list of OAuth providers permitted in dataRegion.
func (b *OAuthBroker) AvailableForRegion(dataRegion string) []OAuthProviderConfig {
	if b == nil {
		return nil
	}
	region := strings.ToLower(strings.TrimSpace(dataRegion))
	out := make([]OAuthProviderConfig, 0, len(b.providers))
	for _, p := range b.providers {
		if providerAllowedInRegion(p, region) {
			out = append(out, cloneOAuthProvider(p))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ConnectorID < out[j].ConnectorID
	})
	return out
}

// BeginConnect creates an authorization URL with PKCE (S256) and returns an AES-256-GCM encrypted
// transaction cookie bound to (principalID, dataRegion).
func (b *OAuthBroker) BeginConnect(principalID, dataRegion, connectorID, returnPath string) (authURL, encryptedTx string, err error) {
	if b == nil {
		return "", "", errors.New("auth: oauth broker is not configured")
	}
	pid := strings.TrimSpace(principalID)
	region := strings.ToLower(strings.TrimSpace(dataRegion))
	connID := strings.TrimSpace(connectorID)
	if pid == "" || region == "" || strings.ContainsRune(pid, 0) || strings.ContainsRune(region, 0) {
		return "", "", errors.New("auth: principal_id and data_region are required without NUL bytes")
	}
	provider, ok := b.providers[connID]
	if !ok {
		return "", "", fmt.Errorf("%w: %s", ErrOAuthProviderNotFound, connID)
	}
	if !providerAllowedInRegion(provider, region) {
		return "", "", fmt.Errorf("%w: connector %s disallowed in region %s", ErrOAuthRegionDenied, connID, region)
	}

	safeReturn := sanitizeOAuthReturnPath(returnPath)
	state, err := randomURLToken(32)
	if err != nil {
		return "", "", err
	}
	verifier, err := randomURLToken(32)
	if err != nil {
		return "", "", err
	}
	challengeSum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(challengeSum[:])

	env := oauthTxEnvelope{
		V:           oauthTxCookieVersion,
		State:       state,
		Verifier:    verifier,
		Connector:   connID,
		PrincipalID: pid,
		DataRegion:  region,
		ReturnTo:    safeReturn,
		Exp:         b.now().UTC().Add(b.txTTL).Unix(),
	}
	sealed, err := b.sealTx(env)
	if err != nil {
		return "", "", err
	}

	u, err := url.Parse(provider.AuthURL)
	if err != nil {
		return "", "", fmt.Errorf("auth: parse provider auth_url: %w", err)
	}
	q := u.Query()
	for k, v := range provider.ExtraAuthParams {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "" {
			continue
		}
		if _, reserved := reservedOAuthAuthParams[lk]; reserved {
			continue
		}
		q.Set(k, v)
	}
	q.Set("response_type", "code")
	q.Set("client_id", provider.ClientID)
	q.Set("redirect_uri", b.callbackURL)
	q.Set("scope", strings.Join(provider.Scopes, " "))
	q.Set("state", state)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()

	return u.String(), sealed, nil
}

// CompleteCallback verifies the encrypted transaction cookie against (principalID, dataRegion),
// checks state in constant time, and exchanges the authorization code for an OAuthToken.
func (b *OAuthBroker) CompleteCallback(ctx context.Context, principalID, dataRegion, queryState, code, encryptedTx string) (connectorID, returnTo string, tok OAuthToken, err error) {
	if b == nil {
		return "", "", OAuthToken{}, errors.New("auth: oauth broker is not configured")
	}
	pid := strings.TrimSpace(principalID)
	region := strings.ToLower(strings.TrimSpace(dataRegion))
	trimmedCode := strings.TrimSpace(code)
	trimmedState := strings.TrimSpace(queryState)
	if pid == "" || region == "" || strings.ContainsRune(pid, 0) || strings.ContainsRune(region, 0) {
		return "", "", OAuthToken{}, ErrOAuthStateInvalid
	}
	if trimmedCode == "" || trimmedState == "" || strings.TrimSpace(encryptedTx) == "" {
		return "", "", OAuthToken{}, ErrOAuthStateInvalid
	}

	env, err := b.openTx(encryptedTx, pid, region)
	if err != nil {
		return "", "", OAuthToken{}, err
	}
	if env.V != oauthTxCookieVersion {
		return "", "", OAuthToken{}, ErrOAuthStateInvalid
	}
	if b.now().UTC().Unix() > env.Exp {
		return "", "", OAuthToken{}, ErrOAuthStateExpired
	}
	if env.PrincipalID != pid || env.DataRegion != region {
		return "", "", OAuthToken{}, ErrOAuthStateInvalid
	}
	if subtle.ConstantTimeCompare([]byte(trimmedState), []byte(env.State)) != 1 {
		return "", "", OAuthToken{}, ErrOAuthStateInvalid
	}

	provider, ok := b.providers[env.Connector]
	if !ok {
		return "", "", OAuthToken{}, fmt.Errorf("%w: %s", ErrOAuthProviderNotFound, env.Connector)
	}
	if !providerAllowedInRegion(provider, region) {
		return "", "", OAuthToken{}, fmt.Errorf("%w: connector %s disallowed in region %s", ErrOAuthRegionDenied, env.Connector, region)
	}

	exchanged, err := b.exchangeCode(ctx, provider, trimmedCode, env.Verifier)
	if err != nil {
		return "", "", OAuthToken{}, err
	}
	return env.Connector, sanitizeOAuthReturnPath(env.ReturnTo), exchanged, nil
}

func (b *OAuthBroker) sealTx(env oauthTxEnvelope) (string, error) {
	plain, err := json.Marshal(env)
	if err != nil {
		return "", fmt.Errorf("auth: marshal oauth tx: %w", err)
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("auth: generate oauth tx nonce: %w", err)
	}
	aad := oauthTxAAD(env.PrincipalID, env.DataRegion)
	sealed := b.aead.Seal(nonce, nonce, plain, aad)
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (b *OAuthBroker) openTx(encoded, principalID, dataRegion string) (oauthTxEnvelope, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return oauthTxEnvelope{}, ErrOAuthStateInvalid
	}
	nonceSize := b.aead.NonceSize()
	if len(raw) <= nonceSize {
		return oauthTxEnvelope{}, ErrOAuthStateInvalid
	}
	nonce, ciphertext := raw[:nonceSize], raw[nonceSize:]
	plain, err := b.aead.Open(nil, nonce, ciphertext, oauthTxAAD(principalID, dataRegion))
	if err != nil {
		return oauthTxEnvelope{}, ErrOAuthStateInvalid
	}
	var env oauthTxEnvelope
	if err := json.Unmarshal(plain, &env); err != nil {
		return oauthTxEnvelope{}, ErrOAuthStateInvalid
	}
	return env, nil
}

// RefreshToken exchanges a stored refresh token for a fresh OAuthToken using the
// provider configured for connectorID, enforcing cell region restrictions.
// When the upstream response omits a new refresh_token, refreshToken is preserved.
func (b *OAuthBroker) RefreshToken(ctx context.Context, dataRegion, connectorID, refreshToken string) (OAuthToken, error) {
	if b == nil {
		return OAuthToken{}, errors.New("auth: oauth broker is not configured")
	}
	region := strings.ToLower(strings.TrimSpace(dataRegion))
	connID := strings.TrimSpace(connectorID)
	rt := strings.TrimSpace(refreshToken)
	if region == "" || connID == "" || rt == "" {
		return OAuthToken{}, fmt.Errorf("%w: data_region, connector, and refresh_token are required", ErrOAuthRefreshFailed)
	}
	provider, ok := b.providers[connID]
	if !ok {
		return OAuthToken{}, fmt.Errorf("%w: %s", ErrOAuthProviderNotFound, connID)
	}
	if !providerAllowedInRegion(provider, region) {
		return OAuthToken{}, fmt.Errorf("%w: connector %s disallowed in region %s", ErrOAuthRegionDenied, connID, region)
	}

	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", rt)
	tok, err := b.postTokenForm(ctx, provider, form, ErrOAuthRefreshFailed, true)
	if err != nil {
		return OAuthToken{}, err
	}
	if tok.RefreshToken == "" {
		tok.RefreshToken = rt
	}
	return tok, nil
}

func (b *OAuthBroker) exchangeCode(ctx context.Context, p OAuthProviderConfig, code, verifier string) (OAuthToken, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", b.callbackURL)
	form.Set("code_verifier", verifier)
	return b.postTokenForm(ctx, p, form, ErrOAuthExchangeFailed, false)
}

func (b *OAuthBroker) postTokenForm(ctx context.Context, p OAuthProviderConfig, form url.Values, baseErr error, isRefresh bool) (OAuthToken, error) {
	if !p.UseBasicAuth {
		form.Set("client_id", p.ClientID)
		if p.ClientSecret != "" {
			form.Set("client_secret", p.ClientSecret)
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return OAuthToken{}, fmt.Errorf("%w: build token request", baseErr)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if p.UseBasicAuth {
		req.SetBasicAuth(p.ClientID, p.ClientSecret)
	}

	resp, err := b.httpClient.Do(req)
	if err != nil {
		return OAuthToken{}, fmt.Errorf("%w: transport error", baseErr)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if isRefresh && (resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnauthorized) {
			errBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
			if readErr == nil {
				var parsedErr struct {
					Error string `json:"error"`
				}
				if json.Unmarshal(errBody, &parsedErr) == nil && strings.EqualFold(strings.TrimSpace(parsedErr.Error), "invalid_grant") {
					return OAuthToken{}, fmt.Errorf("%w: upstream HTTP %d", ErrOAuthRefreshInvalidGrant, resp.StatusCode)
				}
			}
		}
		return OAuthToken{}, fmt.Errorf("%w: upstream HTTP %d", baseErr, resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxOAuthTokenRespBytes+1))
	if err != nil || len(body) > maxOAuthTokenRespBytes {
		return OAuthToken{}, fmt.Errorf("%w: response read error", baseErr)
	}

	var parsed struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		TokenType    string `json:"token_type"`
		Scope        string `json:"scope"`
		ExpiresIn    int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return OAuthToken{}, fmt.Errorf("%w: invalid json", baseErr)
	}
	access := strings.TrimSpace(parsed.AccessToken)
	if access == "" {
		return OAuthToken{}, fmt.Errorf("%w: empty access_token", baseErr)
	}
	tokenType := strings.TrimSpace(parsed.TokenType)
	if tokenType == "" {
		tokenType = "Bearer"
	}
	scopes := strings.Fields(parsed.Scope)
	if len(scopes) == 0 {
		scopes = slices.Clone(p.Scopes)
	}
	var expiresAt time.Time
	if parsed.ExpiresIn > 0 {
		expiresAt = b.now().UTC().Add(time.Duration(parsed.ExpiresIn) * time.Second)
	}
	return OAuthToken{
		AccessToken:  access,
		RefreshToken: strings.TrimSpace(parsed.RefreshToken),
		TokenType:    tokenType,
		Scopes:       scopes,
		ExpiresAt:    expiresAt,
	}, nil
}

func oauthTxAAD(principalID, dataRegion string) []byte {
	return []byte(oauthTxAADPrefix + principalID + "\x00" + dataRegion)
}

func providerAllowedInRegion(p OAuthProviderConfig, region string) bool {
	if len(p.AllowedRegions) == 0 {
		return true
	}
	for _, r := range p.AllowedRegions {
		if r == "*" || strings.EqualFold(r, region) {
			return true
		}
	}
	return false
}

func cloneOAuthProvider(raw OAuthProviderConfig) OAuthProviderConfig {
	p := OAuthProviderConfig{
		ConnectorID:  strings.TrimSpace(raw.ConnectorID),
		DisplayName:  strings.TrimSpace(raw.DisplayName),
		Kind:         strings.TrimSpace(raw.Kind),
		AuthURL:      strings.TrimSpace(raw.AuthURL),
		TokenURL:     strings.TrimSpace(raw.TokenURL),
		ClientID:     strings.TrimSpace(raw.ClientID),
		ClientSecret: raw.ClientSecret,
		UseBasicAuth: raw.UseBasicAuth,
	}
	for _, s := range raw.Scopes {
		if t := strings.TrimSpace(s); t != "" {
			p.Scopes = append(p.Scopes, t)
		}
	}
	for _, r := range raw.AllowedRegions {
		if t := strings.ToLower(strings.TrimSpace(r)); t != "" {
			p.AllowedRegions = append(p.AllowedRegions, t)
		}
	}
	if len(raw.ExtraAuthParams) > 0 {
		p.ExtraAuthParams = make(map[string]string, len(raw.ExtraAuthParams))
		for k, v := range raw.ExtraAuthParams {
			p.ExtraAuthParams[k] = v
		}
	}
	return p
}

func sanitizeOAuthReturnPath(raw string) string {
	p := strings.TrimSpace(raw)
	if !strings.HasPrefix(p, "/ui/") {
		return defaultOAuthReturnToPath
	}
	if strings.HasPrefix(p, "//") || strings.ContainsAny(p, `\?#`) || strings.Contains(p, "..") {
		return defaultOAuthReturnToPath
	}
	for _, r := range p {
		if unicode.IsControl(r) {
			return defaultOAuthReturnToPath
		}
	}
	return p
}

func parseStrictHTTPURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("must be an http(s) URL with host: %q", raw)
	}
	return u, nil
}

func randomURLToken(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", fmt.Errorf("auth: random token generation failed: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
