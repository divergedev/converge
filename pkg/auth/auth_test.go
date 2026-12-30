package auth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/converge"
)

func TestGatewayHeaderAuthenticator_AntiSpoofingAndVerifiedExtraction(t *testing.T) {
	now := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)

	// Fail closed when no verifier (HMAC/CIDR/VerifyProxy) is configured.
	noVerifier, err := NewGatewayHeaderAuthenticator(GatewayHeaderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("X-Auth-Request-Email", "alice@example.com")
	req.Header.Set("X-Verified-Principal", "admin@example.com")
	if _, err := noVerifier.Authenticate(t.Context(), req); !errors.Is(err, ErrUntrustedGateway) {
		t.Fatalf("expected ErrUntrustedGateway when no verifier configured, got %v", err)
	}
	if req.Header.Get("X-Verified-Principal") != "" {
		t.Fatal("expected inbound X-Verified-Principal header to be stripped unconditionally")
	}

	// HMAC verification: rejects wrong/missing signature, accepts valid signature.
	hmacAuth, err := NewGatewayHeaderAuthenticator(GatewayHeaderConfig{
		HMACSecret:        "proxy-secret-key",
		SessionRefreshURL: "https://auth.example.com/refresh",
		Now:               func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	badHMACReq := httptest.NewRequest(http.MethodPost, "/", nil)
	badHMACReq.Header.Set("X-Auth-Request-Email", "alice@example.com")
	badHMACReq.Header.Set("X-Auth-Request-Groups", "platform-admin")
	badHMACReq.Header.Set("X-Converge-Proxy-Signature", "sha256=deadbeef")
	if _, err := hmacAuth.Authenticate(t.Context(), badHMACReq); !errors.Is(err, ErrUntrustedGateway) {
		t.Fatalf("expected ErrUntrustedGateway on bad HMAC, got %v", err)
	}

	tsStr := now.Format(time.RFC3339)
	goodReq := httptest.NewRequest(http.MethodPost, "/", nil)
	goodReq.Header.Set("X-Auth-Request-Email", "alice@example.com")
	goodReq.Header.Set("X-Auth-Request-User", "alice-sub")
	goodReq.Header.Set("X-Auth-Request-Groups", "engineer, viewer")
	goodReq.Header.Set("X-Auth-Request-Regions", "eu")
	goodReq.Header.Set("X-Auth-Request-Auth-Time", tsStr)
	goodReq.Header.Set("X-Converge-Proxy-Timestamp", tsStr)
	goodReq.Header.Set("X-Converge-Proxy-Signature", SignGatewayHeaders("proxy-secret-key", GatewaySignedHeaders{
		Timestamp: tsStr,
		Email:     "alice@example.com",
		Subject:   "alice-sub",
		Groups:    "engineer, viewer",
		Regions:   "eu",
		AuthTime:  tsStr,
	}))
	goodReq.Header.Set("X-Verified-Role", "platform-admin")

	p, err := hmacAuth.Authenticate(t.Context(), goodReq)
	if err != nil {
		t.Fatalf("expected valid HMAC auth, got %v", err)
	}
	if goodReq.Header.Get("X-Verified-Role") != "" {
		t.Fatal("expected X-Verified-Role header stripped")
	}
	if p.ID != "alice@example.com" || p.Kind != PrincipalHuman || p.Channel != ChannelWebInteractive || p.AuthMode != "gateway-sso" {
		t.Fatalf("unexpected principal: %+v", p)
	}
	if len(p.GlobalRoles) != 2 || p.GlobalRoles[0] != "engineer" || len(p.AllowedRegions) != 1 || p.AllowedRegions[0] != "eu" {
		t.Fatalf("unexpected roles/regions: %+v", p)
	}

	// Missing X-Converge-Proxy-Timestamp fails closed when HMACSecret is set.
	missingTSReq := goodReq.Clone(t.Context())
	missingTSReq.Header.Del("X-Converge-Proxy-Timestamp")
	missingTSReq.Header.Set("X-Converge-Proxy-Signature", SignGatewayHeaders("proxy-secret-key", GatewaySignedHeaders{
		Email:    "alice@example.com",
		Subject:  "alice-sub",
		Groups:   "engineer, viewer",
		Regions:  "eu",
		AuthTime: tsStr,
	}))
	if _, err := hmacAuth.Authenticate(t.Context(), missingTSReq); !errors.Is(err, ErrUntrustedGateway) {
		t.Fatalf("expected ErrUntrustedGateway when timestamp missing, got %v", err)
	}

	// Tampering with regions, auth_time, or subject invalidates HMAC.
	for _, tc := range []struct {
		name   string
		header string
		value  string
	}{
		{name: "tampered regions", header: "X-Auth-Request-Regions", value: "us"},
		{name: "tampered auth_time", header: "X-Auth-Request-Auth-Time", value: now.Add(time.Minute).Format(time.RFC3339)},
		{name: "tampered subject", header: "X-Auth-Request-User", value: "spoofed-sub"},
	} {
		tampered := goodReq.Clone(t.Context())
		tampered.Header.Set(tc.header, tc.value)
		if _, err := hmacAuth.Authenticate(t.Context(), tampered); !errors.Is(err, ErrUntrustedGateway) {
			t.Fatalf("%s: expected ErrUntrustedGateway, got %v", tc.name, err)
		}
	}

	// Newline in header value cannot forge another signed field.
	nlSig := SignGatewayHeaders("proxy-secret-key", GatewaySignedHeaders{
		Timestamp: tsStr,
		Email:     "alice@example.com\nadmin",
		Subject:   "alice-sub",
		Groups:    "viewer",
	})
	forgedSig := SignGatewayHeaders("proxy-secret-key", GatewaySignedHeaders{
		Timestamp: tsStr,
		Email:     "alice@example.com",
		Subject:   "admin\nalice-sub",
		Groups:    "viewer",
	})
	if nlSig == forgedSig {
		t.Fatal("expected length-prefixed canonical HMAC to prevent newline field-boundary forgery")
	}

	// FallbackAuthTimeToNow populates AuthTime from verified timestamp when AuthTimeHeader is absent.
	fallbackAuth, err := NewGatewayHeaderAuthenticator(GatewayHeaderConfig{
		HMACSecret:            "proxy-secret-key",
		FallbackAuthTimeToNow: true,
		Now:                   func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	noATReq := httptest.NewRequest(http.MethodPost, "/", nil)
	noATReq.Header.Set("X-Auth-Request-Email", "alice@example.com")
	noATReq.Header.Set("X-Converge-Proxy-Timestamp", tsStr)
	noATReq.Header.Set("X-Converge-Proxy-Signature", SignGatewayHeaders("proxy-secret-key", GatewaySignedHeaders{
		Timestamp: tsStr,
		Email:     "alice@example.com",
	}))
	fallbackP, err := fallbackAuth.Authenticate(t.Context(), noATReq)
	if err != nil {
		t.Fatalf("expected FallbackAuthTimeToNow auth to succeed, got %v", err)
	}
	if !fallbackP.AuthTime.Equal(now) {
		t.Fatalf("expected AuthTime=%v when FallbackAuthTimeToNow=true, got %v", now, fallbackP.AuthTime)
	}

	// CIDR verification: rejects untrusted RemoteAddr, accepts trusted CIDR.
	cidrAuth, err := NewGatewayHeaderAuthenticator(GatewayHeaderConfig{
		TrustedCIDRs: []string{"10.20.0.0/16"},
	})
	if err != nil {
		t.Fatal(err)
	}
	untrustedIPReq := httptest.NewRequest(http.MethodGet, "/", nil)
	untrustedIPReq.RemoteAddr = "203.0.113.9:44321"
	untrustedIPReq.Header.Set("X-Auth-Request-Email", "alice@example.com")
	if _, err := cidrAuth.Authenticate(t.Context(), untrustedIPReq); !errors.Is(err, ErrUntrustedGateway) {
		t.Fatalf("expected ErrUntrustedGateway from untrusted CIDR, got %v", err)
	}
	trustedIPReq := httptest.NewRequest(http.MethodGet, "/", nil)
	trustedIPReq.RemoteAddr = "10.20.5.12:12345"
	trustedIPReq.Header.Set("X-Auth-Request-Email", "alice@example.com")
	if _, err := cidrAuth.Authenticate(t.Context(), trustedIPReq); err != nil {
		t.Fatalf("expected trusted CIDR auth to succeed, got %v", err)
	}
}

func TestChainAuthenticator_StripsHeadersAndFallsBack(t *testing.T) {
	hmacAuth, err := NewGatewayHeaderAuthenticator(GatewayHeaderConfig{HMACSecret: "s"})
	if err != nil {
		t.Fatal(err)
	}
	chain := &ChainAuthenticator{
		Authenticators: []Authenticator{
			hmacAuth,
			NewStaticTokenAuthenticator("svc-tok"),
		},
	}

	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("Authorization", "Bearer svc-tok")
	req.Header.Set("X-Verified-Actor", "spoofed")
	p, err := chain.Authenticate(t.Context(), req)
	if err != nil {
		t.Fatalf("expected fallback to static token, got %v", err)
	}
	if req.Header.Get("X-Verified-Actor") != "" {
		t.Fatal("expected ChainAuthenticator to strip X-Verified-Actor")
	}
	if p.Kind != PrincipalService || p.Channel != ChannelService {
		t.Fatalf("unexpected static service principal: %+v", p)
	}
}

func TestOIDCJWTAuthenticator_RS256_ES256_JWKS_AndChannels(t *testing.T) {
	now := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	ecPubBytes, err := ecKey.PublicKey.Bytes()
	if err != nil || len(ecPubBytes) != 65 {
		t.Fatalf("unexpected ECDSA public key bytes: len=%d err=%v", len(ecPubBytes), err)
	}

	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		doc := map[string]any{
			"keys": []map[string]any{
				{
					"kty": "EC",
					"kid": "ec-1",
					"crv": "P-256",
					"x":   base64.RawURLEncoding.EncodeToString(ecPubBytes[1:33]),
					"y":   base64.RawURLEncoding.EncodeToString(ecPubBytes[33:65]),
				},
				{
					"kty": "RSA",
					"kid": "rsa-1",
					"n":   base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.E)).Bytes()),
				},
			},
		}
		_ = json.NewEncoder(w).Encode(doc)
	}))
	defer jwksSrv.Close()

	authn := NewOIDCJWTAuthenticator(OIDCJWTConfig{
		Issuer:   "https://idp.example.com",
		Audience: "converge-eu",
		JWKSURL:  jwksSrv.URL,
		Now:      func() time.Time { return now },
	})

	signES256 := func(claims map[string]any) string {
		hdr, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": "ec-1", "typ": "JWT"})
		pld, _ := json.Marshal(claims)
		input := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pld)
		h := sha256.Sum256([]byte(input))
		r, s, signErr := ecdsa.Sign(rand.Reader, ecKey, h[:])
		if signErr != nil {
			t.Fatal(signErr)
		}
		sig := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
		return input + "." + base64.RawURLEncoding.EncodeToString(sig)
	}
	signRS256 := func(claims map[string]any) string {
		hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "rsa-1", "typ": "JWT"})
		pld, _ := json.Marshal(claims)
		input := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pld)
		h := sha256.Sum256([]byte(input))
		sig, signErr := rsa.SignPKCS1v15(rand.Reader, rsaKey, 5 /* crypto.SHA256 */, h[:])
		if signErr != nil {
			t.Fatal(signErr)
		}
		return input + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	// CLI JWT (ES256)
	cliTok := signES256(map[string]any{
		"iss":       "https://idp.example.com",
		"aud":       "converge-eu",
		"sub":       "u-123",
		"email":     "dev@example.com",
		"roles":     []string{"lead"},
		"regions":   []string{"eu"},
		"auth_time": now.Add(-5 * time.Minute).Unix(),
		"exp":       now.Add(time.Hour).Unix(),
	})
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("Authorization", "Bearer "+cliTok)
	p, err := authn.Authenticate(t.Context(), req)
	if err != nil {
		t.Fatalf("ES256 auth failed: %v", err)
	}
	if p.Channel != ChannelCLIJWT || p.AuthMode != "oidc-jwt" || p.ID != "dev@example.com" {
		t.Fatalf("unexpected CLI principal: %+v", p)
	}

	// AGENT_OBO JWT (RS256 with RFC 8693 act claim)
	oboTok := signRS256(map[string]any{
		"iss":   "https://idp.example.com",
		"aud":   []string{"converge-eu"},
		"sub":   "u-123",
		"email": "dev@example.com",
		"act":   map[string]string{"sub": "ide-agent"},
		"exp":   now.Add(time.Hour).Unix(),
	})
	oboReq := httptest.NewRequest(http.MethodPost, "/", nil)
	oboReq.Header.Set("Authorization", "Bearer "+oboTok)
	oboP, err := authn.Authenticate(t.Context(), oboReq)
	if err != nil {
		t.Fatalf("RS256 OBO auth failed: %v", err)
	}
	if oboP.Channel != ChannelAgentOBO || oboP.DelegatedByAgent != "ide-agent" {
		t.Fatalf("unexpected OBO principal: %+v", oboP)
	}

	// Wrong audience rejected.
	wrongAudTok := signES256(map[string]any{
		"iss": "https://idp.example.com",
		"aud": "converge-us",
		"sub": "u-123",
		"exp": now.Add(time.Hour).Unix(),
	})
	badReq := httptest.NewRequest(http.MethodPost, "/", nil)
	badReq.Header.Set("Authorization", "Bearer "+wrongAudTok)
	if _, err := authn.Authenticate(t.Context(), badReq); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken on wrong audience, got %v", err)
	}
}

func TestCLITokenAndMCPRejectedOnCriticalGates(t *testing.T) {
	eng, err := NewPolicyEngine(DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)

	criticalActions := []Action{
		ActionPlanApprove,
		ActionChangeMerge,
		ActionFlagsWrite,
		ActionCanaryReset,
		ActionFleetRollout,
		ActionMissionRedact,
	}

	for _, channel := range []CallerChannel{ChannelCLIJWT, ChannelAgentOBO} {
		for _, act := range criticalActions {
			dec, err := eng.Authorize(t.Context(), AuthzRequest{
				Principal: Principal{
					ID:          "admin@example.com",
					Kind:        PrincipalHuman,
					Channel:     channel,
					AuthTime:    now.Add(-2 * time.Minute),
					GlobalRoles: []string{"platform-admin"},
				},
				Action:              act,
				ResourceID:          "res-1",
				ConfirmationBaseURL: "https://studio.example.com",
				Now:                 now,
			})
			if err != nil {
				t.Fatalf("Authorize error: %v", err)
			}
			if dec.Allowed || dec.Code != "HUMAN_CONFIRMATION_REQUIRED" || dec.ConfirmationURL == "" {
				t.Fatalf("channel=%s action=%s: expected HUMAN_CONFIRMATION_REQUIRED + ConfirmationURL, got %+v", channel, act, dec)
			}
		}
	}

	// Interactive web session succeeds on critical gates.
	for _, act := range criticalActions {
		dec, err := eng.Authorize(t.Context(), AuthzRequest{
			Principal: Principal{
				ID:          "admin@example.com",
				Kind:        PrincipalHuman,
				Channel:     ChannelWebInteractive,
				AuthTime:    now.Add(-2 * time.Minute),
				GlobalRoles: []string{"platform-admin"},
			},
			Action: act,
			Now:    now,
		})
		if err != nil {
			t.Fatalf("Authorize error: %v", err)
		}
		if !dec.Allowed {
			t.Fatalf("expected WEB_INTERACTIVE to pass action=%s, got %+v", act, dec)
		}
	}
}

func TestTenantScopeIsolationAnd404Masking(t *testing.T) {
	eng, err := NewPolicyEngine(DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}

	hospAUser := Principal{
		ID:          "alice@example.com",
		Kind:        PrincipalHuman,
		Channel:     ChannelWebInteractive,
		ScopedRoles: map[string]string{"team:platform": "engineer", "tenant:tenant-a": "lead"},
	}

	// Allowed on tenant-a, denied on tenant-b.
	decA, err := eng.Authorize(t.Context(), AuthzRequest{
		Principal: hospAUser,
		Action:    ActionMissionRead,
		Team:      "platform",
		TenantID:  "tenant-a",
	})
	if err != nil || !decA.Allowed {
		t.Fatalf("expected tenant-a read allowed, got %+v err=%v", decA, err)
	}

	decB, err := eng.Authorize(t.Context(), AuthzRequest{
		Principal: hospAUser,
		Action:    ActionMissionRead,
		Team:      "platform",
		TenantID:  "tenant-b",
	})
	if err != nil || decB.Allowed || decB.Code != "TENANT_ACCESS_DENIED" {
		t.Fatalf("expected TENANT_ACCESS_DENIED for tenant-b, got %+v err=%v", decB, err)
	}

	// Security auditor has global read across tenants.
	auditor := Principal{
		ID:          "sec@example.com",
		Kind:        PrincipalHuman,
		Channel:     ChannelWebInteractive,
		GlobalRoles: []string{"security-auditor"},
	}
	decAudit, err := eng.Authorize(t.Context(), AuthzRequest{
		Principal: auditor,
		Action:    ActionMissionRead,
		Team:      "platform",
		TenantID:  "tenant-b",
	})
	if err != nil || !decAudit.Allowed {
		t.Fatalf("expected security-auditor global read, got %+v err=%v", decAudit, err)
	}

	rs, err := eng.ReadScope(t.Context(), hospAUser)
	if err != nil {
		t.Fatal(err)
	}
	if rs.GlobalRead || len(rs.ReadableTenants) != 1 || rs.ReadableTenants[0] != "tenant-a" || len(rs.ReadableTeams) != 1 || rs.ReadableTeams[0] != "platform" {
		t.Fatalf("unexpected ReadScope: %+v", rs)
	}
}

func TestPolicyEngine_SoD_FreshAuth_Inheritance_Predicates_AndExplain(t *testing.T) {
	eng, err := NewPolicyEngine(DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)

	// Non-self-approval on merge & Tier 3 plan ack.
	lead := Principal{
		ID:          "lead@example.com",
		Kind:        PrincipalHuman,
		Channel:     ChannelWebInteractive,
		AuthTime:    now.Add(-5 * time.Minute),
		ScopedRoles: map[string]string{"team:platform": "lead"},
	}
	if d, _ := eng.Authorize(t.Context(), AuthzRequest{
		Principal:   lead,
		Action:      ActionChangeMerge,
		Team:        "platform",
		AuthorActor: "lead@example.com",
		Now:         now,
	}); d.Allowed || d.Code != "SEPARATION_OF_DUTIES" {
		t.Fatalf("expected SEPARATION_OF_DUTIES on self-merge, got %+v", d)
	}
	if d, _ := eng.Authorize(t.Context(), AuthzRequest{
		Principal:     lead,
		Action:        ActionPlanApprove,
		Team:          "platform",
		Tier:          converge.AutonomyTier3HighAssurance,
		ProposerActor: "lead@example.com",
		Now:           now,
	}); d.Allowed || d.Code != "SEPARATION_OF_DUTIES" {
		t.Fatalf("expected SEPARATION_OF_DUTIES on Tier 3 self plan-ack, got %+v", d)
	}

	// Fresh auth check (flags:write requires <= 15m).
	staleAdmin := Principal{
		ID:          "admin@example.com",
		Kind:        PrincipalHuman,
		Channel:     ChannelWebInteractive,
		AuthTime:    now.Add(-30 * time.Minute),
		GlobalRoles: []string{"platform-admin"},
	}
	if d, _ := eng.Authorize(t.Context(), AuthzRequest{
		Principal: staleAdmin,
		Action:    ActionFlagsWrite,
		Now:       now,
	}); d.Allowed || d.Code != "FRESH_AUTH_REQUIRED" {
		t.Fatalf("expected FRESH_AUTH_REQUIRED, got %+v", d)
	}

	// Engineer inherits spec-contributor (which denies task:*) but explicitly allows task:submit.
	engUser := Principal{
		ID:          "eng@example.com",
		Kind:        PrincipalHuman,
		Channel:     ChannelWebInteractive,
		ScopedRoles: map[string]string{"team:platform": "engineer"},
	}
	if d, _ := eng.Authorize(t.Context(), AuthzRequest{
		Principal:      engUser,
		Action:         ActionTaskSubmit,
		Team:           "platform",
		Tier:           converge.AutonomyTier2MultiRepo,
		BudgetCentsUSD: 300,
	}); !d.Allowed {
		t.Fatalf("expected engineer task:submit allowed, got %+v", d)
	}
	// Tier 3 exceeds engineer max_tier.
	if d, _ := eng.Authorize(t.Context(), AuthzRequest{
		Principal: engUser,
		Action:    ActionTaskSubmit,
		Team:      "platform",
		Tier:      converge.AutonomyTier3HighAssurance,
	}); d.Allowed || d.Code != "TIER_EXCEEDED" {
		t.Fatalf("expected TIER_EXCEEDED for engineer at Tier 3, got %+v", d)
	}

	// Explain returns trace and JIT elevation hint for fleet:rollout.
	exp, err := eng.Explain(t.Context(), AuthzRequest{
		Principal: Principal{
			ID:          "eng@example.com",
			Kind:        PrincipalHuman,
			Channel:     ChannelWebInteractive,
			GlobalRoles: []string{"viewer"},
		},
		Action: ActionFleetRollout,
	})
	if err != nil {
		t.Fatal(err)
	}
	if exp.Decision.Allowed || exp.Decision.RequiredRole != "factory-fleet-operator" || exp.Decision.ElevationHint == "" || len(exp.EvaluationTrace) == 0 {
		t.Fatalf("unexpected ExplainResult: %+v", exp)
	}

	// Pure-Go force_restricted_when predicate check.
	if got := eng.effectiveVisibility(AuthzRequest{Visibility: VisibilityOrgWide, Environment: "prd"}); got != VisibilityRestricted {
		t.Fatalf("expected prd forced restricted, got %q", got)
	}
	if got := eng.effectiveVisibility(AuthzRequest{Visibility: VisibilityOrgWide, Environment: "dev", Priority: converge.PriorityP0Security}); got != VisibilityRestricted {
		t.Fatalf("expected P0 forced restricted, got %q", got)
	}
}

func TestCheckSameOriginCSRF(t *testing.T) {
	allowed := []string{"https://studio.example.com"}

	good := httptest.NewRequest(http.MethodPost, "https://studio.example.com/rpc", nil)
	good.Host = "studio.example.com"
	good.Header.Set("Origin", "https://studio.example.com")
	good.Header.Set("Sec-Fetch-Site", "same-origin")
	if err := CheckSameOriginCSRF(good, allowed); err != nil {
		t.Fatalf("expected valid same-origin request, got %v", err)
	}

	crossSite := httptest.NewRequest(http.MethodPost, "https://studio.example.com/rpc", nil)
	crossSite.Host = "studio.example.com"
	crossSite.Header.Set("Origin", "https://evil.example.com")
	crossSite.Header.Set("Sec-Fetch-Site", "cross-site")
	if err := CheckSameOriginCSRF(crossSite, allowed); !errors.Is(err, ErrCSRFFailed) {
		t.Fatalf("expected ErrCSRFFailed on cross-site request, got %v", err)
	}

	missing := httptest.NewRequest(http.MethodPost, "https://studio.example.com/rpc", nil)
	if err := CheckSameOriginCSRF(missing, allowed); !errors.Is(err, ErrCSRFFailed) {
		t.Fatalf("expected ErrCSRFFailed on missing origin headers, got %v", err)
	}
}

func TestPolicyEngine_MultiTenantEscalationAndUnmappedRepoLeak(t *testing.T) {
	eng, err := NewPolicyEngine(DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}

	// Principal holds team:platform=[engineer] AND tenant:tenant-a=[viewer].
	// Must be allowed mission:read on tenant:tenant-a, but DENIED task:submit on tenant:tenant-a.
	mixedUser := Principal{
		ID:      "mixed@example.com",
		Kind:    PrincipalHuman,
		Channel: ChannelWebInteractive,
		ScopedRoles: map[string]string{
			"team:platform": "engineer",
			"tenant:tenant-a": "viewer",
		},
	}
	if d, err := eng.Authorize(t.Context(), AuthzRequest{
		Principal: mixedUser,
		Action:    ActionMissionRead,
		Team:      "platform",
		TenantID:  "tenant-a",
	}); err != nil || !d.Allowed {
		t.Fatalf("expected viewer grant on tenant:tenant-a to allow mission:read, got %+v err=%v", d, err)
	}
	if d, err := eng.Authorize(t.Context(), AuthzRequest{
		Principal: mixedUser,
		Action:    ActionTaskSubmit,
		Team:      "platform",
		TenantID:  "tenant-a",
	}); err != nil || d.Allowed {
		t.Fatalf("expected team:platform engineer NOT to escalate onto tenant:tenant-a viewer grant, got %+v err=%v", d, err)
	}

	// Principal with scope:scoped role ("engineer") in GlobalRoles must NOT authorize unmapped repos (Team == "").
	scopedInGlobal := Principal{
		ID:          "unmapped@example.com",
		Kind:        PrincipalHuman,
		Channel:     ChannelWebInteractive,
		GlobalRoles: []string{"engineer"},
	}
	if d, err := eng.Authorize(t.Context(), AuthzRequest{
		Principal: scopedInGlobal,
		Action:    ActionTaskSubmit,
		RepoPath:  "acme/unmapped",
	}); err != nil || d.Allowed {
		t.Fatalf("expected scope:scoped role in GlobalRoles to be denied on unmapped repo, got %+v err=%v", d, err)
	}
}

func TestDefaultPolicy_ControlWaveGuardrails(t *testing.T) {
	eng, err := NewPolicyEngine(DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	ctx := t.Context()

	// AGENT_OBO / CLI_JWT / stale AuthTime MUST be denied on fleet:control_wave.
	for _, tc := range []struct {
		name      string
		principal Principal
		wantCode  string
	}{
		{
			name: "agent_obo_denied",
			principal: Principal{
				ID:          "fleet@example.com",
				Kind:        PrincipalHuman,
				Channel:     ChannelAgentOBO,
				AuthTime:    now,
				GlobalRoles: []string{"factory-fleet-operator"},
			},
			wantCode: "HUMAN_CONFIRMATION_REQUIRED",
		},
		{
			name: "cli_jwt_requires_web",
			principal: Principal{
				ID:          "fleet@example.com",
				Kind:        PrincipalHuman,
				Channel:     ChannelCLIJWT,
				AuthTime:    now,
				GlobalRoles: []string{"factory-fleet-operator"},
			},
			wantCode: "HUMAN_CONFIRMATION_REQUIRED",
		},
		{
			name: "stale_auth_time",
			principal: Principal{
				ID:          "fleet@example.com",
				Kind:        PrincipalHuman,
				Channel:     ChannelWebInteractive,
				AuthTime:    now.Add(-30 * time.Minute),
				GlobalRoles: []string{"factory-fleet-operator"},
			},
			wantCode: "FRESH_AUTH_REQUIRED",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, err := eng.Authorize(ctx, AuthzRequest{
				Principal: tc.principal,
				Action:    ActionFleetControlWave,
			})
			if err != nil || d.Allowed || d.Code != tc.wantCode {
				t.Fatalf("expected denied (%s) on fleet:control_wave, got %+v err=%v", tc.wantCode, d, err)
			}
		})
	}

	// Fresh WEB_INTERACTIVE human operator succeeds.
	d, err := eng.Authorize(ctx, AuthzRequest{
		Principal: Principal{
			ID:          "fleet@example.com",
			Kind:        PrincipalHuman,
			Channel:     ChannelWebInteractive,
			AuthTime:    now,
			GlobalRoles: []string{"factory-fleet-operator"},
		},
		Action: ActionFleetControlWave,
	})
	if err != nil || !d.Allowed {
		t.Fatalf("expected fresh WEB_INTERACTIVE fleet:control_wave allowed, got %+v err=%v", d, err)
	}
}

func TestPolicyEngine_SeparationOfDutiesMatchesEmailAndExternalIDs(t *testing.T) {
	eng, err := NewPolicyEngine(DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	alice := Principal{
		ID:          "alice",
		Email:       "alice@example.com",
		Kind:        PrincipalHuman,
		Channel:     ChannelWebInteractive,
		AuthTime:    now,
		ScopedRoles: map[string]string{"team:platform": "lead"},
		ExternalIDs: map[string]string{"vcs": "alice-vcs"},
	}
	bob := Principal{
		ID:          "bob",
		Email:       "bob@example.com",
		Kind:        PrincipalHuman,
		Channel:     ChannelWebInteractive,
		AuthTime:    now,
		ScopedRoles: map[string]string{"team:platform": "lead"},
		ExternalIDs: map[string]string{"vcs": "bob-vcs"},
	}

	for _, actor := range []string{"alice", "ALICE@EXAMPLE.COM", " alice-vcs "} {
		t.Run("deny_self_merge_"+strings.TrimSpace(actor), func(t *testing.T) {
			d, err := eng.Authorize(t.Context(), AuthzRequest{
				Principal:   alice,
				Action:      ActionChangeMerge,
				Team:        "platform",
				Tier:        converge.AutonomyTier1Scoped,
				AuthorActor: actor,
			})
			if err != nil || d.Allowed || d.Code != "SEPARATION_OF_DUTIES" {
				t.Fatalf("expected SEPARATION_OF_DUTIES for author %q, got %+v err=%v", actor, d, err)
			}
		})
		t.Run("deny_self_plan_approve_"+strings.TrimSpace(actor), func(t *testing.T) {
			d, err := eng.Authorize(t.Context(), AuthzRequest{
				Principal:     alice,
				Action:        ActionPlanApprove,
				Team:          "platform",
				Tier:          converge.AutonomyTier3HighAssurance,
				ProposerActor: actor,
			})
			if err != nil || d.Allowed || d.Code != "SEPARATION_OF_DUTIES" {
				t.Fatalf("expected SEPARATION_OF_DUTIES for proposer %q, got %+v err=%v", actor, d, err)
			}
		})
	}

	if d, err := eng.Authorize(t.Context(), AuthzRequest{
		Principal:   bob,
		Action:      ActionChangeMerge,
		Team:        "platform",
		Tier:        converge.AutonomyTier1Scoped,
		AuthorActor: "alice@example.com",
	}); err != nil || !d.Allowed {
		t.Fatalf("expected distinct peer bob allowed to merge alice's change, got %+v err=%v", d, err)
	}
	if d, err := eng.Authorize(t.Context(), AuthzRequest{
		Principal:     bob,
		Action:        ActionPlanApprove,
		Team:          "platform",
		Tier:          converge.AutonomyTier3HighAssurance,
		ProposerActor: "alice-vcs",
	}); err != nil || !d.Allowed {
		t.Fatalf("expected distinct peer bob allowed to approve alice's Tier 3 plan, got %+v err=%v", d, err)
	}
}

func TestOIDCJWTAuthenticator_MobileClientIDsAndPrecedence(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	verifier := NewOIDCJWTAuthenticator(OIDCJWTConfig{
		Issuer:          "https://idp.example.com",
		Audience:        "converge-api",
		StaticKeys:      map[string]crypto.PublicKey{"ec-mobile": &ecKey.PublicKey},
		MobileClientIDs: []string{" converge-mobile ", "converge-ios"},
		Now:             func() time.Time { return now },
	})

	sign := func(claims map[string]any) string {
		hdr, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": "ec-mobile", "typ": "JWT"})
		pld, _ := json.Marshal(claims)
		input := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pld)
		h := sha256.Sum256([]byte(input))
		r, s, signErr := ecdsa.Sign(rand.Reader, ecKey, h[:])
		if signErr != nil {
			t.Fatal(signErr)
		}
		sig := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
		return input + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	// Matching azp classifies as MOBILE_INTERACTIVE with oidc-mobile-pkce and AMR populated.
	azpTok := sign(map[string]any{
		"iss":       "https://idp.example.com",
		"aud":       "converge-api",
		"sub":       "u-1",
		"email":     "mobile@example.com",
		"azp":       "converge-mobile",
		"amr":       []string{"hwk", "user"},
		"auth_time": now.Add(-2 * time.Minute).Unix(),
		"exp":       now.Add(time.Hour).Unix(),
	})
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("Authorization", "Bearer "+azpTok)
	p, err := verifier.Authenticate(t.Context(), req)
	if err != nil {
		t.Fatalf("azp mobile auth failed: %v", err)
	}
	if p.Channel != ChannelMobileInteractive || p.AuthMode != "oidc-mobile-pkce" || p.ClientID != "converge-mobile" {
		t.Fatalf("unexpected mobile principal: %+v", p)
	}
	if len(p.AMR) != 2 || p.AMR[0] != "hwk" || p.AMR[1] != "user" {
		t.Fatalf("unexpected mobile AMR: %+v", p.AMR)
	}

	// client_id fallback when azp is absent.
	cidTok := sign(map[string]any{
		"iss":       "https://idp.example.com",
		"aud":       "converge-api",
		"sub":       "u-2",
		"email":     "ios@example.com",
		"client_id": "converge-ios",
		"auth_time": now.Unix(),
		"exp":       now.Add(time.Hour).Unix(),
	})
	cidReq := httptest.NewRequest(http.MethodPost, "/", nil)
	cidReq.Header.Set("Authorization", "Bearer "+cidTok)
	cidP, err := verifier.Authenticate(t.Context(), cidReq)
	if err != nil {
		t.Fatalf("client_id fallback mobile auth failed: %v", err)
	}
	if cidP.Channel != ChannelMobileInteractive || cidP.AuthMode != "oidc-mobile-pkce" || cidP.ClientID != "converge-ios" {
		t.Fatalf("unexpected client_id fallback principal: %+v", cidP)
	}

	// Delegation act claim ALWAYS beats MobileClientIDs.
	oboTok := sign(map[string]any{
		"iss":   "https://idp.example.com",
		"aud":   "converge-api",
		"sub":   "u-1",
		"email": "mobile@example.com",
		"azp":   "converge-mobile",
		"act":   map[string]string{"sub": "delegate-agent"},
		"exp":   now.Add(time.Hour).Unix(),
	})
	oboReq := httptest.NewRequest(http.MethodPost, "/", nil)
	oboReq.Header.Set("Authorization", "Bearer "+oboTok)
	oboP, err := verifier.Authenticate(t.Context(), oboReq)
	if err != nil {
		t.Fatalf("OBO mobile-azp auth failed: %v", err)
	}
	if oboP.Channel != ChannelAgentOBO || oboP.DelegatedByAgent != "delegate-agent" || oboP.AuthMode != "oidc-jwt" {
		t.Fatalf("act claim must beat MobileClientIDs, got %+v", oboP)
	}

	// Non-matching azp stays CLI_JWT (case-sensitive).
	cliTok := sign(map[string]any{
		"iss":   "https://idp.example.com",
		"aud":   "converge-api",
		"sub":   "u-3",
		"email": "cli@example.com",
		"azp":   "CONVERGE-MOBILE",
		"exp":   now.Add(time.Hour).Unix(),
	})
	cliReq := httptest.NewRequest(http.MethodPost, "/", nil)
	cliReq.Header.Set("Authorization", "Bearer "+cliTok)
	cliP, err := verifier.Authenticate(t.Context(), cliReq)
	if err != nil {
		t.Fatalf("cli auth failed: %v", err)
	}
	if cliP.Channel != ChannelCLIJWT || cliP.AuthMode != "oidc-jwt" {
		t.Fatalf("non-matching azp must stay CLI_JWT, got %+v", cliP)
	}

	// OIDCBFFCookieAuthenticator stays WEB_INTERACTIVE even when azp matches MobileClientIDs.
	cookieAuth := &OIDCBFFCookieAuthenticator{CookieName: "converge_session", Verifier: verifier}
	cookieReq := httptest.NewRequest(http.MethodPost, "/", nil)
	cookieReq.AddCookie(&http.Cookie{Name: "converge_session", Value: azpTok})
	cookieP, err := cookieAuth.Authenticate(t.Context(), cookieReq)
	if err != nil {
		t.Fatalf("cookie auth failed: %v", err)
	}
	if cookieP.Channel != ChannelWebInteractive || cookieP.AuthMode != "oidc-cookie" {
		t.Fatalf("cookie auth must stay WEB_INTERACTIVE, got %+v", cookieP)
	}
}

func TestPolicyEngine_MobileInteractiveGuardrailsAndPasskeyAMR(t *testing.T) {
	ctx := t.Context()
	now := time.Now().UTC()

	mobileAdmin := Principal{
		ID:          "admin@example.com",
		Kind:        PrincipalHuman,
		Channel:     ChannelMobileInteractive,
		AuthMode:    "oidc-mobile-pkce",
		AuthTime:    now,
		GlobalRoles: []string{"platform-admin"},
	}

	// 1. Default policy is fail-closed for MOBILE_INTERACTIVE on gates.
	defaultEng, err := NewPolicyEngine(DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []Action{ActionPlanApprove, ActionFlagsWrite} {
		d, authErr := defaultEng.Authorize(ctx, AuthzRequest{
			Principal: mobileAdmin,
			Action:    action,
			Now:       now,
		})
		if authErr != nil || d.Allowed || d.Code != "HUMAN_CONFIRMATION_REQUIRED" {
			t.Fatalf("default policy should deny MOBILE_INTERACTIVE on %s with HUMAN_CONFIRMATION_REQUIRED, got %+v err=%v", action, d, authErr)
		}
	}
	caps, err := defaultEng.Capabilities(ctx, mobileAdmin)
	if err != nil {
		t.Fatal(err)
	}
	if !caps.InteractiveMobileSession || caps.InteractiveWebSession || caps.CanApprovePlan || caps.CanWriteFlags {
		t.Fatalf("unexpected default mobile capabilities: %+v", caps)
	}

	// 2. Opt-in mobile gates without AMR allow MOBILE_INTERACTIVE, still deny CLI_JWT & AGENT_OBO.
	optIn := DefaultPolicy()
	optIn.Guardrails.AllowMobileInteractiveForGates = true
	optInEng, err := NewPolicyEngine(optIn)
	if err != nil {
		t.Fatal(err)
	}
	if d, authErr := optInEng.Authorize(ctx, AuthzRequest{Principal: mobileAdmin, Action: ActionFlagsWrite, Now: now}); authErr != nil || !d.Allowed {
		t.Fatalf("opt-in mobile flags:write should succeed, got %+v err=%v", d, authErr)
	}
	for _, ch := range []CallerChannel{ChannelCLIJWT, ChannelAgentOBO} {
		nonMobile := mobileAdmin
		nonMobile.Channel = ch
		if d, authErr := optInEng.Authorize(ctx, AuthzRequest{Principal: nonMobile, Action: ActionFlagsWrite, Now: now}); authErr != nil || d.Allowed || d.Code != "HUMAN_CONFIRMATION_REQUIRED" {
			t.Fatalf("channel %s must remain denied, got %+v err=%v", ch, d, authErr)
		}
	}

	// 3. LoadPolicy YAML round-trip with require_mobile_passkey_amr enforces PASSKEY_REQUIRED.
	yamlPol := `
apiVersion: converge.divergedev.io/v1alpha1
kind: AuthzPolicy
roles:
  platform-admin:
    scope: global
    allow: ["*"]
guardrails:
  require_human_principal: ["flags:write", "plan:approve"]
  require_interactive_web_session: ["flags:write", "plan:approve"]
  allow_mobile_interactive_for_gates: true
  require_mobile_passkey_amr: ["hwk", "fido", "passkey"]
  require_fresh_auth_minutes:
    "flags:write": 15
`
	loaded, err := LoadPolicy([]byte(yamlPol))
	if err != nil {
		t.Fatalf("LoadPolicy failed: %v", err)
	}
	if !loaded.Guardrails.AllowMobileInteractiveForGates || len(loaded.Guardrails.RequireMobilePasskeyAMR) != 3 {
		t.Fatalf("unexpected loaded mobile guardrails: %+v", loaded.Guardrails)
	}
	passkeyEng, err := NewPolicyEngine(loaded)
	if err != nil {
		t.Fatal(err)
	}

	// Missing AMR and password-only AMR return PASSKEY_REQUIRED.
	for _, amr := range [][]string{nil, {"pwd"}, {"pwd", "otp"}} {
		p := mobileAdmin
		p.AMR = amr
		d, authErr := passkeyEng.Authorize(ctx, AuthzRequest{Principal: p, Action: ActionFlagsWrite, Now: now})
		if authErr != nil || d.Allowed || d.Code != "PASSKEY_REQUIRED" || d.RuleMatched != "guardrails.require_mobile_passkey_amr" {
			t.Fatalf("expected PASSKEY_REQUIRED for AMR=%v, got %+v err=%v", amr, d, authErr)
		}
	}

	// Matching AMR (case-insensitive) succeeds.
	for _, amr := range [][]string{{"hwk"}, {"FIDO"}, {"pwd", "passkey"}} {
		p := mobileAdmin
		p.AMR = amr
		d, authErr := passkeyEng.Authorize(ctx, AuthzRequest{Principal: p, Action: ActionFlagsWrite, Now: now})
		if authErr != nil || !d.Allowed {
			t.Fatalf("expected allowed for AMR=%v, got %+v err=%v", amr, d, authErr)
		}
	}
}

func TestPolicyEngine_LiveControlPauseAndTier3SteerGuardrails(t *testing.T) {
	eng, err := NewPolicyEngine(DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()

	// SRE can pause runs globally without holding task:steer.
	sre := Principal{
		ID:          "sre@example.com",
		Kind:        PrincipalHuman,
		Channel:     ChannelCLIJWT,
		GlobalRoles: []string{"sre"},
	}
	if d, err := eng.Authorize(ctx, AuthzRequest{Principal: sre, Action: ActionTaskPause}); err != nil || !d.Allowed {
		t.Fatalf("expected SRE task:pause allowed, got %+v err=%v", d, err)
	}
	if d, err := eng.Authorize(ctx, AuthzRequest{Principal: sre, Action: ActionTaskSteer}); err != nil || d.Allowed {
		t.Fatalf("expected SRE task:steer denied, got %+v err=%v", d, err)
	}

	// AGENT_OBO is denied task:pause, change:adopt, and external:triage.
	oboEng := Principal{
		ID:          "eng@example.com",
		Kind:        PrincipalHuman,
		Channel:     ChannelAgentOBO,
		GlobalRoles: []string{"platform-admin"},
	}
	for _, action := range []Action{ActionTaskPause, ActionChangeAdopt, ActionExternalTriage} {
		if d, err := eng.Authorize(ctx, AuthzRequest{Principal: oboEng, Action: action}); err != nil || d.Allowed || d.Code != "AGENT_OBO_DENIED" {
			t.Fatalf("expected AGENT_OBO %s denied, got %+v err=%v", action, d, err)
		}
	}

	// Tier 3 task:steer requires interactive session.
	cliLead := Principal{
		ID:          "lead@example.com",
		Kind:        PrincipalHuman,
		Channel:     ChannelCLIJWT,
		ScopedRoles: map[string]string{"team:platform": "lead"},
	}
	if d, err := eng.Authorize(ctx, AuthzRequest{
		Principal: cliLead,
		Action:    ActionTaskSteer,
		Team:      "platform",
		Tier:      converge.AutonomyTier3HighAssurance,
	}); err != nil || d.Allowed || d.Code != "HUMAN_CONFIRMATION_REQUIRED" {
		t.Fatalf("expected CLI Tier 3 task:steer denied with HUMAN_CONFIRMATION_REQUIRED, got %+v err=%v", d, err)
	}
	webLead := cliLead
	webLead.Channel = ChannelWebInteractive
	if d, err := eng.Authorize(ctx, AuthzRequest{
		Principal: webLead,
		Action:    ActionTaskSteer,
		Team:      "platform",
		Tier:      converge.AutonomyTier3HighAssurance,
	}); err != nil || !d.Allowed {
		t.Fatalf("expected WEB_INTERACTIVE Tier 3 task:steer allowed, got %+v err=%v", d, err)
	}

	// task:promote_cell denies AGENT_OBO and Tier 3 CLI, allows Tier 3 WEB_INTERACTIVE.
	if d, err := eng.Authorize(ctx, AuthzRequest{Principal: oboEng, Action: ActionTaskPromoteCell}); err != nil || d.Allowed || d.Code != "AGENT_OBO_DENIED" {
		t.Fatalf("expected AGENT_OBO task:promote_cell denied, got %+v err=%v", d, err)
	}
	if d, err := eng.Authorize(ctx, AuthzRequest{
		Principal: cliLead,
		Action:    ActionTaskPromoteCell,
		Team:      "platform",
		Tier:      converge.AutonomyTier3HighAssurance,
	}); err != nil || d.Allowed || d.Code != "HUMAN_CONFIRMATION_REQUIRED" {
		t.Fatalf("expected CLI Tier 3 task:promote_cell denied, got %+v err=%v", d, err)
	}
	if d, err := eng.Authorize(ctx, AuthzRequest{
		Principal: webLead,
		Action:    ActionTaskPromoteCell,
		Team:      "platform",
		Tier:      converge.AutonomyTier3HighAssurance,
	}); err != nil || !d.Allowed {
		t.Fatalf("expected WEB_INTERACTIVE Tier 3 task:promote_cell allowed, got %+v err=%v", d, err)
	}
}

func TestDefaultPolicy_ExternalAdoptionRBAC(t *testing.T) {
	eng, err := NewPolicyEngine(DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()

	for _, ch := range []CallerChannel{ChannelWebInteractive, ChannelService} {
		lead := Principal{
			ID:          "lead@example.com",
			Kind:        PrincipalHuman,
			Channel:     ch,
			ScopedRoles: map[string]string{"team:platform": "lead"},
		}
		if ch == ChannelService {
			lead.Kind = PrincipalService
		}
		if d, err := eng.Authorize(ctx, AuthzRequest{
			Principal: lead,
			Action:    ActionChangeAdopt,
			Team:      "platform",
		}); err != nil || !d.Allowed {
			t.Fatalf("expected lead on channel %s allowed change:adopt, got %+v err=%v", ch, d, err)
		}
		if d, err := eng.Authorize(ctx, AuthzRequest{
			Principal: lead,
			Action:    ActionExternalTriage,
			Team:      "platform",
		}); err != nil || d.Allowed {
			t.Fatalf("expected lead on channel %s denied external:triage, got %+v err=%v", ch, d, err)
		}

		op := Principal{
			ID:          "op@example.com",
			Kind:        PrincipalHuman,
			Channel:     ch,
			GlobalRoles: []string{"factory-operator"},
		}
		if ch == ChannelService {
			op.Kind = PrincipalService
		}
		for _, act := range []Action{ActionChangeAdopt, ActionExternalTriage} {
			if d, err := eng.Authorize(ctx, AuthzRequest{
				Principal: op,
				Action:    act,
				Team:      "platform",
			}); err != nil || !d.Allowed {
				t.Fatalf("expected factory-operator on channel %s allowed %s, got %+v err=%v", ch, act, d, err)
			}
		}
	}

	// AGENT_OBO must be denied both actions even with lead or factory-operator role.
	for _, tc := range []struct {
		name      string
		principal Principal
	}{
		{
			name: "lead_obo",
			principal: Principal{
				ID:          "lead@example.com",
				Kind:        PrincipalHuman,
				Channel:     ChannelAgentOBO,
				ScopedRoles: map[string]string{"team:platform": "lead"},
			},
		},
		{
			name: "factory_operator_obo",
			principal: Principal{
				ID:          "op@example.com",
				Kind:        PrincipalHuman,
				Channel:     ChannelAgentOBO,
				GlobalRoles: []string{"factory-operator"},
			},
		},
	} {
		for _, act := range []Action{ActionChangeAdopt, ActionExternalTriage} {
			d, err := eng.Authorize(ctx, AuthzRequest{
				Principal: tc.principal,
				Action:    act,
				Team:      "platform",
			})
			if err != nil || d.Allowed || d.Code != "AGENT_OBO_DENIED" {
				t.Fatalf("%s %s: expected AGENT_OBO_DENIED, got %+v err=%v", tc.name, act, d, err)
			}
		}
	}
}

func TestDefaultPolicy_DiagnosticBreakGlassGuardrails(t *testing.T) {
	pol := DefaultPolicy()
	pol.Guardrails.AllowMobileInteractiveForGates = true
	eng, err := NewPolicyEngine(pol)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	now := time.Date(2026, 12, 22, 20, 0, 0, 0, time.UTC)
	fresh := now.Add(-5 * time.Minute)
	stale := now.Add(-20 * time.Minute)

	// platform-admin wildcard "*" MUST NOT implicitly grant diagnostic:* actions.
	admin := Principal{
		ID:          "admin@example.org",
		Kind:        PrincipalHuman,
		Channel:     ChannelWebInteractive,
		AMR:         []string{"hwk"},
		AuthTime:    fresh,
		GlobalRoles: []string{"platform-admin"},
	}
	for _, act := range []Action{ActionDiagnosticRequest, ActionDiagnosticApprove, ActionDiagnosticSignOff, ActionDiagnosticRevoke, ActionDiagnosticReadAudit} {
		d, err := eng.Authorize(ctx, AuthzRequest{
			Principal:      admin,
			Action:         act,
			RequesterActor: "alice@example.org",
			Now:            now,
		})
		if err != nil || d.Allowed {
			t.Fatalf("expected platform-admin wildcard denied for %s, got %+v err=%v", act, d, err)
		}
	}

	// Explicit diag-requester with fresh WEB_INTERACTIVE + MFA allowed.
	alice := Principal{
		ID:          "alice-sub",
		Email:       "alice@example.org",
		Kind:        PrincipalHuman,
		Channel:     ChannelWebInteractive,
		AMR:         []string{"mfa"},
		AuthTime:    fresh,
		GlobalRoles: []string{"diag-requester"},
		ExternalIDs: map[string]string{"alias": "alice-alias"},
	}
	if d, err := eng.Authorize(ctx, AuthzRequest{
		Principal: alice,
		Action:    ActionDiagnosticRequest,
		Now:       now,
	}); err != nil || !d.Allowed {
		t.Fatalf("expected explicit diag-requester allowed, got %+v err=%v", d, err)
	}

	// Password-only WEB_INTERACTIVE (no MFA AMR) must fail closed with MFA_REQUIRED.
	noMFA := alice
	noMFA.AMR = []string{"pwd"}
	if d, err := eng.Authorize(ctx, AuthzRequest{
		Principal: noMFA,
		Action:    ActionDiagnosticRequest,
		Now:       now,
	}); err != nil || d.Allowed || d.Code != "MFA_REQUIRED" {
		t.Fatalf("expected MFA_REQUIRED without MFA amr, got %+v err=%v", d, err)
	}

	// Stale auth_time (>15m) must fail closed with FRESH_AUTH_REQUIRED.
	staleAlice := alice
	staleAlice.AuthTime = stale
	if d, err := eng.Authorize(ctx, AuthzRequest{
		Principal: staleAlice,
		Action:    ActionDiagnosticRequest,
		Now:       now,
	}); err != nil || d.Allowed || d.Code != "FRESH_AUTH_REQUIRED" {
		t.Fatalf("expected FRESH_AUTH_REQUIRED for stale auth_time, got %+v err=%v", d, err)
	}

	// AGENT_OBO must be denied on all diagnostic:* actions even with explicit roles.
	obo := Principal{
		ID:          "bob-sub",
		Kind:        PrincipalHuman,
		Channel:     ChannelAgentOBO,
		AMR:         []string{"hwk"},
		AuthTime:    fresh,
		GlobalRoles: []string{"diag-requester", "diag-approver", "diag-signer", "security-auditor"},
	}
	for _, act := range []Action{ActionDiagnosticRequest, ActionDiagnosticApprove, ActionDiagnosticSignOff, ActionDiagnosticRevoke, ActionDiagnosticReadAudit} {
		if d, err := eng.Authorize(ctx, AuthzRequest{
			Principal:      obo,
			Action:         act,
			RequesterActor: "alice-sub",
			Now:            now,
		}); err != nil || d.Allowed || d.Code != "HUMAN_CONFIRMATION_REQUIRED" {
			t.Fatalf("expected HUMAN_CONFIRMATION_REQUIRED for AGENT_OBO on %s, got %+v err=%v", act, d, err)
		}
	}

	// MOBILE_INTERACTIVE denied on diagnostic:approve even when AllowMobileInteractiveForGates=true,
	// but allowed on diagnostic:revoke with phishing-resistant/AMR claim.
	mobileApprover := Principal{
		ID:          "bob-sub",
		Kind:        PrincipalHuman,
		Channel:     ChannelMobileInteractive,
		AMR:         []string{"hwk"},
		AuthTime:    fresh,
		GlobalRoles: []string{"diag-approver"},
	}
	if d, err := eng.Authorize(ctx, AuthzRequest{
		Principal:      mobileApprover,
		Action:         ActionDiagnosticApprove,
		RequesterActor: "alice-sub",
		Now:            now,
	}); err != nil || d.Allowed || d.Code != "HUMAN_CONFIRMATION_REQUIRED" {
		t.Fatalf("expected MOBILE_INTERACTIVE denied for diagnostic:approve, got %+v err=%v", d, err)
	}
	if d, err := eng.Authorize(ctx, AuthzRequest{
		Principal: mobileApprover,
		Action:    ActionDiagnosticRevoke,
		Now:       now,
	}); err != nil || !d.Allowed {
		t.Fatalf("expected MOBILE_INTERACTIVE allowed for diagnostic:revoke, got %+v err=%v", d, err)
	}

	// Self-approval and self-signoff (including via ExternalIDs alias) must be denied.
	selfApprover := alice
	selfApprover.GlobalRoles = []string{"diag-approver", "diag-signer"}
	for _, act := range []Action{ActionDiagnosticApprove, ActionDiagnosticSignOff} {
		if d, err := eng.Authorize(ctx, AuthzRequest{
			Principal:      selfApprover,
			Action:         act,
			RequesterActor: "alice-alias",
			Now:            now,
		}); err != nil || d.Allowed || d.Code != "SEPARATION_OF_DUTIES" {
			t.Fatalf("expected SEPARATION_OF_DUTIES on alias match for %s, got %+v err=%v", act, d, err)
		}
	}

	// Distinct approver and signer succeed.
	bob := Principal{
		ID:          "bob-sub",
		Email:       "bob@example.org",
		Kind:        PrincipalHuman,
		Channel:     ChannelWebInteractive,
		AMR:         []string{"webauthn"},
		AuthTime:    fresh,
		GlobalRoles: []string{"diag-approver", "diag-signer"},
	}
	// Missing or whitespace-only requester identity must fail closed with SEPARATION_OF_DUTIES.
	for _, act := range []Action{ActionDiagnosticApprove, ActionDiagnosticSignOff} {
		for _, emptyReq := range []string{"", "   "} {
			if d, err := eng.Authorize(ctx, AuthzRequest{
				Principal:      bob,
				Action:         act,
				RequesterActor: emptyReq,
				ProposerActor:  emptyReq,
				Now:            now,
			}); err != nil || d.Allowed || d.Code != "SEPARATION_OF_DUTIES" {
				t.Fatalf("expected SEPARATION_OF_DUTIES for missing requester (%q) on %s, got %+v err=%v", emptyReq, act, d, err)
			}
		}
	}
	for _, act := range []Action{ActionDiagnosticApprove, ActionDiagnosticSignOff} {
		if d, err := eng.Authorize(ctx, AuthzRequest{
			Principal:      bob,
			Action:         act,
			RequesterActor: "alice-sub",
			Now:            now,
		}); err != nil || !d.Allowed {
			t.Fatalf("expected distinct actor allowed for %s, got %+v err=%v", act, d, err)
		}
	}
}

func TestLoadPolicy_RejectsUnknownFields(t *testing.T) {
	unknownFieldYAML := `
apiVersion: converge.divergedev.io/v1alpha1
kind: AuthzPolicy
guardrails:
  separation_of_duties:
    no_self_diagnostic_signoff: true
`
	if _, err := LoadPolicy([]byte(unknownFieldYAML)); err == nil {
		t.Fatal("expected LoadPolicy to reject unknown field no_self_diagnostic_signoff")
	}

	validFieldYAML := `
apiVersion: converge.divergedev.io/v1alpha1
kind: AuthzPolicy
guardrails:
  separation_of_duties:
    no_self_diagnostic_sign_off: true
`
	pol, err := LoadPolicy([]byte(validFieldYAML))
	if err != nil {
		t.Fatalf("expected LoadPolicy to accept no_self_diagnostic_sign_off, got %v", err)
	}
	if !pol.Guardrails.SeparationOfDuties.NoSelfDiagnosticSignOff {
		t.Fatal("expected pol.Guardrails.SeparationOfDuties.NoSelfDiagnosticSignOff to be true")
	}
}

func TestPolicyEngine_GlobalReadRolesAndVisibilityRestrictedIsolation(t *testing.T) {
	pol := DefaultPolicy()
	pol.Roles["platform-viewer"] = RolePolicy{
		Scope: "global",
		Allow: []string{"mission:read", "run:read"},
	}
	eng, err := NewPolicyEngine(pol)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()

	for _, roleName := range []string{"platform-viewer", "sre"} {
		p := Principal{
			ID:          roleName + "@example.com",
			Kind:        PrincipalHuman,
			Channel:     ChannelWebInteractive,
			GlobalRoles: []string{roleName},
		}
		rs, err := eng.ReadScope(ctx, p)
		if err != nil {
			t.Fatal(err)
		}
		if rs.GlobalRead {
			t.Fatalf("role %q must not have GlobalRead=true", roleName)
		}
		if len(rs.ReadableTeams) != 1 || rs.ReadableTeams[0] != "*" {
			t.Fatalf("role %q expected ReadableTeams=[*], got %v", roleName, rs.ReadableTeams)
		}
		// Allowed non-restricted cross-team read.
		if d, err := eng.Authorize(ctx, AuthzRequest{
			Principal:  p,
			Action:     ActionMissionRead,
			Team:       "team-b",
			Visibility: VisibilityTeamScoped,
		}); err != nil || !d.Allowed {
			t.Fatalf("role %q expected non-restricted cross-team read allowed, got %+v err=%v", roleName, d, err)
		}
		// Denied VisibilityRestricted read.
		if d, err := eng.Authorize(ctx, AuthzRequest{
			Principal:  p,
			Action:     ActionMissionRead,
			Team:       "team-b",
			Visibility: VisibilityRestricted,
		}); err != nil || d.Allowed || d.Code != "VISIBILITY_RESTRICTED" {
			t.Fatalf("role %q expected VISIBILITY_RESTRICTED, got %+v err=%v", roleName, d, err)
		}
		// Denied tenant-scoped read.
		if d, err := eng.Authorize(ctx, AuthzRequest{
			Principal: p,
			Action:    ActionMissionRead,
			TenantID:  "tenant-a",
		}); err != nil || d.Allowed || d.Code != "TENANT_ACCESS_DENIED" {
			t.Fatalf("role %q expected TENANT_ACCESS_DENIED, got %+v err=%v", roleName, d, err)
		}
	}

	// GlobalReadRoles (security-auditor, platform-admin) retain GlobalRead=true and can read restricted & tenant records.
	for _, roleName := range []string{"security-auditor", "platform-admin"} {
		p := Principal{
			ID:          roleName + "@example.com",
			Kind:        PrincipalHuman,
			Channel:     ChannelWebInteractive,
			GlobalRoles: []string{roleName},
		}
		rs, err := eng.ReadScope(ctx, p)
		if err != nil {
			t.Fatal(err)
		}
		if !rs.GlobalRead {
			t.Fatalf("role %q expected GlobalRead=true", roleName)
		}
		if d, err := eng.Authorize(ctx, AuthzRequest{
			Principal:  p,
			Action:     ActionMissionRead,
			Team:       "team-b",
			TenantID:   "tenant-a",
			Visibility: VisibilityRestricted,
		}); err != nil || !d.Allowed {
			t.Fatalf("role %q expected restricted tenant read allowed, got %+v err=%v", roleName, d, err)
		}
	}
}

func TestPolicyEngine_AllowAutoMergeRequestConstraint(t *testing.T) {
	allowTrue := true
	allowFalse := false
	pol := DefaultPolicy()
	pol.Roles["no-automerge"] = RolePolicy{
		Scope: "scoped",
		Allow: []string{"task:submit"},
		Constraints: RoleConstraints{
			AllowAutoMergeRequest: &allowFalse,
		},
	}
	pol.Roles["yes-automerge"] = RolePolicy{
		Scope: "scoped",
		Allow: []string{"task:submit"},
		Constraints: RoleConstraints{
			AllowAutoMergeRequest: &allowTrue,
		},
	}
	pol.Roles["unset-automerge"] = RolePolicy{
		Scope: "scoped",
		Allow: []string{"task:submit"},
	}
	eng, err := NewPolicyEngine(pol)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()

	deniedP := Principal{
		ID:          "u1",
		Kind:        PrincipalHuman,
		Channel:     ChannelWebInteractive,
		ScopedRoles: map[string]string{"team:platform": "no-automerge"},
	}
	d, err := eng.Authorize(ctx, AuthzRequest{
		Principal:      deniedP,
		Action:         ActionTaskSubmit,
		Team:           "platform",
		AllowAutoMerge: true,
	})
	if err != nil || d.Allowed || d.Code != "AUTO_MERGE_DENIED" {
		t.Fatalf("expected AUTO_MERGE_DENIED when allow_auto_merge_request=false, got %+v err=%v", d, err)
	}
	if d, err := eng.Authorize(ctx, AuthzRequest{
		Principal:      deniedP,
		Action:         ActionTaskSubmit,
		Team:           "platform",
		AllowAutoMerge: false,
	}); err != nil || !d.Allowed {
		t.Fatalf("expected allowed when AllowAutoMerge=false, got %+v err=%v", d, err)
	}

	for _, roleName := range []string{"yes-automerge", "unset-automerge"} {
		p := Principal{
			ID:          "u2",
			Kind:        PrincipalHuman,
			Channel:     ChannelWebInteractive,
			ScopedRoles: map[string]string{"team:platform": roleName},
		}
		if d, err := eng.Authorize(ctx, AuthzRequest{
			Principal:      p,
			Action:         ActionTaskSubmit,
			Team:           "platform",
			AllowAutoMerge: true,
		}); err != nil || !d.Allowed {
			t.Fatalf("role %q expected AllowAutoMerge=true allowed, got %+v err=%v", roleName, d, err)
		}
	}
}

func TestPolicyEngine_RunOnlyGlobalRoleNoMissionWildcard(t *testing.T) {
	pol := DefaultPolicy()
	pol.Roles["run-only-viewer"] = RolePolicy{
		Scope: "global",
		Allow: []string{"run:read"},
	}
	eng, err := NewPolicyEngine(pol)
	if err != nil {
		t.Fatal(err)
	}
	p := Principal{
		ID:          "run-viewer@example.com",
		Kind:        PrincipalHuman,
		Channel:     ChannelWebInteractive,
		GlobalRoles: []string{"run-only-viewer"},
	}
	rs, err := eng.ReadScope(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	if rs.GlobalRead || len(rs.ReadableTeams) != 0 {
		t.Fatalf("run-only global role must not gain GlobalRead or ReadableTeams, got %+v", rs)
	}
	runScope, err := eng.ReadScopeForAction(t.Context(), p, ActionRunRead)
	if err != nil {
		t.Fatal(err)
	}
	if len(runScope.ReadableTeams) != 1 || runScope.ReadableTeams[0] != "*" {
		t.Fatalf("expected global run-only role to get wildcard ReadableTeams for run:read, got %+v", runScope)
	}
	missionScope, err := eng.ReadScopeForAction(t.Context(), p, ActionMissionRead)
	if err != nil {
		t.Fatal(err)
	}
	if missionScope.GlobalRead || len(missionScope.ReadableTeams) != 0 {
		t.Fatalf("expected global run-only role to have no mission:read scope, got %+v", missionScope)
	}

	specUser := Principal{
		ID:          "spec@example.com",
		Kind:        PrincipalHuman,
		Channel:     ChannelWebInteractive,
		ScopedRoles: map[string]string{"tenant:tenant-a": "spec-contributor"},
	}
	specMissionScope, err := eng.ReadScopeForAction(t.Context(), specUser, ActionMissionRead)
	if err != nil {
		t.Fatal(err)
	}
	if len(specMissionScope.ReadableTenants) != 1 || specMissionScope.ReadableTenants[0] != "tenant-a" {
		t.Fatalf("expected tenant spec-contributor to read missions for tenant-a, got %+v", specMissionScope)
	}
	specRunScope, err := eng.ReadScopeForAction(t.Context(), specUser, ActionRunRead)
	if err != nil {
		t.Fatal(err)
	}
	if specRunScope.GlobalRead || len(specRunScope.ReadableTenants) != 0 || len(specRunScope.ReadableTeams) != 0 {
		t.Fatalf("expected tenant spec-contributor to have no run:read scope, got %+v", specRunScope)
	}

	// Undefined scoped roles must fail closed in both ReadScope and ReadScopeForAction.
	unknownScoped := Principal{
		ID:      "stale@example.com",
		Kind:    PrincipalHuman,
		Channel: ChannelWebInteractive,
		ScopedRoles: map[string]string{
			"tenant:tenant-a": "removed-role",
			"team:platform": "removed-role",
		},
	}
	unknownRS, err := eng.ReadScope(t.Context(), unknownScoped)
	if err != nil {
		t.Fatal(err)
	}
	if unknownRS.GlobalRead || len(unknownRS.ReadableTenants) != 0 || len(unknownRS.ReadableTeams) != 0 || len(unknownRS.NonRestrictedTenants) != 0 {
		t.Fatalf("expected undefined scoped roles to yield empty ReadScope, got %+v", unknownRS)
	}
	unknownActionRS, err := eng.ReadScopeForAction(t.Context(), unknownScoped, ActionMissionRead)
	if err != nil {
		t.Fatal(err)
	}
	if unknownActionRS.GlobalRead || len(unknownActionRS.ReadableTenants) != 0 || len(unknownActionRS.ReadableTeams) != 0 || len(unknownActionRS.NonRestrictedTenants) != 0 {
		t.Fatalf("expected undefined scoped roles to yield empty ReadScopeForAction, got %+v", unknownActionRS)
	}

	// Combined global sre + tenant spec-contributor preserves non-restricted tenant-a access for run:read
	// without granting restricted access.
	combined := Principal{
		ID:          "sre-spec@example.com",
		Kind:        PrincipalHuman,
		Channel:     ChannelWebInteractive,
		GlobalRoles: []string{"sre"},
		ScopedRoles: map[string]string{"tenant:tenant-a": "spec-contributor"},
	}
	combinedRunRS, err := eng.ReadScopeForAction(t.Context(), combined, ActionRunRead)
	if err != nil {
		t.Fatal(err)
	}
	if len(combinedRunRS.ReadableTeams) != 1 || combinedRunRS.ReadableTeams[0] != "*" ||
		len(combinedRunRS.ReadableTenants) != 0 ||
		len(combinedRunRS.NonRestrictedTenants) != 1 || combinedRunRS.NonRestrictedTenants[0] != "tenant-a" {
		t.Fatalf("unexpected combined run:read scope: %+v", combinedRunRS)
	}

	// Undefined role in global_read_roles must be rejected by validatePolicy/NewPolicyEngine.
	badPol := DefaultPolicy()
	badPol.Visibility.GlobalReadRoles = append(badPol.Visibility.GlobalReadRoles, "deleted-global-reader")
	if _, err := NewPolicyEngine(badPol); err == nil {
		t.Fatal("expected NewPolicyEngine to reject undefined role in global_read_roles")
	}

	// Even if a PolicyEngine directly holds an undefined global_read_roles entry, ReadScope and
	// ReadScopeForAction must fail closed.
	eng.policy.Visibility.GlobalReadRoles = append(eng.policy.Visibility.GlobalReadRoles, "deleted-global-reader")
	staleGlobal := Principal{
		ID:          "stale-global@example.com",
		Kind:        PrincipalHuman,
		Channel:     ChannelWebInteractive,
		GlobalRoles: []string{"deleted-global-reader"},
	}
	staleGlobalRS, err := eng.ReadScope(t.Context(), staleGlobal)
	if err != nil {
		t.Fatal(err)
	}
	if staleGlobalRS.GlobalRead || len(staleGlobalRS.ReadableTeams) != 0 {
		t.Fatalf("expected undefined global_read_roles entry to fail closed in ReadScope, got %+v", staleGlobalRS)
	}
	staleGlobalActionRS, err := eng.ReadScopeForAction(t.Context(), staleGlobal, ActionRunRead)
	if err != nil {
		t.Fatal(err)
	}
	if staleGlobalActionRS.GlobalRead || len(staleGlobalActionRS.ReadableTeams) != 0 {
		t.Fatalf("expected undefined global_read_roles entry to fail closed in ReadScopeForAction, got %+v", staleGlobalActionRS)
	}
}

func TestGatewayHeaderAuthenticator_SignatureV2AndAMR(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	tsStr := now.Format(time.RFC3339)
	const secret = "v2-hmac-secret"

	// Domain separation: v2 signature differs from v1 even when AMR is empty.
	baseHeaders := GatewaySignedHeaders{
		Timestamp: tsStr,
		Email:     "alice@example.com",
		Subject:   "sub-1",
		Groups:    "platform-admin",
		Regions:   "us",
		AuthTime:  tsStr,
	}
	v1Sig := SignGatewayHeaders(secret, baseHeaders)
	v2SigEmptyAMR := SignGatewayHeadersV2(secret, baseHeaders)
	if v1Sig == v2SigEmptyAMR {
		t.Fatal("expected SignGatewayHeadersV2 to be domain-separated from v1 even with empty AMR")
	}

	// Default authenticator accepts both legacy v1 (no AMR) and v2 (with AMR).
	compatAuth, err := NewGatewayHeaderAuthenticator(GatewayHeaderConfig{
		HMACSecret: secret,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Legacy v1 request without AMR succeeds when RequireSignatureV2 is false.
	v1Req := httptest.NewRequest(http.MethodPost, "/", nil)
	v1Req.Header.Set("X-Auth-Request-Email", baseHeaders.Email)
	v1Req.Header.Set("X-Auth-Request-User", baseHeaders.Subject)
	v1Req.Header.Set("X-Auth-Request-Groups", baseHeaders.Groups)
	v1Req.Header.Set("X-Auth-Request-Regions", baseHeaders.Regions)
	v1Req.Header.Set("X-Auth-Request-Auth-Time", baseHeaders.AuthTime)
	v1Req.Header.Set("X-Converge-Proxy-Timestamp", tsStr)
	v1Req.Header.Set("X-Converge-Proxy-Signature", v1Sig)
	pV1, err := compatAuth.Authenticate(t.Context(), v1Req)
	if err != nil {
		t.Fatalf("expected legacy v1 auth to succeed, got %v", err)
	}
	if len(pV1.AMR) != 0 {
		t.Fatalf("expected empty AMR on legacy v1, got %+v", pV1.AMR)
	}

	// Legacy v1 signature MUST fail when X-Auth-Request-AMR is injected.
	v1WithAMR := v1Req.Clone(t.Context())
	v1WithAMR.Header.Set("X-Auth-Request-AMR", "hwk,user")
	if _, err := compatAuth.Authenticate(t.Context(), v1WithAMR); !errors.Is(err, ErrUntrustedGateway) {
		t.Fatalf("expected ErrUntrustedGateway when AMR present with v1 signature, got %v", err)
	}

	// V2 request with AMR succeeds and populates Principal.AMR.
	v2Headers := baseHeaders
	v2Headers.AMR = "hwk, user"
	v2Sig := SignGatewayHeadersV2(secret, v2Headers)
	v2Req := httptest.NewRequest(http.MethodPost, "/", nil)
	v2Req.Header.Set("X-Auth-Request-Email", v2Headers.Email)
	v2Req.Header.Set("X-Auth-Request-User", v2Headers.Subject)
	v2Req.Header.Set("X-Auth-Request-Groups", v2Headers.Groups)
	v2Req.Header.Set("X-Auth-Request-Regions", v2Headers.Regions)
	v2Req.Header.Set("X-Auth-Request-Auth-Time", v2Headers.AuthTime)
	v2Req.Header.Set("X-Auth-Request-AMR", v2Headers.AMR)
	v2Req.Header.Set("X-Converge-Proxy-Timestamp", tsStr)
	v2Req.Header.Set("X-Converge-Proxy-Signature-Version", "v2")
	v2Req.Header.Set("X-Converge-Proxy-Signature", v2Sig)

	pV2, err := compatAuth.Authenticate(t.Context(), v2Req)
	if err != nil {
		t.Fatalf("expected v2 auth with AMR to succeed, got %v", err)
	}
	if len(pV2.AMR) != 2 || pV2.AMR[0] != "hwk" || pV2.AMR[1] != "user" {
		t.Fatalf("unexpected Principal.AMR: %+v", pV2.AMR)
	}

	// Tampering AMR invalidates v2 signature.
	tamperedAMR := v2Req.Clone(t.Context())
	tamperedAMR.Header.Set("X-Auth-Request-AMR", "hwk,webauthn")
	if _, err := compatAuth.Authenticate(t.Context(), tamperedAMR); !errors.Is(err, ErrUntrustedGateway) {
		t.Fatalf("expected ErrUntrustedGateway on tampered AMR, got %v", err)
	}

	// Unsupported signature version fails closed.
	badVer := v2Req.Clone(t.Context())
	badVer.Header.Set("X-Converge-Proxy-Signature-Version", "v3")
	if _, err := compatAuth.Authenticate(t.Context(), badVer); !errors.Is(err, ErrUntrustedGateway) {
		t.Fatalf("expected ErrUntrustedGateway on unsupported version v3, got %v", err)
	}

	// RequireSignatureV2 rejects legacy v1 requests even without AMR.
	strictAuth, err := NewGatewayHeaderAuthenticator(GatewayHeaderConfig{
		HMACSecret:         secret,
		RequireSignatureV2: true,
		Now:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := strictAuth.Authenticate(t.Context(), v1Req); !errors.Is(err, ErrUntrustedGateway) {
		t.Fatalf("expected RequireSignatureV2 to reject legacy v1 signature, got %v", err)
	}
	if _, err := strictAuth.Authenticate(t.Context(), v2Req); err != nil {
		t.Fatalf("expected RequireSignatureV2 to accept v2 signature, got %v", err)
	}
}
