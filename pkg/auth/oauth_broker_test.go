package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestOAuthBroker_PKCEExchangeSecurityAndRegionFiltering(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	stateKey := DeriveVaultKey("phase7-oauth-state-key")

	var gotBasicUser, gotBasicPass string
	var gotFormClientID, gotFormClientSecret, gotVerifier, gotCode string
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token-basic":
			gotBasicUser, gotBasicPass, _ = r.BasicAuth()
			_ = r.ParseForm()
			gotVerifier = r.Form.Get("code_verifier")
			gotCode = r.Form.Get("code")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "tok-basic-123",
				"refresh_token": "ref-basic-456",
				"token_type":    "Bearer",
				"scope":         "read:doc read:space",
				"expires_in":    3600,
			})
		case "/token-form":
			_ = r.ParseForm()
			gotFormClientID = r.Form.Get("client_id")
			gotFormClientSecret = r.Form.Get("client_secret")
			gotVerifier = r.Form.Get("code_verifier")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "tok-form-789",
				"expires_in":   1800,
			})
		case "/token-redir":
			http.Redirect(w, r, "https://evil.example.com/steal", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer tokenSrv.Close()

	broker, err := NewOAuthBroker(OAuthBrokerConfig{
		CallbackURL: "https://studio.example.com/api/v1/oauth/callback",
		StateKey:    stateKey,
		TxTTL:       5 * time.Minute,
		Now:         func() time.Time { return now },
		Providers: []OAuthProviderConfig{
			{
				ConnectorID:    "doc-connector",
				DisplayName:    "Wiki Docs",
				Kind:           "wiki_doc",
				AuthURL:        "https://idp.example.com/authorize",
				TokenURL:       tokenSrv.URL + "/token-basic",
				ClientID:       "client-basic",
				ClientSecret:   "secret-basic",
				UseBasicAuth:   true,
				Scopes:         []string{"read:doc"},
				AllowedRegions: []string{"us", "eu"},
				ExtraAuthParams: map[string]string{
					"audience":      "api.example.com",
					"state":         "evil-override",
					"redirect_uri":  "https://evil.example.com/cb",
					"response_type": "token",
				},
			},
			{
				ConnectorID:    "eu-only-tracker",
				DisplayName:    "EU Issue Tracker",
				Kind:           "issue_tracker",
				AuthURL:        "https://idp-eu.example.com/authorize",
				TokenURL:       tokenSrv.URL + "/token-form",
				ClientID:       "client-form",
				ClientSecret:   "secret-form",
				Scopes:         []string{"read:issues"},
				AllowedRegions: []string{"eu"},
			},
			{
				ConnectorID: "redir-connector",
				DisplayName: "Redirect Test",
				Kind:        "design_spec",
				AuthURL:     "https://idp.example.com/authorize",
				TokenURL:    tokenSrv.URL + "/token-redir",
				ClientID:    "client-redir",
				Scopes:      []string{"read:file"},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewOAuthBroker: %v", err)
	}
	if !broker.CallbackIsHTTPS() || broker.TxTTL() != 5*time.Minute {
		t.Fatalf("unexpected broker metadata: https=%v ttl=%v", broker.CallbackIsHTTPS(), broker.TxTTL())
	}

	// Region filtering returns sorted list matching AllowedRegions.
	usAvail := broker.AvailableForRegion("us")
	if len(usAvail) != 2 || usAvail[0].ConnectorID != "doc-connector" || usAvail[1].ConnectorID != "redir-connector" {
		t.Fatalf("unexpected US providers: %+v", usAvail)
	}
	euAvail := broker.AvailableForRegion("eu")
	if len(euAvail) != 3 {
		t.Fatalf("expected 3 EU providers, got %d", len(euAvail))
	}

	// Disallowed region and unknown connector rejected.
	if _, _, err := broker.BeginConnect("alice", "us", "eu-only-tracker", "/ui/"); !errors.Is(err, ErrOAuthRegionDenied) {
		t.Fatalf("expected ErrOAuthRegionDenied, got %v", err)
	}
	if _, _, err := broker.BeginConnect("alice", "us", "missing", "/ui/"); !errors.Is(err, ErrOAuthProviderNotFound) {
		t.Fatalf("expected ErrOAuthProviderNotFound, got %v", err)
	}

	// BeginConnect preserves extra non-reserved params, blocks reserved overrides, and sanitizes open redirects.
	authURL, txCookie, err := broker.BeginConnect("alice", "us", "doc-connector", "https://evil.example.com/phish")
	if err != nil {
		t.Fatalf("BeginConnect: %v", err)
	}
	parsedAuth, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	q := parsedAuth.Query()
	if q.Get("response_type") != "code" || q.Get("redirect_uri") != "https://studio.example.com/api/v1/oauth/callback" || q.Get("code_challenge_method") != "S256" || q.Get("audience") != "api.example.com" || q.Get("state") == "evil-override" {
		t.Fatalf("unexpected auth URL query: %v", q)
	}
	state := q.Get("state")
	challenge := q.Get("code_challenge")

	// Cross-principal and cross-region AAD mismatches fail closed.
	if _, _, _, err := broker.CompleteCallback(context.Background(), "bob", "us", state, "code-1", txCookie); !errors.Is(err, ErrOAuthStateInvalid) {
		t.Fatalf("expected cross-principal ErrOAuthStateInvalid, got %v", err)
	}
	if _, _, _, err := broker.CompleteCallback(context.Background(), "alice", "eu", state, "code-1", txCookie); !errors.Is(err, ErrOAuthStateInvalid) {
		t.Fatalf("expected cross-region ErrOAuthStateInvalid, got %v", err)
	}
	if _, _, _, err := broker.CompleteCallback(context.Background(), "alice", "us", "wrong-state", "code-1", txCookie); !errors.Is(err, ErrOAuthStateInvalid) {
		t.Fatalf("expected state mismatch ErrOAuthStateInvalid, got %v", err)
	}

	// Happy path Basic auth + PKCE S256 verification.
	connID, returnTo, tok, err := broker.CompleteCallback(context.Background(), "alice", "us", state, "code-1", txCookie)
	if err != nil {
		t.Fatalf("CompleteCallback: %v", err)
	}
	if connID != "doc-connector" || returnTo != "/ui/" {
		t.Fatalf("unexpected callback metadata: conn=%q returnTo=%q", connID, returnTo)
	}
	if gotBasicUser != "client-basic" || gotBasicPass != "secret-basic" || gotCode != "code-1" {
		t.Fatalf("unexpected basic auth exchange: user=%q code=%q", gotBasicUser, gotCode)
	}
	sum := sha256.Sum256([]byte(gotVerifier))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != challenge {
		t.Fatalf("PKCE S256 challenge did not match verifier sent to token endpoint")
	}
	if tok.AccessToken != "tok-basic-123" || tok.RefreshToken != "ref-basic-456" || len(tok.Scopes) != 2 || tok.ExpiresAt != now.Add(time.Hour) {
		t.Fatalf("unexpected exchanged token: %+v", tok)
	}

	// Form-encoded secret exchange mode + preserved safe return path.
	formAuthURL, formTx, err := broker.BeginConnect("alice", "eu", "eu-only-tracker", "/ui/ops")
	if err != nil {
		t.Fatalf("BeginConnect form: %v", err)
	}
	fq, _ := url.Parse(formAuthURL)
	connID, returnTo, tok, err = broker.CompleteCallback(context.Background(), "alice", "eu", fq.Query().Get("state"), "code-2", formTx)
	if err != nil {
		t.Fatalf("CompleteCallback form: %v", err)
	}
	if connID != "eu-only-tracker" || returnTo != "/ui/ops" || gotFormClientID != "client-form" || gotFormClientSecret != "secret-form" || tok.AccessToken != "tok-form-789" {
		t.Fatalf("unexpected form exchange result: conn=%q return=%q cid=%q tok=%+v", connID, returnTo, gotFormClientID, tok)
	}

	// Expired transaction fails closed.
	now = now.Add(6 * time.Minute)
	if _, _, _, err := broker.CompleteCallback(context.Background(), "alice", "us", state, "code-1", txCookie); !errors.Is(err, ErrOAuthStateExpired) {
		t.Fatalf("expected ErrOAuthStateExpired, got %v", err)
	}

	// Redirecting token endpoint is refused.
	redirAuthURL, redirTx, err := broker.BeginConnect("alice", "us", "redir-connector", "/ui/")
	if err != nil {
		t.Fatal(err)
	}
	rq, _ := url.Parse(redirAuthURL)
	if _, _, _, err := broker.CompleteCallback(context.Background(), "alice", "us", rq.Query().Get("state"), "code-3", redirTx); !errors.Is(err, ErrOAuthExchangeFailed) || !strings.Contains(err.Error(), "302") {
		t.Fatalf("expected ErrOAuthExchangeFailed on HTTP 302 redirect, got %v", err)
	}
}
