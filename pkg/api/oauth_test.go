package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/gen/converge/v1/convergev1connect"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/index"
	"github.com/divergedev/converge/pkg/residency"
)

func TestPhase7_OAuthConnectCallbackListAndRevoke(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Now().UTC()
	store := index.NewMemoryStore()
	defer func() { _ = store.Close() }()

	vault, err := auth.NewEncryptedTokenVault(auth.DeriveVaultKey("phase7-api-vault-key"), store)
	if err != nil {
		t.Fatal(err)
	}

	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/oauth/token" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "delegated-access-tok",
			"refresh_token": "delegated-refresh-tok",
			"token_type":    "Bearer",
			"scope":         "read:issues",
			"expires_in":    3600,
		})
	}))
	defer tokenSrv.Close()

	broker, err := auth.NewOAuthBroker(auth.OAuthBrokerConfig{
		CallbackURL: "https://studio.example.com/api/v1/oauth/callback",
		StateKey:    auth.DeriveVaultKey("phase7-api-state-key"),
		Now:         func() time.Time { return now },
		Providers: []auth.OAuthProviderConfig{
			{
				ConnectorID:    "tracker-us",
				DisplayName:    "Issue Tracker",
				Kind:           "issue_tracker",
				AuthURL:        "https://idp.example.com/authorize",
				TokenURL:       tokenSrv.URL + "/oauth/token",
				ClientID:       "cid-1",
				ClientSecret:   "csec-1",
				Scopes:         []string{"read:issues"},
				AllowedRegions: []string{"us"},
			},
			{
				ConnectorID:    "wiki-eu-only",
				DisplayName:    "EU Wiki",
				Kind:           "wiki_doc",
				AuthURL:        "https://idp-eu.example.com/authorize",
				TokenURL:       tokenSrv.URL + "/oauth/token",
				ClientID:       "cid-eu",
				Scopes:         []string{"read:pages"},
				AllowedRegions: []string{"eu"},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	gwAuth, err := auth.NewGatewayHeaderAuthenticator(auth.GatewayHeaderConfig{
		TrustedCIDRs:          []string{"127.0.0.1/32"},
		FallbackAuthTimeToNow: true,
		DefaultRegions:        []string{"us"},
		Now:                   func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	eng, err := auth.NewPolicyEngine(auth.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(Config{
		Authenticator:  gwAuth,
		Authorizer:     eng,
		Residency:      &residency.Config{Mode: residency.ModeSovereignCell, CellRegion: "us", AllowedOrigins: []string{"https://studio.example.com"}},
		AllowedOrigins: []string{"https://studio.example.com"},
		TokenVault:     vault,
		OAuthBroker:    broker,
		RunIndex:       store,
	})
	mux := http.NewServeMux()
	srv.Register(mux)
	httpSrv := httptest.NewServer(mux)
	defer httpSrv.Close()

	// Helper HTTP client that does not follow redirects so we inspect 303 Location headers.
	noRedirectClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	rpcClient := convergev1connect.NewConvergeServiceClient(httpSrv.Client(), httpSrv.URL)

	ssoHeaders := func(email string) http.Header {
		h := make(http.Header)
		h.Set("X-Auth-Request-Email", email)
		h.Set("Origin", "https://studio.example.com")
		return h
	}

	// 1. ListConnectedOAuth exposes only US-eligible available_connectors before connecting.
	listReq := connect.NewRequest(&convergev1.ListConnectedOAuthRequest{})
	for k, vals := range ssoHeaders("alice@example.com") {
		listReq.Header()[k] = vals
	}
	listResp, err := rpcClient.ListConnectedOAuth(ctx, listReq)
	if err != nil {
		t.Fatalf("ListConnectedOAuth: %v", err)
	}
	avail := listResp.Msg.GetAvailableConnectors()
	if len(avail) != 1 || avail[0].GetConnector() != "tracker-us" || avail[0].GetConnected() {
		t.Fatalf("unexpected initial available_connectors: %+v", avail)
	}

	// 2. Non-interactive CLI_JWT caller rejected with HUMAN_CONFIRMATION_REQUIRED on StartOAuthConnect.
	cliCtx := auth.WithPrincipal(ctx, auth.Principal{
		ID:             "alice@example.com",
		Kind:           auth.PrincipalHuman,
		Channel:        auth.ChannelCLIJWT,
		AllowedRegions: []string{"us"},
	})
	if _, err := srv.StartOAuthConnect(cliCtx, connect.NewRequest(&convergev1.StartOAuthConnectRequest{Connector: "tracker-us"})); connect.CodeOf(err) != connect.CodePermissionDenied || !strings.Contains(err.Error(), "HUMAN_CONFIRMATION_REQUIRED") {
		t.Fatalf("expected HUMAN_CONFIRMATION_REQUIRED on CLI_JWT StartOAuthConnect, got %v", err)
	}

	// 3. Interactive StartOAuthConnect sets HttpOnly Secure SameSite=Lax cookie and returns PKCE URL.
	startReq := connect.NewRequest(&convergev1.StartOAuthConnectRequest{
		Connector:  "tracker-us",
		ReturnPath: "/ui/",
	})
	for k, vals := range ssoHeaders("alice@example.com") {
		startReq.Header()[k] = vals
	}
	startResp, err := rpcClient.StartOAuthConnect(ctx, startReq)
	if err != nil {
		t.Fatalf("StartOAuthConnect: %v", err)
	}
	setCookies := startResp.Header().Values("Set-Cookie")
	if len(setCookies) != 1 || !strings.Contains(setCookies[0], "converge_oauth_tx=") || !strings.Contains(setCookies[0], "HttpOnly") || !strings.Contains(setCookies[0], "SameSite=Lax") || !strings.Contains(setCookies[0], "Secure") {
		t.Fatalf("unexpected Set-Cookie header: %v", setCookies)
	}
	txCookie := strings.SplitN(setCookies[0], ";", 2)[0]
	authURL, err := url.Parse(startResp.Msg.GetAuthorizationUrl())
	if err != nil {
		t.Fatal(err)
	}
	state := authURL.Query().Get("state")

	// 4. Cross-user callback fails closed without persisting a token.
	crossReq, _ := http.NewRequest(http.MethodGet, httpSrv.URL+"/api/v1/oauth/callback?state="+url.QueryEscape(state)+"&code=abc", nil)
	crossReq.Header.Set("Cookie", txCookie)
	crossReq.Header.Set("X-Auth-Request-Email", "bob@example.com")
	crossResp, err := noRedirectClient.Do(crossReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = crossResp.Body.Close()
	if crossResp.StatusCode != http.StatusSeeOther || !strings.Contains(crossResp.Header.Get("Location"), "oauth_error=oauth_connect_failed") {
		t.Fatalf("expected failed redirect on cross-user callback, got status=%d loc=%q", crossResp.StatusCode, crossResp.Header.Get("Location"))
	}

	// 5. Provider error redirects safely with sanitized code.
	errReq, _ := http.NewRequest(http.MethodGet, httpSrv.URL+"/api/v1/oauth/callback?error=access_denied", nil)
	errReq.Header.Set("X-Auth-Request-Email", "alice@example.com")
	errResp, err := noRedirectClient.Do(errReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = errResp.Body.Close()
	if errResp.StatusCode != http.StatusSeeOther || errResp.Header.Get("Location") != "/ui/?oauth_error=access_denied" {
		t.Fatalf("unexpected provider error redirect: status=%d loc=%q", errResp.StatusCode, errResp.Header.Get("Location"))
	}

	// 6. Valid callback stores token in vault, clears cookie, and redirects with oauth_connected.
	cbReq, _ := http.NewRequest(http.MethodGet, httpSrv.URL+"/api/v1/oauth/callback?state="+url.QueryEscape(state)+"&code=good-code", nil)
	cbReq.Header.Set("Cookie", txCookie)
	cbReq.Header.Set("X-Auth-Request-Email", "alice@example.com")
	cbResp, err := noRedirectClient.Do(cbReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = cbResp.Body.Close()
	if cbResp.StatusCode != http.StatusSeeOther || cbResp.Header.Get("Location") != "/ui/?oauth_connected=tracker-us" {
		t.Fatalf("unexpected success redirect: status=%d loc=%q", cbResp.StatusCode, cbResp.Header.Get("Location"))
	}
	if !strings.Contains(strings.Join(cbResp.Header.Values("Set-Cookie"), ";"), "Max-Age=0") {
		t.Fatalf("expected tx cookie cleared on callback, got %v", cbResp.Header.Values("Set-Cookie"))
	}

	// 7. ListConnectedOAuth now marks tracker-us as connected with refresh health; RevokeConnectedOAuth removes it.
	listAfterReq := connect.NewRequest(&convergev1.ListConnectedOAuthRequest{})
	for k, vals := range ssoHeaders("alice@example.com") {
		listAfterReq.Header()[k] = vals
	}
	listAfter, err := rpcClient.ListConnectedOAuth(ctx, listAfterReq)
	if err != nil {
		t.Fatal(err)
	}
	if len(listAfter.Msg.GetAccounts()) != 1 || len(listAfter.Msg.GetAvailableConnectors()) != 1 || !listAfter.Msg.GetAvailableConnectors()[0].GetConnected() {
		t.Fatalf("expected tracker-us connected after callback, got %+v", listAfter.Msg)
	}
	if !listAfter.Msg.GetAccounts()[0].GetHasRefreshToken() || listAfter.Msg.GetAccounts()[0].GetStatus() != "connected" || listAfter.Msg.GetAvailableConnectors()[0].GetStatus() != "connected" {
		t.Fatalf("expected healthy connected status with refresh token, got acct=%+v avail=%+v", listAfter.Msg.GetAccounts()[0], listAfter.Msg.GetAvailableConnectors()[0])
	}

	// Verify oauthAccountStatus health transitions directly.
	if got := oauthAccountStatus(now, now.Add(time.Hour), true, false); got != "connected" {
		t.Fatalf("expected connected, got %q", got)
	}
	if got := oauthAccountStatus(now, now.Add(5*time.Minute), false, false); got != "expiring_soon" {
		t.Fatalf("expected expiring_soon, got %q", got)
	}
	if got := oauthAccountStatus(now, now.Add(5*time.Minute), true, false); got != "connected" {
		t.Fatalf("expected connected for refreshable token inside window, got %q", got)
	}
	if got := oauthAccountStatus(now, now.Add(-time.Minute), true, true); got != "refreshable" {
		t.Fatalf("expected refreshable, got %q", got)
	}
	if got := oauthAccountStatus(now, now.Add(-time.Minute), false, true); got != "needs_reconnect" {
		t.Fatalf("expected needs_reconnect, got %q", got)
	}

	revReq := connect.NewRequest(&convergev1.RevokeConnectedOAuthRequest{Connector: "tracker-us"})
	for k, vals := range ssoHeaders("alice@example.com") {
		revReq.Header()[k] = vals
	}
	if _, err := rpcClient.RevokeConnectedOAuth(ctx, revReq); err != nil {
		t.Fatalf("RevokeConnectedOAuth: %v", err)
	}
	listFinalReq := connect.NewRequest(&convergev1.ListConnectedOAuthRequest{})
	for k, vals := range ssoHeaders("alice@example.com") {
		listFinalReq.Header()[k] = vals
	}
	listFinal, err := rpcClient.ListConnectedOAuth(ctx, listFinalReq)
	if err != nil || len(listFinal.Msg.GetAccounts()) != 0 || listFinal.Msg.GetAvailableConnectors()[0].GetConnected() || listFinal.Msg.GetAvailableConnectors()[0].GetStatus() != "not_connected" {
		t.Fatalf("expected tracker-us not_connected after revoke, got %+v err=%v", listFinal.Msg, err)
	}
}
