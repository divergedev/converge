package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/gen/converge/v1/convergev1connect"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/residency"
)

func TestAuthConfigHandler(t *testing.T) {
	// Unconfigured -> 404.
	emptySrv := NewServer(Config{})
	emptyMux := http.NewServeMux()
	emptySrv.Register(emptyMux)
	missRec := httptest.NewRecorder()
	emptyMux.ServeHTTP(missRec, httptest.NewRequest(http.MethodGet, "/auth/config", nil))
	if missRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when AuthDiscovery is unset, got %d", missRec.Code)
	}

	// Configured -> 200 with defaults, security headers, and public-only fields.
	srv := NewServer(Config{
		Residency: &residency.Config{CellRegion: "eu"},
		AuthDiscovery: &AuthDiscoveryConfig{
			Issuer:            "https://idp.example.com",
			MobileClientID:    "converge-mobile",
			CLIClientID:       "converge-cli",
			DisplayName:       "EU Cell",
			WebBaseURL:        "https://studio.example.com",
			APIBaseURL:        "https://api.example.com",
			RedirectURI:       "https://events.example.com/auth/mobile/callback",
			UniversalLinkHost: "events.example.com",
		},
	})
	mux := http.NewServeMux()
	srv.Register(mux)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/config", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for GET /auth/config, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("unexpected Content-Type: %q", ct)
	}
	for header, want := range map[string]string{
		"Cache-Control":          "public, max-age=300",
		"X-Content-Type-Options": "nosniff",
		"Referrer-Policy":        "no-referrer",
	} {
		if got := rec.Header().Get(header); got != want {
			t.Fatalf("header %s = %q, want %q", header, got, want)
		}
	}

	var got AuthDiscoveryConfig
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode /auth/config: %v", err)
	}
	if got.Issuer != "https://idp.example.com" || got.MobileClientID != "converge-mobile" || got.CellRegion != "eu" {
		t.Fatalf("unexpected discovery payload: %+v", got)
	}
	if len(got.Scopes) != 4 || got.Scopes[0] != "openid" || got.Scopes[3] != "offline_access" {
		t.Fatalf("expected default scopes, got %+v", got.Scopes)
	}
	var rawMap map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &rawMap); err != nil {
		t.Fatalf("decode raw /auth/config map: %v", err)
	}
	for _, omittedKey := range []string{"apiVersion", "features"} {
		if _, exists := rawMap[omittedKey]; exists {
			t.Fatalf("expected %q to be omitted when empty, got payload: %s", omittedKey, rec.Body.String())
		}
	}

	// HEAD -> 200 with empty body.
	headRec := httptest.NewRecorder()
	mux.ServeHTTP(headRec, httptest.NewRequest(http.MethodHead, "/auth/config", nil))
	if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 {
		t.Fatalf("expected 200 empty body for HEAD /auth/config, got %d len=%d", headRec.Code, headRec.Body.Len())
	}

	// POST -> 405 Method Not Allowed.
	postRec := httptest.NewRecorder()
	mux.ServeHTTP(postRec, httptest.NewRequest(http.MethodPost, "/auth/config", nil))
	if postRec.Code != http.StatusMethodNotAllowed || postRec.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("expected 405 Allow: GET, HEAD on POST /auth/config, got %d allow=%q", postRec.Code, postRec.Header().Get("Allow"))
	}

	// Optional apiVersion and features serialize cleanly when set.
	capSrv := NewServer(Config{
		AuthDiscovery: &AuthDiscoveryConfig{
			Issuer:     "https://idp.example.com",
			APIVersion: "1.2",
			Features:   []string{"missions", "incidents"},
		},
	})
	capMux := http.NewServeMux()
	capSrv.Register(capMux)
	capRec := httptest.NewRecorder()
	capMux.ServeHTTP(capRec, httptest.NewRequest(http.MethodGet, "/auth/config", nil))
	if capRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for GET /auth/config with capabilities, got %d", capRec.Code)
	}
	var capGot AuthDiscoveryConfig
	if err := json.Unmarshal(capRec.Body.Bytes(), &capGot); err != nil {
		t.Fatalf("decode capability /auth/config: %v", err)
	}
	if capGot.APIVersion != "1.2" {
		t.Fatalf("expected apiVersion=1.2, got %q", capGot.APIVersion)
	}
	if len(capGot.Features) != 2 || capGot.Features[0] != "missions" || capGot.Features[1] != "incidents" {
		t.Fatalf("unexpected features: %+v", capGot.Features)
	}
}

func TestGetCallerIdentity_MobileInteractive(t *testing.T) {
	srv := NewServer(Config{
		Authenticator: missionFnAuth{fn: func(_ context.Context, _ *http.Request) (auth.Principal, error) {
			return auth.Principal{
				ID:          "mobile@example.com",
				Email:       "mobile@example.com",
				Kind:        auth.PrincipalHuman,
				Channel:     auth.ChannelMobileInteractive,
				ClientID:    "converge-mobile",
				AMR:         []string{"hwk"},
				AuthMode:    "oidc-mobile-pkce",
				AuthTime:    time.Now().UTC(),
				GlobalRoles: []string{"viewer"},
			}, nil
		}},
		Residency: &residency.Config{CellRegion: "us"},
	})
	mux := http.NewServeMux()
	srv.Register(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	client := convergev1connect.NewConvergeServiceClient(ts.Client(), ts.URL)
	resp, err := client.GetCallerIdentity(t.Context(), connect.NewRequest(&convergev1.GetCallerIdentityRequest{}))
	if err != nil {
		t.Fatalf("GetCallerIdentity failed: %v", err)
	}
	id := resp.Msg.GetIdentity()
	if id.GetChannel() != convergev1.CallerChannel_CALLER_CHANNEL_MOBILE_INTERACTIVE {
		t.Fatalf("expected CALLER_CHANNEL_MOBILE_INTERACTIVE, got %v", id.GetChannel())
	}
	if !id.GetCapabilities().GetInteractiveMobileSession() || id.GetCapabilities().GetInteractiveWebSession() {
		t.Fatalf("unexpected mobile interactive capability flags: %+v", id.GetCapabilities())
	}
	if id.GetAuthMode() != "oidc-mobile-pkce" {
		t.Fatalf("expected authMode oidc-mobile-pkce, got %q", id.GetAuthMode())
	}
}
