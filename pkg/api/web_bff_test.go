package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/auth"
)

func TestWebStepUpFlowAndReturnToValidation(t *testing.T) {
	currentUser := "alice@example.com"
	srv := NewServer(Config{
		AllowedOrigins:  []string{"https://studio.example.com"},
		WebSessionStore: NewMemoryWebSessionStore(),
		Authenticator: missionFnAuth{fn: func(_ context.Context, _ *http.Request) (auth.Principal, error) {
			return auth.Principal{
				ID:          currentUser,
				Email:       currentUser,
				Kind:        auth.PrincipalHuman,
				Channel:     auth.ChannelWebInteractive,
				AuthTime:    time.Now().UTC(),
				GlobalRoles: []string{"engineer"},
			}, nil
		}},
	})
	mux := http.NewServeMux()
	srv.Register(mux)

	// Reject malformed / open-redirect returnTo values.
	for _, bad := range []string{`https://evil.com/ui/`, `//evil.com/ui/`, `/ui/\evil.com`, `/ui/../admin`, `/other`} {
		req := httptest.NewRequest(http.MethodPost, "/auth/web/step-up", strings.NewReader(`{"returnTo":`+jsonQuote(bad)+`}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Origin", "https://studio.example.com")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for bad returnTo %q, got %d", bad, rec.Code)
		}
	}

	// Valid initiation returns nonce and authorizationUrl.
	initReq := httptest.NewRequest(http.MethodPost, "/auth/web/step-up", strings.NewReader(`{"returnTo":"/ui/p/ext/hub","amr":"passkey"}`))
	initReq.Header.Set("Content-Type", "application/json")
	initReq.Header.Set("Sec-Fetch-Site", "same-origin")
	initReq.Header.Set("Origin", "https://studio.example.com")
	initRec := httptest.NewRecorder()
	mux.ServeHTTP(initRec, initReq)
	if initRec.Code != http.StatusOK {
		t.Fatalf("expected 200 initiating step-up, got %d body=%s", initRec.Code, initRec.Body.String())
	}
	var out struct {
		AuthorizationURL string `json:"authorizationUrl"`
		Nonce            string `json:"nonce"`
	}
	if err := json.Unmarshal(initRec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if out.Nonce == "" || !strings.Contains(out.AuthorizationURL, "max_age=0") {
		t.Fatalf("unexpected step-up payload: %+v", out)
	}

	// Callback with wrong sub must fail closed.
	currentUser = "mallory@example.com"
	badCb := httptest.NewRecorder()
	mux.ServeHTTP(badCb, httptest.NewRequest(http.MethodGet, "/auth/web/step-up/callback?nonce="+out.Nonce, nil))
	if badCb.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on mismatched sub, got %d", badCb.Code)
	}

	// Re-initiate and complete callback with matching sub.
	currentUser = "alice@example.com"
	initReq2 := httptest.NewRequest(http.MethodPost, "/auth/web/step-up", strings.NewReader(`{"returnTo":"/ui/inbox"}`))
	initReq2.Header.Set("Content-Type", "application/json")
	initReq2.Header.Set("Sec-Fetch-Site", "same-origin")
	initReq2.Header.Set("Origin", "https://studio.example.com")
	initRec2 := httptest.NewRecorder()
	mux.ServeHTTP(initRec2, initReq2)
	_ = json.Unmarshal(initRec2.Body.Bytes(), &out)

	cbRec := httptest.NewRecorder()
	mux.ServeHTTP(cbRec, httptest.NewRequest(http.MethodGet, "/auth/web/step-up/callback?nonce="+out.Nonce, nil))
	if cbRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on matching callback, got %d", cbRec.Code)
	}
	if strings.Contains(cbRec.Body.String(), "<script>") {
		t.Fatalf("callback HTML must not contain inline <script>: %s", cbRec.Body.String())
	}
	if cbRec.Header().Get("Cross-Origin-Opener-Policy") != "same-origin" {
		t.Fatalf("expected COOP: same-origin")
	}
	foundCookie := false
	for _, c := range cbRec.Result().Cookies() {
		if c.Name == HostStepUpCookieName && c.HttpOnly && c.Secure && c.SameSite == http.SameSiteStrictMode {
			foundCookie = true
		}
	}
	if !foundCookie {
		t.Fatalf("expected host-only Secure HttpOnly SameSite=Strict %s cookie", HostStepUpCookieName)
	}

	// Script endpoint serves BroadcastChannel notifier cleanly.
	jsRec := httptest.NewRecorder()
	mux.ServeHTTP(jsRec, httptest.NewRequest(http.MethodGet, "/auth/web/step-up/callback.js", nil))
	if jsRec.Code != http.StatusOK || !strings.Contains(jsRec.Body.String(), "BroadcastChannel") {
		t.Fatalf("unexpected callback.js response: %d %s", jsRec.Code, jsRec.Body.String())
	}
}

func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
