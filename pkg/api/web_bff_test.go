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
	currentAuthTime := time.Now().UTC().Add(-20 * time.Minute)
	currentAMR := []string{"pwd"}
	const stepUpSecret = "step-up-hmac-secret-0123456789"
	srv := NewServer(Config{
		AllowedOrigins:       []string{"https://studio.example.com"},
		WebSessionStore:      NewMemoryWebSessionStore(),
		WebStepUpRedirectURL: "https://idp.example.com/oauth/authorize",
		WebStepUpHMACSecret:  stepUpSecret,
		Authenticator: missionFnAuth{fn: func(_ context.Context, _ *http.Request) (auth.Principal, error) {
			return auth.Principal{
				ID:          currentUser,
				Email:       currentUser,
				Kind:        auth.PrincipalHuman,
				Channel:     auth.ChannelWebInteractive,
				AuthTime:    currentAuthTime,
				AMR:         currentAMR,
				GlobalRoles: []string{"engineer"},
			}, nil
		}},
	})
	mux := http.NewServeMux()
	srv.Register(mux)

	// Reject malformed / open-redirect / encoded traversal returnTo values.
	for _, bad := range []string{`https://evil.com/ui/`, `//evil.com/ui/`, `/ui/\evil.com`, `/ui/../admin`, `/ui/%2e%2e/admin`, `/ui/%5cevil.com`, `/other`} {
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

	// Non-JSON Content-Type rejected with 415.
	badCT := httptest.NewRequest(http.MethodPost, "/auth/web/step-up", strings.NewReader(`{"returnTo":"/ui/inbox"}`))
	badCT.Header.Set("Content-Type", "text/plain")
	badCT.Header.Set("Sec-Fetch-Site", "same-origin")
	badCT.Header.Set("Origin", "https://studio.example.com")
	badCTRec := httptest.NewRecorder()
	mux.ServeHTTP(badCTRec, badCT)
	if badCTRec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 on text/plain, got %d", badCTRec.Code)
	}

	// Valid initiation returns external HTTPS IdP authorizationUrl and nonce.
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
	if out.Nonce == "" || !strings.HasPrefix(out.AuthorizationURL, "https://idp.example.com/oauth/authorize") || !strings.Contains(out.AuthorizationURL, "max_age=0") {
		t.Fatalf("unexpected step-up payload: %+v", out)
	}

	// Callback with wrong sub must fail closed.
	currentUser = "mallory@example.com"
	currentAuthTime = time.Now().UTC().Add(time.Second)
	currentAMR = []string{"hwk"}
	badCb := httptest.NewRecorder()
	mux.ServeHTTP(badCb, httptest.NewRequest(http.MethodGet, "/auth/web/step-up/callback?nonce="+out.Nonce, nil))
	if badCb.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on mismatched sub, got %d", badCb.Code)
	}

	// Callback with stale auth_time (< challenge.IssuedAt) must fail closed.
	currentUser = "alice@example.com"
	currentAuthTime = time.Now().UTC().Add(-10 * time.Minute)
	currentAMR = []string{"hwk"}
	initReqStale := httptest.NewRequest(http.MethodPost, "/auth/web/step-up", strings.NewReader(`{"returnTo":"/ui/inbox","amr":"passkey"}`))
	initReqStale.Header.Set("Content-Type", "application/json")
	initReqStale.Header.Set("Sec-Fetch-Site", "same-origin")
	initReqStale.Header.Set("Origin", "https://studio.example.com")
	initRecStale := httptest.NewRecorder()
	mux.ServeHTTP(initRecStale, initReqStale)
	_ = json.Unmarshal(initRecStale.Body.Bytes(), &out)
	staleCb := httptest.NewRecorder()
	mux.ServeHTTP(staleCb, httptest.NewRequest(http.MethodGet, "/auth/web/step-up/callback?nonce="+out.Nonce, nil))
	if staleCb.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on stale auth_time, got %d", staleCb.Code)
	}

	// Callback missing hardware passkey AMR must fail closed on passkey challenge.
	initReqNoHWK := httptest.NewRequest(http.MethodPost, "/auth/web/step-up", strings.NewReader(`{"returnTo":"/ui/inbox","amr":"passkey"}`))
	initReqNoHWK.Header.Set("Content-Type", "application/json")
	initReqNoHWK.Header.Set("Sec-Fetch-Site", "same-origin")
	initReqNoHWK.Header.Set("Origin", "https://studio.example.com")
	initRecNoHWK := httptest.NewRecorder()
	mux.ServeHTTP(initRecNoHWK, initReqNoHWK)
	_ = json.Unmarshal(initRecNoHWK.Body.Bytes(), &out)
	currentAuthTime = time.Now().UTC().Add(time.Second)
	currentAMR = []string{"pwd"}
	noHwkCb := httptest.NewRecorder()
	mux.ServeHTTP(noHwkCb, httptest.NewRequest(http.MethodGet, "/auth/web/step-up/callback?nonce="+out.Nonce, nil))
	if noHwkCb.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on missing hwk AMR, got %d", noHwkCb.Code)
	}

	// Fresh auth_time + hwk mints signed __Host-converge_stepup cookie verified by verifyStepUpCookie.
	initReq2 := httptest.NewRequest(http.MethodPost, "/auth/web/step-up", strings.NewReader(`{"returnTo":"/ui/inbox","amr":"passkey"}`))
	initReq2.Header.Set("Content-Type", "application/json")
	initReq2.Header.Set("Sec-Fetch-Site", "same-origin")
	initReq2.Header.Set("Origin", "https://studio.example.com")
	initRec2 := httptest.NewRecorder()
	mux.ServeHTTP(initRec2, initReq2)
	_ = json.Unmarshal(initRec2.Body.Bytes(), &out)

	currentAuthTime = time.Now().UTC().Add(time.Second)
	currentAMR = []string{"hwk"}
	cbRec := httptest.NewRecorder()
	mux.ServeHTTP(cbRec, httptest.NewRequest(http.MethodGet, "/auth/web/step-up/callback?nonce="+out.Nonce, nil))
	if cbRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on matching fresh passkey callback, got %d body=%s", cbRec.Code, cbRec.Body.String())
	}
	if strings.Contains(cbRec.Body.String(), "<script>") {
		t.Fatalf("callback HTML must not contain inline <script>: %s", cbRec.Body.String())
	}
	if cbRec.Header().Get("Cross-Origin-Opener-Policy") != "same-origin" {
		t.Fatalf("expected COOP: same-origin")
	}
	var stepUpCookie *http.Cookie
	for _, c := range cbRec.Result().Cookies() {
		if c.Name == HostStepUpCookieName && c.HttpOnly && c.Secure && c.SameSite == http.SameSiteStrictMode {
			stepUpCookie = c
		}
	}
	if stepUpCookie == nil {
		t.Fatalf("expected host-only Secure HttpOnly SameSite=Strict %s cookie", HostStepUpCookieName)
	}
	verifyReq := httptest.NewRequest(http.MethodPost, "/ext/spend/v1alpha1/action", nil)
	verifyReq.AddCookie(stepUpCookie)
	if _, amr, ok := srv.verifyStepUpCookie(verifyReq, "alice@example.com", time.Now().UTC()); !ok || len(amr) == 0 || amr[0] != "hwk" {
		t.Fatalf("expected signed step-up cookie verification to pass, ok=%v amr=%v", ok, amr)
	}
	if _, _, ok := srv.verifyStepUpCookie(verifyReq, "mallory@example.com", time.Now().UTC()); ok {
		t.Fatalf("expected step-up cookie rejected for different sub")
	}

	// Script endpoint serves BroadcastChannel notifier cleanly.
	jsRec := httptest.NewRecorder()
	mux.ServeHTTP(jsRec, httptest.NewRequest(http.MethodGet, "/auth/web/step-up/callback.js", nil))
	if jsRec.Code != http.StatusOK || !strings.Contains(jsRec.Body.String(), "BroadcastChannel") {
		t.Fatalf("unexpected callback.js response: %d %s", jsRec.Code, jsRec.Body.String())
	}
}

func TestWebStepUpSameSecondAuthTimeAndHumanScope(t *testing.T) {
	currentKind := auth.PrincipalHuman
	currentChannel := auth.ChannelWebInteractive
	currentAuthTime := time.Now().UTC().Truncate(time.Second)
	srv := NewServer(Config{
		AllowedOrigins:       []string{"https://studio.example.com"},
		WebSessionStore:      NewMemoryWebSessionStore(),
		WebStepUpRedirectURL: "https://idp.example.com/oauth/authorize",
		WebStepUpHMACSecret:  "step-up-hmac-secret-0123456789",
		Authenticator: missionFnAuth{fn: func(_ context.Context, _ *http.Request) (auth.Principal, error) {
			return auth.Principal{
				ID:          "alice@example.com",
				Email:       "alice@example.com",
				Kind:        currentKind,
				Channel:     currentChannel,
				AuthTime:    currentAuthTime,
				AMR:         []string{"hwk"},
				GlobalRoles: []string{"engineer"},
			}, nil
		}},
	})
	mux := http.NewServeMux()
	srv.Register(mux)

	initChallenge := func() string {
		req := httptest.NewRequest(http.MethodPost, "/auth/web/step-up", strings.NewReader(`{"returnTo":"/ui/inbox","amr":"passkey"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Origin", "https://studio.example.com")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 initiating step-up, got %d body=%s", rec.Code, rec.Body.String())
		}
		var out struct {
			Nonce string `json:"nonce"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out.Nonce
	}

	// Same-second Unix auth_time (truncated to time.Second) must pass callback.
	sameSecNonce := initChallenge()
	currentAuthTime = time.Now().UTC().Truncate(time.Second)
	cbSame := httptest.NewRecorder()
	mux.ServeHTTP(cbSame, httptest.NewRequest(http.MethodGet, "/auth/web/step-up/callback?nonce="+sameSecNonce, nil))
	if cbSame.Code != http.StatusOK {
		t.Fatalf("expected 200 for same-second auth_time, got %d body=%s", cbSame.Code, cbSame.Body.String())
	}

	// Non-human / ChannelAgentOBO callback must fail closed with 403.
	agentNonce := initChallenge()
	currentKind = auth.PrincipalService
	currentChannel = auth.ChannelAgentOBO
	cbAgent := httptest.NewRecorder()
	mux.ServeHTTP(cbAgent, httptest.NewRequest(http.MethodGet, "/auth/web/step-up/callback?nonce="+agentNonce, nil))
	if cbAgent.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for AgentOBO step-up callback, got %d", cbAgent.Code)
	}
}

func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
