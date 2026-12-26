package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/remotemodule"
)

const (
	HostSessionCookieName = "__Host-converge_session"
	HostStepUpCookieName  = "__Host-converge_stepup"
	webStepUpTTL          = 15 * time.Minute
	stepUpChallengeTTL    = 5 * time.Minute
)

// WebStepUpChallenge tracks a nonce- and sub-bound popup step-up flow.
type WebStepUpChallenge struct {
	Nonce     string
	Sub       string
	ReturnTo  string
	AMR       []string
	ExpiresAt time.Time
}

// WebSessionStore abstracts Valkey/Redis-backed host-only BFF step-up state.
type WebSessionStore interface {
	PutStepUpChallenge(ctx context.Context, ch WebStepUpChallenge) error
	ConsumeStepUpChallenge(ctx context.Context, nonce string) (WebStepUpChallenge, bool, error)
}

// MemoryWebSessionStore is an in-memory WebSessionStore for dev and unit tests.
type MemoryWebSessionStore struct {
	mu         sync.Mutex
	challenges map[string]WebStepUpChallenge
}

// NewMemoryWebSessionStore creates an initialized MemoryWebSessionStore.
func NewMemoryWebSessionStore() *MemoryWebSessionStore {
	return &MemoryWebSessionStore{challenges: make(map[string]WebStepUpChallenge)}
}

func (m *MemoryWebSessionStore) PutStepUpChallenge(_ context.Context, ch WebStepUpChallenge) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.challenges[ch.Nonce] = ch
	return nil
}

func (m *MemoryWebSessionStore) ConsumeStepUpChallenge(_ context.Context, nonce string) (WebStepUpChallenge, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ch, ok := m.challenges[nonce]
	if !ok {
		return WebStepUpChallenge{}, false, nil
	}
	delete(m.challenges, nonce)
	if time.Now().UTC().After(ch.ExpiresAt) {
		return WebStepUpChallenge{}, false, nil
	}
	return ch, true, nil
}

func isValidRelativeReturnTo(raw string) bool {
	if raw == "" || !strings.HasPrefix(raw, "/ui/") {
		return false
	}
	if strings.HasPrefix(raw, "//") || strings.Contains(raw, "\\") || strings.Contains(raw, "..") {
		return false
	}
	if strings.Contains(raw, "://") || strings.ContainsAny(raw, "\r\n\t\x00") {
		return false
	}
	return true
}

func randomNonce() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// WebStepUpHandler handles POST /auth/web/step-up, initiating a nonce+sub-bound popup step-up.
func (s *Server) WebStepUpHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			remotemodule.WriteError(w, http.StatusMethodNotAllowed, remotemodule.ErrorBody{
				Code:    "INVALID_ARGUMENT",
				Message: "POST required.",
			})
			return
		}
		if s.cfg.WebSessionStore == nil {
			remotemodule.WriteError(w, http.StatusNotImplemented, remotemodule.ErrorBody{
				Code:    "INTERNAL",
				Message: "Web step-up session store not configured.",
			})
			return
		}
		if sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); sfs != "same-origin" {
			remotemodule.WriteError(w, http.StatusForbidden, remotemodule.ErrorBody{
				Code:    "PERMISSION_DENIED",
				Message: "Sec-Fetch-Site must be same-origin.",
			})
			return
		}
		if !isAllowedOriginHeader(r.Header.Get("Origin"), r, s.cfg.AllowedOrigins) {
			remotemodule.WriteError(w, http.StatusForbidden, remotemodule.ErrorBody{
				Code:    "PERMISSION_DENIED",
				Message: "Origin header mismatch.",
			})
			return
		}
		p, authFail := s.authenticateHTTPRequest(r.Context(), r)
		if authFail != nil {
			remotemodule.WriteError(w, authFail.httpStatus, remotemodule.ErrorBody{
				Code:    authFail.code,
				Message: authFail.err.Error(),
			})
			return
		}
		if p.Kind != auth.PrincipalHuman || p.Channel == auth.ChannelAgentOBO {
			remotemodule.WriteError(w, http.StatusForbidden, remotemodule.ErrorBody{
				Code:    "PERMISSION_DENIED",
				Message: "Interactive human session required.",
			})
			return
		}

		var body struct {
			ReturnTo string `json:"returnTo"`
			AMR      string `json:"amr"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
			remotemodule.WriteError(w, http.StatusBadRequest, remotemodule.ErrorBody{
				Code:    "INVALID_ARGUMENT",
				Message: "Invalid JSON body.",
			})
			return
		}
		returnTo := strings.TrimSpace(body.ReturnTo)
		if returnTo == "" {
			returnTo = "/ui/inbox"
		}
		if !isValidRelativeReturnTo(returnTo) {
			remotemodule.WriteError(w, http.StatusBadRequest, remotemodule.ErrorBody{
				Code:    "INVALID_ARGUMENT",
				Message: "returnTo must be a strict relative /ui/... path.",
			})
			return
		}

		nonce, err := randomNonce()
		if err != nil {
			remotemodule.WriteError(w, http.StatusInternalServerError, remotemodule.ErrorBody{
				Code:    "INTERNAL",
				Message: "Failed to generate step-up nonce.",
			})
			return
		}
		var amr []string
		if strings.EqualFold(strings.TrimSpace(body.AMR), "passkey") {
			amr = []string{"hwk"}
		}
		if err := s.cfg.WebSessionStore.PutStepUpChallenge(r.Context(), WebStepUpChallenge{
			Nonce:     nonce,
			Sub:       p.ID,
			ReturnTo:  returnTo,
			AMR:       amr,
			ExpiresAt: time.Now().UTC().Add(stepUpChallengeTTL),
		}); err != nil {
			remotemodule.WriteError(w, http.StatusInternalServerError, remotemodule.ErrorBody{
				Code:    "INTERNAL",
				Message: "Failed to store step-up challenge.",
			})
			return
		}

		base := strings.TrimSpace(s.cfg.WebStepUpRedirectURL)
		if base == "" {
			base = "/auth/web/step-up/callback"
		}
		u, parseErr := url.Parse(base)
		if parseErr != nil {
			remotemodule.WriteError(w, http.StatusInternalServerError, remotemodule.ErrorBody{
				Code:    "INTERNAL",
				Message: "Invalid step-up redirect URL configuration.",
			})
			return
		}
		q := u.Query()
		q.Set("nonce", nonce)
		q.Set("prompt", "login")
		q.Set("max_age", "0")
		if len(amr) > 0 {
			q.Set("acr_values", "urn:ietf:params:oauth:acr:phishing-resistant")
		}
		u.RawQuery = q.Encode()

		remotemodule.WriteJSON(w, http.StatusOK, map[string]string{
			"authorizationUrl": u.String(),
			"nonce":            nonce,
		})
	})
}

// WebStepUpCallbackHandler completes GET /auth/web/step-up/callback, binds nonce+sub,
// sets a host-only __Host-converge_stepup cookie, and renders strict-CSP HTML that notifies
// the opener via same-origin BroadcastChannel (zero inline <script>).
func (s *Server) WebStepUpCallbackHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")

		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if s.cfg.WebSessionStore == nil {
			http.Error(w, "step-up not configured", http.StatusNotImplemented)
			return
		}
		nonce := strings.TrimSpace(r.URL.Query().Get("nonce"))
		if nonce == "" {
			http.Error(w, "missing nonce", http.StatusBadRequest)
			return
		}
		p, authFail := s.authenticateHTTPRequest(r.Context(), r)
		if authFail != nil {
			http.Error(w, "unauthorized", authFail.httpStatus)
			return
		}
		ch, ok, err := s.cfg.WebSessionStore.ConsumeStepUpChallenge(r.Context(), nonce)
		if err != nil || !ok || ch.Sub != p.ID {
			http.Error(w, "invalid or mismatched step-up challenge", http.StatusForbidden)
			return
		}

		http.SetCookie(w, &http.Cookie{
			Name:     HostStepUpCookieName,
			Value:    nonce,
			Path:     "/",
			HttpOnly: true,
			Secure:   true,
			SameSite: http.SameSiteStrictMode,
			MaxAge:   int(webStepUpTTL.Seconds()),
		})

		h.Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<!doctype html><html><head><title>Verification Complete</title><script src="/auth/web/step-up/callback.js"></script></head><body><p>Verification complete. You may close this window.</p></body></html>`))
	})
}

// WebStepUpCallbackScriptHandler serves the static strict-CSP callback script using BroadcastChannel.
func (s *Server) WebStepUpCallbackScriptHandler() http.Handler {
	const script = `(function(){try{var p=new URLSearchParams(window.location.search);var n=p.get('nonce')||'';if(typeof BroadcastChannel==='function'){var ch=new BroadcastChannel('remote-web-stepup-v1');ch.postMessage({type:'step_up_complete',nonce:n});ch.close();}window.close();}catch(e){}})();`
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Type", "text/javascript; charset=utf-8")
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(script))
	})
}
