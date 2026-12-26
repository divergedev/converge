package api

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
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
	IssuedAt  time.Time
	ExpiresAt time.Time
}

type signedStepUpPayload struct {
	Sub      string   `json:"sub"`
	AuthTime int64    `json:"authTime"`
	AMR      []string `json:"amr,omitempty"`
	Exp      int64    `json:"exp"`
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
	lower := strings.ToLower(raw)
	if strings.HasPrefix(raw, "//") || strings.Contains(raw, "\\") || strings.Contains(raw, "..") {
		return false
	}
	if strings.Contains(lower, "%2e") || strings.Contains(lower, "%5c") || strings.Contains(lower, "%2f") {
		return false
	}
	if strings.Contains(raw, "://") || strings.ContainsAny(raw, "\r\n\t\x00") {
		return false
	}
	return true
}

func hasHardwarePasskeyAMR(amr []string) bool {
	for _, a := range amr {
		switch strings.ToLower(strings.TrimSpace(a)) {
		case "hwk", "fido", "passkey", "webauthn":
			return true
		}
	}
	return false
}

func signStepUpCookieValue(secret string, p auth.Principal, now time.Time) (string, error) {
	raw, err := json.Marshal(signedStepUpPayload{
		Sub:      p.ID,
		AuthTime: p.AuthTime.UTC().Unix(),
		AMR:      p.AMR,
		Exp:      now.UTC().Add(webStepUpTTL).Unix(),
	})
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(raw)
	return base64.RawURLEncoding.EncodeToString(raw) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func (s *Server) verifyStepUpCookie(r *http.Request, expectedSub string, now time.Time) (time.Time, []string, bool) {
	secret := strings.TrimSpace(s.cfg.WebStepUpHMACSecret)
	if r == nil || secret == "" || strings.TrimSpace(expectedSub) == "" {
		return time.Time{}, nil, false
	}
	c, err := r.Cookie(HostStepUpCookieName)
	if err != nil || c == nil || c.Value == "" {
		return time.Time{}, nil, false
	}
	pB64, sigB64, ok := strings.Cut(c.Value, ".")
	if !ok || pB64 == "" || sigB64 == "" {
		return time.Time{}, nil, false
	}
	raw, err1 := base64.RawURLEncoding.DecodeString(pB64)
	gotSig, err2 := base64.RawURLEncoding.DecodeString(sigB64)
	if err1 != nil || err2 != nil {
		return time.Time{}, nil, false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(raw)
	if !hmac.Equal(gotSig, mac.Sum(nil)) {
		return time.Time{}, nil, false
	}
	var payload signedStepUpPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return time.Time{}, nil, false
	}
	if payload.Sub != expectedSub || payload.AuthTime <= 0 || now.UTC().Unix() > payload.Exp {
		return time.Time{}, nil, false
	}
	at := time.Unix(payload.AuthTime, 0).UTC()
	if at.After(now.UTC().Add(60 * time.Second)) {
		return time.Time{}, nil, false
	}
	return at, payload.AMR, true
}

func isValidExternalStepUpURL(raw string) (*url.URL, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, false
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" || u.User != nil {
		return nil, false
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, false
	}
	return u, true
}

func randomNonce() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// WebStepUpHandler handles POST /auth/web/step-up, initiating a nonce+sub-bound popup step-up
// against a configured external HTTPS IdP authorization endpoint.
func (s *Server) WebStepUpHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			remotemodule.WriteError(w, http.StatusMethodNotAllowed, remotemodule.ErrorBody{
				Code:    "INVALID_ARGUMENT",
				Message: "POST required.",
			})
			return
		}
		if s.cfg.WebSessionStore == nil || strings.TrimSpace(s.cfg.WebStepUpHMACSecret) == "" {
			remotemodule.WriteError(w, http.StatusNotImplemented, remotemodule.ErrorBody{
				Code:    "INTERNAL",
				Message: "Web step-up session store and signing secret are required.",
			})
			return
		}
		u, ok := isValidExternalStepUpURL(s.cfg.WebStepUpRedirectURL)
		if !ok {
			remotemodule.WriteError(w, http.StatusNotImplemented, remotemodule.ErrorBody{
				Code:    "INTERNAL",
				Message: "External HTTPS WebStepUpRedirectURL must be configured.",
			})
			return
		}
		if ct := strings.TrimSpace(r.Header.Get("Content-Type")); !remotemodule.JSONContentTypeRe.MatchString(ct) {
			remotemodule.WriteError(w, http.StatusUnsupportedMediaType, remotemodule.ErrorBody{
				Code:    "INVALID_ARGUMENT",
				Message: "Content-Type must be application/json.",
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
		now := time.Now().UTC().Truncate(time.Second)
		if err := s.cfg.WebSessionStore.PutStepUpChallenge(r.Context(), WebStepUpChallenge{
			Nonce:     nonce,
			Sub:       p.ID,
			ReturnTo:  returnTo,
			AMR:       amr,
			IssuedAt:  now,
			ExpiresAt: now.Add(stepUpChallengeTTL),
		}); err != nil {
			remotemodule.WriteError(w, http.StatusInternalServerError, remotemodule.ErrorBody{
				Code:    "INTERNAL",
				Message: "Failed to store step-up challenge.",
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
// verifies auth_time advanced post-challenge and required hardware passkey AMR,
// sets a signed host-only __Host-converge_stepup cookie, and renders strict-CSP HTML
// that notifies the opener via same-origin BroadcastChannel (zero inline <script>).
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
		secret := strings.TrimSpace(s.cfg.WebStepUpHMACSecret)
		if s.cfg.WebSessionStore == nil || secret == "" {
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
		if p.Kind != auth.PrincipalHuman || p.Channel == auth.ChannelAgentOBO {
			http.Error(w, "step-up requires an interactive human session", http.StatusForbidden)
			return
		}
		ch, ok, err := s.cfg.WebSessionStore.ConsumeStepUpChallenge(r.Context(), nonce)
		if err != nil || !ok || ch.Sub != p.ID {
			http.Error(w, "invalid or mismatched step-up challenge", http.StatusForbidden)
			return
		}
		now := time.Now().UTC()
		if p.AuthTime.IsZero() || p.AuthTime.UTC().Before(ch.IssuedAt.UTC()) || p.AuthTime.UTC().After(now.Add(60*time.Second)) {
			http.Error(w, "fresh authentication after challenge is required", http.StatusForbidden)
			return
		}
		if len(ch.AMR) > 0 && !hasHardwarePasskeyAMR(p.AMR) {
			http.Error(w, "phishing-resistant passkey verification required", http.StatusForbidden)
			return
		}
		cookieVal, err := signStepUpCookieValue(secret, p, now)
		if err != nil {
			http.Error(w, "failed to sign step-up assertion", http.StatusInternalServerError)
			return
		}

		http.SetCookie(w, &http.Cookie{
			Name:     HostStepUpCookieName,
			Value:    cookieVal,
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
