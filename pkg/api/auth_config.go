package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
)

var defaultAuthDiscoveryScopes = []string{"openid", "profile", "email", "offline_access"}

// AuthDiscoveryConfig exposes public, non-secret OIDC discovery metadata for native
// and desktop clients bootstrapping PKCE authentication against this cell.
type AuthDiscoveryConfig struct {
	Issuer            string   `json:"issuer"`
	CellID            string   `json:"cellId,omitempty"`
	EnvironmentTier   string   `json:"environmentTier,omitempty"`
	ResponseMode      string   `json:"responseMode,omitempty"`
	MobileClientID    string   `json:"mobileClientId,omitempty"`
	CLIClientID       string   `json:"cliClientId,omitempty"`
	Scopes            []string `json:"scopes,omitempty"`
	CellRegion        string   `json:"cellRegion,omitempty"`
	DisplayName       string   `json:"displayName,omitempty"`
	WebBaseURL        string   `json:"webBaseUrl,omitempty"`
	APIBaseURL        string   `json:"apiBaseUrl,omitempty"`
	RedirectURI       string   `json:"redirectUri,omitempty"`
	UniversalLinkHost string   `json:"universalLinkHost,omitempty"`
	APIVersion        string   `json:"apiVersion,omitempty"`
	Features          []string `json:"features,omitempty"`
}

// AuthConfigHandler serves unauthenticated GET/HEAD /auth/config discovery JSON when configured.
func (s *Server) AuthConfigHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		if s.cfg.AuthDiscovery == nil || strings.TrimSpace(s.cfg.AuthDiscovery.Issuer) == "" {
			http.NotFound(w, r)
			return
		}

		cfg := *s.cfg.AuthDiscovery
		cfg.Issuer = strings.TrimSpace(cfg.Issuer)
		if len(cfg.Scopes) == 0 {
			cfg.Scopes = slices.Clone(defaultAuthDiscoveryScopes)
		} else {
			cfg.Scopes = slices.Clone(cfg.Scopes)
		}
		if strings.TrimSpace(cfg.CellRegion) == "" {
			cfg.CellRegion = s.cellRegion()
		}
		if len(cfg.Features) > 0 {
			cfg.Features = slices.Clone(cfg.Features)
		}

		body, err := json.Marshal(cfg)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to encode auth config"})
			return
		}

		h := w.Header()
		h.Set("Content-Type", "application/json; charset=utf-8")
		h.Set("Cache-Control", "public, max-age=300")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(body)
		_, _ = w.Write([]byte("\n"))
	})
}
