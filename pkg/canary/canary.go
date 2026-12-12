package canary

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"
	"sync"

	"github.com/divergedev/converge/pkg/activities"
)

// Reverter opens an automated revert change request for a degraded merge commit.
type Reverter interface {
	CreateRevertChange(ctx context.Context, repoPath, commitSHA, targetBranch, reason string) (string, error)
}

// CircuitState captures the live canary circuit-breaker status.
type CircuitState struct {
	Tripped bool   `json:"tripped"`
	Reason  string `json:"reason,omitempty"`
}

// CircuitBreakerFlags wraps an inner ControlFlagsProvider and forces AutoMergePaused=true
// fail-closed whenever a canary webhook trips the circuit breaker.
type CircuitBreakerFlags struct {
	Inner activities.ControlFlagsProvider

	mu      sync.RWMutex
	tripped bool
	reason  string
}

var _ activities.ControlFlagsProvider = (*CircuitBreakerFlags)(nil)

// Trip activates the auto-merge circuit breaker with reason.
func (c *CircuitBreakerFlags) Trip(reason string) {
	c.mu.Lock()
	c.tripped = true
	c.reason = strings.TrimSpace(reason)
	c.mu.Unlock()
}

// Reset clears the tripped circuit-breaker state.
func (c *CircuitBreakerFlags) Reset() {
	c.mu.Lock()
	c.tripped = false
	c.reason = ""
	c.mu.Unlock()
}

// Status returns the current circuit-breaker state.
func (c *CircuitBreakerFlags) Status() CircuitState {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return CircuitState{Tripped: c.tripped, Reason: c.reason}
}

// GetControlFlags reads Inner flags and enforces AutoMergePaused when tripped.
func (c *CircuitBreakerFlags) GetControlFlags(ctx context.Context) (activities.ControlFlags, error) {
	var flags activities.ControlFlags
	if c.Inner != nil {
		inner, err := c.Inner.GetControlFlags(ctx)
		if err != nil {
			c.mu.RLock()
			_ = c.tripped
			c.mu.RUnlock()
			return activities.ControlFlags{Paused: true, AutoMergePaused: true}, err
		}
		flags = inner
	}
	c.mu.RLock()
	if c.tripped {
		flags.AutoMergePaused = true
	}
	c.mu.RUnlock()
	return flags, nil
}

// Event describes a post-merge rollout or canary alert payload.
type Event struct {
	RepoPath     string `json:"repoPath"`
	MergedSHA    string `json:"mergedSha"`
	TargetBranch string `json:"targetBranch,omitempty"`
	Environment  string `json:"environment,omitempty"`
	Severity     string `json:"severity"`
	Reason       string `json:"reason"`
}

// WebhookConfig configures the POST /webhooks/canary handler.
type WebhookConfig struct {
	AuthToken string
	Breaker   *CircuitBreakerFlags
	Reverter  Reverter
}

// WebhookHandler receives post-merge canary degradation webhooks, trips the factory
// circuit breaker, and opens a revert change request via Reverter.
type WebhookHandler struct {
	cfg WebhookConfig
}

// NewWebhookHandler constructs a WebhookHandler.
func NewWebhookHandler(cfg WebhookConfig) *WebhookHandler {
	return &WebhookHandler{cfg: cfg}
}

func (h *WebhookHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.authorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	var ev Event
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
		http.Error(w, "invalid canary JSON payload", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(ev.RepoPath) == "" || strings.TrimSpace(ev.MergedSHA) == "" {
		http.Error(w, "repoPath and mergedSha are required", http.StatusBadRequest)
		return
	}

	sev := strings.ToLower(strings.TrimSpace(ev.Severity))
	if sev != "critical" && sev != "degraded" {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"reverted":       false,
			"circuitTripped": false,
		})
		return
	}

	if h.cfg.Breaker != nil {
		h.cfg.Breaker.Trip(ev.Reason)
	}

	var revertChangeID string
	reverted := false
	if h.cfg.Reverter != nil {
		target := strings.TrimSpace(ev.TargetBranch)
		if target == "" {
			target = "main"
		}
		id, err := h.cfg.Reverter.CreateRevertChange(r.Context(), ev.RepoPath, ev.MergedSHA, target, ev.Reason)
		if err != nil {
			http.Error(w, "create revert change failed: "+err.Error(), http.StatusBadGateway)
			return
		}
		revertChangeID = id
		reverted = true
	}

	writeJSON(w, http.StatusAccepted, map[string]interface{}{
		"reverted":       reverted,
		"revertChangeId": revertChangeID,
		"circuitTripped": h.cfg.Breaker != nil,
	})
}

func (h *WebhookHandler) authorized(r *http.Request) bool {
	expected := strings.TrimSpace(h.cfg.AuthToken)
	if expected == "" {
		return false
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	fields := strings.Fields(auth)
	if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(fields[1]), []byte(expected)) == 1
}

func writeJSON(w http.ResponseWriter, status int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
