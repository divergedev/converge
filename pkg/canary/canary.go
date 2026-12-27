package canary

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/divergedev/converge/pkg/activities"
)

const defaultCircuitCacheTTL = 5 * time.Second

// Reverter opens an automated revert change request for a degraded merge commit.
type Reverter interface {
	CreateRevertChange(ctx context.Context, repoPath, commitSHA, targetBranch, reason string) (string, error)
}

// CircuitState captures the live canary circuit-breaker status.
type CircuitState struct {
	Tripped   bool      `json:"tripped"`
	Reason    string    `json:"reason,omitempty"`
	UpdatedAt time.Time `json:"updatedAt,omitempty"`
}

// CircuitStateStore persists canary circuit-breaker state across worker replicas.
type CircuitStateStore interface {
	LoadCircuitState(ctx context.Context) (CircuitState, error)
	SaveCircuitState(ctx context.Context, state CircuitState) error
}

// CircuitBreakerFlags wraps an inner ControlFlagsProvider and forces AutoMergePaused=true
// fail-closed whenever a canary webhook trips the circuit breaker (locally or via Store).
type CircuitBreakerFlags struct {
	Inner    activities.ControlFlagsProvider
	Store    CircuitStateStore
	CacheTTL time.Duration
	Now      func() time.Time

	syncMu    sync.Mutex
	mu        sync.RWMutex
	tripped   bool
	reason    string
	updatedAt time.Time
	synced    bool
	lastSync  time.Time
}

var _ activities.ControlFlagsProvider = (*CircuitBreakerFlags)(nil)

func (c *CircuitBreakerFlags) nowUTC() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func (c *CircuitBreakerFlags) cacheTTL() time.Duration {
	if c.CacheTTL > 0 {
		return c.CacheTTL
	}
	return defaultCircuitCacheTTL
}

// Trip activates the auto-merge circuit breaker with reason.
func (c *CircuitBreakerFlags) Trip(reason string) {
	_ = c.TripContext(context.Background(), reason)
}

// TripContext activates the auto-merge circuit breaker with reason and persists it to Store when configured.
// Local fail-closed state remains tripped even if Store persistence fails.
func (c *CircuitBreakerFlags) TripContext(ctx context.Context, reason string) error {
	now := c.nowUTC()
	trimmed := strings.TrimSpace(reason)

	c.mu.Lock()
	c.tripped = true
	c.reason = trimmed
	c.updatedAt = now
	c.synced = true
	c.lastSync = now
	state := CircuitState{
		Tripped:   true,
		Reason:    trimmed,
		UpdatedAt: now,
	}
	c.mu.Unlock()

	if c.Store != nil {
		return c.Store.SaveCircuitState(ctx, state)
	}
	return nil
}

// Reset clears the tripped circuit-breaker state.
func (c *CircuitBreakerFlags) Reset() {
	_ = c.ResetContext(context.Background())
}

// ResetContext persists a cleared circuit-breaker state before clearing local state (fail-closed on Store error).
func (c *CircuitBreakerFlags) ResetContext(ctx context.Context) error {
	now := c.nowUTC()
	state := CircuitState{
		Tripped:   false,
		UpdatedAt: now,
	}
	if c.Store != nil {
		if err := c.Store.SaveCircuitState(ctx, state); err != nil {
			return err
		}
	}

	c.mu.Lock()
	c.tripped = false
	c.reason = ""
	c.updatedAt = now
	c.synced = true
	c.lastSync = now
	c.mu.Unlock()
	return nil
}

// Status returns the cached in-memory circuit-breaker state.
func (c *CircuitBreakerFlags) Status() CircuitState {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return CircuitState{
		Tripped:   c.tripped,
		Reason:    c.reason,
		UpdatedAt: c.updatedAt,
	}
}

// StatusContext refreshes from Store if stale and returns the current circuit-breaker state.
func (c *CircuitBreakerFlags) StatusContext(ctx context.Context) (CircuitState, error) {
	if err := c.syncFromStore(ctx, false); err != nil {
		return c.Status(), err
	}
	return c.Status(), nil
}

func (c *CircuitBreakerFlags) isCacheFresh() bool {
	c.mu.RLock()
	fresh := c.synced && c.nowUTC().Sub(c.lastSync) < c.cacheTTL()
	c.mu.RUnlock()
	return fresh
}

func (c *CircuitBreakerFlags) syncFromStore(ctx context.Context, force bool) error {
	if c.Store == nil {
		return nil
	}
	if !force && c.isCacheFresh() {
		return nil
	}

	c.syncMu.Lock()
	defer c.syncMu.Unlock()

	if !force && c.isCacheFresh() {
		return nil
	}

	storeState, err := c.Store.LoadCircuitState(ctx)
	if err != nil {
		return err
	}

	now := c.nowUTC()
	c.mu.Lock()
	defer c.mu.Unlock()

	keepLocal := c.synced && ((!c.updatedAt.IsZero() && !storeState.UpdatedAt.IsZero() && storeState.UpdatedAt.Before(c.updatedAt)) ||
		(storeState.UpdatedAt.IsZero() && c.tripped && !storeState.Tripped))
	if !keepLocal {
		c.tripped = storeState.Tripped
		c.reason = strings.TrimSpace(storeState.Reason)
		c.updatedAt = storeState.UpdatedAt
	}
	c.synced = true
	c.lastSync = now
	return nil
}

// GetControlFlags reads Inner flags, refreshes from Store when configured, and enforces AutoMergePaused when tripped.
func (c *CircuitBreakerFlags) GetControlFlags(ctx context.Context) (activities.ControlFlags, error) {
	var flags activities.ControlFlags
	if c.Inner != nil {
		inner, err := c.Inner.GetControlFlags(ctx)
		if err != nil {
			return activities.ControlFlags{Paused: true, AutoMergePaused: true}, err
		}
		flags = inner
	}
	if err := c.syncFromStore(ctx, false); err != nil {
		flags.AutoMergePaused = true
		return flags, err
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

// WebhookConfig configures the /webhooks/canary handler.
type WebhookConfig struct {
	AuthToken            string
	Breaker              *CircuitBreakerFlags
	Reverter             Reverter
	ChangedFilesProvider func(ctx context.Context, repoPath, commitSHA string) ([]string, error)
}

// WebhookHandler receives post-merge canary degradation webhooks (POST), exposes
// live circuit-breaker status (GET), and supports operator reset (DELETE).
type WebhookHandler struct {
	cfg WebhookConfig
}

// NewWebhookHandler constructs a WebhookHandler.
func NewWebhookHandler(cfg WebhookConfig) *WebhookHandler {
	return &WebhookHandler{cfg: cfg}
}

func (h *WebhookHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodPost, http.MethodDelete:
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.authorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	switch r.Method {
	case http.MethodGet:
		if h.cfg.Breaker == nil {
			writeJSON(w, http.StatusOK, CircuitState{})
			return
		}
		st, err := h.cfg.Breaker.StatusContext(r.Context())
		if err != nil {
			http.Error(w, "load circuit breaker failed: "+err.Error(), http.StatusBadGateway)
			return
		}
		writeJSON(w, http.StatusOK, st)
		return
	case http.MethodDelete:
		if h.cfg.Breaker != nil {
			if err := h.cfg.Breaker.ResetContext(r.Context()); err != nil {
				http.Error(w, "reset circuit breaker failed: "+err.Error(), http.StatusBadGateway)
				return
			}
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"circuitTripped": false,
		})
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
		if err := h.cfg.Breaker.TripContext(r.Context(), ev.Reason); err != nil {
			http.Error(w, "persist circuit breaker failed: "+err.Error(), http.StatusBadGateway)
			return
		}
	}

	var revertChangeID string
	var revertBlockedReason string
	reverted := false
	if h.cfg.ChangedFilesProvider != nil {
		files, err := h.cfg.ChangedFilesProvider(r.Context(), ev.RepoPath, ev.MergedSHA)
		if err != nil {
			http.Error(w, "inspect changed files failed: "+err.Error(), http.StatusBadGateway)
			return
		}
		if err := GuardRevertCommit(files); err != nil {
			if errors.Is(err, ErrSchemaMigrationPresent) {
				revertBlockedReason = RevertBlockedReasonSchemaMigration
			} else {
				http.Error(w, "revert guard failed: "+err.Error(), http.StatusBadGateway)
				return
			}
		}
	}
	if revertBlockedReason == "" && h.cfg.Reverter != nil {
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

	resp := map[string]interface{}{
		"reverted":       reverted,
		"revertChangeId": revertChangeID,
		"circuitTripped": h.cfg.Breaker != nil,
	}
	if revertBlockedReason != "" {
		resp["revertBlockedReason"] = revertBlockedReason
	}
	writeJSON(w, http.StatusAccepted, resp)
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
