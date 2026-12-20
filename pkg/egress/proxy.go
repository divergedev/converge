package egress

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"
)

var (
	// ErrUnknownNonce indicates a missing, unknown, or revoked sandbox egress nonce.
	ErrUnknownNonce = errors.New("unknown or revoked egress nonce")
	// ErrBudgetExhausted indicates the run's allocated LLM spend ceiling has been reached.
	ErrBudgetExhausted = errors.New("task LLM budget exhausted")
	// ErrRunPaused indicates outbound LLM egress is temporarily paused for the run.
	ErrRunPaused = errors.New("task execution paused")
	// ErrDisallowedPath indicates a request targeted an unallowlisted API path or attempted traversal.
	ErrDisallowedPath = errors.New("disallowed egress path")
)

// BudgetEntry tracks a run's fail-closed LLM spend budget and active state.
type BudgetEntry struct {
	RunID       string    `json:"runId"`
	BudgetCents int       `json:"budgetCents"`
	SpentCents  int       `json:"spentCents"`
	Revoked     bool      `json:"revoked"`
	Paused      bool      `json:"paused,omitempty"`
	CreatedAt   time.Time `json:"createdAt"`
}

// NonceBudgetStore manages short-lived opaque nonces and per-run spend ceilings
// so zero-credential sandboxes never hold real LLM provider API keys.
type NonceBudgetStore struct {
	mu         sync.Mutex
	byRun      map[string]*BudgetEntry
	runNonce   map[string]string
	nonceToRun map[string]string
	pausedRuns map[string]bool
	nowFn      func() time.Time
}

// NewNonceBudgetStore initializes an empty thread-safe NonceBudgetStore.
func NewNonceBudgetStore() *NonceBudgetStore {
	return &NonceBudgetStore{
		byRun:      make(map[string]*BudgetEntry),
		runNonce:   make(map[string]string),
		nonceToRun: make(map[string]string),
		pausedRuns: make(map[string]bool),
		nowFn:      func() time.Time { return time.Now().UTC() },
	}
}

// SetRunPaused instantaneously pauses or resumes outbound LLM egress for runID.
// When paused is true, ValidateAndCharge returns ErrRunPaused without charging spend.
func (s *NonceBudgetStore) SetRunPaused(_ context.Context, runID string, paused bool) error {
	runID = strings.TrimSpace(runID)
	if runID == "" {
		return errors.New("runID is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pausedRuns == nil {
		s.pausedRuns = make(map[string]bool)
	}
	if paused {
		s.pausedRuns[runID] = true
		if entry, ok := s.byRun[runID]; ok {
			entry.Paused = true
		}
		return nil
	}
	delete(s.pausedRuns, runID)
	if entry, ok := s.byRun[runID]; ok {
		entry.Paused = false
	}
	return nil
}

// RefreshTaskBudget satisfies converge.BudgetRefresher by rotating the opaque nonce
// for runID (invalidating any dying prior-generation pod) while preserving cumulative spend.
func (s *NonceBudgetStore) RefreshTaskBudget(_ context.Context, runID string, totalLimitCents int) error {
	if strings.TrimSpace(runID) == "" {
		return errors.New("runID is required")
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return fmt.Errorf("generate nonce: %w", err)
	}
	nonce := hex.EncodeToString(raw)

	s.mu.Lock()
	defer s.mu.Unlock()

	if oldNonce, ok := s.runNonce[runID]; ok {
		delete(s.nonceToRun, oldNonce)
	}
	entry, ok := s.byRun[runID]
	if !ok {
		if totalLimitCents <= 0 {
			return fmt.Errorf("totalLimitCents must be positive, got %d", totalLimitCents)
		}
		entry = &BudgetEntry{
			RunID:       runID,
			BudgetCents: totalLimitCents,
			CreatedAt:   s.nowFn(),
		}
		s.byRun[runID] = entry
	} else {
		entry.Revoked = false
		entry.Paused = false
		if totalLimitCents > 0 {
			entry.BudgetCents = totalLimitCents
		}
	}
	delete(s.pausedRuns, runID)
	s.runNonce[runID] = nonce
	s.nonceToRun[nonce] = runID
	return nil
}

// CreateTaskBudget satisfies converge.BudgetManager by provisioning a fail-closed budget and opaque nonce.
func (s *NonceBudgetStore) CreateTaskBudget(ctx context.Context, runID string, cents int) error {
	_, err := s.MintTaskNonce(ctx, runID, cents)
	return err
}

// DeleteTaskBudget satisfies converge.BudgetManager by revoking and removing the run's opaque nonce.
func (s *NonceBudgetStore) DeleteTaskBudget(ctx context.Context, runID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if entry, ok := s.byRun[runID]; ok {
		entry.Revoked = true
		entry.Paused = false
	}
	delete(s.pausedRuns, runID)
	if nonce, ok := s.runNonce[runID]; ok {
		delete(s.nonceToRun, nonce)
		delete(s.runNonce, runID)
	}
	return nil
}

// MintTaskNonce creates or refreshes an opaque 256-bit nonce bound to runID and budgetCents.
func (s *NonceBudgetStore) MintTaskNonce(ctx context.Context, runID string, budgetCents int) (string, error) {
	if strings.TrimSpace(runID) == "" {
		return "", errors.New("runID is required")
	}
	if budgetCents <= 0 {
		return "", fmt.Errorf("budgetCents must be positive, got %d", budgetCents)
	}

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	nonce := hex.EncodeToString(raw)

	s.mu.Lock()
	defer s.mu.Unlock()

	if oldNonce, ok := s.runNonce[runID]; ok {
		delete(s.nonceToRun, oldNonce)
	}
	s.byRun[runID] = &BudgetEntry{
		RunID:       runID,
		BudgetCents: budgetCents,
		CreatedAt:   s.nowFn(),
	}
	s.runNonce[runID] = nonce
	s.nonceToRun[nonce] = runID
	return nonce, nil
}

// NonceForRun returns the currently active nonce for runID, if any.
func (s *NonceBudgetStore) NonceForRun(runID string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.runNonce[runID]
	return n, ok
}

// Snapshot returns a copy of the tracked budget entry for runID.
func (s *NonceBudgetStore) Snapshot(runID string) (BudgetEntry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.byRun[runID]
	if !ok {
		return BudgetEntry{}, false
	}
	return *e, true
}

// ValidateAndCharge verifies that nonce is active and atomically charges chargeCents
// if sufficient budget remains.
func (s *NonceBudgetStore) ValidateAndCharge(nonce string, chargeCents int) (BudgetEntry, error) {
	if nonce == "" {
		return BudgetEntry{}, ErrUnknownNonce
	}
	if chargeCents < 0 {
		return BudgetEntry{}, errors.New("chargeCents must be non-negative")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	runID, ok := s.nonceToRun[nonce]
	if !ok {
		return BudgetEntry{}, ErrUnknownNonce
	}
	entry, ok := s.byRun[runID]
	if !ok || entry.Revoked {
		return BudgetEntry{}, ErrUnknownNonce
	}
	if entry.Paused || s.pausedRuns[runID] {
		return *entry, ErrRunPaused
	}
	if entry.SpentCents+chargeCents > entry.BudgetCents {
		return *entry, ErrBudgetExhausted
	}
	entry.SpentCents += chargeCents
	return *entry, nil
}

// ProxyConfig configures an outbound LLM egress proxy with path allowlisting and nonce swapping.
type ProxyConfig struct {
	UpstreamURL         *url.URL
	UpstreamAPIKey      string
	UpstreamAuthHeader  string
	UpstreamAuthPrefix  string
	AllowedPathPrefixes []string
	StripHeaderPrefixes []string
	CostPerRequestCents int
	Store               *NonceBudgetStore
	Transport           http.RoundTripper
	OnRequest           func(status string)
}

// Proxy validates opaque sandbox nonces, enforces path and budget fences, swaps in the real
// upstream API credential, and forwards allowed requests to UpstreamURL.
type Proxy struct {
	cfg          ProxyConfig
	reverseProxy *httputil.ReverseProxy
}

// NewProxy constructs a validated Proxy handler.
func NewProxy(cfg ProxyConfig) (*Proxy, error) {
	if cfg.UpstreamURL == nil {
		return nil, errors.New("UpstreamURL is required")
	}
	if cfg.Store == nil {
		return nil, errors.New("store is required")
	}
	if len(cfg.AllowedPathPrefixes) == 0 {
		return nil, errors.New("AllowedPathPrefixes must not be empty")
	}
	if cfg.UpstreamAuthHeader == "" {
		cfg.UpstreamAuthHeader = "Authorization"
		if cfg.UpstreamAuthPrefix == "" {
			cfg.UpstreamAuthPrefix = "Bearer "
		}
	}
	if cfg.CostPerRequestCents <= 0 {
		cfg.CostPerRequestCents = 1
	}

	cleanPrefixes := make([]string, 0, len(cfg.AllowedPathPrefixes))
	for _, p := range cfg.AllowedPathPrefixes {
		if cleaned := path.Clean("/" + strings.TrimSpace(p)); cleaned != "" {
			cleanPrefixes = append(cleanPrefixes, cleaned)
		}
	}
	cfg.AllowedPathPrefixes = cleanPrefixes

	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(cfg.UpstreamURL)
			pr.Out.Host = cfg.UpstreamURL.Host
			pr.Out.Header.Del("Authorization")
			pr.Out.Header.Del("X-Api-Key")
			pr.Out.Header.Del("X-Goog-Api-Key")
			for name := range pr.Out.Header {
				lowerName := strings.ToLower(name)
				if strings.HasPrefix(lowerName, "x-converge-") {
					pr.Out.Header.Del(name)
					continue
				}
				for _, pref := range cfg.StripHeaderPrefixes {
					if pref != "" && strings.HasPrefix(lowerName, strings.ToLower(strings.TrimSpace(pref))) {
						pr.Out.Header.Del(name)
						break
					}
				}
			}
			if cfg.UpstreamAPIKey != "" {
				pr.Out.Header.Set(cfg.UpstreamAuthHeader, cfg.UpstreamAuthPrefix+cfg.UpstreamAPIKey)
			} else {
				pr.Out.Header.Del(cfg.UpstreamAuthHeader)
			}
		},
	}
	if cfg.Transport != nil {
		rp.Transport = cfg.Transport
	}

	return &Proxy{
		cfg:          cfg,
		reverseProxy: rp,
	}, nil
}

func (p *Proxy) recordStatus(status string) {
	if p.cfg.OnRequest != nil {
		p.cfg.OnRequest(status)
	}
}

// ServeHTTP enforces path allowlisting, nonce validation, and spend budgeting prior to proxying.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if !isPathAllowed(req.URL.Path, req.URL.EscapedPath(), p.cfg.AllowedPathPrefixes) {
		p.recordStatus("403")
		http.Error(w, ErrDisallowedPath.Error(), http.StatusForbidden)
		return
	}

	nonce, ok := extractNonce(req)
	if !ok {
		p.recordStatus("401")
		http.Error(w, ErrUnknownNonce.Error(), http.StatusUnauthorized)
		return
	}

	if _, err := p.cfg.Store.ValidateAndCharge(nonce, p.cfg.CostPerRequestCents); err != nil {
		switch {
		case errors.Is(err, ErrUnknownNonce):
			p.recordStatus("401")
			http.Error(w, err.Error(), http.StatusUnauthorized)
		case errors.Is(err, ErrRunPaused):
			w.Header().Set("Retry-After", "5")
			p.recordStatus("429")
			http.Error(w, err.Error(), http.StatusTooManyRequests)
		case errors.Is(err, ErrBudgetExhausted):
			p.recordStatus("402")
			http.Error(w, err.Error(), http.StatusPaymentRequired)
		default:
			p.recordStatus("500")
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
		return
	}

	p.recordStatus("200")
	p.reverseProxy.ServeHTTP(w, req)
}

func isPathAllowed(rawPath, escapedPath string, prefixes []string) bool {
	if hasDotDotSegment(rawPath) || hasDotDotSegment(escapedPath) {
		return false
	}
	cleaned := path.Clean("/" + strings.TrimPrefix(rawPath, "/"))
	for _, pref := range prefixes {
		if cleaned == pref || strings.HasPrefix(cleaned, strings.TrimSuffix(pref, "/")+"/") {
			return true
		}
	}
	return false
}

func hasDotDotSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func extractNonce(req *http.Request) (string, bool) {
	if nonce, ok := extractBearerNonce(req.Header.Get("Authorization")); ok {
		return nonce, true
	}
	if apiKey := strings.TrimSpace(req.Header.Get("X-Api-Key")); apiKey != "" {
		return apiKey, true
	}
	if googKey := strings.TrimSpace(req.Header.Get("X-Goog-Api-Key")); googKey != "" {
		return googKey, true
	}
	return "", false
}

func extractBearerNonce(header string) (string, bool) {
	fields := strings.Fields(header)
	if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") || fields[1] == "" {
		return "", false
	}
	return fields[1], true
}
