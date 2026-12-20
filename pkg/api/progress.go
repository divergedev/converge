package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/divergedev/converge/pkg/auth"
	convergeclient "github.com/divergedev/converge/pkg/client"
	"github.com/divergedev/converge/pkg/dlp"
	"github.com/divergedev/converge/pkg/egress"
	"github.com/divergedev/converge/pkg/index"
)

const (
	sandboxProgressPathPrefix = "/internal/v1/sandbox-progress/"
	maxProgressBodyBytes      = 4096
	progressRateBurst         = 5.0
	progressRateRefillPerSec  = 0.5 // 1 event / 2s
	maxProgressLimiterBuckets = 4096
)

var (
	progressCategoryRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
	allowedProgressTypes = map[string]struct{}{
		"turn_started":        {},
		"tool_invoked":        {},
		"files_touched":       {},
		"test_completed":      {},
		"budget_update":       {},
		"checkpoint_uploaded": {},
	}
)

// SandboxProgressEvent is the strict metadata-only live telemetry envelope accepted from sandboxes.
// Unknown fields, code snippets, prompts, diffs, and stdout/stderr are strictly rejected.
type SandboxProgressEvent struct {
	EventType         string   `json:"event_type"`
	Turn              int      `json:"turn,omitempty"`
	ToolCategory      string   `json:"tool_category,omitempty"`
	FilesTouchedCount int      `json:"files_touched_count,omitempty"`
	CommandClass      string   `json:"command_class,omitempty"`
	ExitCode          *int     `json:"exit_code,omitempty"`
	InputTokens       int64    `json:"input_tokens,omitempty"`
	OutputTokens      int64    `json:"output_tokens,omitempty"`
	CacheReadRatio    *float64 `json:"cache_read_ratio,omitempty"`
	SpendCentsUSD     int      `json:"spend_cents_usd,omitempty"`
	Directory         string   `json:"directory,omitempty"`
}

func (e SandboxProgressEvent) validate() error {
	if _, ok := allowedProgressTypes[e.EventType]; !ok {
		return errors.New("invalid event_type")
	}
	if e.Turn < 0 {
		return errors.New("turn must be non-negative")
	}
	if e.FilesTouchedCount < 0 {
		return errors.New("files_touched_count must be non-negative")
	}
	if e.InputTokens < 0 || e.OutputTokens < 0 {
		return errors.New("token counts must be non-negative")
	}
	if e.SpendCentsUSD < 0 {
		return errors.New("spend_cents_usd must be non-negative")
	}
	if e.CacheReadRatio != nil {
		r := *e.CacheReadRatio
		if math.IsNaN(r) || math.IsInf(r, 0) || r < 0 || r > 1 {
			return errors.New("cache_read_ratio must be within [0, 1]")
		}
	}
	if e.ToolCategory != "" {
		if !progressCategoryRe.MatchString(e.ToolCategory) {
			return errors.New("invalid tool_category")
		}
		if len(dlp.CheckText(e.ToolCategory)) > 0 {
			return errors.New("tool_category rejected by DLP policy")
		}
	}
	if e.CommandClass != "" {
		if !progressCategoryRe.MatchString(e.CommandClass) {
			return errors.New("invalid command_class")
		}
		if len(dlp.CheckText(e.CommandClass)) > 0 {
			return errors.New("command_class rejected by DLP policy")
		}
	}
	if e.Directory != "" {
		if err := validateProgressDirectory(e.Directory); err != nil {
			return err
		}
	}
	return nil
}

func validateProgressDirectory(dir string) error {
	if len(dir) > 128 {
		return errors.New("directory exceeds maximum length")
	}
	if strings.HasPrefix(dir, "/") || strings.Contains(dir, "\\") || strings.ContainsRune(dir, '\x00') {
		return errors.New("directory must be a relative path")
	}
	for _, seg := range strings.Split(dir, "/") {
		if seg == ".." {
			return errors.New("directory must not contain path traversal")
		}
	}
	for i := 0; i < len(dir); i++ {
		if dir[i] < 0x20 || dir[i] == 0x7f {
			return errors.New("directory contains invalid control characters")
		}
	}
	if len(dlp.CheckText(dir)) > 0 {
		return errors.New("directory rejected by DLP policy")
	}
	return nil
}

type progressTokenBucket struct {
	tokens     float64
	lastRefill time.Time
}

type progressRateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*progressTokenBucket
}

func newProgressRateLimiter() *progressRateLimiter {
	return &progressRateLimiter{
		buckets: make(map[string]*progressTokenBucket),
	}
}

func (l *progressRateLimiter) allow(runID string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[runID]
	if !ok {
		if len(l.buckets) >= maxProgressLimiterBuckets {
			// Evict stale buckets that have fully refilled, else drop one arbitrary entry.
			for k, existing := range l.buckets {
				elapsed := now.Sub(existing.lastRefill).Seconds()
				if elapsed*progressRateRefillPerSec >= progressRateBurst {
					delete(l.buckets, k)
				}
			}
			if len(l.buckets) >= maxProgressLimiterBuckets {
				for k := range l.buckets {
					delete(l.buckets, k)
					break
				}
			}
		}
		l.buckets[runID] = &progressTokenBucket{
			tokens:     progressRateBurst - 1.0,
			lastRefill: now,
		}
		return true
	}

	elapsed := now.Sub(b.lastRefill).Seconds()
	if elapsed > 0 {
		b.tokens = math.Min(progressRateBurst, b.tokens+elapsed*progressRateRefillPerSec)
		b.lastRefill = now
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

func extractProgressBearerToken(r *http.Request) string {
	if authHdr := strings.TrimSpace(r.Header.Get("Authorization")); authHdr != "" {
		fields := strings.Fields(authHdr)
		if len(fields) == 2 && strings.EqualFold(fields[0], "Bearer") && fields[1] != "" {
			return fields[1]
		}
	}
	return strings.TrimSpace(r.Header.Get("X-Api-Key"))
}

func (s *Server) progressNow() time.Time {
	if s.cfg.ProgressNow != nil {
		return s.cfg.ProgressNow().UTC()
	}
	return time.Now().UTC()
}

func (s *Server) resolveProgressWorkflowID(ctx context.Context, runID string) string {
	defaultWFID := convergeclient.RepoTaskWorkflowID(runID)
	if s.cfg.RunIndex == nil {
		return defaultWFID
	}
	globalScope := auth.ReadScope{GlobalRead: true}
	if rec, err := s.cfg.RunIndex.GetRun(ctx, globalScope, defaultWFID); err == nil && rec.WorkflowID != "" {
		return rec.WorkflowID
	}
	if page, err := s.cfg.RunIndex.ListRuns(ctx, globalScope, index.ListRunsFilter{PageSize: 200}); err == nil {
		for _, rec := range page.Runs {
			if rec.RunID == runID {
				return rec.WorkflowID
			}
		}
	}
	return defaultWFID
}

// SandboxProgressHandler ingests sanitized, HMAC-authenticated out-of-band telemetry events
// from running sandboxes directly into RunIndex/StreamBroker without touching Temporal history.
func (s *Server) SandboxProgressHandler() http.Handler {
	limiter := newProgressRateLimiter()

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		rawEscapedPath := r.URL.EscapedPath()
		if !strings.HasPrefix(rawEscapedPath, sandboxProgressPathPrefix) {
			http.Error(w, "invalid sandbox progress path", http.StatusBadRequest)
			return
		}
		rawRunID := strings.TrimPrefix(rawEscapedPath, sandboxProgressPathPrefix)
		if rawRunID == "" || strings.Contains(rawRunID, "/") {
			http.Error(w, "invalid runID", http.StatusBadRequest)
			return
		}
		runID, err := url.PathUnescape(rawRunID)
		if err != nil || strings.TrimSpace(runID) == "" || runID == "." || runID == ".." || strings.Contains(runID, "/") || strings.Contains(runID, "\\") || strings.Contains(runID, "..") {
			http.Error(w, "invalid runID", http.StatusBadRequest)
			return
		}

		signingKey := strings.TrimSpace(s.cfg.ProgressSigningKey)
		if signingKey == "" && s.cfg.ProgressNonceStore == nil {
			http.Error(w, "sandbox progress sink not configured", http.StatusServiceUnavailable)
			return
		}

		tok := extractProgressBearerToken(r)
		if tok == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		now := s.progressNow()
		if signingKey != "" {
			verifiedTaskID, ok := egress.VerifySignedNonce(signingKey, tok, now)
			if !ok || verifiedTaskID != egress.SanitizeTaskID(runID) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		} else {
			expected, ok := s.cfg.ProgressNonceStore.NonceForRun(runID)
			if !ok || subtle.ConstantTimeCompare([]byte(tok), []byte(expected)) != 1 {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}

		if !limiter.allow(runID, now) {
			w.Header().Set("Retry-After", "2")
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxProgressBodyBytes)
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()

		var ev SandboxProgressEvent
		if err := dec.Decode(&ev); err != nil {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "invalid progress event payload", http.StatusBadRequest)
			return
		}
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "trailing data in progress event payload", http.StatusBadRequest)
			return
		}
		if err := ev.validate(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		canonicalJSON, err := json.Marshal(ev)
		if err != nil {
			http.Error(w, "encode progress event", http.StatusInternalServerError)
			return
		}

		wfID := s.resolveProgressWorkflowID(r.Context(), runID)
		runEv := index.RunEvent{
			WorkflowID:  wfID,
			EventType:   "sandbox_progress",
			PayloadJSON: canonicalJSON,
			CreatedAt:   now,
		}
		if s.cfg.RunIndex != nil {
			appended, appendErr := s.cfg.RunIndex.AppendRunEvent(r.Context(), wfID, "sandbox_progress", canonicalJSON)
			if appendErr != nil {
				if errors.Is(appendErr, index.ErrContentRedacted) {
					http.Error(w, "run content redacted", http.StatusConflict)
					return
				}
				http.Error(w, "persist progress event", http.StatusInternalServerError)
				return
			}
			runEv = appended
		}
		if s.cfg.Stream != nil {
			_ = s.cfg.Stream.Publish(r.Context(), wfID, runEv)
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"accepted": true,
			"seq":      runEv.Seq,
		})
	})
}
