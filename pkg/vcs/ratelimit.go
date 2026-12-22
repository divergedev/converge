package vcs

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/divergedev/converge/pkg/converge"
)

// RetryableError may be implemented by transient VCS transport errors (429, 502, 503, timeouts).
type RetryableError interface {
	error
	IsRetryable() bool
}

// IsRetryable reports whether err is a transient error safe to retry with backoff.
func IsRetryable(err error) bool {
	if err == nil {
		return false
	}
	var re RetryableError
	return errors.As(err, &re) && re.IsRetryable()
}

// TokenBucket implements a thread-safe, context-aware token bucket rate limiter.
type TokenBucket struct {
	mu         sync.Mutex
	ratePerSec float64
	burst      float64
	tokens     float64
	last       time.Time
	now        func() time.Time
}

// NewTokenBucket creates a TokenBucket refilling at ratePerSec with maximum capacity burst.
func NewTokenBucket(ratePerSec float64, burst int) *TokenBucket {
	if ratePerSec <= 0 {
		ratePerSec = 1
	}
	if burst < 1 {
		burst = 1
	}
	nowFn := time.Now
	return &TokenBucket{
		ratePerSec: ratePerSec,
		burst:      float64(burst),
		tokens:     float64(burst),
		last:       nowFn(),
		now:        nowFn,
	}
}

// Wait blocks until one token is available or ctx is cancelled.
func (b *TokenBucket) Wait(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		waitFor := b.takeOrWaitDuration()
		if waitFor <= 0 {
			return nil
		}
		timer := time.NewTimer(waitFor)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (b *TokenBucket) takeOrWaitDuration() time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.now()
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * b.ratePerSec
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
		b.last = now
	}
	if b.tokens >= 1 {
		b.tokens -= 1
		return 0
	}
	deficit := 1 - b.tokens
	return time.Duration((deficit / b.ratePerSec) * float64(time.Second))
}

// RateLimitConfig tunes rate limiting and bounded retry behavior for RateLimitedVCSProvider.
type RateLimitConfig struct {
	ProviderName      string
	RequestsPerSecond float64
	Burst             int
	MaxRetries        int
	InitialBackoff    time.Duration
	MaxBackoff        time.Duration
	OnRequest         func(provider, status string)
}

// RateLimitedVCSProvider wraps a converge.VCSProvider with shared token-bucket pacing
// and bounded exponential backoff on RetryableError responses.
type RateLimitedVCSProvider struct {
	next   converge.VCSProvider
	bucket *TokenBucket
	cfg    RateLimitConfig
}

var (
	_ converge.VCSProvider = (*RateLimitedVCSProvider)(nil)
	_ ChangeCommenter      = (*RateLimitedVCSProvider)(nil)
	_ StickyCommenter      = (*RateLimitedVCSProvider)(nil)
	_ LabelAdder           = (*RateLimitedVCSProvider)(nil)
	_ ChangeApprover       = (*RateLimitedVCSProvider)(nil)
	_ MergeReadinessPoller = (*RateLimitedVCSProvider)(nil)
	_ CASRebaser           = (*RateLimitedVCSProvider)(nil)
	_ BlobReader           = (*RateLimitedVCSProvider)(nil)
	_ RevertCreator        = (*RateLimitedVCSProvider)(nil)
	_ ExternalChangeLister   = (*RateLimitedVCSProvider)(nil)
	_ ExternalChangeHydrator = (*RateLimitedVCSProvider)(nil)
)

// NewRateLimitedVCSProvider wraps next with a shared TokenBucket and retry configuration.
func NewRateLimitedVCSProvider(next converge.VCSProvider, cfg RateLimitConfig) *RateLimitedVCSProvider {
	if cfg.RequestsPerSecond <= 0 {
		cfg.RequestsPerSecond = 10
	}
	if cfg.Burst < 1 {
		cfg.Burst = 10
	}
	if cfg.MaxRetries < 0 {
		cfg.MaxRetries = 0
	}
	if cfg.InitialBackoff <= 0 {
		cfg.InitialBackoff = 50 * time.Millisecond
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = 2 * time.Second
	}
	if cfg.ProviderName == "" {
		cfg.ProviderName = "vcs"
	}
	return &RateLimitedVCSProvider{
		next:   next,
		bucket: NewTokenBucket(cfg.RequestsPerSecond, cfg.Burst),
		cfg:    cfg,
	}
}

func (p *RateLimitedVCSProvider) do(ctx context.Context, fn func() error) error {
	if p.next == nil {
		return errors.New("underlying VCSProvider is nil")
	}
	backoff := p.cfg.InitialBackoff
	for attempt := 0; ; attempt++ {
		if err := p.bucket.Wait(ctx); err != nil {
			p.recordRequest("cancelled")
			return err
		}
		err := fn()
		if err == nil {
			p.recordRequest("ok")
			return nil
		}
		if !IsRetryable(err) || attempt >= p.cfg.MaxRetries {
			p.recordRequest("error")
			return err
		}
		p.recordRequest("retryable_error")
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		backoff *= 2
		if backoff > p.cfg.MaxBackoff {
			backoff = p.cfg.MaxBackoff
		}
	}
}

func (p *RateLimitedVCSProvider) recordRequest(status string) {
	if p.cfg.OnRequest != nil {
		p.cfg.OnRequest(p.cfg.ProviderName, status)
	}
}

// GetMainHeadSHA retrieves the current HEAD commit SHA of the default branch.
func (p *RateLimitedVCSProvider) GetMainHeadSHA(ctx context.Context, repoPath string) (string, error) {
	var sha string
	err := p.do(ctx, func() error {
		var callErr error
		sha, callErr = p.next.GetMainHeadSHA(ctx, repoPath)
		return callErr
	})
	return sha, err
}

// GetLiveMergeState queries current CI/approval/head state for an open change request.
func (p *RateLimitedVCSProvider) GetLiveMergeState(ctx context.Context, repoPath string, changeID string) (converge.MergeState, error) {
	var state converge.MergeState
	err := p.do(ctx, func() error {
		var callErr error
		state, callErr = p.next.GetLiveMergeState(ctx, repoPath, changeID)
		return callErr
	})
	return state, err
}

// OpenDraftChange opens a new draft PR/MR for the given branch.
func (p *RateLimitedVCSProvider) OpenDraftChange(ctx context.Context, repoPath, branch, title, body string) (string, error) {
	var changeID string
	err := p.do(ctx, func() error {
		var callErr error
		changeID, callErr = p.next.OpenDraftChange(ctx, repoPath, branch, title, body)
		return callErr
	})
	return changeID, err
}

// MarkChangeReady marks a draft change ready for review and assigns reviewers.
func (p *RateLimitedVCSProvider) MarkChangeReady(ctx context.Context, repoPath string, changeID string, reviewerIDs []string) error {
	return p.do(ctx, func() error {
		return p.next.MarkChangeReady(ctx, repoPath, changeID, reviewerIDs)
	})
}

// AtomicMerge executes a CAS SHA-pinned merge against expectedHeadSHA.
func (p *RateLimitedVCSProvider) AtomicMerge(ctx context.Context, repoPath string, changeID string, expectedHeadSHA string) error {
	return p.do(ctx, func() error {
		return p.next.AtomicMerge(ctx, repoPath, changeID, expectedHeadSHA)
	})
}

// PostChangeComment posts a comment on a pull/merge request with pacing and retries.
func (p *RateLimitedVCSProvider) PostChangeComment(ctx context.Context, repoPath, changeID, body string) error {
	c, ok := p.next.(ChangeCommenter)
	if !ok {
		return errors.New("vcs/ratelimit: underlying provider does not implement ChangeCommenter")
	}
	return p.do(ctx, func() error {
		return c.PostChangeComment(ctx, repoPath, changeID, body)
	})
}

// UpsertStickyComment updates or creates a bot-authored sticky comment with pacing and retries.
func (p *RateLimitedVCSProvider) UpsertStickyComment(ctx context.Context, repoPath, changeID, marker, body string) error {
	c, ok := p.next.(StickyCommenter)
	if !ok {
		return errors.New("vcs/ratelimit: underlying provider does not implement StickyCommenter")
	}
	return p.do(ctx, func() error {
		return c.UpsertStickyComment(ctx, repoPath, changeID, marker, body)
	})
}

// AddLabels appends labels to a pull/merge request with pacing and retries.
func (p *RateLimitedVCSProvider) AddLabels(ctx context.Context, repoPath, changeID string, labels []string) error {
	l, ok := p.next.(LabelAdder)
	if !ok {
		return errors.New("vcs/ratelimit: underlying provider does not implement LabelAdder")
	}
	return p.do(ctx, func() error {
		return l.AddLabels(ctx, repoPath, changeID, labels)
	})
}

// ApproveChange approves a pull/merge request pinned to headSHA with pacing and retries.
func (p *RateLimitedVCSProvider) ApproveChange(ctx context.Context, repoPath, changeID, headSHA string) error {
	a, ok := p.next.(ChangeApprover)
	if !ok {
		return errors.New("vcs/ratelimit: underlying provider does not implement ChangeApprover")
	}
	return p.do(ctx, func() error {
		return a.ApproveChange(ctx, repoPath, changeID, headSHA)
	})
}

// WaitMergeable polls merge readiness with pacing and retries.
func (p *RateLimitedVCSProvider) WaitMergeable(ctx context.Context, repoPath, changeID, expectedHeadSHA string, timeout time.Duration) (bool, string, error) {
	w, ok := p.next.(MergeReadinessPoller)
	if !ok {
		return false, "", errors.New("vcs/ratelimit: underlying provider does not implement MergeReadinessPoller")
	}
	var (
		ready  bool
		status string
	)
	err := p.do(ctx, func() error {
		var callErr error
		ready, status, callErr = w.WaitMergeable(ctx, repoPath, changeID, expectedHeadSHA, timeout)
		return callErr
	})
	return ready, status, err
}

// RebaseChangeWithCAS executes a CAS server-side rebase with pacing and retries.
func (p *RateLimitedVCSProvider) RebaseChangeWithCAS(ctx context.Context, repoPath, changeID, expectedHeadSHA string) (converge.RebaseResult, error) {
	r, ok := p.next.(CASRebaser)
	if !ok {
		return converge.RebaseResult{}, errors.New("vcs/ratelimit: underlying provider does not implement CASRebaser")
	}
	var res converge.RebaseResult
	err := p.do(ctx, func() error {
		var callErr error
		res, callErr = r.RebaseChangeWithCAS(ctx, repoPath, changeID, expectedHeadSHA)
		return callErr
	})
	return res, err
}

// GetFileAtRef retrieves raw file contents at ref with pacing and retries.
func (p *RateLimitedVCSProvider) GetFileAtRef(ctx context.Context, repoPath, ref, filePath string) ([]byte, error) {
	b, ok := p.next.(BlobReader)
	if !ok {
		return nil, errors.New("vcs/ratelimit: underlying provider does not implement BlobReader")
	}
	var data []byte
	err := p.do(ctx, func() error {
		var callErr error
		data, callErr = b.GetFileAtRef(ctx, repoPath, ref, filePath)
		return callErr
	})
	return data, err
}

// CreateRevertChange creates a revert PR/MR with pacing and retries.
func (p *RateLimitedVCSProvider) CreateRevertChange(ctx context.Context, repoPath, commitSHA, targetBranch, reason string) (string, error) {
	r, ok := p.next.(RevertCreator)
	if !ok {
		return "", errors.New("vcs/ratelimit: underlying provider does not implement RevertCreator")
	}
	var id string
	err := p.do(ctx, func() error {
		var callErr error
		id, callErr = r.CreateRevertChange(ctx, repoPath, commitSHA, targetBranch, reason)
		return callErr
	})
	return id, err
}

// ListOpenExternalChanges lists open external PRs/MRs with pacing and retries.
func (p *RateLimitedVCSProvider) ListOpenExternalChanges(ctx context.Context, groups []string, authors []string) ([]ExternalChange, error) {
	l, ok := p.next.(ExternalChangeLister)
	if !ok {
		return nil, errors.New("vcs/ratelimit: underlying provider does not implement ExternalChangeLister")
	}
	var out []ExternalChange
	err := p.do(ctx, func() error {
		var callErr error
		out, callErr = l.ListOpenExternalChanges(ctx, groups, authors)
		return callErr
	})
	return out, err
}

// HydrateExternalChange fetches commit authors, SHAs, and changed file paths with pacing and retries.
func (p *RateLimitedVCSProvider) HydrateExternalChange(ctx context.Context, repoPath, changeID string) (ExternalChangeDetails, error) {
	h, ok := p.next.(ExternalChangeHydrator)
	if !ok {
		return ExternalChangeDetails{}, errors.New("vcs/ratelimit: underlying provider does not implement ExternalChangeHydrator")
	}
	var out ExternalChangeDetails
	err := p.do(ctx, func() error {
		var callErr error
		out, callErr = h.HydrateExternalChange(ctx, repoPath, changeID)
		return callErr
	})
	return out, err
}
