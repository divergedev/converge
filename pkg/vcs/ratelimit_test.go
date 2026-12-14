package vcs

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/converge"
)

type transientErr struct {
	msg       string
	retryable bool
}

func (e transientErr) Error() string     { return e.msg }
func (e transientErr) IsRetryable() bool { return e.retryable }

type stubVCS struct {
	calls atomic.Int32
	fn    func(call int) error
}

func (s *stubVCS) GetMainHeadSHA(ctx context.Context, repoPath string) (string, error) {
	n := int(s.calls.Add(1))
	if s.fn != nil {
		if err := s.fn(n); err != nil {
			return "", err
		}
	}
	return "sha-main", nil
}

func (s *stubVCS) GetLiveMergeState(ctx context.Context, repoPath, changeID string) (converge.MergeState, error) {
	s.calls.Add(1)
	return converge.MergeState{ChangeHeadSHA: "head-" + changeID}, nil
}

func (s *stubVCS) OpenDraftChange(ctx context.Context, repoPath, branch, title, body string) (string, error) {
	s.calls.Add(1)
	return "chg-1", nil
}

func (s *stubVCS) MarkChangeReady(ctx context.Context, repoPath, changeID string, reviewerIDs []string) error {
	s.calls.Add(1)
	return nil
}

func (s *stubVCS) AtomicMerge(ctx context.Context, repoPath, changeID, expectedHeadSHA string) error {
	n := int(s.calls.Add(1))
	if s.fn != nil {
		return s.fn(n)
	}
	return nil
}

func TestRateLimitedVCSProvider_RetriesTransientThenSucceeds(t *testing.T) {
	stub := &stubVCS{
		fn: func(call int) error {
			if call < 3 {
				return transientErr{msg: "429 too many requests", retryable: true}
			}
			return nil
		},
	}
	var statuses []string
	p := NewRateLimitedVCSProvider(stub, RateLimitConfig{
		ProviderName:      "gitlab",
		RequestsPerSecond: 1000,
		Burst:             10,
		MaxRetries:        3,
		InitialBackoff:    1 * time.Millisecond,
		MaxBackoff:        5 * time.Millisecond,
		OnRequest: func(provider, status string) {
			statuses = append(statuses, provider+":"+status)
		},
	})

	sha, err := p.GetMainHeadSHA(t.Context(), "team/repo")
	if err != nil {
		t.Fatalf("expected eventual success, got: %v", err)
	}
	if sha != "sha-main" || stub.calls.Load() != 3 {
		t.Fatalf("unexpected sha=%q calls=%d", sha, stub.calls.Load())
	}
	if len(statuses) != 3 || statuses[0] != "gitlab:retryable_error" || statuses[1] != "gitlab:retryable_error" || statuses[2] != "gitlab:ok" {
		t.Fatalf("unexpected OnRequest callback statuses: %v", statuses)
	}
}

func TestRateLimitedVCSProvider_DoesNotRetryPermanentError(t *testing.T) {
	perm := errors.New("404 not found")
	stub := &stubVCS{
		fn: func(call int) error { return perm },
	}
	p := NewRateLimitedVCSProvider(stub, RateLimitConfig{
		RequestsPerSecond: 1000,
		Burst:             10,
		MaxRetries:        5,
		InitialBackoff:    1 * time.Millisecond,
	})

	err := p.AtomicMerge(t.Context(), "team/repo", "12", "sha-1")
	if !errors.Is(err, perm) {
		t.Fatalf("expected permanent error, got %v", err)
	}
	if stub.calls.Load() != 1 {
		t.Fatalf("permanent error should not be retried, calls=%d", stub.calls.Load())
	}
}

func TestRateLimitedVCSProvider_ContextCancelDuringWait(t *testing.T) {
	stub := &stubVCS{}
	p := NewRateLimitedVCSProvider(stub, RateLimitConfig{
		RequestsPerSecond: 1, // 1s per token after burst=1
		Burst:             1,
	})
	if err := p.MarkChangeReady(t.Context(), "team/repo", "1", nil); err != nil {
		t.Fatalf("first burst token should succeed: %v", err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Millisecond)
	defer cancel()
	err := p.MarkChangeReady(ctx, "team/repo", "1", nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context deadline exceeded while waiting for token, got %v", err)
	}
}
