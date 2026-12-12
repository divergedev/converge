package vcs

import (
	"context"
	"strings"
	"testing"

	"github.com/divergedev/converge/pkg/converge"
)

type spyDualVCS struct {
	calls           []string
	lastDraftBranch string
}

func (s *spyDualVCS) GetMainHeadSHA(_ context.Context, _ string) (string, error) {
	s.calls = append(s.calls, "GetMainHeadSHA")
	return "sha-main", nil
}

func (s *spyDualVCS) GetLiveMergeState(_ context.Context, _, _ string) (converge.MergeState, error) {
	s.calls = append(s.calls, "GetLiveMergeState")
	return converge.MergeState{}, nil
}

func (s *spyDualVCS) OpenDraftChange(_ context.Context, _, branch, _, _ string) (string, error) {
	s.calls = append(s.calls, "OpenDraftChange")
	s.lastDraftBranch = branch
	return "1", nil
}

func (s *spyDualVCS) MarkChangeReady(_ context.Context, _, _ string, _ []string) error {
	s.calls = append(s.calls, "MarkChangeReady")
	return nil
}

func (s *spyDualVCS) AtomicMerge(_ context.Context, _, _, _ string) error {
	s.calls = append(s.calls, "AtomicMerge")
	return nil
}

func TestDualIdentityProvider_SeparatesPublisherAndMergerIdentities(t *testing.T) {
	if _, err := NewDualIdentityProvider(DualIdentityConfig{Merger: &spyDualVCS{}}); err == nil {
		t.Fatal("expected error for nil publisher")
	}
	if _, err := NewDualIdentityProvider(DualIdentityConfig{Publisher: &spyDualVCS{}}); err == nil {
		t.Fatal("expected error for nil merger")
	}

	pub := &spyDualVCS{}
	mrg := &spyDualVCS{}
	p, err := NewDualIdentityProvider(DualIdentityConfig{
		Publisher: pub,
		Merger:    mrg,
		BranchNormalizer: func(branch string) string {
			b := strings.TrimPrefix(strings.TrimSpace(branch), "refs/heads/")
			if strings.HasPrefix(b, "converge/") {
				return "bot/task-" + strings.TrimPrefix(b, "converge/")
			}
			return b
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := t.Context()
	if _, err := p.GetMainHeadSHA(ctx, "repo"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.OpenDraftChange(ctx, "repo", "converge/run-1", "t", "body"); err != nil {
		t.Fatal(err)
	}
	if pub.lastDraftBranch != "bot/task-run-1" {
		t.Fatalf("expected OpenDraftChange branch normalized to bot/task-run-1, got %q", pub.lastDraftBranch)
	}
	if err := p.MarkChangeReady(ctx, "repo", "1", []string{"u1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.GetLiveMergeState(ctx, "repo", "1"); err != nil {
		t.Fatal(err)
	}
	if err := p.AtomicMerge(ctx, "repo", "1", "sha-1"); err != nil {
		t.Fatal(err)
	}

	if len(pub.calls) != 4 {
		t.Fatalf("expected 4 calls routed to publisher, got %v", pub.calls)
	}
	if len(mrg.calls) != 1 || mrg.calls[0] != "AtomicMerge" {
		t.Fatalf("expected only AtomicMerge routed to merger, got %v", mrg.calls)
	}
}
