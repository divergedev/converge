package vcs

import (
	"context"
	"strings"
	"testing"
	"time"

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

func (s *spyDualVCS) PostChangeComment(_ context.Context, _, _, _ string) error {
	s.calls = append(s.calls, "PostChangeComment")
	return nil
}

func (s *spyDualVCS) UpsertStickyComment(_ context.Context, _, _, _, _ string) error {
	s.calls = append(s.calls, "UpsertStickyComment")
	return nil
}

func (s *spyDualVCS) AddLabels(_ context.Context, _, _ string, _ []string) error {
	s.calls = append(s.calls, "AddLabels")
	return nil
}

func (s *spyDualVCS) RemoveLabels(_ context.Context, _, _ string, _ []string) error {
	s.calls = append(s.calls, "RemoveLabels")
	return nil
}

func (s *spyDualVCS) UpsertIssue(_ context.Context, _, _, _, _ string, _ []string) (string, error) {
	s.calls = append(s.calls, "UpsertIssue")
	return "https://example.com/issues/1", nil
}

func (s *spyDualVCS) ApproveChange(_ context.Context, _, _, _ string) error {
	s.calls = append(s.calls, "ApproveChange")
	return nil
}

func (s *spyDualVCS) WaitMergeable(_ context.Context, _, _, _ string, _ time.Duration) (bool, string, error) {
	s.calls = append(s.calls, "WaitMergeable")
	return true, "mergeable", nil
}

func (s *spyDualVCS) RebaseChangeWithCAS(_ context.Context, _, _, _ string) (converge.RebaseResult, error) {
	s.calls = append(s.calls, "RebaseChangeWithCAS")
	return converge.RebaseResult{Rebased: true}, nil
}

func (s *spyDualVCS) GetFileAtRef(_ context.Context, _, _, _ string) ([]byte, error) {
	s.calls = append(s.calls, "GetFileAtRef")
	return []byte("ok"), nil
}

func (s *spyDualVCS) CreateRevertChange(_ context.Context, _, _, _, _ string) (string, error) {
	s.calls = append(s.calls, "CreateRevertChange")
	return "99", nil
}

func (s *spyDualVCS) ListOpenExternalChanges(_ context.Context, _, _ []string) ([]ExternalChange, error) {
	s.calls = append(s.calls, "ListOpenExternalChanges")
	return nil, nil
}

func (s *spyDualVCS) HydrateExternalChange(_ context.Context, _, _ string) (ExternalChangeDetails, error) {
	s.calls = append(s.calls, "HydrateExternalChange")
	return ExternalChangeDetails{HeadSHA: "h1", BaseSHA: "b1"}, nil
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

	// Extension interface routing: ApproveChange -> merger; all others -> publisher.
	if err := p.ApproveChange(ctx, "repo", "1", "sha-1"); err != nil {
		t.Fatal(err)
	}
	if err := p.UpsertStickyComment(ctx, "repo", "1", DefaultReceiptMarker, "body"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.GetFileAtRef(ctx, "repo", "main", "go.mod"); err != nil {
		t.Fatal(err)
	}
	if err := p.AddLabels(ctx, "repo", "1", []string{"lbl"}); err != nil {
		t.Fatal(err)
	}
	if err := p.RemoveLabels(ctx, "repo", "1", []string{"lbl"}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.UpsertIssue(ctx, "repo", "<!-- m -->", "Digest", "body", []string{"digest"}); err != nil {
		t.Fatal(err)
	}
	if ready, _, err := p.WaitMergeable(ctx, "repo", "1", "sha-1", time.Second); err != nil || !ready {
		t.Fatalf("expected WaitMergeable=true, got ready=%v err=%v", ready, err)
	}
	if reb, err := p.RebaseChangeWithCAS(ctx, "repo", "1", "sha-1"); err != nil || !reb.Rebased {
		t.Fatalf("expected RebaseChangeWithCAS rebased, got %+v err=%v", reb, err)
	}
	if _, err := p.CreateRevertChange(ctx, "repo", "sha-1", "main", "reason"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.ListOpenExternalChanges(ctx, []string{"org"}, []string{"dep-bot"}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.HydrateExternalChange(ctx, "repo", "1"); err != nil {
		t.Fatal(err)
	}

	if len(mrg.calls) != 2 || mrg.calls[1] != "ApproveChange" {
		t.Fatalf("expected ApproveChange routed strictly to merger, got %v", mrg.calls)
	}
	if len(pub.calls) != 14 {
		t.Fatalf("expected 14 calls routed to publisher, got %v", pub.calls)
	}
}
