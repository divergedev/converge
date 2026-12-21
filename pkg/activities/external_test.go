package activities

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/index"
)

type stubProofVerifier struct {
	name   string
	proofs []converge.CriterionProof
	err    error
}

func (s stubProofVerifier) Name() string { return s.name }
func (s stubProofVerifier) Verify(_ context.Context, _ converge.VerificationContext) ([]converge.CriterionProof, error) {
	return s.proofs, s.err
}

type stubScopeException struct {
	allowedFile string
}

func (s stubScopeException) Name() string { return "allow_ci_bump" }
func (s stubScopeException) AllowProtectedFile(_ context.Context, _ converge.VerificationContext, filePath string) (bool, *converge.CriterionProof, error) {
	if filePath == s.allowedFile {
		return true, &converge.CriterionProof{
			CriterionID: "scope_exception_ci",
			ProofKind:   "scope_exception",
			Status:      converge.ProofProven,
			Summary:     "tag-only bump",
		}, nil
	}
	return false, nil, nil
}

type stubExternalVCS struct {
	stickyCalled bool
	labels       []string
	approvedSHA  string
}

func (s *stubExternalVCS) GetMainHeadSHA(_ context.Context, _ string) (string, error) {
	return "main1", nil
}
func (s *stubExternalVCS) GetLiveMergeState(_ context.Context, _, _ string) (converge.MergeState, error) {
	return converge.MergeState{ChangeHeadSHA: "head1", CISourceSHA: "head1", LiveMainHeadSHA: "main1"}, nil
}
func (s *stubExternalVCS) OpenDraftChange(_ context.Context, _, _, _, _ string) (string, error) {
	return "1", nil
}
func (s *stubExternalVCS) MarkChangeReady(_ context.Context, _, _ string, _ []string) error {
	return nil
}
func (s *stubExternalVCS) AtomicMerge(_ context.Context, _, _, _ string) error { return nil }
func (s *stubExternalVCS) UpsertStickyComment(_ context.Context, _, _, _, _ string) error {
	s.stickyCalled = true
	return nil
}
func (s *stubExternalVCS) AddLabels(_ context.Context, _, _ string, labels []string) error {
	s.labels = append(s.labels, labels...)
	return nil
}
func (s *stubExternalVCS) ApproveChange(_ context.Context, _, _, headSHA string) error {
	s.approvedSHA = headSHA
	return nil
}
func (s *stubExternalVCS) WaitMergeable(_ context.Context, _, _, _ string, _ time.Duration) (bool, string, error) {
	return true, "mergeable", nil
}
func (s *stubExternalVCS) RebaseChangeWithCAS(_ context.Context, _, _, _ string) (converge.RebaseResult, error) {
	return converge.RebaseResult{Rebased: true, NewHeadSHA: "head2", NewMainSHA: "main2"}, nil
}
func (s *stubExternalVCS) ListOpenExternalChanges(_ context.Context, _, _ []string) ([]converge.ExternalChange, error) {
	return []converge.ExternalChange{{RepoPath: "org/app", ChangeID: "12", HeadSHA: "head1"}}, nil
}

func TestRunExternalVerifiers_ScopeExceptionsCooldownAndErrors(t *testing.T) {
	readyAt := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	var metricsCalls []string

	a := &Activities{
		ScopeExceptions: []converge.ScopeExceptionEvaluator{stubScopeException{allowedFile: ".gitlab-ci.yml"}},
		Verifiers: []converge.ProofVerifier{
			stubProofVerifier{
				name: "depsdev",
				proofs: []converge.CriterionProof{{
					CriterionID: "supply_chain_cooldown",
					ProofKind:   "depsdev",
					Status:      converge.ProofFailed,
					Summary:     "cooldown_pending:pkg@1.0.1(ready_at=" + readyAt.Format(time.RFC3339) + ")",
				}},
			},
			stubProofVerifier{
				name: "broken_verifier",
				err:  errors.New("boom"),
			},
		},
		OnVerifierOutcome: func(verifier, outcome string, _ float64) {
			metricsCalls = append(metricsCalls, verifier+":"+outcome)
		},
	}

	res, err := a.RunExternalVerifiers(t.Context(), RunExternalVerifiersRequest{
		VC: converge.VerificationContext{
			RepoPath:     "org/app",
			ChangeID:     "42",
			Origin:       converge.OriginExternal,
			ChangedFiles: []string{".gitlab-ci.yml", "go.mod"},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.TouchedProtectedPaths || len(res.ProtectedHits) != 0 {
		t.Fatalf("expected .gitlab-ci.yml allowed by scope exception, got hits=%v", res.ProtectedHits)
	}
	if res.ReevaluateAfter == nil || !res.ReevaluateAfter.Equal(readyAt) {
		t.Fatalf("expected ReevaluateAfter=%v, got %v", readyAt, res.ReevaluateAfter)
	}
	if res.BlockingReason != "cooldown_pending" {
		t.Fatalf("expected BlockingReason=cooldown_pending, got %q", res.BlockingReason)
	}
	if len(metricsCalls) != 2 || metricsCalls[0] != "depsdev:failed" || metricsCalls[1] != "broken_verifier:error" {
		t.Fatalf("unexpected verifier metrics calls: %v", metricsCalls)
	}
}

func TestExternalActivities_VCSExtensionsAndShadowCalibration(t *testing.T) {
	ctx := t.Context()
	store := index.NewMemoryStore()
	now := time.Now().UTC()

	for _, tc := range []struct {
		wfID    string
		outcome string
	}{
		{"wf-tp", "would_auto_merge"},
		{"wf-fp", "would_auto_merge"},
		{"wf-tn", "would_escalate"},
		{"wf-fn", "would_escalate"},
	} {
		if err := store.UpsertRun(ctx, index.RunRecord{
			WorkflowID:           tc.wfID,
			RunID:                tc.wfID,
			RepoPath:             "org/app",
			ChangeID:             tc.wfID,
			DataRegion:           "us",
			Team:                 "platform",
			Visibility:           "team_scoped",
			State:                "SHADOW_EVALUATED",
			Outcome:              tc.outcome,
			Origin:               string(converge.OriginExternal),
			LastEvaluatedHeadSHA: "sha-1",
			StateVersion:         1,
			CreatedAt:            now,
			UpdatedAt:            now,
		}); err != nil {
			t.Fatal(err)
		}
	}

	vcsStub := &stubExternalVCS{}
	var calibrations []string
	a := &Activities{
		VCS:      vcsStub,
		RunIndex: store,
		ShadowOutcomeResolver: func(_ context.Context, rec index.RunRecord) (bool, bool, error) {
			switch rec.WorkflowID {
			case "wf-tp", "wf-fn":
				return true, true, nil
			case "wf-fp", "wf-tn":
				return false, true, nil
			default:
				return false, false, nil
			}
		},
		OnShadowCalibration: func(cls string) {
			calibrations = append(calibrations, cls)
		},
	}

	if err := a.UpsertStickyReceipt(ctx, UpsertStickyReceiptRequest{RepoPath: "org/app", ChangeID: "1", Body: FormatExternalReceipt("r1", "SHADOW_EVALUATED", "sha1", "ok", nil)}); err != nil || !vcsStub.stickyCalled {
		t.Fatalf("UpsertStickyReceipt failed: called=%v err=%v", vcsStub.stickyCalled, err)
	}
	if err := a.AddChangeLabels(ctx, AddChangeLabelsRequest{RepoPath: "org/app", ChangeID: "1", Labels: []string{"converge-managed"}}); err != nil || len(vcsStub.labels) != 1 {
		t.Fatalf("AddChangeLabels failed: %v err=%v", vcsStub.labels, err)
	}
	if err := a.ApproveExternalChange(ctx, ApproveExternalChangeRequest{RepoPath: "org/app", ChangeID: "1", HeadSHA: "head1"}); err != nil || vcsStub.approvedSHA != "head1" {
		t.Fatalf("ApproveExternalChange failed: sha=%q err=%v", vcsStub.approvedSHA, err)
	}
	if res, err := a.WaitChangeMergeable(ctx, WaitChangeMergeableRequest{RepoPath: "org/app", ChangeID: "1", ExpectedHeadSHA: "head1"}); err != nil || !res.Ready {
		t.Fatalf("WaitChangeMergeable failed: %+v err=%v", res, err)
	}
	if reb, err := a.RebaseExternalChange(ctx, RebaseExternalChangeRequest{RepoPath: "org/app", ChangeID: "1", ExpectedHeadSHA: "head1"}); err != nil || !reb.Rebased {
		t.Fatalf("RebaseExternalChange failed: %+v err=%v", reb, err)
	}
	if list, err := a.ListOpenExternalChanges(ctx, ListOpenExternalChangesRequest{Authors: []string{"dep-bot"}}); err != nil || len(list) != 1 {
		t.Fatalf("ListOpenExternalChanges failed: %+v err=%v", list, err)
	}

	cal, err := a.ReconcileShadowDecisions(ctx, ReconcileShadowDecisionsRequest{RepoPath: "org/app"})
	if err != nil {
		t.Fatalf("ReconcileShadowDecisions failed: %v", err)
	}
	if cal.Evaluated != 4 || cal.TP != 1 || cal.FP != 1 || cal.TN != 1 || cal.FN != 1 || len(calibrations) != 4 {
		t.Fatalf("unexpected calibration result: %+v calls=%v", cal, calibrations)
	}

	dedup, err := a.LookupExternalDedupState(ctx, LookupExternalDedupStateRequest{RepoPath: "org/app", ChangeID: "wf-tp"})
	if err != nil || !dedup.Exists || dedup.LastEvaluatedHeadSHA != "sha-1" {
		t.Fatalf("unexpected dedup state: %+v err=%v", dedup, err)
	}

	receipt := FormatExternalReceipt("r1", "ESCALATED", "abc", "bad", []converge.CriterionProof{{CriterionID: "c1", ProofKind: "sbom", Status: converge.ProofFailed, Summary: "downgrade"}})
	if !strings.Contains(receipt, DefaultReceiptMarker) || !strings.Contains(receipt, "downgrade") {
		t.Fatalf("unexpected receipt:\n%s", receipt)
	}
}
