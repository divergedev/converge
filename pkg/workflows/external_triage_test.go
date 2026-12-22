package workflows

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"go.temporal.io/sdk/testsuite"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
)

func TestExternalTriageWorkflow_PriorityDedupReevaluateAndDefer(t *testing.T) {
	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	env.RegisterWorkflow(AdoptChangeWorkflow)

	var actRef *activities.Activities
	now := time.Now().UTC()
	futureReeval := now.Add(2 * time.Hour)
	pastReeval := now.Add(-1 * time.Hour)

	env.OnActivity(actRef.ListOpenExternalChanges, mock.Anything, mock.Anything).Return([]converge.ExternalChange{
		{RepoPath: "org/a", ChangeID: "10", Title: "Update dependency react to 19.1.0 (minor)", SourceBranch: "renovate/react", HeadSHA: "sha-10", BaseSHA: "m1", Author: "renovate-bot"},
		{RepoPath: "org/a", ChangeID: "11", Title: "Update dependency axios to 1.7.4 [SECURITY]", SourceBranch: "renovate/axios", HeadSHA: "sha-11", BaseSHA: "m1", Author: "renovate-bot", Labels: []string{"security"}},
		{RepoPath: "org/b", ChangeID: "20", Title: "Bump foo from 1.0.0 to 1.0.1", SourceBranch: "dependabot/go_modules/foo", HeadSHA: "sha-20", BaseSHA: "m2", Author: "dependabot[bot]"},
		{RepoPath: "org/c", ChangeID: "30", Title: "Bump bar from 1.0.0 to 1.0.1", SourceBranch: "dependabot/go_modules/bar", HeadSHA: "sha-30", BaseSHA: "m3", Author: "dependabot[bot]"},
	}, nil)

	env.OnActivity(actRef.LookupExternalDedupState, mock.Anything, mock.Anything).Return(
		func(_ context.Context, req activities.LookupExternalDedupStateRequest) (activities.ExternalDedupState, error) {
			switch req.ChangeID {
			case "20":
				return activities.ExternalDedupState{
					Exists:               true,
					WorkflowID:           AdoptChangeWorkflowID(req.RepoPath, req.ChangeID),
					State:                "ESCALATED",
					LastEvaluatedHeadSHA: "sha-20",
					ReevaluateAfter:      &futureReeval,
				}, nil
			case "30":
				return activities.ExternalDedupState{
					Exists:               true,
					WorkflowID:           AdoptChangeWorkflowID(req.RepoPath, req.ChangeID),
					State:                "ESCALATED",
					LastEvaluatedHeadSHA: "sha-30",
					ReevaluateAfter:      &pastReeval,
				}, nil
			default:
				return activities.ExternalDedupState{}, nil
			}
		})
	env.OnActivity(actRef.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(converge.RepoPolicy{
		AllowExternalAutoMerge: true,
	}, nil)
	env.OnActivity(actRef.UpsertRunSnapshot, mock.Anything, mock.Anything).Return(nil)
	env.OnWorkflow(AdoptChangeWorkflow, mock.Anything, mock.Anything).Return(AdoptChangeResult{Outcome: "SHADOW_EVALUATED"}, nil)

	env.ExecuteWorkflow(ExternalTriageWorkflow, ExternalTriageInput{
		Groups:      []string{"org"},
		Authors:     []string{"renovate-bot", "dependabot[bot]"},
		Team:        "platform",
		DataRegion:  "us",
		DefaultTier: converge.AutonomyTier0Automated,
	})
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("triage workflow failed: completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
	var res ExternalTriageResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Scanned != 4 || res.Started != 2 || res.SkippedDedup != 1 || res.Deferred != 1 {
		t.Fatalf("unexpected triage summary: %+v", res)
	}
	byID := make(map[string]TriageItemResult, len(res.Items))
	for _, it := range res.Items {
		byID[it.ChangeID] = it
	}
	if byID["11"].Action != "STARTED" || byID["11"].Priority != converge.PriorityP0Security {
		t.Fatalf("expected security MR 11 started first at P0, got %+v", byID["11"])
	}
	if byID["10"].Action != "DEFERRED" || byID["10"].Reason != "prerequisite_mr_pending" {
		t.Fatalf("expected lower-priority sibling MR 10 deferred, got %+v", byID["10"])
	}
	if byID["20"].Action != "SKIPPED_DEDUP" {
		t.Fatalf("expected unchanged MR 20 skipped by dedup, got %+v", byID["20"])
	}
	if byID["30"].Action != "STARTED" {
		t.Fatalf("expected expired ReevaluateAfter MR 30 re-triggered, got %+v", byID["30"])
	}
}

func TestExternalTriageWorkflow_PolicyGatesAndShadowReconciliation(t *testing.T) {
	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	env.RegisterWorkflow(AdoptChangeWorkflow)

	var actRef *activities.Activities
	var spawned, snapshots, reconciled atomic.Int32

	env.OnActivity(actRef.ListOpenExternalChanges, mock.Anything, mock.Anything).Return([]converge.ExternalChange{
		{RepoPath: "org/off", ChangeID: "1", SourceBranch: "renovate/a", HeadSHA: "s1", BaseSHA: "m1", Author: "renovate-bot"},
		{RepoPath: "org/high", ChangeID: "2", SourceBranch: "renovate/b", HeadSHA: "s2", BaseSHA: "m2", Author: "renovate-bot"},
		{RepoPath: "org/err", ChangeID: "3", SourceBranch: "renovate/c", HeadSHA: "s3", BaseSHA: "m3", Author: "renovate-bot"},
	}, nil)
	env.OnActivity(actRef.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(
		func(_ context.Context, req activities.ResolveRepoPolicyRequest) (converge.RepoPolicy, error) {
			switch req.RepoPath {
			case "org/off":
				return converge.RepoPolicy{RepoPath: req.RepoPath, AllowExternalAutoMerge: false}, nil
			case "org/high":
				return converge.RepoPolicy{RepoPath: req.RepoPath, AllowExternalAutoMerge: true, HighAssuranceExcluded: true}, nil
			default:
				return converge.RepoPolicy{}, errors.New("policy backend unavailable")
			}
		})
	env.OnActivity(actRef.UpsertRunSnapshot, mock.Anything, mock.Anything).Run(func(_ mock.Arguments) {
		snapshots.Add(1)
	}).Return(nil).Maybe()
	env.OnWorkflow(AdoptChangeWorkflow, mock.Anything, mock.Anything).Run(func(_ mock.Arguments) {
		spawned.Add(1)
	}).Return(AdoptChangeResult{}, nil).Maybe()
	env.OnActivity(actRef.ReconcileShadowDecisions, mock.Anything, mock.Anything).Run(func(_ mock.Arguments) {
		reconciled.Add(1)
	}).Return(activities.ReconcileShadowDecisionsResult{}, errors.New("best effort error"))

	env.ExecuteWorkflow(ExternalTriageWorkflow, ExternalTriageInput{
		Groups:                     []string{"org"},
		Authors:                    []string{"renovate-bot"},
		EnableShadowReconciliation: true,
	})
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("triage workflow failed: completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
	var res ExternalTriageResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Scanned != 3 || res.SkippedPolicy != 3 || res.Started != 0 {
		t.Fatalf("unexpected skipped policy summary: %+v", res)
	}
	if spawned.Load() != 0 || snapshots.Load() != 0 {
		t.Fatalf("skipped repos must not spawn children or write RunIndex: spawned=%d snapshots=%d", spawned.Load(), snapshots.Load())
	}
	// shortCtx retries up to MaximumAttempts=3 before ExternalTriageWorkflow treats the error as best-effort/non-fatal.
	if reconciled.Load() != 3 {
		t.Fatalf("expected ReconcileShadowDecisions attempted 3 times (retries + non-fatal), got %d", reconciled.Load())
	}
	byID := make(map[string]TriageItemResult, len(res.Items))
	for _, it := range res.Items {
		byID[it.ChangeID] = it
	}
	for id, wantReason := range map[string]string{
		"1": "external_auto_merge_disabled",
		"2": "high_assurance_excluded",
		"3": "policy_resolve_error",
	} {
		if byID[id].Action != "SKIPPED_POLICY" || byID[id].Reason != wantReason {
			t.Fatalf("change %s: got %+v, want SKIPPED_POLICY/%s", id, byID[id], wantReason)
		}
	}
}

func TestExternalTriageWorkflow_ShadowModeDoesNotHeadOfLineBlock(t *testing.T) {
	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	env.RegisterWorkflow(AdoptChangeWorkflow)

	var actRef *activities.Activities
	env.OnActivity(actRef.ListOpenExternalChanges, mock.Anything, mock.Anything).Return([]converge.ExternalChange{
		{RepoPath: "org/shadow", ChangeID: "10", Title: "Update dependency b to 1.0.1", SourceBranch: "renovate/b", HeadSHA: "sha-10", BaseSHA: "m1", Author: "renovate-bot"},
		{RepoPath: "org/shadow", ChangeID: "2", Title: "Update dependency a to 1.0.1", SourceBranch: "renovate/a", HeadSHA: "sha-2", BaseSHA: "m1", Author: "renovate-bot"},
		{RepoPath: "org/shadow", ChangeID: "21", Title: "Update dependency c to 1.0.1", SourceBranch: "renovate/c", HeadSHA: "sha-21", BaseSHA: "m1", Author: "renovate-bot"},
	}, nil)
	env.OnActivity(actRef.LookupExternalDedupState, mock.Anything, mock.Anything).Return(
		func(_ context.Context, req activities.LookupExternalDedupStateRequest) (activities.ExternalDedupState, error) {
			if req.ChangeID == "2" {
				return activities.ExternalDedupState{
					Exists:               true,
					WorkflowID:           AdoptChangeWorkflowID(req.RepoPath, req.ChangeID),
					State:                "PUBLISHED",
					LastEvaluatedHeadSHA: "sha-2",
				}, nil
			}
			return activities.ExternalDedupState{}, nil
		})
	env.OnActivity(actRef.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(converge.RepoPolicy{
		RepoPath:               "org/shadow",
		AllowExternalAutoMerge: true,
		ExternalShadowMode:     true,
	}, nil)
	env.OnWorkflow(AdoptChangeWorkflow, mock.Anything, mock.Anything).Return(AdoptChangeResult{Outcome: "SHADOW_EVALUATED"}, nil)

	env.ExecuteWorkflow(ExternalTriageWorkflow, ExternalTriageInput{
		Groups:      []string{"org"},
		Authors:     []string{"renovate-bot"},
		Team:        "platform",
		DataRegion:  "us",
		DefaultTier: converge.AutonomyTier0Automated,
	})
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("triage workflow failed: completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
	var res ExternalTriageResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Scanned != 3 || res.SkippedDedup != 1 || res.Started != 2 || res.Deferred != 0 {
		t.Fatalf("expected shadow mode to avoid HOL blocking, got %+v", res)
	}
	if len(res.Items) != 3 || res.Items[0].ChangeID != "2" || res.Items[1].ChangeID != "10" || res.Items[2].ChangeID != "21" {
		t.Fatalf("expected numeric ChangeID ordering [2, 10, 21], got %+v", res.Items)
	}
	if res.Items[0].Action != "SKIPPED_DEDUP" || res.Items[0].Reason != "already_active" {
		t.Fatalf("expected MR 2 skipped as already_active, got %+v", res.Items[0])
	}
	if res.Items[1].Action != "STARTED" || res.Items[2].Action != "STARTED" {
		t.Fatalf("expected sibling MRs 10 and 21 started concurrently in shadow mode, got %+v", res.Items)
	}
}
