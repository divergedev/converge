package workflows

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"go.temporal.io/sdk/testsuite"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/repair"
)

func TestRepoTaskWorkflow_PrePushHoldoutRetriesWithSanitizedFeedbackThenPushes(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}
	env.RegisterWorkflow(RepoTaskWorkflow)
	env.RegisterActivity(acts)
	env.OnActivity(acts.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
	env.OnActivity(acts.EnsureRepoLease, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(acts.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(converge.RepoPolicy{
		RepoPath:       "org/svc",
		AllowAutoMerge: false,
		ArchiveMode:    "criterion_repair",
	}, nil)
	env.OnActivity(acts.RecordTraceEvent, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(acts.UpsertRunSnapshot, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(acts.AppendRunEvent, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(acts.NotifyMilestone, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(acts.RecordAudit, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(acts.PrepareWorkspace, mock.Anything, mock.Anything).Return(activities.PrepareWorkspaceResult{
		MainBaseSHA:    "base111",
		BaseSHA:        "base111",
		TarballURL:     "https://storage.example/tar.gz",
		UploadPatchURL: "https://storage.example/patch.put",
		UploadMetaURL:  "https://storage.example/meta.put",
	}, nil)
	env.OnActivity(acts.CreateTaskBudget, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(acts.DeleteTaskBudget, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(acts.RefreshTaskBudget, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(acts.ValidateCheckpoint, mock.Anything, mock.Anything).Return(activities.ValidateCheckpointResult{Valid: false}, nil)

	var seenPrompts []string
	sbCall := 0
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(func(_ context.Context, req converge.SandboxRequest) (converge.SandboxResult, error) {
		sbCall++
		seenPrompts = append(seenPrompts, req.Command)
		patchURI := "gs://bucket/holdout-bad.diff"
		patchSHA := "sha256-holdout-bad"
		if sbCall >= 2 {
			patchURI = "gs://bucket/holdout-good.diff"
			patchSHA = "sha256-holdout-good"
		}
		return converge.SandboxResult{
			ExitCode:    0,
			PatchURI:    patchURI,
			PatchSHA256: patchSHA,
			MetaURI:     "gs://bucket/meta.json",
		}, nil
	})

	holdoutSHA := strings.Repeat("a", 64)
	holdoutCalls := 0
	env.OnActivity(acts.EvaluateHoldout, mock.Anything, mock.Anything).Return(func(_ context.Context, req activities.EvaluateHoldoutRequest) (activities.EvaluateHoldoutResult, error) {
		holdoutCalls++
		if req.HoldoutBundleSHA256 != holdoutSHA {
			t.Fatalf("unexpected bundle SHA256: %q", req.HoldoutBundleSHA256)
		}
		if holdoutCalls == 1 {
			return activities.EvaluateHoldoutResult{
				Passed:       false,
				Executed:     2,
				Failed:       1,
				Feedback:     "holdout: FAIL executed=2 passed=1 failed=1\n- TestCrossRegionDenied: status_mismatch 200!=403",
				CostCents:    3,
				BundleSHA256: holdoutSHA,
			}, nil
		}
		return activities.EvaluateHoldoutResult{
			Passed:       true,
			Executed:     2,
			Failed:       0,
			CostCents:    2,
			BundleSHA256: holdoutSHA,
		}, nil
	})

	inspectCalls := 0
	env.OnActivity(acts.InspectDiffAndPush, mock.Anything, mock.Anything).Return(func(_ context.Context, _ activities.DiffInspectAndPushRequest) (activities.DiffInspectAndPushResult, error) {
		inspectCalls++
		return activities.DiffInspectAndPushResult{HeadSHA: "head222", ChangedFilesCount: 1}, nil
	})
	env.OnSignalExternalWorkflow(
		mock.Anything, mock.Anything, mock.Anything, SignalAcquireLease, mock.Anything,
	).Return(func(_, _, _, _ string, _ interface{}) error {
		env.SignalWorkflow(SignalLeaseGranted, LeaseGrant{Epoch: 1})
		return nil
	})
	env.OnSignalExternalWorkflow(
		mock.Anything, mock.Anything, mock.Anything, SignalReleaseLease, mock.Anything,
	).Return(nil)
	env.OnActivity(acts.OpenDraftChange, mock.Anything, mock.Anything).Return(activities.OpenDraftChangeResult{ChangeID: "88"}, nil)
	env.OnActivity(acts.PollChangeStatus, mock.Anything, mock.Anything).Return(activities.ChangeStatusResult{
		CIFinished:        true,
		CIGreen:           true,
		HasReviewDecision: true,
		Review: converge.ReviewDecision{
			Verdict:         converge.VerdictApproved,
			ApprovedSHA:     "head222",
			AuthorActor:     "bot",
			ApproverActor:   "reviewer-1",
			MergeConfidence: 5,
		},
	}, nil)
	env.OnActivity(acts.CollectCIProofs, mock.Anything, mock.Anything).Return([]converge.CriterionProof{{
		CriterionID: "ci-unit",
		ProofKind:   "ci",
		Status:      converge.ProofProven,
	}}, nil)
	env.OnActivity(acts.UpdateChangeBody, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(acts.MarkChangeReady, mock.Anything, mock.Anything).Return(nil)

	var lastSnap TaskStateSnapshot
	env.ExecuteWorkflow(RepoTaskWorkflow, RepoTaskInput{
		Order: converge.WorkOrder{
			RunID:             "holdout-retry-1",
			IntentSummary:     "Enforce cross-region denial",
			MaxRepairAttempts: 2,
		},
		RepoPath:            "org/svc",
		EffectiveTier:       converge.AutonomyTier1Scoped,
		Command:             "Enforce cross-region check",
		Model:               "gemini-2.5-flash",
		PollInterval:        time.Second,
		HoldoutBundleRef:    "gs://bucket/holdout.tar.gz",
		HoldoutBundleSHA256: holdoutSHA,
	})
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
	var res RepoTaskResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatalf("GetWorkflowResult: %v", err)
	}
	if val, err := env.QueryWorkflow(QueryTaskState); err == nil {
		_ = val.Get(&lastSnap)
	}
	if holdoutCalls != 2 || inspectCalls != 1 || len(seenPrompts) != 2 {
		t.Fatalf("expected holdout=2 inspect=1 sandboxes=2, got holdout=%d inspect=%d sandboxes=%d", holdoutCalls, inspectCalls, len(seenPrompts))
	}
	if !strings.Contains(seenPrompts[1], "TestCrossRegionDenied") {
		t.Fatalf("expected attempt 2 prompt to include sanitized holdout feedback, got %q", seenPrompts[1])
	}
	if res.Proof.SpendCentsUSD != 5 {
		t.Fatalf("expected holdout spend accumulated (5), got %d", res.Proof.SpendCentsUSD)
	}

	var sawDeadEndFalse, sawPublishedTrue bool
	for _, c := range lastSnap.ArchiveCells {
		if c.PatchURI == "gs://bucket/holdout-bad.diff" && c.Status == repair.CellDeadEnd && c.HoldoutOK != nil && !*c.HoldoutOK {
			sawDeadEndFalse = true
		}
		if c.PatchURI == "gs://bucket/holdout-good.diff" && c.Status == repair.CellPublished && c.HoldoutOK != nil && *c.HoldoutOK {
			sawPublishedTrue = true
		}
	}
	if !sawDeadEndFalse || !sawPublishedTrue {
		t.Fatalf("expected dead-end HoldoutOK=false and published HoldoutOK=true, got cells=%+v", lastSnap.ArchiveCells)
	}
}

func TestRepoTaskWorkflow_PrePushHoldoutExhaustedEscalatesWithoutPush(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env, acts := setupCriticTestEnv(t, &ts)

	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(converge.SandboxResult{
		ExitCode:    0,
		PatchURI:    "gs://bucket/patch.diff",
		PatchSHA256: "sha256-bad",
		MetaURI:     "gs://bucket/meta.json",
	}, nil)
	env.OnActivity(acts.EvaluateHoldout, mock.Anything, mock.Anything).Return(activities.EvaluateHoldoutResult{
		Passed:    false,
		Executed:  1,
		Failed:    1,
		Feedback:  "holdout: FAIL executed=1 passed=0 failed=1",
		CostCents: 2,
	}, nil)
	inspectCalls := 0
	env.OnActivity(acts.InspectDiffAndPush, mock.Anything, mock.Anything).Return(func(_ context.Context, _ activities.DiffInspectAndPushRequest) (activities.DiffInspectAndPushResult, error) {
		inspectCalls++
		return activities.DiffInspectAndPushResult{HeadSHA: "should-not-push"}, nil
	})

	env.ExecuteWorkflow(RepoTaskWorkflow, RepoTaskInput{
		Order: converge.WorkOrder{
			RunID:             "holdout-exhausted-1",
			IntentSummary:     "Fix authz check",
			MaxRepairAttempts: 2,
		},
		RepoPath:            "org/svc",
		EffectiveTier:       converge.AutonomyTier1Scoped,
		Command:             "Fix authz",
		Model:               "gemini-2.5-flash",
		PollInterval:        time.Second,
		HoldoutBundleRef:    "gs://bucket/holdout.tar.gz",
		HoldoutBundleSHA256: strings.Repeat("b", 64),
	})
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
	var res RepoTaskResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatalf("GetWorkflowResult: %v", err)
	}
	if res.Outcome != "ESCALATED" || res.Reason != "holdout_verification_failed" || inspectCalls != 0 {
		t.Fatalf("expected ESCALATED/holdout_verification_failed with 0 pushes, got outcome=%s reason=%s pushes=%d", res.Outcome, res.Reason, inspectCalls)
	}
}

func TestRepoTaskWorkflow_PrePushHoldoutDisabledEmitsNoActivity(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env, acts := setupCriticTestEnv(t, &ts)

	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(converge.SandboxResult{
		ExitCode:    0,
		PatchURI:    "gs://bucket/patch.diff",
		PatchSHA256: "sha256-ok",
		MetaURI:     "gs://bucket/meta.json",
	}, nil)
	env.OnActivity(acts.InspectDiffAndPush, mock.Anything, mock.Anything).Return(activities.DiffInspectAndPushResult{
		HeadSHA:           "head333",
		ChangedFilesCount: 1,
	}, nil)
	env.OnSignalExternalWorkflow(
		mock.Anything, mock.Anything, mock.Anything, SignalAcquireLease, mock.Anything,
	).Return(func(_, _, _, _ string, _ interface{}) error {
		env.SignalWorkflow(SignalLeaseGranted, LeaseGrant{Epoch: 1})
		return nil
	})
	env.OnSignalExternalWorkflow(
		mock.Anything, mock.Anything, mock.Anything, SignalReleaseLease, mock.Anything,
	).Return(nil)
	env.OnActivity(acts.OpenDraftChange, mock.Anything, mock.Anything).Return(activities.OpenDraftChangeResult{ChangeID: "91"}, nil)
	env.OnActivity(acts.PollChangeStatus, mock.Anything, mock.Anything).Return(activities.ChangeStatusResult{
		CIFinished:        true,
		CIGreen:           true,
		HasReviewDecision: true,
		Review: converge.ReviewDecision{
			Verdict:         converge.VerdictApproved,
			ApprovedSHA:     "head333",
			AuthorActor:     "bot",
			ApproverActor:   "reviewer-1",
			MergeConfidence: 5,
		},
	}, nil)
	env.OnActivity(acts.CollectCIProofs, mock.Anything, mock.Anything).Return([]converge.CriterionProof{{
		CriterionID: "ci-unit",
		ProofKind:   "ci",
		Status:      converge.ProofProven,
	}}, nil)
	env.OnActivity(acts.UpdateChangeBody, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(acts.MarkChangeReady, mock.Anything, mock.Anything).Return(nil)

	env.ExecuteWorkflow(RepoTaskWorkflow, RepoTaskInput{
		Order: converge.WorkOrder{
			RunID:             "holdout-disabled-1",
			IntentSummary:     "Simple change",
			MaxRepairAttempts: 1,
		},
		RepoPath:      "org/svc",
		EffectiveTier: converge.AutonomyTier1Scoped,
		Command:       "Update readme",
		Model:         "gemini-2.5-flash",
		PollInterval:  time.Second,
	})
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
}
