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

func TestRepoTaskWorkflow_PostPreviewHoldoutPassAndFail(t *testing.T) {
	runCase := func(t *testing.T, holdoutPassed bool) (RepoTaskResult, int) {
		t.Helper()
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		acts := &activities.Activities{}
		env.RegisterWorkflow(RepoTaskWorkflow)
		env.RegisterActivity(acts)
		env.OnActivity(acts.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
		env.OnActivity(acts.EnsureRepoLease, mock.Anything, mock.Anything).Return(nil)
		env.OnActivity(acts.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(converge.RepoPolicy{
			RepoPath:          "acme/platform/shell-bff",
			AllowAutoMerge:    true,
			AllowLLMAutoMerge: true,
			MinConfidence:     4,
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
		env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(converge.SandboxResult{
			ExitCode:    0,
			PatchURI:    "gs://bucket/patch.diff",
			PatchSHA256: "sha256-ok",
			MetaURI:     "gs://bucket/meta.json",
		}, nil)
		env.OnActivity(acts.InspectDiffAndPush, mock.Anything, mock.Anything).Return(activities.DiffInspectAndPushResult{
			HeadSHA:           "head444",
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
		env.OnActivity(acts.OpenDraftChange, mock.Anything, mock.Anything).Return(activities.OpenDraftChangeResult{ChangeID: "92"}, nil)
		env.OnActivity(acts.PollChangeStatus, mock.Anything, mock.Anything).Return(activities.ChangeStatusResult{
			CIFinished:        true,
			CIGreen:           true,
			HasReviewDecision: true,
			LiveMergeState: converge.MergeState{
				ChangeHeadSHA:   "head444",
				CISourceSHA:     "head444",
				LiveMainHeadSHA: "base111",
			},
			Review: converge.ReviewDecision{
				Verdict:         converge.VerdictApproved,
				ApprovedSHA:     "head444",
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
		env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
			ChangeHeadSHA:   "head444",
			CISourceSHA:     "head444",
			LiveMainHeadSHA: "base111",
		}, nil).Maybe()
		env.OnActivity(acts.AtomicMerge, mock.Anything, mock.Anything).Return(nil).Maybe()

		holdoutSHA := strings.Repeat("d", 64)
		holdoutCalls := 0
		env.OnActivity(acts.EvaluateHoldout, mock.Anything, mock.Anything).Return(func(_ context.Context, req activities.EvaluateHoldoutRequest) (activities.EvaluateHoldoutResult, error) {
			holdoutCalls++
			if req.Stage != "post_preview" || req.TargetURL != "https://previews.example.com" || req.PreviewEnvHeader != "factory-pg-92" {
				t.Fatalf("unexpected post_preview holdout request: %+v", req)
			}
			fb := "holdout: PASS executed=6 passed=6 failed=0"
			failed := 0
			if !holdoutPassed {
				fb = "holdout: FAIL executed=6 passed=5 failed=1\n- id=sbff.06_preview_health_unauth_denied result=fail category=status_mismatch status=200 expected=401"
				failed = 1
			}
			return activities.EvaluateHoldoutResult{
				Passed:       holdoutPassed,
				Executed:     6,
				Failed:       failed,
				Feedback:     fb,
				CostCents:    1,
				BundleSHA256: holdoutSHA,
			}, nil
		})

		env.ExecuteWorkflow(RepoTaskWorkflow, RepoTaskInput{
			Order: converge.WorkOrder{
				RunID:             "post-preview-1",
				IntentSummary:     "Boundary check",
				MaxRepairAttempts: 1,
				AllowAutoMerge:    true,
			},
			RepoPath:            "acme/platform/shell-bff",
			EffectiveTier:       converge.AutonomyTier0Automated,
			Command:             "Update handler",
			Model:               "gemini-2.5-flash",
			PollInterval:        time.Second,
			HoldoutBundleRef:    "gs://acme-factory-holdouts/v1/shell-bff/1.0.0/" + holdoutSHA + ".pb",
			HoldoutBundleSHA256: holdoutSHA,
			HoldoutStage:        "post_preview",
			HoldoutTargetURL:    "https://previews.example.com",
			HoldoutPreviewEnv:   "factory-pg-92",
		})
		if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
			t.Fatalf("completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
		}
		var out RepoTaskResult
		if err := env.GetWorkflowResult(&out); err != nil {
			t.Fatalf("GetWorkflowResult: %v", err)
		}
		return out, holdoutCalls
	}

	t.Run("pass_proceeds_to_merge", func(t *testing.T) {
		res, calls := runCase(t, true)
		if calls != 1 {
			t.Fatalf("expected exactly 1 post_preview holdout call, got %d", calls)
		}
		if res.Outcome != "MERGED" {
			t.Fatalf("expected MERGED, got %+v", res)
		}
		found := false
		for _, p := range res.Proof.Results {
			if p.CriterionID == "holdout_post_preview" && p.Status == converge.ProofProven {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected holdout_post_preview PROVEN proof, got %+v", res.Proof.Results)
		}
	})

	t.Run("fail_blocks_automerge_and_escalates", func(t *testing.T) {
		res, calls := runCase(t, false)
		if calls != 1 {
			t.Fatalf("expected exactly 1 post_preview holdout call, got %d", calls)
		}
		if res.Outcome != "ESCALATED" || res.Reason != "holdout_verification_failed" {
			t.Fatalf("expected ESCALATED/holdout_verification_failed, got %+v", res)
		}
		found := false
		for _, p := range res.Proof.Results {
			if p.CriterionID == "holdout_post_preview" && p.Status == converge.ProofFailed {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected holdout_post_preview FAILED proof, got %+v", res.Proof.Results)
		}
	})
}

func TestRepoTaskWorkflow_ProvisionsAndDeletesPreviewForHoldout(t *testing.T) {
	runCase := func(t *testing.T, holdoutPassed bool) (RepoTaskResult, []string) {
		t.Helper()
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		acts := &activities.Activities{}
		env.RegisterWorkflow(RepoTaskWorkflow)
		env.RegisterActivity(acts)
		env.OnActivity(acts.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
		env.OnActivity(acts.EnsureRepoLease, mock.Anything, mock.Anything).Return(nil)
		env.OnActivity(acts.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(converge.RepoPolicy{
			RepoPath:          "acme/platform/shell-bff",
			AllowAutoMerge:    true,
			AllowLLMAutoMerge: true,
			MinConfidence:     4,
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
		env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(converge.SandboxResult{
			ExitCode:    0,
			PatchURI:    "gs://bucket/patch.diff",
			PatchSHA256: "sha256-ok",
			MetaURI:     "gs://bucket/meta.json",
		}, nil)
		env.OnActivity(acts.InspectDiffAndPush, mock.Anything, mock.Anything).Return(activities.DiffInspectAndPushResult{
			HeadSHA:           "head444",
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
		env.OnActivity(acts.OpenDraftChange, mock.Anything, mock.Anything).Return(activities.OpenDraftChangeResult{ChangeID: "92"}, nil)
		env.OnActivity(acts.PollChangeStatus, mock.Anything, mock.Anything).Return(activities.ChangeStatusResult{
			CIFinished:        true,
			CIGreen:           true,
			HasReviewDecision: true,
			LiveMergeState: converge.MergeState{
				ChangeHeadSHA:   "head444",
				CISourceSHA:     "head444",
				LiveMainHeadSHA: "base111",
			},
			Review: converge.ReviewDecision{
				Verdict:         converge.VerdictApproved,
				ApprovedSHA:     "head444",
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
		env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
			ChangeHeadSHA:   "head444",
			CISourceSHA:     "head444",
			LiveMainHeadSHA: "base111",
		}, nil).Maybe()
		env.OnActivity(acts.AtomicMerge, mock.Anything, mock.Anything).Return(nil).Maybe()

		var deleted []string
		env.OnActivity(acts.EnsurePreview, mock.Anything, mock.Anything).Return(func(_ context.Context, req activities.EnsurePreviewRequest) (activities.EnsurePreviewResult, error) {
			if req.RepoPath != "acme/platform/shell-bff" || req.CommitSHA != "head444" || req.ChangeID != "92" || req.Name != "factory-pg-post-preview-auto" {
				t.Fatalf("unexpected EnsurePreviewRequest: %+v", req)
			}
			return activities.EnsurePreviewResult{
				Name:             "factory-pg-auto",
				TargetURL:        "https://previews.example.com",
				PreviewEnvHeader: "factory-pg-auto",
			}, nil
		})
		env.OnActivity(acts.DeletePreview, mock.Anything, mock.Anything).Return(func(_ context.Context, name string) error {
			deleted = append(deleted, name)
			return nil
		})

		holdoutSHA := strings.Repeat("e", 64)
		env.OnActivity(acts.EvaluateHoldout, mock.Anything, mock.Anything).Return(func(_ context.Context, req activities.EvaluateHoldoutRequest) (activities.EvaluateHoldoutResult, error) {
			if req.Stage != "post_preview" || req.TargetURL != "https://previews.example.com" || req.PreviewEnvHeader != "factory-pg-auto" {
				t.Fatalf("unexpected EvaluateHoldout request: %+v", req)
			}
			return activities.EvaluateHoldoutResult{
				Passed:       holdoutPassed,
				Executed:     6,
				BundleSHA256: holdoutSHA,
				Feedback:     "holdout checked",
			}, nil
		})

		env.ExecuteWorkflow(RepoTaskWorkflow, RepoTaskInput{
			Order: converge.WorkOrder{
				RunID:             "post-preview-auto",
				IntentSummary:     "Auto preview",
				MaxRepairAttempts: 1,
				AllowAutoMerge:    true,
			},
			RepoPath:            "acme/platform/shell-bff",
			EffectiveTier:       converge.AutonomyTier0Automated,
			Command:             "Update handler",
			Model:               "gemini-2.5-flash",
			PollInterval:        time.Second,
			HoldoutBundleRef:    "gs://acme-factory-holdouts/v1/shell-bff/1.0.0/" + holdoutSHA + ".pb",
			HoldoutBundleSHA256: holdoutSHA,
			HoldoutStage:        "post_preview",
		})
		if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
			t.Fatalf("completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
		}
		var out RepoTaskResult
		if err := env.GetWorkflowResult(&out); err != nil {
			t.Fatalf("GetWorkflowResult: %v", err)
		}
		return out, deleted
	}

	t.Run("pass_tears_down_preview", func(t *testing.T) {
		res, deleted := runCase(t, true)
		if res.Outcome != "MERGED" {
			t.Fatalf("expected MERGED, got %+v", res)
		}
		if len(deleted) != 1 || deleted[0] != "factory-pg-auto" {
			t.Fatalf("expected preview torn down, got %v", deleted)
		}
	})

	t.Run("fail_tears_down_preview_and_escalates", func(t *testing.T) {
		res, deleted := runCase(t, false)
		if res.Outcome != "ESCALATED" || res.Reason != "holdout_verification_failed" {
			t.Fatalf("expected ESCALATED/holdout_verification_failed, got %+v", res)
		}
		if len(deleted) != 1 || deleted[0] != "factory-pg-auto" {
			t.Fatalf("expected preview torn down on fail, got %v", deleted)
		}
	})
}
