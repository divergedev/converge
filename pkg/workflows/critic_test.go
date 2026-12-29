package workflows

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/workflow"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/repair"
)

func setupCriticTestEnv(t *testing.T, ts *testsuite.WorkflowTestSuite) (*testsuite.TestWorkflowEnvironment, *activities.Activities) {
	t.Helper()
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}
	env.RegisterWorkflow(RepoTaskWorkflow)
	env.RegisterActivity(acts)

	env.OnActivity(acts.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
	env.OnActivity(acts.EnsureRepoLease, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(acts.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(converge.RepoPolicy{
		RepoPath:       "org/svc",
		AllowAutoMerge: false,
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
	return env, acts
}

func TestRepoTaskWorkflow_PrePushCriticRetriesWithFeedbackThenPushes(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env, acts := setupCriticTestEnv(t, &ts)

	var seenPrompts []string
	sbCall := 0
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(func(_ context.Context, req converge.SandboxRequest) (converge.SandboxResult, error) {
		sbCall++
		seenPrompts = append(seenPrompts, req.Command)
		return converge.SandboxResult{
			ExitCode:    0,
			PatchURI:    "gs://bucket/patch.diff",
			PatchSHA256: "sha256-attempt",
			MetaURI:     "gs://bucket/meta.json",
		}, nil
	})

	criticCalls := 0
	env.OnActivity(acts.EvaluateDiffCritic, mock.Anything, mock.Anything).Return(func(_ context.Context, _ activities.EvaluateDiffCriticRequest) (activities.EvaluateDiffCriticResult, error) {
		criticCalls++
		if criticCalls == 1 {
			return activities.EvaluateDiffCriticResult{
				Approved:      false,
				Feedback:      "<critic_feedback>\nverdict: REJECTED\n- [blocking] (USE-SLOG) main.go:10: use slog\n</critic_feedback>",
				CostCents:     4,
				BlockingCount: 1,
			}, nil
		}
		return activities.EvaluateDiffCriticResult{
			Approved:  true,
			CostCents: 2,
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
	env.OnActivity(acts.OpenDraftChange, mock.Anything, mock.Anything).Return(activities.OpenDraftChangeResult{ChangeID: "42"}, nil)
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

	env.ExecuteWorkflow(RepoTaskWorkflow, RepoTaskInput{
		Order: converge.WorkOrder{
			RunID:             "critic-retry-1",
			IntentSummary:     "Add structured logging",
			MaxRepairAttempts: 2,
		},
		RepoPath:            "org/svc",
		EffectiveTier:       converge.AutonomyTier1Scoped,
		Command:             "Add logging to main.go",
		Model:               "gemini-2.5-flash",
		PollInterval:        time.Second,
		EnablePrePushCritic: true,
		CriticModel:         "claude-3-7-sonnet",
		SkillRules:          []string{"Use slog"},
	})
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
	var res RepoTaskResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatalf("GetWorkflowResult: %v", err)
	}
	if criticCalls != 2 || inspectCalls != 1 || len(seenPrompts) != 2 {
		t.Fatalf("expected criticCalls=2 inspectCalls=1 sandboxes=2, got critic=%d inspect=%d sandboxes=%d", criticCalls, inspectCalls, len(seenPrompts))
	}
	if !strings.Contains(seenPrompts[1], "<critic_feedback>") || !strings.Contains(seenPrompts[1], "USE-SLOG") {
		t.Fatalf("expected attempt 2 prompt to include critic feedback, got %q", seenPrompts[1])
	}
	if res.Proof.SpendCentsUSD != 6 {
		t.Fatalf("expected critic cost accumulated (6), got %d", res.Proof.SpendCentsUSD)
	}
}

func TestRepoTaskWorkflow_PrePushCriticExhaustedEscalatesWithoutPush(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env, acts := setupCriticTestEnv(t, &ts)

	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(converge.SandboxResult{
		ExitCode:    0,
		PatchURI:    "gs://bucket/patch.diff",
		PatchSHA256: "sha256-bad",
		MetaURI:     "gs://bucket/meta.json",
	}, nil)
	env.OnActivity(acts.EvaluateDiffCritic, mock.Anything, mock.Anything).Return(activities.EvaluateDiffCriticResult{
		Approved:      false,
		Feedback:      "<critic_feedback>\nverdict: REJECTED\n</critic_feedback>",
		CostCents:     3,
		BlockingCount: 1,
	}, nil)

	inspectCalls := 0
	env.OnActivity(acts.InspectDiffAndPush, mock.Anything, mock.Anything).Return(func(_ context.Context, _ activities.DiffInspectAndPushRequest) (activities.DiffInspectAndPushResult, error) {
		inspectCalls++
		return activities.DiffInspectAndPushResult{HeadSHA: "should-not-push"}, nil
	})

	env.ExecuteWorkflow(RepoTaskWorkflow, RepoTaskInput{
		Order: converge.WorkOrder{
			RunID:             "critic-exhaust-1",
			IntentSummary:     "Risky change",
			MaxRepairAttempts: 2,
		},
		RepoPath:            "org/svc",
		EffectiveTier:       converge.AutonomyTier1Scoped,
		Command:             "Do risky change",
		Model:               "gemini-2.5-flash",
		PollInterval:        time.Second,
		EnablePrePushCritic: true,
		CriticModel:         "claude-3-7-sonnet",
	})
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
	var res RepoTaskResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatalf("GetWorkflowResult: %v", err)
	}
	if res.Outcome != "ESCALATED" || res.Reason != "critic_blocking_findings" || inspectCalls != 0 {
		t.Fatalf("expected ESCALATED/critic_blocking_findings with 0 pushes, got outcome=%q reason=%q inspectCalls=%d", res.Outcome, res.Reason, inspectCalls)
	}
	if res.Proof.SpendCentsUSD != 6 {
		t.Fatalf("expected critic cost accumulated (6), got %d", res.Proof.SpendCentsUSD)
	}
}

func TestRepoTaskWorkflow_PrePushCriticBudgetCapStopsRetry(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env, acts := setupCriticTestEnv(t, &ts)

	var seenMaxCost int
	criticCalls := 0
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(converge.SandboxResult{
		ExitCode:    0,
		PatchURI:    "gs://bucket/patch.diff",
		PatchSHA256: "sha256-cost",
		MetaURI:     "gs://bucket/meta.json",
	}, nil)
	env.OnActivity(acts.EvaluateDiffCritic, mock.Anything, mock.Anything).Return(func(_ context.Context, req activities.EvaluateDiffCriticRequest) (activities.EvaluateDiffCriticResult, error) {
		criticCalls++
		seenMaxCost = req.MaxCostCents
		return activities.EvaluateDiffCriticResult{
			Approved:      false,
			Feedback:      "<critic_feedback>\nverdict: REJECTED\n</critic_feedback>",
			CostCents:     5,
			BlockingCount: 1,
		}, nil
	})

	env.ExecuteWorkflow(RepoTaskWorkflow, RepoTaskInput{
		Order: converge.WorkOrder{
			RunID:             "critic-budget-1",
			IntentSummary:     "Bounded critic spend",
			MaxRepairAttempts: 3,
			BudgetCentsUSD:    5,
		},
		RepoPath:            "org/svc",
		EffectiveTier:       converge.AutonomyTier1Scoped,
		Command:             "Do bounded change",
		Model:               "gemini-2.5-flash",
		PollInterval:        time.Second,
		EnablePrePushCritic: true,
		CriticModel:         "claude-3-7-sonnet",
	})
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
	var res RepoTaskResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatalf("GetWorkflowResult: %v", err)
	}
	if seenMaxCost != 5 || criticCalls != 1 || res.Outcome != "ESCALATED" || res.Reason != "budget_exhausted" {
		t.Fatalf("expected maxCost=5 calls=1 ESCALATED/budget_exhausted, got maxCost=%d calls=%d outcome=%q reason=%q", seenMaxCost, criticCalls, res.Outcome, res.Reason)
	}
}

func TestRepoTaskWorkflow_PrePushCriticPropagatesMarkChangeReadyError(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env, acts := setupCriticTestEnv(t, &ts)

	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(converge.SandboxResult{
		ExitCode:    0,
		PatchURI:    "gs://bucket/patch.diff",
		PatchSHA256: "sha256-bad",
		MetaURI:     "gs://bucket/meta.json",
	}, nil)
	env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{}, nil)
	env.OnActivity(acts.EvaluateDiffCritic, mock.Anything, mock.Anything).Return(activities.EvaluateDiffCriticResult{
		Approved:      false,
		Feedback:      "<critic_feedback>\nverdict: REJECTED\n</critic_feedback>",
		CostCents:     2,
		BlockingCount: 1,
	}, nil)
	env.OnActivity(acts.MarkChangeReady, mock.Anything, mock.Anything).Return(errors.New("vcs unavailable"))

	env.ExecuteWorkflow(RepoTaskWorkflow, RepoTaskInput{
		Order: converge.WorkOrder{
			RunID:             "critic-vcs-err-1",
			IntentSummary:     "Existing draft escalation",
			MaxRepairAttempts: 1,
		},
		RepoPath:            "org/svc",
		EffectiveTier:       converge.AutonomyTier1Scoped,
		ExistingChangeID:    "99",
		ExistingBranch:      "bot/existing",
		ExpectedHeadSHA:     "head111",
		Command:             "Fix existing draft",
		Model:               "gemini-2.5-flash",
		PollInterval:        time.Second,
		EnablePrePushCritic: true,
		CriticModel:         "claude-3-7-sonnet",
	})
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() == nil || !strings.Contains(env.GetWorkflowError().Error(), "vcs unavailable") {
		t.Fatalf("expected MarkChangeReady error propagated, got completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
}

func TestRepoTaskWorkflow_PrePushCriticMarksRejectedCellDeadEndAndBlocksPromote(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env, acts := setupCriticTestEnv(t, &ts)

	var rejectedCellID string
	var promoteErr error
	sbCall := 0
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(func(_ context.Context, _ converge.SandboxRequest) (converge.SandboxResult, error) {
		sbCall++
		if sbCall == 1 {
			return converge.SandboxResult{
				ExitCode:    0,
				PatchURI:    "gs://bucket/bad-cell.diff",
				PatchSHA256: "sha256-bad",
				MetaURI:     "gs://bucket/meta.json",
			}, nil
		}
		return converge.SandboxResult{
			ExitCode:    0,
			PatchURI:    "gs://bucket/good-cell.diff",
			PatchSHA256: "sha256-good",
			MetaURI:     "gs://bucket/meta.json",
		}, nil
	})
	criticCalls := 0
	env.OnActivity(acts.EvaluateDiffCritic, mock.Anything, mock.Anything).Return(func(_ context.Context, _ activities.EvaluateDiffCriticRequest) (activities.EvaluateDiffCriticResult, error) {
		criticCalls++
		if criticCalls == 1 {
			return activities.EvaluateDiffCriticResult{
				Approved:      false,
				Feedback:      "<critic_feedback>\nverdict: REJECTED\n</critic_feedback>",
				CostCents:     2,
				BlockingCount: 1,
			}, nil
		}
		return activities.EvaluateDiffCriticResult{Approved: true, CostCents: 1}, nil
	})
	env.OnActivity(acts.InspectDiffAndPush, mock.Anything, mock.Anything).Return(activities.DiffInspectAndPushResult{
		HeadSHA:           "head222",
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
	env.OnActivity(acts.OpenDraftChange, mock.Anything, mock.Anything).Return(activities.OpenDraftChangeResult{ChangeID: "77"}, nil)
	env.OnActivity(acts.PollChangeStatus, mock.Anything, mock.Anything).Return(activities.ChangeStatusResult{
		CIFinished: false,
	}, nil)

	env.RegisterDelayedCallback(func() {
		val, err := env.QueryWorkflow(QueryTaskState)
		if err != nil {
			t.Fatalf("QueryTaskState: %v", err)
		}
		var snap TaskStateSnapshot
		if err := val.Get(&snap); err != nil {
			t.Fatalf("decode snapshot: %v", err)
		}
		for _, c := range snap.ArchiveCells {
			if c.PatchURI == "gs://bucket/bad-cell.diff" {
				if c.Status != repair.CellDeadEnd || c.InspectorOK {
					t.Fatalf("expected bad cell dead-end & InspectorOK=false, got %+v", c)
				}
				rejectedCellID = c.CellID
			}
		}
		if rejectedCellID == "" {
			t.Fatalf("did not find critic-rejected cell in archive: %+v", snap.ArchiveCells)
		}
		env.UpdateWorkflow(UpdateTaskControl, "u-promote-rejected", &testsuite.TestUpdateCallback{
			OnReject:   func(err error) { promoteErr = err },
			OnComplete: func(_ any, err error) { promoteErr = err },
		}, TaskControlUpdateRequest{
			Action:          "promote_cell",
			CellID:          rejectedCellID,
			ExpectedHeadSHA: "head222",
			Actor:           "op",
		})
	}, 2*time.Second)

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalAbort, AbortSignal{Reason: "done", Actor: "test"})
	}, 3*time.Second)

	env.OnActivity(acts.CloseChangeAndCleanup, mock.Anything, mock.Anything).Return(nil)

	env.ExecuteWorkflow(RepoTaskWorkflow, RepoTaskInput{
		Order: converge.WorkOrder{
			RunID:             "critic-promote-guard-1",
			IntentSummary:     "Block promotion of critic-rejected cell",
			MaxRepairAttempts: 2,
		},
		RepoPath:            "org/svc",
		EffectiveTier:       converge.AutonomyTier1Scoped,
		Command:             "Fix logging",
		Model:               "gemini-2.5-flash",
		PollInterval:        10 * time.Second,
		EnablePrePushCritic: true,
		CriticModel:         "claude-3-7-sonnet",
	})
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
	if promoteErr == nil || !strings.Contains(promoteErr.Error(), "not eligible for promotion") {
		t.Fatalf("expected promote_cell rejected for critic-rejected cell, got err=%v", promoteErr)
	}
}

func TestPrePushFailureDigest_DeterministicAndSorted(t *testing.T) {
	fb1 := strings.Join([]string{
		"<critic_feedback>",
		"verdict: changes_requested (builder=google critic=anthropic model=claude-3-7-sonnet cost_cents=2 blocking=2 advisory=1)",
		"blocking:",
		"- [blocking] rule=B-RULE file=b.go:2 msg=second",
		"- [blocking] rule=A-RULE file=a.go:1 msg=first",
		"advisory:",
		"- [advisory] msg=noise one",
		"</critic_feedback>",
	}, "\n")
	fb2 := strings.Join([]string{
		"<critic_feedback>",
		"verdict: changes_requested (builder=google critic=anthropic model=claude-3-7-sonnet cost_cents=5 blocking=2 advisory=1)",
		"blocking:",
		"- [blocking] rule=A-RULE file=a.go:1 msg=first",
		"- [blocking] rule=B-RULE file=b.go:2 msg=second",
		"advisory:",
		"- [advisory] msg=noise two",
		"</critic_feedback>",
	}, "\n")
	d1, _ := prePushFailureDigest("critic", fb1)
	d2, _ := prePushFailureDigest("critic", fb2)
	if d1 != d2 {
		t.Fatalf("expected identical digest for reordered blocking findings, got %q vs %q", d1, d2)
	}
	fb3 := strings.Replace(fb2, "B-RULE", "C-RULE", 1)
	d3, _ := prePushFailureDigest("critic", fb3)
	if d3 == d1 {
		t.Fatalf("expected different digest for different blocking findings, got %q", d3)
	}
}

func TestRepoTaskWorkflow_RepeatedCriticAndHoldoutTriggerStuckLoopDetector(t *testing.T) {
	t.Run("critic triggers stuck loop on attempt 2 of 5", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env, acts := setupCriticTestEnv(t, &ts)

		criticCalls := 0
		env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(converge.SandboxResult{
			ExitCode:    0,
			PatchURI:    "gs://bucket/patch.diff",
			PatchSHA256: "sha256-stuck",
			MetaURI:     "gs://bucket/meta.json",
		}, nil)
		env.OnActivity(acts.EvaluateDiffCritic, mock.Anything, mock.Anything).Return(func(_ context.Context, _ activities.EvaluateDiffCriticRequest) (activities.EvaluateDiffCriticResult, error) {
			criticCalls++
			if criticCalls == 1 {
				return activities.EvaluateDiffCriticResult{
					Approved:      false,
					Feedback:      "<critic_feedback>\nverdict: changes_requested (cost_cents=2)\nblocking:\n- [blocking] rule=R2 msg=two\n- [blocking] rule=R1 msg=one\n</critic_feedback>",
					CostCents:     2,
					BlockingCount: 2,
				}, nil
			}
			return activities.EvaluateDiffCriticResult{
				Approved:      false,
				Feedback:      "<critic_feedback>\nverdict: changes_requested (cost_cents=4)\nblocking:\n- [blocking] rule=R1 msg=one\n- [blocking] rule=R2 msg=two\n</critic_feedback>",
				CostCents:     4,
				BlockingCount: 2,
			}, nil
		})

		env.ExecuteWorkflow(RepoTaskWorkflow, RepoTaskInput{
			Order: converge.WorkOrder{
				RunID:             "critic-stuck-1",
				IntentSummary:     "Repeated critic rejection",
				MaxRepairAttempts: 5,
			},
			RepoPath:            "org/svc",
			EffectiveTier:       converge.AutonomyTier1Scoped,
			Command:             "Fix bug",
			Model:               "gemini-2.5-flash",
			PollInterval:        time.Second,
			EnablePrePushCritic: true,
			CriticModel:         "claude-3-7-sonnet",
		})
		if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
			t.Fatalf("completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
		}
		var res RepoTaskResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatalf("GetWorkflowResult: %v", err)
		}
		if criticCalls != 2 || res.Attempts != 2 || res.Outcome != "ESCALATED" || res.Reason != "critic_blocking_findings" {
			t.Fatalf("expected stuck loop stop at attempt 2, got criticCalls=%d attempts=%d outcome=%q reason=%q", criticCalls, res.Attempts, res.Outcome, res.Reason)
		}
	})

	t.Run("holdout triggers stuck loop on attempt 2 of 5", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env, acts := setupCriticTestEnv(t, &ts)

		holdoutCalls := 0
		env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(converge.SandboxResult{
			ExitCode:    0,
			PatchURI:    "gs://bucket/patch.diff",
			PatchSHA256: "sha256-stuck-h",
			MetaURI:     "gs://bucket/meta.json",
		}, nil)
		env.OnActivity(acts.EvaluateHoldout, mock.Anything, mock.Anything).Return(func(_ context.Context, _ activities.EvaluateHoldoutRequest) (activities.EvaluateHoldoutResult, error) {
			holdoutCalls++
			return activities.EvaluateHoldoutResult{
				Passed:    false,
				Executed:  2,
				Failed:    1,
				Feedback:  "holdout: FAIL\n- TestSameFailure",
				CostCents: 1,
			}, nil
		})

		env.ExecuteWorkflow(RepoTaskWorkflow, RepoTaskInput{
			Order: converge.WorkOrder{
				RunID:             "holdout-stuck-1",
				IntentSummary:     "Repeated holdout failure",
				MaxRepairAttempts: 5,
			},
			RepoPath:            "org/svc",
			EffectiveTier:       converge.AutonomyTier1Scoped,
			Command:             "Fix authz",
			Model:               "gemini-2.5-flash",
			PollInterval:        time.Second,
			HoldoutBundleRef:    "gs://bucket/holdout.tar.gz",
			HoldoutBundleSHA256: strings.Repeat("c", 64),
		})
		if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
			t.Fatalf("completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
		}
		var res RepoTaskResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatalf("GetWorkflowResult: %v", err)
		}
		if holdoutCalls != 2 || res.Attempts != 2 || res.Outcome != "ESCALATED" || res.Reason != "holdout_verification_failed" {
			t.Fatalf("expected holdout stuck loop stop at attempt 2, got holdoutCalls=%d attempts=%d outcome=%q reason=%q", holdoutCalls, res.Attempts, res.Outcome, res.Reason)
		}
	})
}

func TestRepoTaskWorkflow_HumanWebhookDoesNotClobberMergeConfidence(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}
	registerBaseActivities(env, acts, "main1")
	wireLeaseGrantCallbacks(env)

	// 1. AI review arrives with MergeConfidence: 5.
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{
			Decision: converge.ReviewDecision{
				Verdict:         converge.VerdictApproved,
				ApprovedSHA:     "head2",
				AuthorActor:     "converge-bot",
				ApproverActor:   "ai-reviewer",
				MergeConfidence: 5,
			},
		})
	}, 1*time.Second)

	// 2. Human GitLab approved webhook arrives with MergeConfidence: 0 and PreserveConfidence: true.
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{
			Decision: converge.ReviewDecision{
				Verdict:         converge.VerdictApproved,
				ApprovedSHA:     "head2",
				AuthorActor:     "converge-bot",
				ApproverActor:   "human-reviewer",
				MergeConfidence: 0,
			},
			PreserveConfidence: true,
		})
	}, 2*time.Second)

	// 3. CI finishes green after both signals, so EvaluateAutoMerge sees the preserved MergeConfidence: 5.
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalCIResult, CIResultSignal{
			HeadSHA:   "head2",
			SourceSHA: "head2",
			Passed:    true,
		})
	}, 3*time.Second)

	env.ExecuteWorkflow(RepoTaskWorkflow, baseTier0Order())
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
	var res RepoTaskResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatalf("GetWorkflowResult: %v", err)
	}
	if res.Outcome != "MERGED" {
		t.Fatalf("expected MERGED (MergeConfidence preserved at 5), got outcome=%q reason=%q", res.Outcome, res.Reason)
	}
}

func TestRepoTaskWorkflow_LegacyPrePushRetryWithoutStuckVersion(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env, acts := setupCriticTestEnv(t, &ts)

	env.OnGetVersion("repo-task-prepush-stuck-digest-v1", workflow.DefaultVersion, 1).Return(workflow.DefaultVersion)
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(converge.SandboxResult{
		ExitCode:    0,
		PatchURI:    "gs://bucket/patch.diff",
		PatchSHA256: "sha256-same",
		MetaURI:     "gs://bucket/meta.json",
	}, nil)
	criticCalls := 0
	env.OnActivity(acts.EvaluateDiffCritic, mock.Anything, mock.Anything).Return(func(_ context.Context, _ activities.EvaluateDiffCriticRequest) (activities.EvaluateDiffCriticResult, error) {
		criticCalls++
		return activities.EvaluateDiffCriticResult{
			Approved:      false,
			Feedback:      "<critic_feedback>\nverdict: REJECTED\nblocking:\n- [blocking] same issue\n</critic_feedback>",
			CostCents:     1,
			BlockingCount: 1,
		}, nil
	})
	env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{}, nil)
	env.OnActivity(acts.MarkChangeReady, mock.Anything, mock.Anything).Return(nil)

	env.ExecuteWorkflow(RepoTaskWorkflow, RepoTaskInput{
		Order: converge.WorkOrder{
			RunID:             "critic-legacy-v0",
			IntentSummary:     "Replay compatibility for pre-versioned histories",
			MaxRepairAttempts: 3,
		},
		RepoPath:            "org/svc",
		EffectiveTier:       converge.AutonomyTier1Scoped,
		Command:             "Fix authz",
		Model:               "gemini-2.5-flash",
		PollInterval:        time.Second,
		EnablePrePushCritic: true,
		CriticModel:         "claude-3-7-sonnet",
	})
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
	var res RepoTaskResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatalf("GetWorkflowResult: %v", err)
	}
	if criticCalls != 3 || res.Attempts != 3 || res.Outcome != "ESCALATED" || res.Reason != "critic_blocking_findings" {
		t.Fatalf("expected legacy path to run all 3 attempts, got criticCalls=%d attempts=%d outcome=%q reason=%q", criticCalls, res.Attempts, res.Outcome, res.Reason)
	}
}
