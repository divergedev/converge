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
