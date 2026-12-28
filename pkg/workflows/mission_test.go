package workflows

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/workflow"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/index"
	"github.com/divergedev/converge/pkg/planner"
	"github.com/divergedev/converge/pkg/residency"
)

func TestMissionWorkflow_LifecycleGatesSteerAndConvergence(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()

	store := index.NewMemoryStore()
	broker := index.NewMemoryBroker(store)
	acts := &activities.Activities{
		MissionIndex:  store,
		MissionStream: broker,
		Residency: &residency.Config{
			Mode:       residency.ModeSovereignCell,
			CellRegion: "us-central1",
			Repos:      residency.ReposResidencyConfig{AllowedDataRegions: []string{"us-central1"}},
		},
	}
	env.RegisterActivity(acts)
	env.RegisterWorkflow(RepoTaskWorkflow)
	env.RegisterWorkflow(FactoryRunWorkflow)

	env.OnWorkflow(RepoTaskWorkflow, mock.Anything, mock.MatchedBy(func(in RepoTaskInput) bool {
		return in.FixInstructions == ""
	})).Return(RepoTaskResult{
		RunID:    "m-1-exec-1",
		RepoPath: "github.com/org/api",
		Outcome:  "ESCALATED",
		ChangeID: "42",
		HeadSHA:  "sha-111",
	}, nil).Once()

	env.OnWorkflow(RepoTaskWorkflow, mock.Anything, mock.MatchedBy(func(in RepoTaskInput) bool {
		return in.FixInstructions == "Fix lint" && in.ExpectedHeadSHA == "sha-111"
	})).Return(RepoTaskResult{
		RunID:    "m-1-steer-2",
		RepoPath: "github.com/org/api",
		Outcome:  "ESCALATED",
		ChangeID: "42",
		HeadSHA:  "sha-222",
	}, nil).Once()

	queryState := func() MissionStateSnapshot {
		res, err := env.QueryWorkflow(QueryMissionState)
		if err != nil {
			t.Fatalf("QueryMissionState: %v", err)
		}
		var snap MissionStateSnapshot
		if err := res.Get(&snap); err != nil {
			t.Fatalf("decode MissionStateSnapshot: %v", err)
		}
		return snap
	}

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalMissionAttachSource, MissionAttachSourceSignal{
			SourceID:      "src-1",
			Kind:          "design_spec",
			CanonicalURI:  "https://docs.example.com/1",
			ContentSHA256: "srcsha123",
			Actor:         "alice@example.com",
		})
	}, 1*time.Second)

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalMissionAnswerClarification, MissionAnswerClarificationSignal{
			QuestionID:       "q1",
			SelectedOptionID: "opt-a",
			Actor:            "alice@example.com",
		})
		env.SignalWorkflow(SignalMissionMarkReady, MissionMarkReadySignal{
			SpecVersion:   1,
			SpecSHA256:    "specsha1",
			SpecFrozen:    true,
			ProposerActor: "alice@example.com",
			Order: converge.WorkOrder{
				RunID:       "run-m-1",
				MissionID:   "m-1",
				DataRegion:  "us-central1",
				Team:        "platform",
				TargetRepos: []string{"github.com/org/api"},
			},
			Plan: planner.ExecutionPlan{
				EffectiveTier:        converge.AutonomyTier3HighAssurance,
				RequiresHumanPlanAck: true,
				Steps: []planner.ExecutionStep{
					{StepID: "step-1", RepoPath: "github.com/org/api", RequiredProofKinds: []string{"test", "ci"}},
				},
			},
		})
	}, 5*time.Second)

	// CLI_JWT plan approval must be rejected without leaving PLAN_REVIEW.
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalMissionApprovePlan, MissionApprovePlanSignal{
			SpecVersion:   1,
			SpecSHA256:    "specsha1",
			ApproverActor: "bob@example.com",
			CallerKind:    "HUMAN",
			CallerChannel: "CLI_JWT",
		})
	}, 10*time.Second)

	// Self-approval on HIGH_ASSURANCE must also be rejected.
	env.RegisterDelayedCallback(func() {
		snap := queryState()
		if snap.State != MissionStatePlanReview || snap.LastRejectCode != "HUMAN_CONFIRMATION_REQUIRED" {
			t.Fatalf("expected PLAN_REVIEW + HUMAN_CONFIRMATION_REQUIRED, got %+v", snap)
		}
		env.SignalWorkflow(SignalMissionApprovePlan, MissionApprovePlanSignal{
			SpecVersion:   1,
			SpecSHA256:    "specsha1",
			ApproverActor: "alice@example.com",
			CallerKind:    "HUMAN",
			CallerChannel: "WEB_INTERACTIVE",
		})
	}, 15*time.Second)

	// Distinct human WEB_INTERACTIVE approval succeeds and executes child task.
	env.RegisterDelayedCallback(func() {
		snap := queryState()
		if snap.State != MissionStatePlanReview || snap.LastRejectCode != "SELF_APPROVAL_FORBIDDEN" {
			t.Fatalf("expected SELF_APPROVAL_FORBIDDEN, got %+v", snap)
		}
		env.SignalWorkflow(SignalMissionApprovePlan, MissionApprovePlanSignal{
			SpecVersion:   1,
			SpecSHA256:    "specsha1",
			ApproverActor: "bob@example.com",
			CallerKind:    "HUMAN",
			CallerChannel: "WEB_INTERACTIVE",
		})
	}, 20*time.Second)

	// Stale head SHA steer rejected; fresh SHA steer succeeds -> sha-222.
	env.RegisterDelayedCallback(func() {
		snap := queryState()
		if snap.State != MissionStateReviewing || snap.ActiveHeadSHA != "sha-111" {
			t.Fatalf("expected REVIEWING at sha-111, got %+v", snap)
		}
		env.SignalWorkflow(SignalMissionSteerTask, MissionSteerTaskSignal{
			RepoPath:        "github.com/org/api",
			Instructions:    "Stale steer",
			ExpectedHeadSHA: "sha-000",
			Actor:           "bob@example.com",
		})
	}, 30*time.Second)

	env.RegisterDelayedCallback(func() {
		snap := queryState()
		if snap.LastRejectCode != "HEAD_SHA_STALE" {
			t.Fatalf("expected HEAD_SHA_STALE, got %+v", snap)
		}
		env.SignalWorkflow(SignalMissionSteerTask, MissionSteerTaskSignal{
			RepoPath:        "github.com/org/api",
			Instructions:    "Fix lint",
			ExpectedHeadSHA: "sha-111",
			Actor:           "bob@example.com",
		})
	}, 35*time.Second)

	// Self-merge forbidden; distinct human WEB_INTERACTIVE merge succeeds -> CONVERGED.
	env.RegisterDelayedCallback(func() {
		snap := queryState()
		if snap.State != MissionStateReviewing || snap.ActiveHeadSHA != "sha-222" {
			t.Fatalf("expected REVIEWING at sha-222, got %+v", snap)
		}
		env.SignalWorkflow(SignalMissionApproveAndMerge, MissionApproveAndMergeSignal{
			RepoPath:        "github.com/org/api",
			ExpectedHeadSHA: "sha-222",
			AuthorActor:     "alice@example.com",
			ApproverActor:   "alice@example.com",
			CallerKind:      "HUMAN",
			CallerChannel:   "WEB_INTERACTIVE",
		})
	}, 45*time.Second)

	env.RegisterDelayedCallback(func() {
		snap := queryState()
		if snap.LastRejectCode != "SELF_APPROVAL_FORBIDDEN" {
			t.Fatalf("expected SELF_APPROVAL_FORBIDDEN on merge, got %+v", snap)
		}
		env.SignalWorkflow(SignalMissionApproveAndMerge, MissionApproveAndMergeSignal{
			RepoPath:        "github.com/org/api",
			ExpectedHeadSHA: "sha-222",
			AuthorActor:     "alice@example.com",
			ApproverActor:   "bob@example.com",
			CallerKind:      "HUMAN",
			CallerChannel:   "WEB_INTERACTIVE",
		})
	}, 50*time.Second)

	env.ExecuteWorkflow(MissionWorkflow, MissionInput{
		MissionID:     "m-1",
		Title:         "Harden Auth",
		Lane:          "HIGH_ASSURANCE",
		RequestedTier: converge.AutonomyTier1Scoped,
		Priority:      converge.PriorityP1Fleet,
		DataRegion:    "us-central1",
		Team:          "platform",
		TenantID:      "tenant-a",
		Visibility:    "team_scoped",
		TargetRepos:   []string{"github.com/org/api"},
		CreatedBy:     "alice@example.com",
	})
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("MissionWorkflow failed: %v", err)
	}
	var res MissionResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.State != MissionStateConverged || res.Outcome != "CONVERGED" {
		t.Fatalf("expected CONVERGED, got %+v", res)
	}
	// Verify projection landed in MissionIndex.
	m, err := store.GetMission(context.Background(), auth.ReadScope{GlobalRead: true}, "m-1")
	if err != nil || m.State != MissionStateConverged {
		t.Fatalf("expected MissionIndex state CONVERGED, got %+v err=%v", m, err)
	}
}

func TestMissionWorkflow_ResidencyViolationFailsClosed(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{
		Residency: &residency.Config{
			Mode:       residency.ModeSovereignCell,
			CellRegion: "us-central1",
			Repos:      residency.ReposResidencyConfig{AllowedDataRegions: []string{"us-central1"}},
		},
	}
	env.RegisterActivity(acts)
	env.ExecuteWorkflow(MissionWorkflow, MissionInput{
		MissionID:  "m-bad-region",
		Title:      "Cross region",
		DataRegion: "eu-west4",
		Team:       "platform",
		CreatedBy:  "alice@example.com",
	})
	err := env.GetWorkflowError()
	if err == nil {
		t.Fatal("expected ERR_RESIDENCY failure")
	}
	var appErr *temporal.ApplicationError
	if ok := errors.As(err, &appErr); !ok || appErr.Type() != "ERR_RESIDENCY" {
		t.Fatalf("expected ERR_RESIDENCY ApplicationError, got %v", err)
	}
}

func TestMissionWorkflow_MultiRepoFactoryDispatchReviseAndAbort(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}
	env.RegisterActivity(acts)
	env.RegisterWorkflow(FactoryRunWorkflow)

	env.OnWorkflow(FactoryRunWorkflow, mock.Anything, mock.MatchedBy(func(in FactoryRunInput) bool {
		return len(in.Steps) == 2 && len(in.Steps[1].DependsOn) == 1 && in.Steps[1].DependsOn[0] == "github.com/org/a"
	})).Return(FactoryRunResult{
		Snapshot: RolloutStateSnapshot{TotalRepos: 2, Completed: 2, Escalated: 1, Merged: 1},
		Results:  []RepoTaskResult{{RepoPath: "github.com/org/b", ChangeID: "99", HeadSHA: "sha-b"}},
	}, nil).Once()

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalMissionMarkReady, MissionMarkReadySignal{
			SpecVersion:   1,
			SpecSHA256:    "sha-rev-1",
			SpecFrozen:    true,
			ProposerActor: "alice@example.com",
			Plan: planner.ExecutionPlan{
				EffectiveTier: converge.AutonomyTier2MultiRepo,
				Steps: []planner.ExecutionStep{
					{StepID: "s1", RepoPath: "github.com/org/a"},
					{StepID: "s2", RepoPath: "github.com/org/b", DependsOn: []string{"s1"}},
				},
			},
		})
	}, 1*time.Second)

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalMissionRevisePlan, MissionRevisePlanSignal{
			Feedback: "Update dependencies",
			Actor:    "alice@example.com",
		})
	}, 5*time.Second)

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalMissionMarkReady, MissionMarkReadySignal{
			SpecVersion:   2,
			SpecSHA256:    "sha-rev-2",
			SpecFrozen:    true,
			ProposerActor: "alice@example.com",
			Plan: planner.ExecutionPlan{
				EffectiveTier: converge.AutonomyTier2MultiRepo,
				Steps: []planner.ExecutionStep{
					{StepID: "s1", RepoPath: "github.com/org/a"},
					{StepID: "s2", RepoPath: "github.com/org/b", DependsOn: []string{"s1"}},
				},
			},
		})
		env.SignalWorkflow(SignalMissionApprovePlan, MissionApprovePlanSignal{
			SpecVersion:   2,
			SpecSHA256:    "sha-rev-2",
			ApproverActor: "bob@example.com",
			CallerKind:    "HUMAN",
			CallerChannel: "WEB_INTERACTIVE",
		})
	}, 10*time.Second)

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalMissionAbort, MissionAbortSignal{
			Reason:        "User cancelled after review",
			Actor:         "bob@example.com",
			CallerKind:    "HUMAN",
			CallerChannel: "WEB_INTERACTIVE",
		})
	}, 20*time.Second)

	env.ExecuteWorkflow(MissionWorkflow, MissionInput{
		MissionID:   "m-factory",
		Title:       "Multi-repo rollout",
		Lane:        "SPEC",
		DataRegion:  "us-central1",
		Team:        "platform",
		TargetRepos: []string{"github.com/org/a", "github.com/org/b"},
		CreatedBy:   "alice@example.com",
	})
	if err := env.GetWorkflowError(); err != nil {
		t.Fatal(err)
	}
	var res MissionResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.State != MissionStateAborted || res.Outcome != "ABORTED" {
		t.Fatalf("expected ABORTED, got %+v", res)
	}
}

func TestMissionWorkflowSecurityHardening(t *testing.T) {
	// 1. Tier-3 SPEC lane enforces SoD, empty SHA rejected, late ABORT ignored after CONVERGED, ActiveChanges tracks ExistingBranch on steer.
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}
	env.RegisterActivity(acts)
	env.RegisterWorkflow(RepoTaskWorkflow)

	// First RepoTask execution produces a change in REVIEWING; subsequent steer receives ExistingBranch + ExistingChangeID.
	var steeredExistingBranch, steeredExistingChangeID string
	env.OnWorkflow(RepoTaskWorkflow, mock.Anything, mock.MatchedBy(func(in RepoTaskInput) bool {
		return in.FixInstructions == ""
	})).Return(RepoTaskResult{
		RunID:    "r-api-1",
		RepoPath: "github.com/org/api",
		Outcome:  "ESCALATED",
		ChangeID: "88",
		HeadSHA:  "head-sha-1",
	}, nil).Once()
	env.OnWorkflow(RepoTaskWorkflow, mock.Anything, mock.MatchedBy(func(in RepoTaskInput) bool {
		if in.FixInstructions == "fix lint" {
			steeredExistingBranch = in.ExistingBranch
			steeredExistingChangeID = in.ExistingChangeID
			return true
		}
		return false
	})).Return(RepoTaskResult{
		RunID:    "r-api-2",
		RepoPath: "github.com/org/api",
		Outcome:  "CONVERGED",
		ChangeID: "88",
		HeadSHA:  "head-sha-2",
	}, nil).Once()

	queryState := func() MissionStateSnapshot {
		val, err := env.QueryWorkflow(QueryMissionState)
		if err != nil {
			t.Fatalf("QueryMissionState: %v", err)
		}
		var s MissionStateSnapshot
		if err := val.Get(&s); err != nil {
			t.Fatalf("decode state: %v", err)
		}
		return s
	}

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalMissionMarkReady, MissionMarkReadySignal{
			SpecVersion:   1,
			SpecSHA256:    "sha-tier3",
			SpecFrozen:    true,
			ProposerActor: "alice@example.com",
			Plan: planner.ExecutionPlan{
				EffectiveTier: converge.AutonomyTier3HighAssurance,
				Steps:         []planner.ExecutionStep{{StepID: "s1", RepoPath: "github.com/org/api"}},
			},
		})
		// Self-approval on SPEC lane with Tier 3 MUST be ignored; stays PLAN_REVIEW.
		env.SignalWorkflow(SignalMissionApprovePlan, MissionApprovePlanSignal{
			SpecVersion:   1,
			SpecSHA256:    "sha-tier3",
			ApproverActor: "alice@example.com",
			CallerKind:    "HUMAN",
			CallerChannel: "WEB_INTERACTIVE",
		})
		// Empty SpecSHA256 MUST be ignored even for distinct approver.
		env.SignalWorkflow(SignalMissionApprovePlan, MissionApprovePlanSignal{
			SpecVersion:   1,
			SpecSHA256:    "",
			ApproverActor: "bob@example.com",
			CallerKind:    "HUMAN",
			CallerChannel: "WEB_INTERACTIVE",
		})
	}, 1*time.Second)

	env.RegisterDelayedCallback(func() {
		if st := queryState(); st.State != MissionStatePlanReview {
			t.Fatalf("expected state to remain PLAN_REVIEW after self/empty-sha plan approval attempts, got %+v", st)
		}
		// Distinct approver + valid SHA transitions to EXECUTING.
		env.SignalWorkflow(SignalMissionApprovePlan, MissionApprovePlanSignal{
			SpecVersion:   1,
			SpecSHA256:    "sha-tier3",
			ApproverActor: "bob@example.com",
			CallerKind:    "HUMAN",
			CallerChannel: "WEB_INTERACTIVE",
		})
	}, 5*time.Second)

	env.RegisterDelayedCallback(func() {
		// Steer with empty ExpectedHeadSHA must not dispatch; with valid ExpectedHeadSHA passes ExistingBranch & ExistingChangeID.
		env.SignalWorkflow(SignalMissionSteerTask, MissionSteerTaskSignal{
			RepoPath:        "github.com/org/api",
			ExpectedHeadSHA: "",
			Instructions:    "ignored",
			Actor:           "bob@example.com",
		})
		env.SignalWorkflow(SignalMissionSteerTask, MissionSteerTaskSignal{
			RepoPath:        "github.com/org/api",
			ExpectedHeadSHA: "head-sha-1",
			Instructions:    "fix lint",
			Actor:           "bob@example.com",
		})
	}, 10*time.Second)

	env.RegisterDelayedCallback(func() {
		// Empty ExpectedHeadSHA on ApproveAndMerge must not converge; valid SHA converges and ignores subsequent Abort.
		env.SignalWorkflow(SignalMissionApproveAndMerge, MissionApproveAndMergeSignal{
			RepoPath:        "github.com/org/api",
			ExpectedHeadSHA: "",
			AuthorActor:     "alice@example.com",
			ApproverActor:   "bob@example.com",
			CallerKind:      "HUMAN",
			CallerChannel:   "WEB_INTERACTIVE",
		})
		env.SignalWorkflow(SignalMissionApproveAndMerge, MissionApproveAndMergeSignal{
			RepoPath:        "github.com/org/api",
			ExpectedHeadSHA: "head-sha-2",
			AuthorActor:     "alice@example.com",
			ApproverActor:   "bob@example.com",
			CallerKind:      "HUMAN",
			CallerChannel:   "WEB_INTERACTIVE",
		})
		env.SignalWorkflow(SignalMissionAbort, MissionAbortSignal{
			Reason:        "late abort must be ignored after terminal convergence",
			Actor:         "bob@example.com",
			CallerKind:    "HUMAN",
			CallerChannel: "WEB_INTERACTIVE",
		})
	}, 20*time.Second)

	env.ExecuteWorkflow(MissionWorkflow, MissionInput{
		MissionID:   "m-tier3-hardening",
		Title:       "Tier 3 SPEC hardening",
		Lane:        "SPEC",
		DataRegion:  "us-central1",
		Team:        "platform",
		TargetRepos: []string{"github.com/org/api"},
		CreatedBy:   "alice@example.com",
	})
	if err := env.GetWorkflowError(); err != nil {
		t.Fatal(err)
	}
	var res MissionResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.State != MissionStateConverged || res.Outcome != "CONVERGED" {
		t.Fatalf("expected terminal CONVERGED despite late Abort signal, got %+v", res)
	}
	if steeredExistingChangeID != "88" || steeredExistingBranch != "converge/r-api-1" {
		t.Fatalf("expected steer RepoTaskInput to carry ExistingChangeID=88 and ExistingBranch=converge/r-api-1, got change=%q branch=%q", steeredExistingChangeID, steeredExistingBranch)
	}
}

func TestMissionWorkflow_CustomChildRoutingAndContinueAsNew(t *testing.T) {
	t.Run("custom RepoTaskWorkflowName and TaskQueues propagate", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		acts := &activities.Activities{}
		env.OnActivity(acts.ValidateRepoRegion, mock.Anything, mock.Anything).Return(nil)
		env.OnActivity(acts.UpsertMissionSnapshot, mock.Anything, mock.Anything).Return(nil)
		env.OnActivity(acts.AppendMissionEvent, mock.Anything, mock.Anything).Return(nil)
		env.OnActivity(acts.NotifyMilestone, mock.Anything, mock.Anything).Return(nil)

		var gotQueues TaskQueues
		customTask := func(_ workflow.Context, in RepoTaskInput) (RepoTaskResult, error) {
			gotQueues = in.TaskQueues
			return RepoTaskResult{RunID: in.Order.RunID, RepoPath: in.RepoPath, Outcome: "REVIEW", ChangeID: "99", HeadSHA: "sha-99"}, nil
		}
		env.RegisterWorkflowWithOptions(customTask, workflow.RegisterOptions{Name: "CustomRepoTaskWorkflow"})

		env.RegisterDelayedCallback(func() {
			env.SignalWorkflow(SignalMissionMarkReady, MissionMarkReadySignal{
				SpecVersion:   1,
				SpecSHA256:    "spec-sha-custom",
				SpecFrozen:    true,
				ProposerActor: "alice@example.com",
				Order:         converge.WorkOrder{RunID: "r-custom-1", TargetRepos: []string{"org/svc"}},
				Plan:          planner.ExecutionPlan{EffectiveTier: converge.AutonomyTier1Scoped},
			})
			env.SignalWorkflow(SignalMissionApprovePlan, MissionApprovePlanSignal{
				SpecVersion:   1,
				SpecSHA256:    "spec-sha-custom",
				ApproverActor: "bob@example.com",
				CallerKind:    "HUMAN",
				CallerChannel: "WEB_INTERACTIVE",
			})
		}, 1*time.Second)
		env.RegisterDelayedCallback(func() {
			env.SignalWorkflow(SignalMissionApproveAndMerge, MissionApproveAndMergeSignal{
				RepoPath:        "org/svc",
				ExpectedHeadSHA: "sha-99",
				AuthorActor:     "alice@example.com",
				ApproverActor:   "bob@example.com",
				CallerKind:      "HUMAN",
				CallerChannel:   "WEB_INTERACTIVE",
			})
		}, 10*time.Second)

		env.ExecuteWorkflow(MissionWorkflow, MissionInput{
			MissionID:            "m-custom-child",
			Title:                "Custom child routing",
			Lane:                 "SPEC",
			DataRegion:           "us",
			Team:                 "platform",
			TargetRepos:          []string{"org/svc"},
			CreatedBy:            "alice@example.com",
			RepoTaskWorkflowName: "CustomRepoTaskWorkflow",
			TaskQueues:           TaskQueues{VCS: "custom-vcs", Sandbox: "custom-sb"},
		})
		if err := env.GetWorkflowError(); err != nil {
			t.Fatal(err)
		}
		if gotQueues.VCS != "custom-vcs" || gotQueues.Sandbox != "custom-sb" {
			t.Fatalf("expected custom TaskQueues propagated, got %+v", gotQueues)
		}
	})

	t.Run("FactoryChildRouter propagates into multi-repo FactoryRunWorkflow", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		acts := &activities.Activities{}
		env.OnActivity(acts.ValidateRepoRegion, mock.Anything, mock.Anything).Return(nil)
		env.OnActivity(acts.UpsertMissionSnapshot, mock.Anything, mock.Anything).Return(nil)
		env.OnActivity(acts.AppendMissionEvent, mock.Anything, mock.Anything).Return(nil)
		env.OnActivity(acts.NotifyMilestone, mock.Anything, mock.Anything).Return(nil)

		var gotRouter *converge.ChildTaskRouter
		customFactory := func(_ workflow.Context, in FactoryRunInput) (FactoryRunResult, error) {
			gotRouter = in.ChildRouter
			return FactoryRunResult{
				Snapshot: RolloutStateSnapshot{TotalRepos: 2, Completed: 2, Merged: 2},
				Results: []RepoTaskResult{
					{RepoPath: "org/a", Outcome: "MERGED"},
					{RepoPath: "org/b", Outcome: "MERGED"},
				},
			}, nil
		}
		env.RegisterWorkflowWithOptions(customFactory, workflow.RegisterOptions{Name: "FactoryRunWorkflow"})

		env.RegisterDelayedCallback(func() {
			env.SignalWorkflow(SignalMissionMarkReady, MissionMarkReadySignal{
				SpecVersion:   1,
				SpecSHA256:    "spec-sha-router",
				SpecFrozen:    true,
				ProposerActor: "alice@example.com",
				Order:         converge.WorkOrder{RunID: "r-router-1", TargetRepos: []string{"org/a", "org/b"}},
				Plan: planner.ExecutionPlan{
					EffectiveTier: converge.AutonomyTier2MultiRepo,
					Steps: []planner.ExecutionStep{
						{StepID: "a", RepoPath: "org/a"},
						{StepID: "b", RepoPath: "org/b", DependsOn: []string{"a"}},
					},
				},
			})
			env.SignalWorkflow(SignalMissionApprovePlan, MissionApprovePlanSignal{
				SpecVersion:   1,
				SpecSHA256:    "spec-sha-router",
				ApproverActor: "bob@example.com",
				CallerKind:    "HUMAN",
				CallerChannel: "WEB_INTERACTIVE",
			})
		}, 1*time.Second)
		env.RegisterDelayedCallback(func() {
			env.SignalWorkflow(SignalMissionAbort, MissionAbortSignal{
				Reason:        "Done verifying router propagation",
				Actor:         "bob@example.com",
				CallerKind:    "HUMAN",
				CallerChannel: "WEB_INTERACTIVE",
			})
		}, 10*time.Second)

		env.ExecuteWorkflow(MissionWorkflow, MissionInput{
			MissionID:              "m-factory-router",
			Title:                  "Factory child router propagation",
			Lane:                   "SPEC",
			DataRegion:             "us",
			Team:                   "platform",
			TargetRepos:            []string{"org/a", "org/b"},
			CreatedBy:              "alice@example.com",
			FactoryRunWorkflowName: "FactoryRunWorkflow",
			FactoryChildRouter: &converge.ChildTaskRouter{
				WorkflowType: "CustomRepoTaskWorkflow",
				IDPrefix:     "custom-run-",
			},
		})
		if err := env.GetWorkflowError(); err != nil {
			t.Fatal(err)
		}
		if gotRouter == nil || gotRouter.WorkflowType != "CustomRepoTaskWorkflow" || gotRouter.IDPrefix != "custom-run-" {
			t.Fatalf("expected FactoryChildRouter propagated, got %+v", gotRouter)
		}
	})

	t.Run("ContinueAsNew preserves Carryover state across boundary", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		acts := &activities.Activities{}
		env.OnActivity(acts.ValidateRepoRegion, mock.Anything, mock.Anything).Return(nil)
		env.OnActivity(acts.UpsertMissionSnapshot, mock.Anything, mock.Anything).Return(nil)
		env.OnActivity(acts.AppendMissionEvent, mock.Anything, mock.Anything).Return(nil)

		env.RegisterDelayedCallback(func() {
			env.SignalWorkflow(SignalMissionAttachSource, MissionAttachSourceSignal{
				SourceID:      "src-1",
				Kind:          "issue_tracker",
				CanonicalURI:  "https://tracker.example/browse/PROJ-1",
				ContentSHA256: "abc123",
				Actor:         "alice@example.com",
			})
		}, 1*time.Second)

		env.ExecuteWorkflow(MissionWorkflow, MissionInput{
			MissionID:              "m-can",
			Title:                  "ContinueAsNew test",
			Lane:                   "SPEC",
			DataRegion:             "eu",
			Team:                   "platform",
			TargetRepos:            []string{"org/eu-svc"},
			CreatedBy:              "alice@example.com",
			ContinueAsNewThreshold: 1,
		})
		err := env.GetWorkflowError()
		if !workflow.IsContinueAsNewError(err) {
			t.Fatalf("expected ContinueAsNew error, got %v", err)
		}
		var canErr *workflow.ContinueAsNewError
		if !errors.As(err, &canErr) || canErr == nil {
			t.Fatalf("expected *workflow.ContinueAsNewError, got %T: %v", err, err)
		}

		// Resume with Carryover state (simulating Temporal restarting MissionWorkflow) and converge cleanly.
		var ts2 testsuite.WorkflowTestSuite
		env2 := ts2.NewTestWorkflowEnvironment()
		env2.OnActivity(acts.UpsertMissionSnapshot, mock.Anything, mock.Anything).Return(nil)
		env2.OnActivity(acts.AppendMissionEvent, mock.Anything, mock.Anything).Return(nil)
		env2.OnActivity(acts.NotifyMilestone, mock.Anything, mock.Anything).Return(nil)

		env2.RegisterDelayedCallback(func() {
			env2.SignalWorkflow(SignalMissionApproveAndMerge, MissionApproveAndMergeSignal{
				RepoPath:        "org/eu-svc",
				ExpectedHeadSHA: "sha-carry",
				AuthorActor:     "alice@example.com",
				ApproverActor:   "bob@example.com",
				CallerKind:      "HUMAN",
				CallerChannel:   "WEB_INTERACTIVE",
			})
		}, 1*time.Second)

		env2.ExecuteWorkflow(MissionWorkflow, MissionInput{
			MissionID:   "m-can",
			Title:       "ContinueAsNew test",
			Lane:        "SPEC",
			DataRegion:  "eu",
			Team:        "platform",
			TargetRepos: []string{"org/eu-svc"},
			CreatedBy:   "alice@example.com",
			Carryover: &MissionCarryoverState{
				Snapshot: MissionStateSnapshot{
					MissionID:     "m-can",
					State:         MissionStateReviewing,
					Lane:          "SPEC",
					DataRegion:    "eu",
					Team:          "platform",
					SpecVersion:   2,
					SpecSHA256:    "spec-v2",
					ProposerActor: "alice@example.com",
					ActiveHeadSHA: "sha-carry",
					ActiveChanges: map[string]RepoChangeRef{
						"org/eu-svc": {ChangeID: "42", HeadSHA: "sha-carry"},
					},
				},
				SourceCount: 1,
			},
		})
		if err := env2.GetWorkflowError(); err != nil {
			t.Fatalf("expected resumed MissionWorkflow to converge, got %v", err)
		}
		var res MissionResult
		if err := env2.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if res.State != MissionStateConverged || res.Outcome != "CONVERGED" {
			t.Fatalf("unexpected resumed result: %+v", res)
		}
	})
}
