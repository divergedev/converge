package workflows

import (
	"context"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/stretchr/testify/mock"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/converter"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/workflow"
)

func TestAdoptChangeWorkflow_RoutesVCSTaskQueue(t *testing.T) {
	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	var actRef *activities.Activities
	env.OnActivity(actRef.ValidateRepoRegion, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.RecordTraceEvent, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.UpsertRunSnapshot, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.RecordAudit, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.UpsertStickyReceipt, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.RecordShadowDecision, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.HydrateExternalChange, mock.Anything, mock.Anything).Return(converge.ExternalChangeDetails{}, nil)
	env.OnActivity(actRef.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(baseAdoptPolicy(true), nil)
	env.OnActivity(actRef.RunExternalVerifiers, mock.Anything, mock.Anything).Return(provenExternalVerifiers(), nil)
	env.OnActivity(actRef.PollChangeStatus, mock.Anything, mock.Anything).Return(activities.ChangeStatusResult{
		CIFinished:        true,
		CIGreen:           true,
		HasReviewDecision: true,
		LiveMergeState:    converge.MergeState{ChangeHeadSHA: "head-1", CISourceSHA: "head-1", LiveMainHeadSHA: "main-1"},
		Review: converge.ReviewDecision{
			Verdict:         converge.VerdictApproved,
			ApprovedSHA:     "head-1",
			AuthorActor:     "dep-bot",
			ApproverActor:   "reviewer-bot",
			MergeConfidence: 5,
		},
	}, nil)
	env.OnActivity(actRef.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
		ChangeHeadSHA: "head-1", CISourceSHA: "head-1", LiveMainHeadSHA: "main-1",
	}, nil)

	seenQueues := make(map[string]string)
	env.SetOnActivityStartedListener(func(info *activity.Info, _ context.Context, _ converter.EncodedValues) {
		if info != nil {
			seenQueues[info.ActivityType.Name] = info.TaskQueue
		}
	})

	in := baseAdoptInput()
	in.TaskQueues = TaskQueues{VCS: "factory-worker-vcs", Sandbox: "factory-worker-sandbox"}
	env.ExecuteWorkflow(AdoptChangeWorkflow, in)
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("workflow failed: completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}

	for _, name := range []string{"HydrateExternalChange", "RunExternalVerifiers", "PollChangeStatus", "GetLiveMergeState", "UpsertStickyReceipt"} {
		if got := seenQueues[name]; got != "factory-worker-vcs" {
			t.Errorf("expected %s on factory-worker-vcs, got %q", name, got)
		}
	}
	if got := seenQueues["ResolveRepoPolicy"]; got != "default-test-taskqueue" {
		t.Errorf("expected ResolveRepoPolicy on control queue, got %q", got)
	}
}

func TestExternalTriageWorkflow_RoutesAndPropagatesTaskQueues(t *testing.T) {
	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	env.RegisterWorkflow(AdoptChangeWorkflow)

	var actRef *activities.Activities
	env.OnActivity(actRef.ListOpenExternalChanges, mock.Anything, mock.Anything).Return([]converge.ExternalChange{
		{RepoPath: "org/a", ChangeID: "1", Title: "Bump foo", SourceBranch: "renovate/foo", HeadSHA: "sha-1", BaseSHA: "m1", Author: "renovate-bot"},
	}, nil)
	env.OnActivity(actRef.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(converge.RepoPolicy{
		AllowExternalAutoMerge: true,
	}, nil)
	env.OnActivity(actRef.LookupExternalDedupState, mock.Anything, mock.Anything).Return(activities.ExternalDedupState{}, nil)

	var gotChildQueues TaskQueues
	env.OnWorkflow(AdoptChangeWorkflow, mock.Anything, mock.Anything).Return(
		func(_ workflow.Context, in AdoptChangeInput) (AdoptChangeResult, error) {
			gotChildQueues = in.TaskQueues
			return AdoptChangeResult{Outcome: "SHADOW_EVALUATED"}, nil
		},
	)

	seenQueues := make(map[string]string)
	env.SetOnActivityStartedListener(func(info *activity.Info, _ context.Context, _ converter.EncodedValues) {
		if info != nil {
			seenQueues[info.ActivityType.Name] = info.TaskQueue
		}
	})

	want := TaskQueues{VCS: "factory-worker-vcs", Sandbox: "factory-worker-sandbox"}
	env.ExecuteWorkflow(ExternalTriageWorkflow, ExternalTriageInput{
		Groups:      []string{"org"},
		Authors:     []string{"renovate-bot"},
		DefaultTier: converge.AutonomyTier0Automated,
		TaskQueues:  want,
	})
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("triage workflow failed: completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
	if got := seenQueues["ListOpenExternalChanges"]; got != "factory-worker-vcs" {
		t.Fatalf("expected ListOpenExternalChanges on factory-worker-vcs, got %q", got)
	}
	if gotChildQueues != want {
		t.Fatalf("expected child AdoptChangeInput.TaskQueues=%+v, got %+v", want, gotChildQueues)
	}
}

func TestAbortChangeWorkflow_RoutesVCSTaskQueue(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{LeaseEnsurer: &spyLeaseEnsurer{}}
	env.RegisterActivity(acts)

	env.OnSignalExternalWorkflow(mock.Anything, mock.Anything, mock.Anything, SignalAcquireLease, mock.Anything).Return(
		func(_, _, _, _ string, arg interface{}) error {
			sig := arg.(LeaseAcquireSignal)
			env.RegisterDelayedCallback(func() {
				env.SignalWorkflow(SignalLeaseGranted, LeaseGrant{
					RepoPath: "team-a/payments-api",
					Epoch:    3,
					Purpose:  sig.Purpose,
				})
			}, 100*time.Millisecond)
			return nil
		},
	)
	env.OnSignalExternalWorkflow(mock.Anything, mock.Anything, mock.Anything, SignalReleaseLease, mock.Anything).Return(nil)
	env.OnActivity(acts.CloseChangeAndCleanup, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(acts.RecordAudit, mock.Anything, mock.Anything).Return(nil)

	seenQueues := make(map[string]string)
	env.SetOnActivityStartedListener(func(info *activity.Info, _ context.Context, _ converter.EncodedValues) {
		if info != nil {
			seenQueues[info.ActivityType.Name] = info.TaskQueue
		}
	})

	env.ExecuteWorkflow(AbortChangeWorkflow, AbortChangeInput{
		Order:      converge.WorkOrder{RunID: "run-abort-tq"},
		RepoPath:   "team-a/payments-api",
		ChangeID:   "42",
		Branch:     "converge/fix-42",
		TaskQueues: TaskQueues{VCS: "factory-worker-vcs"},
	})
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("abort workflow failed: completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
	if got := seenQueues["CloseChangeAndCleanup"]; got != "factory-worker-vcs" {
		t.Fatalf("expected CloseChangeAndCleanup on factory-worker-vcs, got %q", got)
	}
	if got := seenQueues["RecordAudit"]; got != "default-test-taskqueue" {
		t.Fatalf("expected RecordAudit on control queue, got %q", got)
	}
}

func TestFleetRolloutWorkflow_PropagatesTaskQueues(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}
	env.RegisterActivity(acts)
	env.RegisterWorkflow(RepoTaskWorkflow)

	env.OnActivity(acts.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)

	var seenChildQueues []TaskQueues
	env.OnWorkflow(RepoTaskWorkflow, mock.Anything, mock.Anything).Return(
		func(_ workflow.Context, in RepoTaskInput) (RepoTaskResult, error) {
			seenChildQueues = append(seenChildQueues, in.TaskQueues)
			return RepoTaskResult{RunID: in.Order.RunID, RepoPath: in.RepoPath, Outcome: "MERGED"}, nil
		},
	)

	want := TaskQueues{VCS: "factory-worker-vcs", Sandbox: "factory-worker-sandbox"}
	env.ExecuteWorkflow(FleetRolloutWorkflow, FleetRolloutInput{
		Order: converge.WorkOrder{
			RunID:       "wave-tq",
			Tier:        converge.AutonomyTier0Automated,
			Priority:    converge.PriorityP1Fleet,
			Team:        "team-a",
			SourceRef:   "SEC-1",
			TargetRepos: []string{"team-a/repo-1", "team-a/repo-2"},
		},
		CodemodOnly: true,
		TaskQueues:  want,
	})
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("fleet rollout failed: completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
	if len(seenChildQueues) != 2 {
		t.Fatalf("expected 2 child RepoTaskWorkflow calls, got %d", len(seenChildQueues))
	}
	for i, got := range seenChildQueues {
		if got != want {
			t.Errorf("child %d TaskQueues=%+v, want %+v", i, got, want)
		}
	}
}
