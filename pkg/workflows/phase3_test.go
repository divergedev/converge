package workflows

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/testsuite"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/driver"
	"github.com/divergedev/converge/pkg/index"
	"github.com/divergedev/converge/pkg/planner"
)

func assertUpdateAppErrType(t *testing.T, err error, wantType string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error type %q, got nil", wantType)
	}
	var appErr *temporal.ApplicationError
	if !errors.As(err, &appErr) {
		t.Fatalf("expected *temporal.ApplicationError(%q), got %T: %v", wantType, err, err)
	}
	if appErr.Type() != wantType {
		t.Fatalf("got error type %q, want %q (msg=%q)", appErr.Type(), wantType, appErr.Message())
	}
}

func TestRepoTaskWorkflow_UpdateTaskControlValidationAndLifecycle(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}
	registerLiveActivities(env, acts, "main1", true)
	wireLeaseGrantCallbacks(env)
	env.OnActivity(acts.RecordTraceEvent, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(acts.RefreshTaskBudget, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
		ChangeHeadSHA:   "head2",
		CISourceSHA:     "head2",
		LiveMainHeadSHA: "main1",
	}, nil).Maybe()
	env.OnActivity(acts.AtomicMerge, mock.Anything, mock.Anything).Return(nil).Maybe()

	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).After(2 * time.Minute).Return(func(ctx context.Context, _ converge.SandboxRequest) (converge.SandboxResult, error) {
		return converge.SandboxResult{}, ctx.Err()
	}).Once()
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(converge.SandboxResult{
		ExitCode:    0,
		PatchURI:    "patch",
		PatchSHA256: "abc",
	}, nil).Once()

	var (
		pauseErr       error
		dupPauseErr    error
		staleSteerErr  error
		invalidActErr  error
		resumeErr      error
	)

	// 1. Pause while BUILDING -> accepted.
	env.RegisterDelayedCallback(func() {
		env.UpdateWorkflow(UpdateTaskControl, "u-pause-1", &testsuite.TestUpdateCallback{
			OnReject:   func(err error) { pauseErr = err },
			OnComplete: func(_ any, err error) { pauseErr = err },
		}, TaskControlUpdateRequest{Action: "pause", Actor: "alice", Reason: "inspect"})
	}, 20*time.Second)

	// 2. Second pause while PAUSED -> synchronously rejected with ALREADY_PAUSED.
	env.RegisterDelayedCallback(func() {
		env.UpdateWorkflow(UpdateTaskControl, "u-pause-2", &testsuite.TestUpdateCallback{
			OnReject:   func(err error) { dupPauseErr = err },
			OnComplete: func(_ any, err error) { dupPauseErr = err },
		}, TaskControlUpdateRequest{Action: "pause", Actor: "alice"})
	}, 30*time.Second)

	// 3. Steer with stale head SHA while head is "head-init" -> rejected HEAD_SHA_STALE.
	env.RegisterDelayedCallback(func() {
		env.UpdateWorkflow(UpdateTaskControl, "u-steer-stale", &testsuite.TestUpdateCallback{
			OnReject:   func(err error) { staleSteerErr = err },
			OnComplete: func(_ any, err error) { staleSteerErr = err },
		}, TaskControlUpdateRequest{Action: "steer", Instructions: "change x", ExpectedHeadSHA: "wrong-sha"})
	}, 35*time.Second)

	// 4. Resume -> accepted.
	env.RegisterDelayedCallback(func() {
		env.UpdateWorkflow(UpdateTaskControl, "u-resume-1", &testsuite.TestUpdateCallback{
			OnReject:   func(err error) { resumeErr = err },
			OnComplete: func(_ any, err error) { resumeErr = err },
		}, TaskControlUpdateRequest{Action: "resume", Actor: "alice"})
	}, 40*time.Second)

	// 5. Resume while not paused -> synchronously rejected with INVALID_STATE.
	env.RegisterDelayedCallback(func() {
		env.UpdateWorkflow(UpdateTaskControl, "u-resume-invalid", &testsuite.TestUpdateCallback{
			OnReject:   func(err error) { invalidActErr = err },
			OnComplete: func(_ any, err error) { invalidActErr = err },
		}, TaskControlUpdateRequest{Action: "resume", Actor: "alice"})
	}, 45*time.Second)

	// 6. Deliver green CI & judge approval so workflow merges cleanly.
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalCIResult, CIResultSignal{HeadSHA: "head2", SourceSHA: "head2", Passed: true})
		env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{
			Decision: converge.ReviewDecision{
				Verdict:         converge.VerdictApproved,
				ApprovedSHA:     "head2",
				AuthorActor:     "bot",
				ApproverActor:   "judge",
				MergeConfidence: 5,
			},
		})
	}, 60*time.Second)

	env.ExecuteWorkflow(RepoTaskWorkflow, RepoTaskInput{
		Order: converge.WorkOrder{
			RunID:          "upd-task-1",
			AllowAutoMerge: true,
			Priority:       converge.PriorityP0Security,
		},
		RepoPath:        "team-a/payments-api",
		EffectiveTier:   converge.AutonomyTier0Automated,
		CodemodOnly:     true,
		ExpectedHeadSHA: "head-init",
	})

	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("workflow failed: completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
	var res RepoTaskResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Outcome != "MERGED" {
		t.Fatalf("outcome = %q, want MERGED (reason=%q)", res.Outcome, res.Reason)
	}
	if pauseErr != nil {
		t.Fatalf("pause update failed: %v", pauseErr)
	}
	assertUpdateAppErrType(t, dupPauseErr, UpdateErrAlreadyPaused)
	assertUpdateAppErrType(t, staleSteerErr, UpdateErrHeadSHAStale)
	if resumeErr != nil {
		t.Fatalf("resume update failed: %v", resumeErr)
	}
	assertUpdateAppErrType(t, invalidActErr, UpdateErrInvalidState)
}

func TestMissionWorkflow_UpdateMissionControlRejections(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	store := index.NewMemoryStore()
	acts := &activities.Activities{MissionIndex: store, MissionStream: index.NewMemoryBroker(store)}
	env.RegisterActivity(acts)
	env.RegisterWorkflow(RepoTaskWorkflow)
	env.OnWorkflow(RepoTaskWorkflow, mock.Anything, mock.Anything).Return(RepoTaskResult{
		RunID:    "m-upd-exec-1",
		RepoPath: "org/api",
		Outcome:  "ESCALATED",
		ChangeID: "10",
		HeadSHA:  "sha-real",
	}, nil).Once()

	var (
		errPauseEarly    error
		errBadSpecSHA    error
		errSelfApprove   error
		errGoodApprove   error
		errStaleMergeSHA error
		errSelfMerge     error
		errGoodMerge     error
	)

	env.RegisterDelayedCallback(func() {
		env.UpdateWorkflow(UpdateMissionControl, "m-pause-early", &testsuite.TestUpdateCallback{
			OnReject:   func(err error) { errPauseEarly = err },
			OnComplete: func(_ any, err error) { errPauseEarly = err },
		}, MissionControlUpdateRequest{Action: "pause", Actor: "bob"})
	}, 1*time.Second)

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalMissionMarkReady, MissionMarkReadySignal{
			SpecVersion:   1,
			SpecSHA256:    "sha-frozen-v1",
			SpecFrozen:    true,
			ProposerActor: "alice",
			Order:         converge.WorkOrder{RunID: "m-upd", TargetRepos: []string{"org/api"}},
			Plan:          planner.ExecutionPlan{EffectiveTier: converge.AutonomyTier3HighAssurance},
		})
	}, 2*time.Second)

	env.RegisterDelayedCallback(func() {
		env.UpdateWorkflow(UpdateMissionControl, "m-bad-sha", &testsuite.TestUpdateCallback{
			OnReject:   func(err error) { errBadSpecSHA = err },
			OnComplete: func(_ any, err error) { errBadSpecSHA = err },
		}, MissionControlUpdateRequest{Action: "approve_plan", SpecVersion: 1, SpecSHA256: "wrong", Actor: "bob", CallerKind: "HUMAN", CallerChannel: "WEB_INTERACTIVE"})
	}, 3*time.Second)

	env.RegisterDelayedCallback(func() {
		env.UpdateWorkflow(UpdateMissionControl, "m-self-plan", &testsuite.TestUpdateCallback{
			OnReject:   func(err error) { errSelfApprove = err },
			OnComplete: func(_ any, err error) { errSelfApprove = err },
		}, MissionControlUpdateRequest{Action: "approve_plan", SpecVersion: 1, SpecSHA256: "sha-frozen-v1", Actor: "alice", CallerKind: "HUMAN", CallerChannel: "WEB_INTERACTIVE"})
	}, 4*time.Second)

	env.RegisterDelayedCallback(func() {
		env.UpdateWorkflow(UpdateMissionControl, "m-ok-plan", &testsuite.TestUpdateCallback{
			OnReject:   func(err error) { errGoodApprove = err },
			OnComplete: func(_ any, err error) { errGoodApprove = err },
		}, MissionControlUpdateRequest{Action: "approve_plan", SpecVersion: 1, SpecSHA256: "sha-frozen-v1", Actor: "bob", CallerKind: "HUMAN", CallerChannel: "WEB_INTERACTIVE"})
	}, 5*time.Second)

	env.RegisterDelayedCallback(func() {
		env.UpdateWorkflow(UpdateMissionControl, "m-stale-merge", &testsuite.TestUpdateCallback{
			OnReject:   func(err error) { errStaleMergeSHA = err },
			OnComplete: func(_ any, err error) { errStaleMergeSHA = err },
		}, MissionControlUpdateRequest{Action: "approve_and_merge", RepoPath: "org/api", ExpectedHeadSHA: "sha-old", Actor: "bob", CallerKind: "HUMAN", CallerChannel: "WEB_INTERACTIVE"})
	}, 7*time.Second)

	env.RegisterDelayedCallback(func() {
		env.UpdateWorkflow(UpdateMissionControl, "m-self-merge", &testsuite.TestUpdateCallback{
			OnReject:   func(err error) { errSelfMerge = err },
			OnComplete: func(_ any, err error) { errSelfMerge = err },
		}, MissionControlUpdateRequest{Action: "approve_and_merge", RepoPath: "org/api", ExpectedHeadSHA: "sha-real", Actor: "alice", CallerKind: "HUMAN", CallerChannel: "WEB_INTERACTIVE"})
	}, 8*time.Second)

	env.RegisterDelayedCallback(func() {
		env.UpdateWorkflow(UpdateMissionControl, "m-ok-merge", &testsuite.TestUpdateCallback{
			OnReject:   func(err error) { errGoodMerge = err },
			OnComplete: func(_ any, err error) { errGoodMerge = err },
		}, MissionControlUpdateRequest{Action: "approve_and_merge", RepoPath: "org/api", ExpectedHeadSHA: "sha-real", Actor: "bob", CallerKind: "HUMAN", CallerChannel: "WEB_INTERACTIVE"})
	}, 9*time.Second)

	env.ExecuteWorkflow(MissionWorkflow, MissionInput{
		MissionID:     "m-upd",
		Lane:          "HIGH_ASSURANCE",
		RequestedTier: converge.AutonomyTier3HighAssurance,
		TargetRepos:   []string{"org/api"},
		CreatedBy:     "alice",
	})

	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("mission workflow failed: completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
	assertUpdateAppErrType(t, errPauseEarly, UpdateErrInvalidState)
	assertUpdateAppErrType(t, errBadSpecSHA, UpdateErrSpecSHAMismatch)
	assertUpdateAppErrType(t, errSelfApprove, UpdateErrSelfApprovalForbidden)
	if errGoodApprove != nil {
		t.Fatalf("valid approve_plan update failed: %v", errGoodApprove)
	}
	assertUpdateAppErrType(t, errStaleMergeSHA, UpdateErrHeadSHAStale)
	assertUpdateAppErrType(t, errSelfMerge, UpdateErrSelfApprovalForbidden)
	if errGoodMerge != nil {
		t.Fatalf("valid approve_and_merge update failed: %v", errGoodMerge)
	}
}

func TestRepoTaskWorkflow_CleanRebaseConvertsDriftToMergedAndRespectsCap(t *testing.T) {
	t.Run("single clean rebase converts main_branch_drifted into MERGED with zero extra sandbox calls", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		acts := &activities.Activities{}
		registerLiveActivities(env, acts, "main1", true)
		wireLeaseGrantCallbacks(env)

		var (
			sandboxCalls atomic.Int32
			rebaseCalls  atomic.Int32
			mergeCalls   atomic.Int32
			mu           sync.Mutex
			trace        []converge.TraceEvent
		)
		env.OnActivity(acts.RecordTraceEvent, mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
			mu.Lock()
			trace = append(trace, args.Get(1).(converge.TraceEvent))
			mu.Unlock()
		}).Return(nil)

		env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(func(_ context.Context, req converge.SandboxRequest) (converge.SandboxResult, error) {
			sandboxCalls.Add(1)
			if req.Priority != converge.PriorityP0Security {
				return converge.SandboxResult{}, errors.New("expected PriorityP0Security propagated")
			}
			return converge.SandboxResult{ExitCode: 0, PatchURI: "p", PatchSHA256: "abc"}, nil
		})
		env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
			ChangeHeadSHA:   "head2",
			CISourceSHA:     "head2",
			LiveMainHeadSHA: "main2",
		}, nil).Once()
		env.OnActivity(acts.TryCleanRebase, mock.Anything, mock.Anything).Return(func(_ context.Context, _ activities.TryCleanRebaseRequest) (converge.RebaseResult, error) {
			rebaseCalls.Add(1)
			return converge.RebaseResult{
				Rebased:    true,
				NewHeadSHA: "head3",
				NewMainSHA: "main2",
				Reason:     "rebased",
			}, nil
		}).Once()
		env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
			ChangeHeadSHA:   "head3",
			CISourceSHA:     "head3",
			LiveMainHeadSHA: "main2",
		}, nil).Once()
		env.OnActivity(acts.AtomicMerge, mock.Anything, mock.Anything).Run(func(mock.Arguments) {
			mergeCalls.Add(1)
		}).Return(nil)

		env.RegisterDelayedCallback(func() {
			env.SignalWorkflow(SignalCIResult, CIResultSignal{HeadSHA: "head2", SourceSHA: "head2", Passed: true})
			env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{
				Decision: converge.ReviewDecision{Verdict: converge.VerdictApproved, ApprovedSHA: "head2", AuthorActor: "bot", ApproverActor: "judge", MergeConfidence: 5},
			})
		}, 2*time.Second)
		env.RegisterDelayedCallback(func() {
			env.SignalWorkflow(SignalCIResult, CIResultSignal{HeadSHA: "head3", SourceSHA: "head3", Passed: true})
			env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{
				Decision: converge.ReviewDecision{Verdict: converge.VerdictApproved, ApprovedSHA: "head3", AuthorActor: "bot", ApproverActor: "judge", MergeConfidence: 5},
			})
		}, 5*time.Second)

		env.ExecuteWorkflow(RepoTaskWorkflow, RepoTaskInput{
			Order:         converge.WorkOrder{RunID: "rebase-ok", AllowAutoMerge: true, Priority: converge.PriorityP0Security},
			RepoPath:      "team-a/payments-api",
			EffectiveTier: converge.AutonomyTier0Automated,
			CodemodOnly:   true,
		})

		var res RepoTaskResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatalf("workflow err: %v", err)
		}
		if res.Outcome != "MERGED" || res.HeadSHA != "head3" {
			t.Fatalf("got outcome=%q head=%q reason=%q, want MERGED/head3", res.Outcome, res.HeadSHA, res.Reason)
		}
		if sandboxCalls.Load() != 1 || rebaseCalls.Load() != 1 || mergeCalls.Load() != 1 {
			t.Fatalf("unexpected call counts: sandbox=%d rebase=%d merge=%d", sandboxCalls.Load(), rebaseCalls.Load(), mergeCalls.Load())
		}
		if err := converge.ValidateControlPlaneTrace(trace); err != nil {
			t.Fatalf("trace failed formal validation: %v\ntrace=%+v", err, trace)
		}
	})

	t.Run("rebase conflict escalates immediately with main_branch_drifted", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		acts := &activities.Activities{}
		registerLiveActivities(env, acts, "main1", true)
		wireLeaseGrantCallbacks(env)
		env.OnActivity(acts.RecordTraceEvent, mock.Anything, mock.Anything).Return(nil)
		env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(converge.SandboxResult{ExitCode: 0, PatchURI: "p", PatchSHA256: "abc"}, nil)
		env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
			ChangeHeadSHA:   "head2",
			CISourceSHA:     "head2",
			LiveMainHeadSHA: "main2",
		}, nil)
		env.OnActivity(acts.TryCleanRebase, mock.Anything, mock.Anything).Return(converge.RebaseResult{
			Rebased:     false,
			HasConflict: true,
			Reason:      "rebase_conflict",
		}, nil)

		env.RegisterDelayedCallback(func() {
			env.SignalWorkflow(SignalCIResult, CIResultSignal{HeadSHA: "head2", SourceSHA: "head2", Passed: true})
			env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{
				Decision: converge.ReviewDecision{Verdict: converge.VerdictApproved, ApprovedSHA: "head2", AuthorActor: "bot", ApproverActor: "judge", MergeConfidence: 5},
			})
		}, 2*time.Second)

		env.ExecuteWorkflow(RepoTaskWorkflow, RepoTaskInput{
			Order:         converge.WorkOrder{RunID: "rebase-conflict", AllowAutoMerge: true},
			RepoPath:      "team-a/payments-api",
			EffectiveTier: converge.AutonomyTier0Automated,
			CodemodOnly:   true,
		})

		var res RepoTaskResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if res.Outcome != "ESCALATED" || res.Reason != "main_branch_drifted" {
			t.Fatalf("got outcome=%q reason=%q, want ESCALATED/main_branch_drifted", res.Outcome, res.Reason)
		}
	})

	t.Run("hot target branch exceeding 2 rebases escalates without a 3rd rebase", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		acts := &activities.Activities{}
		registerLiveActivities(env, acts, "main1", true)
		wireLeaseGrantCallbacks(env)
		var rebaseCalls atomic.Int32
		env.OnActivity(acts.RecordTraceEvent, mock.Anything, mock.Anything).Return(nil)
		env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(converge.SandboxResult{ExitCode: 0, PatchURI: "p", PatchSHA256: "abc"}, nil)
		env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{ChangeHeadSHA: "head2", CISourceSHA: "head2", LiveMainHeadSHA: "main2"}, nil).Once()
		env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{ChangeHeadSHA: "head3", CISourceSHA: "head3", LiveMainHeadSHA: "main3"}, nil).Once()
		env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{ChangeHeadSHA: "head4", CISourceSHA: "head4", LiveMainHeadSHA: "main4"}, nil).Once()

		env.OnActivity(acts.TryCleanRebase, mock.Anything, mock.Anything).Return(func(_ context.Context, _ activities.TryCleanRebaseRequest) (converge.RebaseResult, error) {
			n := rebaseCalls.Add(1)
			if n == 1 {
				return converge.RebaseResult{Rebased: true, NewHeadSHA: "head3", NewMainSHA: "main2", Reason: "rebased"}, nil
			}
			return converge.RebaseResult{Rebased: true, NewHeadSHA: "head4", NewMainSHA: "main3", Reason: "rebased"}, nil
		})

		env.RegisterDelayedCallback(func() {
			env.SignalWorkflow(SignalCIResult, CIResultSignal{HeadSHA: "head2", SourceSHA: "head2", Passed: true})
			env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{Decision: converge.ReviewDecision{Verdict: converge.VerdictApproved, ApprovedSHA: "head2", AuthorActor: "bot", ApproverActor: "judge", MergeConfidence: 5}})
		}, 2*time.Second)
		env.RegisterDelayedCallback(func() {
			env.SignalWorkflow(SignalCIResult, CIResultSignal{HeadSHA: "head3", SourceSHA: "head3", Passed: true})
			env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{Decision: converge.ReviewDecision{Verdict: converge.VerdictApproved, ApprovedSHA: "head3", AuthorActor: "bot", ApproverActor: "judge", MergeConfidence: 5}})
		}, 5*time.Second)
		env.RegisterDelayedCallback(func() {
			env.SignalWorkflow(SignalCIResult, CIResultSignal{HeadSHA: "head4", SourceSHA: "head4", Passed: true})
			env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{Decision: converge.ReviewDecision{Verdict: converge.VerdictApproved, ApprovedSHA: "head4", AuthorActor: "bot", ApproverActor: "judge", MergeConfidence: 5}})
		}, 8*time.Second)

		env.ExecuteWorkflow(RepoTaskWorkflow, RepoTaskInput{
			Order:         converge.WorkOrder{RunID: "rebase-cap", AllowAutoMerge: true},
			RepoPath:      "team-a/payments-api",
			EffectiveTier: converge.AutonomyTier0Automated,
			CodemodOnly:   true,
		})

		var res RepoTaskResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if res.Outcome != "ESCALATED" || res.Reason != "main_branch_drifted" || rebaseCalls.Load() != 2 {
			t.Fatalf("got outcome=%q reason=%q rebases=%d, want ESCALATED/main_branch_drifted/2", res.Outcome, res.Reason, rebaseCalls.Load())
		}
	})
}

func TestRepoTaskWorkflow_PolicyGatedAutoEscalationOnStuckLoop(t *testing.T) {
	t.Run("promotes monotonically within budget and passes on escalated model", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		acts := &activities.Activities{}
		env.RegisterActivity(acts)
		env.OnActivity(acts.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
		env.OnActivity(acts.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(converge.RepoPolicy{
			RepoPath:            "team-a/payments-api",
			AllowAutoMerge:      true,
			AllowLLMAutoMerge:   true,
			MinConfidence:       5,
			SandboxPreverifyCmd: "go test -short ./...",
			AutoEscalateOnStuck: true,
		}, nil)
		env.OnActivity(acts.CreateTaskBudget, mock.Anything, mock.Anything).Return(nil)
		env.OnActivity(acts.DeleteTaskBudget, mock.Anything, mock.Anything).Return(nil)
		env.OnActivity(acts.PrepareWorkspace, mock.Anything, mock.Anything).Return(activities.PrepareWorkspaceResult{MainBaseSHA: "main1", BaseSHA: "main1"}, nil)
		env.OnActivity(acts.InspectDiffAndPush, mock.Anything, mock.Anything).Return(activities.DiffInspectAndPushResult{HeadSHA: "head2", ChangedFilesCount: 1}, nil)
		env.OnActivity(acts.OpenDraftChange, mock.Anything, mock.Anything).Return(activities.OpenDraftChangeResult{ChangeID: "7"}, nil)
		env.OnActivity(acts.RecordTraceEvent, mock.Anything, mock.Anything).Return(nil)
		env.OnActivity(acts.RecordAudit, mock.Anything, mock.Anything).Return(nil)
		env.OnActivity(acts.TryRetryTransientCI, mock.Anything, mock.Anything).Return(false, nil)
		env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{ChangeHeadSHA: "head2", CISourceSHA: "head2", LiveMainHeadSHA: "main1"}, nil)
		env.OnActivity(acts.AtomicMerge, mock.Anything, mock.Anything).Return(nil)
		wireLeaseGrantCallbacks(env)

		var seenModels []string
		var seenPreverify []string
		env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(func(_ context.Context, req converge.SandboxRequest) (converge.SandboxResult, error) {
			seenModels = append(seenModels, req.Model)
			seenPreverify = append(seenPreverify, req.PreverifyCmd)
			return converge.SandboxResult{ExitCode: 0, PatchURI: "p", PatchSHA256: "abc"}, nil
		})

		env.RegisterDelayedCallback(func() { env.SignalWorkflow(SignalCIResult, CIResultSignal{HeadSHA: "head2", Passed: false, Diagnostic: "FAIL at 2026-12-20T00:00:01Z: nil deref"}) }, 2*time.Second)
		env.RegisterDelayedCallback(func() { env.SignalWorkflow(SignalCIResult, CIResultSignal{HeadSHA: "head2", Passed: false, Diagnostic: "FAIL at 2026-12-20T00:00:09Z: nil deref"}) }, 4*time.Second)
		env.RegisterDelayedCallback(func() {
			env.SignalWorkflow(SignalCIResult, CIResultSignal{HeadSHA: "head2", SourceSHA: "head2", Passed: true})
			env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{Decision: converge.ReviewDecision{Verdict: converge.VerdictApproved, ApprovedSHA: "head2", AuthorActor: "bot", ApproverActor: "judge", MergeConfidence: 5}})
		}, 6*time.Second)

		env.ExecuteWorkflow(RepoTaskWorkflow, RepoTaskInput{
			Order: converge.WorkOrder{
				RunID:             "auto-esc-ok",
				Driver:            "pi",
				BudgetCentsUSD:    1000,
				MaxRepairAttempts: 3,
				AllowAutoMerge:    true,
			},
			RepoPath:      "team-a/payments-api",
			EffectiveTier: converge.AutonomyTier0Automated,
			Model:         "gemini-2.5-flash",
		})

		var res RepoTaskResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if res.Outcome != "MERGED" {
			t.Fatalf("outcome = %q, want MERGED", res.Outcome)
		}
		if len(seenModels) != 3 || seenModels[0] != "gemini-2.5-flash" || seenModels[1] != "gemini-2.5-flash" || seenModels[2] != "gemini-2.5-pro" {
			t.Fatalf("unexpected model progression: %v", seenModels)
		}
		if seenPreverify[0] != "go test -short ./..." {
			t.Fatalf("expected SandboxPreverifyCmd propagated, got %v", seenPreverify)
		}
	})

	t.Run("skips auto-escalation on HIGH_ASSURANCE without opt-in and when budget insufficient", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			tier   converge.AutonomyTier
			budget int
			rungs  []driver.EscalationRung
		}{
			{"high_assurance_blocked", converge.AutonomyTier3HighAssurance, 1000, nil},
			{"budget_too_low", converge.AutonomyTier1Scoped, 200, nil},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var ts testsuite.WorkflowTestSuite
				env := ts.NewTestWorkflowEnvironment()
				acts := &activities.Activities{}
				env.RegisterActivity(acts)
				env.OnActivity(acts.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
				env.OnActivity(acts.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(converge.RepoPolicy{
					RepoPath:            "team-a/payments-api",
					AutoEscalateOnStuck: true,
				}, nil)
				env.OnActivity(acts.CreateTaskBudget, mock.Anything, mock.Anything).Return(nil)
				env.OnActivity(acts.DeleteTaskBudget, mock.Anything, mock.Anything).Return(nil)
				env.OnActivity(acts.PrepareWorkspace, mock.Anything, mock.Anything).Return(activities.PrepareWorkspaceResult{MainBaseSHA: "main1", BaseSHA: "main1"}, nil)
				env.OnActivity(acts.InspectDiffAndPush, mock.Anything, mock.Anything).Return(activities.DiffInspectAndPushResult{HeadSHA: "head2", ChangedFilesCount: 1}, nil)
				env.OnActivity(acts.OpenDraftChange, mock.Anything, mock.Anything).Return(activities.OpenDraftChangeResult{ChangeID: "7"}, nil)
				env.OnActivity(acts.MarkChangeReady, mock.Anything, mock.Anything).Return(nil)
				env.OnActivity(acts.RecordTraceEvent, mock.Anything, mock.Anything).Return(nil)
				env.OnActivity(acts.RecordAudit, mock.Anything, mock.Anything).Return(nil)
				env.OnActivity(acts.TryRetryTransientCI, mock.Anything, mock.Anything).Return(false, nil)
				env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{ChangeHeadSHA: "head2", CISourceSHA: "head2", LiveMainHeadSHA: "main1"}, nil)
				wireLeaseGrantCallbacks(env)

				var calls atomic.Int32
				env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(func(_ context.Context, _ converge.SandboxRequest) (converge.SandboxResult, error) {
					calls.Add(1)
					return converge.SandboxResult{ExitCode: 0, PatchURI: "p", PatchSHA256: "abc"}, nil
				})
				env.RegisterDelayedCallback(func() { env.SignalWorkflow(SignalCIResult, CIResultSignal{HeadSHA: "head2", Passed: false, Diagnostic: "same err"}) }, 2*time.Second)
				env.RegisterDelayedCallback(func() { env.SignalWorkflow(SignalCIResult, CIResultSignal{HeadSHA: "head2", Passed: false, Diagnostic: "same err"}) }, 4*time.Second)

				env.ExecuteWorkflow(RepoTaskWorkflow, RepoTaskInput{
					Order:           converge.WorkOrder{RunID: tc.name, Driver: "pi", BudgetCentsUSD: tc.budget, MaxRepairAttempts: 3},
					RepoPath:        "team-a/payments-api",
					EffectiveTier:   tc.tier,
					Model:           "gemini-2.5-flash",
					EscalationRungs: tc.rungs,
				})
				var res RepoTaskResult
				if err := env.GetWorkflowResult(&res); err != nil {
					t.Fatal(err)
				}
				if res.Outcome != "ESCALATED" || calls.Load() != 2 {
					t.Fatalf("%s: outcome=%q calls=%d, want ESCALATED/2", tc.name, res.Outcome, calls.Load())
				}
			})
		}
	})
}
