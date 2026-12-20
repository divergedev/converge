package workflows

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/workflow"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
)

func registerLiveActivities(env *testsuite.TestWorkflowEnvironment, acts *activities.Activities, mainLiveSHA string, allowLLM bool) {
	env.RegisterActivity(acts)
	env.OnActivity(acts.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
	env.OnActivity(acts.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(converge.RepoPolicy{
		RepoPath:          "team-a/payments-api",
		AllowAutoMerge:    true,
		AllowLLMAutoMerge: allowLLM,
		MinConfidence:     5,
	}, nil)
	env.OnActivity(acts.CreateTaskBudget, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.DeleteTaskBudget, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.PrepareWorkspace, mock.Anything, mock.Anything).Return(activities.PrepareWorkspaceResult{
		MainBaseSHA:    mainLiveSHA,
		BaseSHA:        mainLiveSHA,
		TarballURL:     "https://storage.example/tarball",
		UploadPatchURL: "https://storage.example/patch",
		UploadMetaURL:  "https://storage.example/meta",
	}, nil)
	env.OnActivity(acts.InspectDiffAndPush, mock.Anything, mock.Anything).Return(activities.DiffInspectAndPushResult{
		HeadSHA:               "head2",
		TouchedProtectedPaths: false,
		ChangedFilesCount:     2,
	}, nil)
	env.OnActivity(acts.OpenDraftChange, mock.Anything, mock.Anything).Return(activities.OpenDraftChangeResult{
		ChangeID: "42",
	}, nil).Maybe()
	env.OnActivity(acts.MarkChangeReady, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.CloseChangeAndCleanup, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.TryRetryTransientCI, mock.Anything, mock.Anything).Return(false, nil).Maybe()
	env.OnActivity(acts.RecordAudit, mock.Anything, mock.Anything).Return(nil)
}

func TestRepoTaskWorkflow_PauseResumeSameAttemptAndDispatchSeq(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}
	var mu sync.Mutex
	var trace []converge.TraceEvent
	var prepSeqs []int
	var dispatchSeqs []int
	var refreshCalls atomic.Int32

	env.OnActivity(acts.PrepareWorkspace, mock.Anything, mock.Anything).Return(func(_ context.Context, req activities.PrepareWorkspaceRequest) (activities.PrepareWorkspaceResult, error) {
		mu.Lock()
		prepSeqs = append(prepSeqs, req.DispatchSeq)
		mu.Unlock()
		return activities.PrepareWorkspaceResult{
			MainBaseSHA:    "main1",
			BaseSHA:        "main1",
			TarballURL:     "https://storage.example/tarball",
			UploadPatchURL: "https://storage.example/patch",
			UploadMetaURL:  "https://storage.example/meta",
		}, nil
	})
	registerLiveActivities(env, acts, "main1", true)
	env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
		ChangeHeadSHA:   "head2",
		CISourceSHA:     "head2",
		LiveMainHeadSHA: "main1",
	}, nil).Maybe()
	env.OnActivity(acts.AtomicMerge, mock.Anything, mock.Anything).Return(nil).Maybe()

	env.OnActivity(acts.RecordTraceEvent, mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
		mu.Lock()
		trace = append(trace, args.Get(1).(converge.TraceEvent))
		mu.Unlock()
	}).Return(nil)
	env.OnActivity(acts.RefreshTaskBudget, mock.Anything, mock.Anything).Run(func(mock.Arguments) {
		refreshCalls.Add(1)
	}).Return(nil)
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).After(1 * time.Minute).Return(func(ctx context.Context, req converge.SandboxRequest) (converge.SandboxResult, error) {
		mu.Lock()
		dispatchSeqs = append(dispatchSeqs, req.DispatchSeq)
		mu.Unlock()
		return converge.SandboxResult{}, ctx.Err()
	}).Once()
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(func(ctx context.Context, req converge.SandboxRequest) (converge.SandboxResult, error) {
		mu.Lock()
		dispatchSeqs = append(dispatchSeqs, req.DispatchSeq)
		mu.Unlock()
		return converge.SandboxResult{
			ExitCode: 0,
			PatchURI: "https://storage.example/patch",
			MetaURI:  "https://storage.example/meta",
		}, nil
	}).Once()
	env.OnActivity(acts.CollectCIProofs, mock.Anything, mock.Anything).Return([]converge.CriterionProof{}, nil).Maybe()
	env.OnActivity(acts.UpdateChangeBody, mock.Anything, mock.Anything).Return(nil).Maybe()
	wireLeaseGrantCallbacks(env)

	in := baseTier0Order()
	in.CodemodOnly = false
	in.Order.BudgetCentsUSD = 150
	in.MaxPauseDuration = 2 * time.Hour

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalTaskPause, PauseSignal{Reason: "operator_pause", Actor: "alice"})
	}, 200*time.Millisecond)
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalTaskResume, ResumeSignal{Reason: "operator_resume", Actor: "alice"})
	}, 5*time.Second)
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalCIResult, CIResultSignal{HeadSHA: "head2", SourceSHA: "head2", Passed: true})
		env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{Decision: converge.ReviewDecision{
			Verdict:         converge.VerdictApproved,
			ApprovedSHA:     "head2",
			AuthorActor:     "converge-bot",
			ApproverActor:   "reviewer-bot",
			MergeConfidence: 5,
		}})
	}, 6*time.Second)

	env.ExecuteWorkflow(RepoTaskWorkflow, in)
	if !env.IsWorkflowCompleted() {
		t.Fatal("expected workflow to complete")
	}
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow failed: %v", err)
	}
	var res RepoTaskResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	if res.Outcome != "MERGED" || res.Attempts != 1 {
		t.Fatalf("expected MERGED on attempt 1 after pause/resume, got %+v", res)
	}
	if refreshCalls.Load() != 1 {
		t.Fatalf("expected RefreshTaskBudget called once on resume, got %d", refreshCalls.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(prepSeqs) != 2 || prepSeqs[0] != 1 || prepSeqs[1] != 2 {
		t.Fatalf("expected PrepareWorkspace DispatchSeq [1, 2], got %v", prepSeqs)
	}
	if len(dispatchSeqs) != 1 || dispatchSeqs[0] != 2 {
		t.Fatalf("expected resumed ExecuteSandbox DispatchSeq [2], got %v", dispatchSeqs)
	}
	if err := converge.ValidateControlPlaneTrace(trace); err != nil {
		t.Fatalf("trace invalid: %v\ntrace=%+v", err, trace)
	}
}

func TestRepoTaskWorkflow_PreemptSteerAppendsTailAndValidatesTrace(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}
	registerLiveActivities(env, acts, "main1", true)
	env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
		ChangeHeadSHA:   "head2",
		CISourceSHA:     "head2",
		LiveMainHeadSHA: "main1",
	}, nil).Maybe()
	env.OnActivity(acts.AtomicMerge, mock.Anything, mock.Anything).Return(nil).Maybe()

	var mu sync.Mutex
	var trace []converge.TraceEvent
	var cmds []string

	env.OnActivity(acts.RecordTraceEvent, mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
		mu.Lock()
		trace = append(trace, args.Get(1).(converge.TraceEvent))
		mu.Unlock()
	}).Return(nil)
	env.OnActivity(acts.RefreshTaskBudget, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).After(1 * time.Minute).Return(func(ctx context.Context, req converge.SandboxRequest) (converge.SandboxResult, error) {
		mu.Lock()
		cmds = append(cmds, req.Command)
		mu.Unlock()
		return converge.SandboxResult{}, ctx.Err()
	}).Once()
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(func(ctx context.Context, req converge.SandboxRequest) (converge.SandboxResult, error) {
		mu.Lock()
		cmds = append(cmds, req.Command)
		mu.Unlock()
		return converge.SandboxResult{
			ExitCode: 0,
			PatchURI: "https://storage.example/patch",
			MetaURI:  "https://storage.example/meta",
		}, nil
	}).Once()
	env.OnActivity(acts.CollectCIProofs, mock.Anything, mock.Anything).Return([]converge.CriterionProof{}, nil).Maybe()
	env.OnActivity(acts.UpdateChangeBody, mock.Anything, mock.Anything).Return(nil).Maybe()
	wireLeaseGrantCallbacks(env)

	in := baseTier0Order()
	in.CodemodOnly = false
	in.Order.MaxRepairAttempts = 1
	in.Command = "base build prompt"

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalTaskSteer, TaskSteerSignal{
			Instructions:   "keep exported API unchanged",
			Actor:          "alice",
			PreemptCurrent: true,
		})
	}, 200*time.Millisecond)
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalCIResult, CIResultSignal{HeadSHA: "head2", SourceSHA: "head2", Passed: true})
		env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{Decision: converge.ReviewDecision{
			Verdict:         converge.VerdictApproved,
			ApprovedSHA:     "head2",
			AuthorActor:     "converge-bot",
			ApproverActor:   "reviewer-bot",
			MergeConfidence: 5,
		}})
	}, 3*time.Second)

	env.ExecuteWorkflow(RepoTaskWorkflow, in)
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow failed: %v", err)
	}
	var res RepoTaskResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	if res.Outcome != "MERGED" || res.Attempts != 2 {
		t.Fatalf("expected MERGED on attempt 2 after preempt-steer, got %+v", res)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(cmds) != 1 || !strings.HasPrefix(cmds[0], "base build prompt") || !strings.Contains(cmds[0], "keep exported API unchanged") {
		t.Fatalf("expected tail-appended steer instructions, got cmds=%q", cmds)
	}
	if err := converge.ValidateControlPlaneTrace(trace); err != nil {
		t.Fatalf("trace invalid: %v\ntrace=%+v", err, trace)
	}
}

func TestRepoTaskWorkflow_PauseTimeoutCancelsTier0(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}
	registerBaseActivities(env, acts, "main1")

	var mu sync.Mutex
	var trace []converge.TraceEvent
	env.OnActivity(acts.RecordTraceEvent, mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
		mu.Lock()
		trace = append(trace, args.Get(1).(converge.TraceEvent))
		mu.Unlock()
	}).Return(nil)
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).After(1 * time.Minute).Return(func(ctx context.Context, _ converge.SandboxRequest) (converge.SandboxResult, error) {
		return converge.SandboxResult{}, ctx.Err()
	})
	wireLeaseGrantCallbacks(env)

	in := baseTier0Order()
	in.MaxPauseDuration = 1 * time.Hour

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalTaskPause, PauseSignal{Reason: "operator_pause"})
	}, 100*time.Millisecond)

	env.ExecuteWorkflow(RepoTaskWorkflow, in)
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow failed: %v", err)
	}
	var res RepoTaskResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	if res.Outcome != "CANCELLED" || res.Reason != "pause_timeout" {
		t.Fatalf("expected CANCELLED/pause_timeout, got %+v", res)
	}
	mu.Lock()
	defer mu.Unlock()
	if err := converge.ValidateControlPlaneTrace(trace); err != nil {
		t.Fatalf("trace invalid: %v\ntrace=%+v", err, trace)
	}
}

func TestMissionWorkflow_NonBlockingPauseResumeAndLiveSteer(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}
	env.RegisterActivity(acts)
	env.OnActivity(acts.ValidateRepoRegion, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.UpsertMissionSnapshot, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.AppendMissionEvent, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.NotifyMilestone, mock.Anything, mock.Anything).Return(nil).Maybe()

	var (
		mu             sync.Mutex
		forwardedSigs  []string
		pausedDuringWF bool
	)
	childWF := func(ctx workflow.Context, in RepoTaskInput) (RepoTaskResult, error) {
		pCh := workflow.GetSignalChannel(ctx, SignalTaskPause)
		sCh := workflow.GetSignalChannel(ctx, SignalTaskSteer)
		rCh := workflow.GetSignalChannel(ctx, SignalTaskResume)
		aCh := workflow.GetSignalChannel(ctx, SignalAbort)
		done := false
		for !done {
			sel := workflow.NewSelector(ctx)
			sel.AddReceive(pCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig PauseSignal
				c.Receive(ctx, &sig)
				mu.Lock()
				forwardedSigs = append(forwardedSigs, SignalTaskPause)
				mu.Unlock()
			})
			sel.AddReceive(sCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig TaskSteerSignal
				c.Receive(ctx, &sig)
				mu.Lock()
				forwardedSigs = append(forwardedSigs, SignalTaskSteer)
				mu.Unlock()
			})
			sel.AddReceive(rCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig ResumeSignal
				c.Receive(ctx, &sig)
				mu.Lock()
				forwardedSigs = append(forwardedSigs, SignalTaskResume)
				mu.Unlock()
			})
			sel.AddReceive(aCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig AbortSignal
				c.Receive(ctx, &sig)
				mu.Lock()
				forwardedSigs = append(forwardedSigs, SignalAbort)
				mu.Unlock()
				done = true
			})
			sel.AddReceive(ctx.Done(), func(c workflow.ReceiveChannel, _ bool) {
				c.Receive(ctx, nil)
				done = true
			})
			sel.Select(ctx)
		}
		return RepoTaskResult{
			RunID:    in.Order.RunID,
			RepoPath: in.RepoPath,
			Outcome:  "CANCELLED",
			ChangeID: "77",
			HeadSHA:  "sha77",
		}, nil
	}
	env.RegisterWorkflowWithOptions(childWF, workflow.RegisterOptions{Name: "TestBlockingChild"})

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalMissionMarkReady, MissionMarkReadySignal{
			SpecVersion:   1,
			SpecSHA256:    "spec-sha-1",
			SpecFrozen:    true,
			ProposerActor: "alice",
			Order:         converge.WorkOrder{RunID: "m-live", Team: "platform", DataRegion: "us"},
		})
	}, time.Second)
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalMissionApprovePlan, MissionApprovePlanSignal{
			SpecVersion:   1,
			SpecSHA256:    "spec-sha-1",
			ApproverActor: "bob",
			CallerKind:    "HUMAN",
			CallerChannel: "WEB_INTERACTIVE",
		})
	}, 2*time.Second)
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalMissionPause, MissionControlSignal{Reason: "hold", Actor: "bob"})
	}, 30*time.Second)
	env.RegisterDelayedCallback(func() {
		val, err := env.QueryWorkflow(QueryMissionState)
		if err == nil {
			var snap MissionStateSnapshot
			if val.Get(&snap) == nil && snap.State == MissionStatePaused {
				pausedDuringWF = true
			}
		}
		env.SignalWorkflow(SignalMissionSteerTask, MissionSteerTaskSignal{
			Instructions:   "adjust timeout",
			Actor:          "bob",
			PreemptCurrent: true,
		})
	}, 1*time.Minute)
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalMissionResume, MissionControlSignal{Reason: "go", Actor: "bob"})
	}, 2*time.Minute)
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalMissionAbort, MissionAbortSignal{
			Reason:        "done",
			Actor:         "bob",
			CallerKind:    "HUMAN",
			CallerChannel: "WEB_INTERACTIVE",
		})
	}, 5*time.Minute)

	env.ExecuteWorkflow(MissionWorkflow, MissionInput{
		MissionID:            "m-live-1",
		Title:                "Live control mission",
		Lane:                 "SPEC",
		RequestedTier:        converge.AutonomyTier1Scoped,
		DataRegion:           "us",
		Team:                 "platform",
		TargetRepos:          []string{"acme/svc"},
		CreatedBy:            "alice",
		RepoTaskWorkflowName: "TestBlockingChild",
	})
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("mission workflow failed: %v", err)
	}
	if !pausedDuringWF {
		t.Fatal("expected MissionWorkflow to enter PAUSED while child workflow was running")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(forwardedSigs) != 4 ||
		forwardedSigs[0] != SignalTaskPause ||
		forwardedSigs[1] != SignalTaskSteer ||
		forwardedSigs[2] != SignalTaskResume ||
		forwardedSigs[3] != SignalAbort {
		t.Fatalf("expected forwarded signals [pause, steer, resume, abort], got %v", forwardedSigs)
	}
}

func TestFleetRolloutWorkflow_FreezeAllPauseResumeAndAbort(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}
	env.RegisterActivity(acts)
	env.OnActivity(acts.ValidateRepoRegion, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
	env.OnActivity(acts.CountOpenHumanReviews, mock.Anything, mock.Anything).Return(0, nil).Maybe()
	env.OnActivity(acts.PublishWaveDigest, mock.Anything, mock.Anything).Return("", nil).Maybe()

	var mu sync.Mutex
	var sigs []string
	childWF := func(ctx workflow.Context, in RepoTaskInput) (RepoTaskResult, error) {
		pCh := workflow.GetSignalChannel(ctx, SignalTaskPause)
		rCh := workflow.GetSignalChannel(ctx, SignalTaskResume)
		aCh := workflow.GetSignalChannel(ctx, SignalAbort)
		done := false
		for !done {
			sel := workflow.NewSelector(ctx)
			sel.AddReceive(pCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig PauseSignal
				c.Receive(ctx, &sig)
				mu.Lock()
				sigs = append(sigs, SignalTaskPause)
				mu.Unlock()
			})
			sel.AddReceive(rCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig ResumeSignal
				c.Receive(ctx, &sig)
				mu.Lock()
				sigs = append(sigs, SignalTaskResume)
				mu.Unlock()
			})
			sel.AddReceive(aCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig AbortSignal
				c.Receive(ctx, &sig)
				mu.Lock()
				sigs = append(sigs, SignalAbort)
				mu.Unlock()
				done = true
			})
			sel.AddReceive(ctx.Done(), func(c workflow.ReceiveChannel, _ bool) {
				c.Receive(ctx, nil)
				done = true
			})
			sel.Select(ctx)
		}
		return RepoTaskResult{RunID: in.Order.RunID, RepoPath: in.RepoPath, Outcome: "CANCELLED"}, nil
	}
	env.RegisterWorkflowWithOptions(childWF, workflow.RegisterOptions{Name: "RepoTaskWorkflow"})

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalRolloutPause, RolloutControlSignal{Mode: "freeze_all", Reason: "hold", Actor: "op"})
	}, 1*time.Minute)
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalRolloutResume, RolloutControlSignal{Reason: "go", Actor: "op"})
	}, 2*time.Minute)
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalRolloutAbort, RolloutControlSignal{Reason: "stop", Actor: "op"})
	}, 3*time.Minute)

	env.ExecuteWorkflow(FleetRolloutWorkflow, FleetRolloutInput{
		Order: converge.WorkOrder{
			RunID:       "fleet-ctrl-1",
			Team:        "platform",
			TargetRepos: []string{"org/a", "org/b"},
		},
		Concurrency: 2,
	})
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("FleetRolloutWorkflow failed: %v", err)
	}
	var res FleetRolloutResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	if res.Snapshot.HaltedReason != "operator_abort" {
		t.Fatalf("expected halted reason operator_abort, got %+v", res.Snapshot)
	}
	mu.Lock()
	defer mu.Unlock()
	var sawPause, sawResume, sawAbort int
	for _, s := range sigs {
		switch s {
		case SignalTaskPause:
			sawPause++
		case SignalTaskResume:
			sawResume++
		case SignalAbort:
			sawAbort++
		}
	}
	if sawPause < 1 || sawResume < 1 || sawAbort < 1 {
		t.Fatalf("expected pause/resume/abort forwarded to active children, got %v", sigs)
	}
}

func TestRepoTaskWorkflow_PreMergeSignalDrainBlocksAutoMerge(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}
	registerLiveActivities(env, acts, "main1", false)
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(converge.SandboxResult{
		ExitCode: 0,
		PatchURI: "https://storage.example/patch",
		MetaURI:  "https://storage.example/meta",
	}, nil)

	var atomicMergeCalls atomic.Int32
	env.OnActivity(acts.AtomicMerge, mock.Anything, mock.Anything).Run(func(mock.Arguments) {
		atomicMergeCalls.Add(1)
	}).Return(nil).Maybe()
	env.OnActivity(acts.RecordTraceEvent, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(acts.CollectCIProofs, mock.Anything, mock.Anything).Return([]converge.CriterionProof{}, nil).Maybe()
	env.OnActivity(acts.UpdateChangeBody, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(func(ctx context.Context, _ activities.PollChangeStatusRequest) (converge.MergeState, error) {
		// Inject abort right before EvaluateAutoMerge / AtomicMerge runs.
		env.SignalWorkflow(SignalAbort, AbortSignal{Reason: "stop_before_merge", Actor: "alice"})
		return converge.MergeState{
			ChangeHeadSHA:   "head2",
			CISourceSHA:     "head2",
			LiveMainHeadSHA: "main1",
		}, nil
	})
	wireLeaseGrantCallbacks(env)

	in := baseTier0Order()
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalCIResult, CIResultSignal{HeadSHA: "head2", SourceSHA: "head2", Passed: true})
		env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{Decision: converge.ReviewDecision{
			Verdict:         converge.VerdictApproved,
			ApprovedSHA:     "head2",
			AuthorActor:     "converge-bot",
			ApproverActor:   "reviewer-bot",
			MergeConfidence: 5,
		}})
	}, 200*time.Millisecond)

	env.ExecuteWorkflow(RepoTaskWorkflow, in)
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow failed: %v", err)
	}
	var res RepoTaskResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	if atomicMergeCalls.Load() != 0 {
		t.Fatalf("expected AtomicMerge NOT called after pre-merge abort, got %d", atomicMergeCalls.Load())
	}
	if res.Outcome != "CANCELLED" || res.Reason != "stop_before_merge" {
		t.Fatalf("expected CANCELLED/stop_before_merge, got %+v", res)
	}
}
