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

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
)

func TestRepoTaskWorkflow_PauseCheckpointAndResumeKeepWIP(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}
	var (
		mu             sync.Mutex
		prepReqs       []activities.PrepareWorkspaceRequest
		inspectReqs    []activities.DiffInspectAndPushRequest
		sbReqs         []converge.SandboxRequest
		interruptCalls atomic.Int32
		validateCalls  atomic.Int32
	)
	interruptCh := make(chan struct{})

	env.OnActivity(acts.PrepareWorkspace, mock.Anything, mock.Anything).Return(func(_ context.Context, req activities.PrepareWorkspaceRequest) (activities.PrepareWorkspaceResult, error) {
		mu.Lock()
		prepReqs = append(prepReqs, req)
		mu.Unlock()
		return activities.PrepareWorkspaceResult{
			MainBaseSHA:         "main1",
			BaseSHA:             "main1",
			TarballURL:          "https://storage.example/tarball",
			UploadPatchURL:      "https://storage.example/patch",
			UploadMetaURL:       "https://storage.example/meta",
			UploadCheckpointURL: "https://storage.example/wip.patch",
		}, nil
	})
	env.OnActivity(acts.InspectDiffAndPush, mock.Anything, mock.Anything).Return(func(_ context.Context, req activities.DiffInspectAndPushRequest) (activities.DiffInspectAndPushResult, error) {
		mu.Lock()
		inspectReqs = append(inspectReqs, req)
		mu.Unlock()
		return activities.DiffInspectAndPushResult{HeadSHA: "head2"}, nil
	})
	registerLiveActivities(env, acts, "main1", true)
	env.OnActivity(acts.RecordTraceEvent, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(acts.RefreshTaskBudget, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(acts.InterruptSandbox, mock.Anything, mock.Anything).Return(func(_ context.Context, req activities.InterruptSandboxRequest) (bool, error) {
		interruptCalls.Add(1)
		if req.Mode != "checkpoint" {
			t.Errorf("expected interrupt mode checkpoint, got %q", req.Mode)
		}
		close(interruptCh)
		return true, nil
	})
	env.OnActivity(acts.ValidateCheckpoint, mock.Anything, mock.Anything).Return(func(_ context.Context, req activities.ValidateCheckpointRequest) (activities.ValidateCheckpointResult, error) {
		validateCalls.Add(1)
		return activities.ValidateCheckpointResult{
			Valid:        true,
			DiffBytes:    128,
			FilesChanged: []string{"pkg/a.go"},
		}, nil
	})
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(func(ctx context.Context, req converge.SandboxRequest) (converge.SandboxResult, error) {
		mu.Lock()
		sbReqs = append(sbReqs, req)
		mu.Unlock()
		select {
		case <-interruptCh:
			return converge.SandboxResult{
				ExitCode:         143,
				Checkpointed:     true,
				CheckpointURI:    "runs/r1/wip.patch",
				CheckpointSHA256: "chksha256",
			}, nil
		case <-ctx.Done():
			return converge.SandboxResult{}, ctx.Err()
		}
	}).Once()
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(func(_ context.Context, req converge.SandboxRequest) (converge.SandboxResult, error) {
		mu.Lock()
		sbReqs = append(sbReqs, req)
		mu.Unlock()
		return converge.SandboxResult{
			ExitCode: 0,
			PatchURI: "https://storage.example/patch",
			MetaURI:  "https://storage.example/meta",
		}, nil
	}).Once()
	env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
		ChangeHeadSHA:   "head2",
		CISourceSHA:     "head2",
		LiveMainHeadSHA: "main1",
	}, nil).Maybe()
	env.OnActivity(acts.AtomicMerge, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.CollectCIProofs, mock.Anything, mock.Anything).Return([]converge.CriterionProof{}, nil).Maybe()
	env.OnActivity(acts.UpdateChangeBody, mock.Anything, mock.Anything).Return(nil).Maybe()
	wireLeaseGrantCallbacks(env)

	in := baseTier0Order()
	in.CodemodOnly = false
	in.Order.BudgetCentsUSD = 150
	in.MaxPauseDuration = 2 * time.Hour

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalTaskPause, PauseSignal{Reason: "review_wip", Actor: "alice", PreserveCheckpoint: true})
	}, 200*time.Millisecond)
	env.RegisterDelayedCallback(func() {
		val, err := env.QueryWorkflow(QueryTaskState)
		if err == nil {
			var snap TaskStateSnapshot
			if decErr := val.Get(&snap); decErr == nil {
				if snap.Checkpoint == nil || snap.Checkpoint.SHA256 != "chksha256" || snap.Checkpoint.DiffBytes != 128 {
					t.Errorf("expected checkpoint metadata in paused snapshot, got %+v", snap.Checkpoint)
				}
			}
		}
		env.SignalWorkflow(SignalTaskResume, ResumeSignal{Reason: "continue_wip", Actor: "alice", KeepWIP: true})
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
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("workflow failed: completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
	if interruptCalls.Load() != 1 || validateCalls.Load() != 1 {
		t.Fatalf("expected interrupt=1 validate=1, got interrupt=%d validate=%d", interruptCalls.Load(), validateCalls.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(prepReqs) != 2 {
		t.Fatalf("expected 2 PrepareWorkspace calls, got %d", len(prepReqs))
	}
	if prepReqs[1].ParentPatchURI != "runs/r1/wip.patch" || prepReqs[1].ParentPatchSHA256 != "chksha256" || prepReqs[1].BaseSHA != "main1" {
		t.Fatalf("expected resumed PrepareWorkspace to stage wip.patch on main1, got %+v", prepReqs[1])
	}
	if len(inspectReqs) != 1 || inspectReqs[0].ParentPatchURI != "runs/r1/wip.patch" || inspectReqs[0].ExpectedParentPatchSHA256 != "chksha256" {
		t.Fatalf("expected InspectDiffAndPush to receive checkpoint parent patch, got %+v", inspectReqs)
	}
	if len(sbReqs) != 2 || !strings.Contains(sbReqs[1].Command, "# Resumed from paused checkpoint:") {
		t.Fatalf("expected resumed command to include checkpoint note, got %+v", sbReqs)
	}
}

func TestRepoTaskWorkflow_CheckpointWinsOverArchivedParentOnResume(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}
	var (
		mu          sync.Mutex
		prepReqs    []activities.PrepareWorkspaceRequest
		inspectReqs []activities.DiffInspectAndPushRequest
	)
	interruptCh := make(chan struct{})

	env.OnActivity(acts.PrepareWorkspace, mock.Anything, mock.Anything).Return(func(_ context.Context, req activities.PrepareWorkspaceRequest) (activities.PrepareWorkspaceResult, error) {
		mu.Lock()
		prepReqs = append(prepReqs, req)
		mu.Unlock()
		return activities.PrepareWorkspaceResult{
			MainBaseSHA:         "main1",
			BaseSHA:             "main1",
			TarballURL:          "https://storage.example/tarball",
			UploadPatchURL:      "https://storage.example/patch",
			UploadMetaURL:       "https://storage.example/meta",
			UploadCheckpointURL: "https://storage.example/wip.patch",
		}, nil
	})
	env.OnActivity(acts.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(converge.RepoPolicy{
		RepoPath:          "team-a/payments-api",
		AllowAutoMerge:    true,
		AllowLLMAutoMerge: true,
		MinConfidence:     5,
		ArchiveMode:       "criterion_repair",
	}, nil)
	env.OnActivity(acts.InspectDiffAndPush, mock.Anything, mock.Anything).Return(func(_ context.Context, req activities.DiffInspectAndPushRequest) (activities.DiffInspectAndPushResult, error) {
		mu.Lock()
		inspectReqs = append(inspectReqs, req)
		n := len(inspectReqs)
		mu.Unlock()
		if n == 1 {
			return activities.DiffInspectAndPushResult{
				HeadSHA:              "head1",
				EffectivePatchURI:    "runs/r1/archive-a1.patch",
				EffectivePatchSHA256: "archsha1",
			}, nil
		}
		return activities.DiffInspectAndPushResult{HeadSHA: "head2"}, nil
	})
	registerLiveActivities(env, acts, "main1", true)
	env.OnActivity(acts.RecordTraceEvent, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(acts.RefreshTaskBudget, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(acts.InterruptSandbox, mock.Anything, mock.Anything).Return(func(_ context.Context, _ activities.InterruptSandboxRequest) (bool, error) {
		close(interruptCh)
		return true, nil
	})
	env.OnActivity(acts.ValidateCheckpoint, mock.Anything, mock.Anything).Return(activities.ValidateCheckpointResult{
		Valid:        true,
		DiffBytes:    256,
		FilesChanged: []string{"pkg/a.go"},
	}, nil)
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(converge.SandboxResult{
		ExitCode:    0,
		PatchURI:    "runs/r1/archive-a1.patch",
		PatchSHA256: "archsha1",
		MetaURI:     "https://storage.example/meta",
	}, nil).Once()
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(func(ctx context.Context, _ converge.SandboxRequest) (converge.SandboxResult, error) {
		select {
		case <-interruptCh:
			return converge.SandboxResult{
				ExitCode:         143,
				Checkpointed:     true,
				CheckpointURI:    "runs/r1/wip-a2.patch",
				CheckpointSHA256: "chksha2",
			}, nil
		case <-ctx.Done():
			return converge.SandboxResult{}, ctx.Err()
		}
	}).Once()
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(converge.SandboxResult{
		ExitCode: 0,
		PatchURI: "https://storage.example/patch2",
		MetaURI:  "https://storage.example/meta2",
	}, nil).Once()
	env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(func(_ context.Context, _ activities.PollChangeStatusRequest) (converge.MergeState, error) {
		mu.Lock()
		n := len(inspectReqs)
		mu.Unlock()
		head := "head1"
		if n >= 2 {
			head = "head2"
		}
		return converge.MergeState{
			ChangeHeadSHA:   head,
			CISourceSHA:     head,
			LiveMainHeadSHA: "main1",
		}, nil
	}).Maybe()
	env.OnActivity(acts.AtomicMerge, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.CollectCIProofs, mock.Anything, mock.Anything).Return([]converge.CriterionProof{}, nil).Maybe()
	env.OnActivity(acts.UpdateChangeBody, mock.Anything, mock.Anything).Return(nil).Maybe()
	wireLeaseGrantCallbacks(env)

	in := baseTier0Order()
	in.CodemodOnly = false
	in.Order.MaxRepairAttempts = 2
	in.Order.BudgetCentsUSD = 300
	in.MaxPauseDuration = 2 * time.Hour

	// Attempt 1 fails CI so Attempt 2 starts with archived parent runs/r1/archive-a1.patch.
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalCIResult, CIResultSignal{HeadSHA: "head1", SourceSHA: "head1", Passed: false, FailureDigest: "test_fail"})
	}, 2*time.Second)
	// During attempt 2, pause with preserveCheckpoint=true.
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalTaskPause, PauseSignal{Reason: "hold_wip", Actor: "alice", PreserveCheckpoint: true})
	}, 3*time.Second)
	// Resume with keepWIP=true -> must prefer runs/r1/wip-a2.patch over archived parent.
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalTaskResume, ResumeSignal{Reason: "continue_wip", Actor: "alice", KeepWIP: true})
	}, 8*time.Second)
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalCIResult, CIResultSignal{HeadSHA: "head2", SourceSHA: "head2", Passed: true})
		env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{Decision: converge.ReviewDecision{
			Verdict:         converge.VerdictApproved,
			ApprovedSHA:     "head2",
			AuthorActor:     "converge-bot",
			ApproverActor:   "reviewer-bot",
			MergeConfidence: 5,
		}})
	}, 10*time.Second)

	env.ExecuteWorkflow(RepoTaskWorkflow, in)
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("workflow failed: %v", env.GetWorkflowError())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(prepReqs) < 3 {
		t.Fatalf("expected >= 3 PrepareWorkspace calls, got %d (%+v)", len(prepReqs), prepReqs)
	}
	if prepReqs[1].ParentPatchURI != "runs/r1/archive-a1.patch" {
		t.Fatalf("expected attempt 2 initial PrepareWorkspace to stage archived parent, got %+v", prepReqs[1])
	}
	if prepReqs[2].ParentPatchURI != "runs/r1/wip-a2.patch" || prepReqs[2].ParentPatchSHA256 != "chksha2" {
		t.Fatalf("expected resumed PrepareWorkspace to prefer checkpoint over archived parent, got %+v", prepReqs[2])
	}
	if len(inspectReqs) != 2 || inspectReqs[1].ParentPatchURI != "runs/r1/wip-a2.patch" || inspectReqs[1].ExpectedParentPatchSHA256 != "chksha2" {
		t.Fatalf("expected resumed InspectDiffAndPush to receive checkpoint parent patch, got %+v", inspectReqs)
	}
}

func TestRepoTaskWorkflow_DirtyCheckpointRejectedAndKeepWIPFalseDiscards(t *testing.T) {
	for _, tc := range []struct {
		name      string
		chkValid  bool
		keepWIP   bool
	}{
		{name: "dirty checkpoint rejected", chkValid: false, keepWIP: true},
		{name: "valid checkpoint discarded on keepWIP=false", chkValid: true, keepWIP: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ts testsuite.WorkflowTestSuite
			env := ts.NewTestWorkflowEnvironment()
			acts := &activities.Activities{}
			var mu sync.Mutex
			var prepReqs []activities.PrepareWorkspaceRequest
			interruptCh := make(chan struct{})

			env.OnActivity(acts.PrepareWorkspace, mock.Anything, mock.Anything).Return(func(_ context.Context, req activities.PrepareWorkspaceRequest) (activities.PrepareWorkspaceResult, error) {
				mu.Lock()
				prepReqs = append(prepReqs, req)
				mu.Unlock()
				return activities.PrepareWorkspaceResult{
					MainBaseSHA:         "main1",
					BaseSHA:             "main1",
					TarballURL:          "https://storage.example/tarball",
					UploadPatchURL:      "https://storage.example/patch",
					UploadMetaURL:       "https://storage.example/meta",
					UploadCheckpointURL: "https://storage.example/wip.patch",
				}, nil
			})
			registerLiveActivities(env, acts, "main1", true)
			env.OnActivity(acts.RecordTraceEvent, mock.Anything, mock.Anything).Return(nil)
			env.OnActivity(acts.RefreshTaskBudget, mock.Anything, mock.Anything).Return(nil)
			env.OnActivity(acts.InterruptSandbox, mock.Anything, mock.Anything).Return(func(_ context.Context, _ activities.InterruptSandboxRequest) (bool, error) {
				close(interruptCh)
				return true, nil
			})
			env.OnActivity(acts.ValidateCheckpoint, mock.Anything, mock.Anything).Return(activities.ValidateCheckpointResult{
				Valid:        tc.chkValid,
				RejectReason: "protected path",
			}, nil)
			env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(func(ctx context.Context, _ converge.SandboxRequest) (converge.SandboxResult, error) {
				select {
				case <-interruptCh:
					return converge.SandboxResult{
						ExitCode:         143,
						Checkpointed:     true,
						CheckpointURI:    "runs/r1/wip.patch",
						CheckpointSHA256: "badsha",
					}, nil
				case <-ctx.Done():
					return converge.SandboxResult{}, ctx.Err()
				}
			}).Once()
			env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(converge.SandboxResult{
				ExitCode: 0,
				PatchURI: "https://storage.example/patch",
				MetaURI:  "https://storage.example/meta",
			}, nil).Once()
			env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
				ChangeHeadSHA:   "head2",
				CISourceSHA:     "head2",
				LiveMainHeadSHA: "main1",
			}, nil).Maybe()
			env.OnActivity(acts.AtomicMerge, mock.Anything, mock.Anything).Return(nil).Maybe()
			env.OnActivity(acts.CollectCIProofs, mock.Anything, mock.Anything).Return([]converge.CriterionProof{}, nil).Maybe()
			env.OnActivity(acts.UpdateChangeBody, mock.Anything, mock.Anything).Return(nil).Maybe()
			wireLeaseGrantCallbacks(env)

			in := baseTier0Order()
			in.CodemodOnly = false
			in.MaxPauseDuration = 2 * time.Hour

			env.RegisterDelayedCallback(func() {
				env.SignalWorkflow(SignalTaskPause, PauseSignal{Reason: "check", Actor: "alice", PreserveCheckpoint: true})
			}, 200*time.Millisecond)
			env.RegisterDelayedCallback(func() {
				env.SignalWorkflow(SignalTaskResume, ResumeSignal{Reason: "resume", Actor: "alice", KeepWIP: tc.keepWIP})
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
			if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
				t.Fatalf("workflow failed: %v", env.GetWorkflowError())
			}
			mu.Lock()
			defer mu.Unlock()
			if len(prepReqs) != 2 || prepReqs[1].ParentPatchURI != "" {
				t.Fatalf("expected checkpoint NOT staged on resume, got %+v", prepReqs)
			}
		})
	}
}

func TestRepoTaskWorkflow_CheckpointGraceTimeoutFallsBackToCancel(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}
	var (
		mu             sync.Mutex
		prepReqs       []activities.PrepareWorkspaceRequest
		interruptCalls atomic.Int32
		stateAt30s     string
		stateAt50s     string
	)

	env.OnActivity(acts.PrepareWorkspace, mock.Anything, mock.Anything).Return(func(_ context.Context, req activities.PrepareWorkspaceRequest) (activities.PrepareWorkspaceResult, error) {
		mu.Lock()
		prepReqs = append(prepReqs, req)
		mu.Unlock()
		return activities.PrepareWorkspaceResult{
			MainBaseSHA:         "main1",
			BaseSHA:             "main1",
			TarballURL:          "https://storage.example/tarball",
			UploadPatchURL:      "https://storage.example/patch",
			UploadMetaURL:       "https://storage.example/meta",
			UploadCheckpointURL: "https://storage.example/wip.patch",
		}, nil
	})
	registerLiveActivities(env, acts, "main1", true)
	env.OnActivity(acts.RecordTraceEvent, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(acts.RefreshTaskBudget, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(acts.InterruptSandbox, mock.Anything, mock.Anything).Return(func(_ context.Context, _ activities.InterruptSandboxRequest) (bool, error) {
		interruptCalls.Add(1)
		return true, nil
	})
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).After(2 * time.Minute).Return(func(ctx context.Context, _ converge.SandboxRequest) (converge.SandboxResult, error) {
		return converge.SandboxResult{}, ctx.Err()
	}).Once()
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(converge.SandboxResult{
		ExitCode: 0,
		PatchURI: "https://storage.example/patch",
		MetaURI:  "https://storage.example/meta",
	}, nil).Once()
	env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
		ChangeHeadSHA:   "head2",
		CISourceSHA:     "head2",
		LiveMainHeadSHA: "main1",
	}, nil).Maybe()
	env.OnActivity(acts.AtomicMerge, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.CollectCIProofs, mock.Anything, mock.Anything).Return([]converge.CriterionProof{}, nil).Maybe()
	env.OnActivity(acts.UpdateChangeBody, mock.Anything, mock.Anything).Return(nil).Maybe()
	wireLeaseGrantCallbacks(env)

	in := baseTier0Order()
	in.CodemodOnly = false
	in.MaxPauseDuration = 2 * time.Hour

	queryState := func() string {
		val, err := env.QueryWorkflow(QueryTaskState)
		if err != nil {
			return ""
		}
		var snap TaskStateSnapshot
		if err := val.Get(&snap); err != nil {
			return ""
		}
		return snap.State
	}

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalTaskPause, PauseSignal{Reason: "slow_pod", Actor: "alice", PreserveCheckpoint: true})
	}, 200*time.Millisecond)
	env.RegisterDelayedCallback(func() {
		stateAt30s = queryState()
	}, 30*time.Second)
	env.RegisterDelayedCallback(func() {
		stateAt50s = queryState()
	}, 50*time.Second)
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalTaskResume, ResumeSignal{Reason: "resume", Actor: "alice"})
	}, 60*time.Second)
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalCIResult, CIResultSignal{HeadSHA: "head2", SourceSHA: "head2", Passed: true})
		env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{Decision: converge.ReviewDecision{
			Verdict:         converge.VerdictApproved,
			ApprovedSHA:     "head2",
			AuthorActor:     "converge-bot",
			ApproverActor:   "reviewer-bot",
			MergeConfidence: 5,
		}})
	}, 65*time.Second)

	env.ExecuteWorkflow(RepoTaskWorkflow, in)
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("workflow failed: %v", env.GetWorkflowError())
	}
	if interruptCalls.Load() != 1 {
		t.Fatalf("expected InterruptSandbox called once, got %d", interruptCalls.Load())
	}
	if stateAt30s != "BUILDING" {
		t.Fatalf("expected state=BUILDING at 30s (still in 45s grace), got %q", stateAt30s)
	}
	if stateAt50s != "PAUSED" {
		t.Fatalf("expected state=PAUSED at 50s (after 45s grace cancel), got %q", stateAt50s)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(prepReqs) != 2 || prepReqs[1].ParentPatchURI != "" {
		t.Fatalf("expected no checkpoint staged after fallback cancel, got %+v", prepReqs)
	}
}
