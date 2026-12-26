package workflows

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"go.temporal.io/sdk/testsuite"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
)

func TestRepoTaskWorkflow_HandbackValidationAndLifecycle(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}
	var (
		mu              sync.Mutex
		recordedAudits  []activities.AuditRecord
		liveHeadSHA     = "aaaa1111bbbb2222"
		postHandbackSHA = "cccc3333dddd4444"
		handbackDone    bool
	)
	env.OnActivity(acts.RecordAudit, mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
		mu.Lock()
		recordedAudits = append(recordedAudits, args.Get(1).(activities.AuditRecord))
		mu.Unlock()
	}).Return(nil)
	registerLiveActivities(env, acts, "main1", true)
	wireLeaseGrantCallbacks(env)
	env.OnActivity(acts.RecordTraceEvent, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(acts.RefreshTaskBudget, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(func(_ context.Context, _ activities.PollChangeStatusRequest) (converge.MergeState, error) {
		mu.Lock()
		sha := liveHeadSHA
		if handbackDone {
			sha = postHandbackSHA
		}
		mu.Unlock()
		return converge.MergeState{
			ChangeHeadSHA:   sha,
			CISourceSHA:     sha,
			LiveMainHeadSHA: "main1",
		}, nil
	})
	env.OnActivity(acts.AtomicMerge, mock.Anything, mock.Anything).Return(nil).Maybe()

	// Attempt 1 blocks long enough for pause + validations + handback.
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).After(2 * time.Minute).Return(func(ctx context.Context, _ converge.SandboxRequest) (converge.SandboxResult, error) {
		return converge.SandboxResult{}, ctx.Err()
	}).Once()
	// Attempt 2 runs after handback resumes.
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(converge.SandboxResult{
		ExitCode:    0,
		PatchURI:    "patch-2",
		PatchSHA256: "deadbeef00001111",
	}, nil).Once()

	var (
		notPausedErr   error
		pauseErr       error
		agentOBOErr    error
		emptyActorErr  error
		badSHAErr      error
		staleSHAErr    error
		handbackErr    error
		snapAfterHB    TaskStateSnapshot
		snapQueryError error
	)

	// 1. Handback while BUILDING -> INVALID_STATE.
	env.RegisterDelayedCallback(func() {
		env.UpdateWorkflow(UpdateTaskControl, "u-hb-building", &testsuite.TestUpdateCallback{
			OnReject:   func(err error) { notPausedErr = err },
			OnComplete: func(_ any, err error) { notPausedErr = err },
		}, TaskControlUpdateRequest{
			Action:          "handback",
			Actor:           "alice",
			CallerChannel:   "WEB_INTERACTIVE",
			ExpectedHeadSHA: "aaaa1111bbbb2222",
		})
	}, 10*time.Second)

	// 2. Pause -> accepted.
	env.RegisterDelayedCallback(func() {
		env.UpdateWorkflow(UpdateTaskControl, "u-pause", &testsuite.TestUpdateCallback{
			OnReject:   func(err error) { pauseErr = err },
			OnComplete: func(_ any, err error) { pauseErr = err },
		}, TaskControlUpdateRequest{Action: "pause", Actor: "alice", Reason: "checkout"})
	}, 20*time.Second)

	// 3. Handback by AGENT_OBO -> AGENT_OBO_DENIED (case-insensitive).
	env.RegisterDelayedCallback(func() {
		env.UpdateWorkflow(UpdateTaskControl, "u-hb-agent", &testsuite.TestUpdateCallback{
			OnReject:   func(err error) { agentOBOErr = err },
			OnComplete: func(_ any, err error) { agentOBOErr = err },
		}, TaskControlUpdateRequest{
			Action:          "handback",
			Actor:           "alice",
			CallerChannel:   "agent_obo",
			ExpectedHeadSHA: "aaaa1111bbbb2222",
		})
	}, 25*time.Second)

	// 4. Handback missing actor -> INVALID_STATE.
	env.RegisterDelayedCallback(func() {
		env.UpdateWorkflow(UpdateTaskControl, "u-hb-noactor", &testsuite.TestUpdateCallback{
			OnReject:   func(err error) { emptyActorErr = err },
			OnComplete: func(_ any, err error) { emptyActorErr = err },
		}, TaskControlUpdateRequest{
			Action:          "handback",
			CallerChannel:   "CLI_JWT",
			ExpectedHeadSHA: "aaaa1111bbbb2222",
		})
	}, 27*time.Second)

	// 5. Handback invalid hex SHA -> INVALID_STATE.
	env.RegisterDelayedCallback(func() {
		env.UpdateWorkflow(UpdateTaskControl, "u-hb-badsha", &testsuite.TestUpdateCallback{
			OnReject:   func(err error) { badSHAErr = err },
			OnComplete: func(_ any, err error) { badSHAErr = err },
		}, TaskControlUpdateRequest{
			Action:          "handback",
			Actor:           "alice",
			CallerChannel:   "CLI_JWT",
			ExpectedHeadSHA: "not-a-hex-sha!",
		})
	}, 29*time.Second)

	// 6. Handback stale ExpectedHeadSHA -> HEAD_SHA_STALE.
	env.RegisterDelayedCallback(func() {
		env.UpdateWorkflow(UpdateTaskControl, "u-hb-stale", &testsuite.TestUpdateCallback{
			OnReject:   func(err error) { staleSHAErr = err },
			OnComplete: func(_ any, err error) { staleSHAErr = err },
		}, TaskControlUpdateRequest{
			Action:          "handback",
			Actor:           "alice",
			CallerChannel:   "CLI_JWT",
			ExpectedHeadSHA: "9999888877776666",
		})
	}, 31*time.Second)

	const instr = "Continue from the failing test fix"
	// 7. Valid handback -> updates TrustedBaseSHA, records audit, resumes.
	env.RegisterDelayedCallback(func() {
		env.UpdateWorkflow(UpdateTaskControl, "u-hb-ok", &testsuite.TestUpdateCallback{
			OnReject: func(err error) { handbackErr = err },
			OnComplete: func(_ any, err error) {
				handbackErr = err
				if err == nil {
					mu.Lock()
					handbackDone = true
					mu.Unlock()
				}
			},
		}, TaskControlUpdateRequest{
			Action:          "handback",
			Actor:           "alice",
			CallerChannel:   "CLI_JWT",
			ExpectedHeadSHA: "AAAA1111BBBB2222",
			Instructions:    instr,
		})
	}, 35*time.Second)

	env.RegisterDelayedCallback(func() {
		val, err := env.QueryWorkflow(QueryTaskState)
		if err != nil {
			snapQueryError = err
			return
		}
		snapQueryError = val.Get(&snapAfterHB)
	}, 38*time.Second)

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalCIResult, CIResultSignal{HeadSHA: postHandbackSHA, SourceSHA: postHandbackSHA, Passed: true})
		env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{
			Decision: converge.ReviewDecision{
				Verdict:         converge.VerdictApproved,
				ApprovedSHA:     postHandbackSHA,
				AuthorActor:     "bot",
				ApproverActor:   "judge",
				MergeConfidence: 5,
			},
		})
	}, 60*time.Second)

	env.ExecuteWorkflow(RepoTaskWorkflow, RepoTaskInput{
		Order: converge.WorkOrder{
			RunID:          "hb-task-1",
			AllowAutoMerge: true,
			Priority:       converge.PriorityP0Security,
		},
		RepoPath:        "team-a/payments-api",
		ExistingBranch:  "factory/hb-task-1",
		EffectiveTier:   converge.AutonomyTier0Automated,
		CodemodOnly:     true,
		ExpectedHeadSHA: "aaaa1111bbbb2222",
	})

	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("workflow failed: completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}

	assertUpdateAppErrType(t, notPausedErr, UpdateErrInvalidState)
	if pauseErr != nil {
		t.Fatalf("expected pause to succeed, got %v", pauseErr)
	}
	assertUpdateAppErrType(t, agentOBOErr, UpdateErrAgentOBODenied)
	assertUpdateAppErrType(t, emptyActorErr, UpdateErrInvalidState)
	assertUpdateAppErrType(t, badSHAErr, UpdateErrInvalidState)
	assertUpdateAppErrType(t, staleSHAErr, UpdateErrHeadSHAStale)
	if handbackErr != nil {
		t.Fatalf("expected valid handback to succeed, got %v", handbackErr)
	}
	if snapQueryError != nil {
		t.Fatalf("query task state failed: %v", snapQueryError)
	}
	if snapAfterHB.TrustedBaseSHA != "aaaa1111bbbb2222" {
		t.Fatalf("TrustedBaseSHA = %q, want %q", snapAfterHB.TrustedBaseSHA, "aaaa1111bbbb2222")
	}

	wantInstrHash := converge.ComputeInstructionsSHA256(instr)
	mu.Lock()
	defer mu.Unlock()
	foundAudit := false
	for _, rec := range recordedAudits {
		if rec.Outcome == "human_handback" {
			foundAudit = true
			if rec.Actor != "alice" || rec.ExpectedHeadSHA != "aaaa1111bbbb2222" || rec.InstructionsSHA256 != wantInstrHash || rec.AuthMode != "CLI_JWT" {
				t.Fatalf("unexpected human_handback audit record: %+v", rec)
			}
		}
	}
	if !foundAudit {
		t.Fatalf("expected human_handback audit record, got %+v", recordedAudits)
	}
}

func TestRepoTaskWorkflow_HandbackPreservesHumanCommitEscalates(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}
	env.RegisterActivity(acts)
	env.OnActivity(acts.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
	env.OnActivity(acts.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(converge.RepoPolicy{
		RepoPath:       "team-a/payments-api",
		AllowAutoMerge: true,
		MinConfidence:  5,
	}, nil)
	env.OnActivity(acts.PrepareWorkspace, mock.Anything, mock.Anything).Return(activities.PrepareWorkspaceResult{
		MainBaseSHA:    "main1",
		BaseSHA:        "main1",
		TarballURL:     "https://storage.example/tarball",
		UploadPatchURL: "https://storage.example/patch",
		UploadMetaURL:  "https://storage.example/meta",
	}, nil)
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).After(30 * time.Second).Return(converge.SandboxResult{
		ExitCode: 0,
		PatchURI: "https://storage.example/patch",
		MetaURI:  "https://storage.example/meta",
	}, nil).Once()
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(converge.SandboxResult{
		ExitCode: 0,
		PatchURI: "https://storage.example/patch2",
		MetaURI:  "https://storage.example/meta2",
	}, nil).Maybe()
	env.OnActivity(acts.InspectDiffAndPush, mock.Anything, mock.Anything).Return(activities.DiffInspectAndPushResult{
		HeadSHA:           "aaaa1111bbbb2222",
		ChangedFilesCount: 1,
	}, nil).Once()
	env.OnActivity(acts.OpenDraftChange, mock.Anything, mock.Anything).Return(activities.OpenDraftChangeResult{
		ChangeID: "77",
	}, nil).Once()
	env.OnActivity(acts.MarkChangeReady, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.RecordAudit, mock.Anything, mock.Anything).Return(nil)
	wireLeaseGrantCallbacks(env)

	var (
		mu             sync.Mutex
		handbackIssued bool
		handbackErr    error
	)
	env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(func(_ context.Context, _ activities.PollChangeStatusRequest) (converge.MergeState, error) {
		mu.Lock()
		defer mu.Unlock()
		if !handbackIssued {
			return converge.MergeState{
				ChangeHeadSHA:   "aaaa1111bbbb2222",
				CISourceSHA:     "aaaa1111bbbb2222",
				LiveMainHeadSHA: "main1",
			}, nil
		}
		// Unannounced human push after handback must still escalate.
		return converge.MergeState{
			ChangeHeadSHA:   "deadbeef56789999",
			CISourceSHA:     "deadbeef56789999",
			LiveMainHeadSHA: "main1",
		}, nil
	})

	env.RegisterDelayedCallback(func() {
		env.UpdateWorkflow(UpdateTaskControl, "u-pause-hb", &testsuite.TestUpdateCallback{}, TaskControlUpdateRequest{
			Action: "pause",
			Actor:  "alice",
		})
	}, 5*time.Second)

	env.RegisterDelayedCallback(func() {
		env.UpdateWorkflow(UpdateTaskControl, "u-hb-commit", &testsuite.TestUpdateCallback{
			OnReject: func(err error) { handbackErr = err },
			OnComplete: func(_ any, err error) {
				handbackErr = err
				if err == nil {
					mu.Lock()
					handbackIssued = true
					mu.Unlock()
				}
			},
		}, TaskControlUpdateRequest{
			Action:          "handback",
			Actor:           "alice",
			CallerChannel:   "CLI_JWT",
			ExpectedHeadSHA: "aaaa1111bbbb2222",
		})
	}, 10*time.Second)

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalCIResult, CIResultSignal{
			HeadSHA:       "aaaa1111bbbb2222",
			Passed:        false,
			Diagnostic:    "ci failed",
			FailureDigest: "hash-after-hb",
		})
	}, 50*time.Second)

	env.ExecuteWorkflow(RepoTaskWorkflow, RepoTaskInput{
		Order: converge.WorkOrder{
			RunID:          "hb-esc-1",
			AllowAutoMerge: true,
			Priority:       converge.PriorityP0Security,
		},
		RepoPath:       "team-a/payments-api",
		ExistingBranch: "factory/hb-esc-1",
		EffectiveTier:  converge.AutonomyTier0Automated,
	})
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow returned unexpected error: %v", err)
	}
	if handbackErr != nil {
		t.Fatalf("handback failed: %v", handbackErr)
	}
	var res RepoTaskResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Outcome != "ESCALATED" {
		t.Fatalf("expected ESCALATED after post-handback human push, got outcome=%q reason=%q", res.Outcome, res.Reason)
	}
}
