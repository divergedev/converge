package workflows

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"go.temporal.io/sdk/testsuite"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
)

func baseTier0Order() RepoTaskInput {
	return RepoTaskInput{
		Order: converge.WorkOrder{
			RunID:             "run-tier0-1",
			Tier:              converge.AutonomyTier0Automated,
			Priority:          converge.PriorityP1Fleet,
			Team:              "platform",
			SourceRef:         "FLEET-1",
			IntentSummary:     "chore: bump sdk v1.2.3",
			BudgetCentsUSD:    100,
			MaxRepairAttempts: 2,
			AllowAutoMerge:    true,
		},
		RepoPath:      "team-a/payments-api",
		EffectiveTier: converge.AutonomyTier0Automated,
		CodemodOnly:   true,
		Command:       "go get example.com/sdk@v1.2.3",
		PollInterval:  10 * time.Second,
	}
}

func registerBaseActivities(env *testsuite.TestWorkflowEnvironment, acts *activities.Activities, mainLiveSHA string) {
	env.RegisterActivity(acts)
	env.OnActivity(acts.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
	env.OnActivity(acts.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(converge.RepoPolicy{
		RepoPath:       "team-a/payments-api",
		AllowAutoMerge: true,
		MinConfidence:  5,
	}, nil)
	env.OnActivity(acts.CreateTaskBudget, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.DeleteTaskBudget, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.PrepareWorkspace, mock.Anything, mock.Anything).Return(activities.PrepareWorkspaceResult{
		MainBaseSHA:    "main1",
		BaseSHA:        "main1",
		TarballURL:     "https://storage.example/tarball",
		UploadPatchURL: "https://storage.example/patch",
		UploadMetaURL:  "https://storage.example/meta",
	}, nil)
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(converge.SandboxResult{
		ExitCode: 0,
		PatchURI: "https://storage.example/patch",
		MetaURI:  "https://storage.example/meta",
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
	env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
		ChangeHeadSHA:   "head2",
		CISourceSHA:     "head2",
		LiveMainHeadSHA: mainLiveSHA,
	}, nil).Maybe()
	env.OnActivity(acts.AtomicMerge, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.RecordAudit, mock.Anything, mock.Anything).Return(nil)
}

func wireLeaseGrantCallbacks(env *testsuite.TestWorkflowEnvironment) {
	var epoch uint64
	env.OnSignalExternalWorkflow(
		mock.Anything, mock.Anything, mock.Anything, SignalAcquireLease, mock.Anything,
	).Return(func(_, _, _, _ string, arg interface{}) error {
		sig := arg.(LeaseAcquireSignal)
		epoch++
		cur := epoch
		env.RegisterDelayedCallback(func() {
			env.SignalWorkflow(SignalLeaseGranted, LeaseGrant{
				RepoPath: "team-a/payments-api",
				Epoch:    cur,
				Purpose:  sig.Purpose,
			})
		}, 100*time.Millisecond)
		return nil
	})
	env.OnSignalExternalWorkflow(
		mock.Anything, mock.Anything, mock.Anything, SignalReleaseLease, mock.Anything,
	).Return(nil)
}

func TestRepoTaskWorkflow_CleanTier0AutoMergeAndTrace(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	var traceBuf bytes.Buffer
	acts := &activities.Activities{TraceSink: converge.NewNDJSONTraceSink(&traceBuf)}
	registerBaseActivities(env, acts, "main1")
	wireLeaseGrantCallbacks(env)

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalCIResult, CIResultSignal{
			HeadSHA:   "head2",
			SourceSHA: "head2",
			Passed:    true,
		})
		env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{
			Decision: converge.ReviewDecision{
				Verdict:         converge.VerdictApproved,
				ApprovedSHA:     "head2",
				AuthorActor:     "converge-bot",
				ApproverActor:   "reviewer-bot",
				MergeConfidence: 5,
			},
		})
	}, 2*time.Second)

	env.ExecuteWorkflow(RepoTaskWorkflow, baseTier0Order())
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
	var res RepoTaskResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Outcome != "MERGED" || res.MergedBy != "bot" {
		t.Fatalf("unexpected result: %+v", res)
	}
	events, err := converge.ParseNDJSONTrace(&traceBuf)
	if err != nil {
		t.Fatalf("parse tla_trace: %v", err)
	}
	if err := converge.ValidateControlPlaneTrace(events); err != nil {
		t.Fatalf("invalid tla_trace: %v", err)
	}
	trace := strings.Builder{}
	for _, ev := range events {
		trace.WriteString(ev.Action)
		trace.WriteByte('\n')
	}
	for _, wantAction := range []string{"StartBuild", "FinishBuildAndTriggerCI", "BeginPublishMR", "CommitPublishMR", "RecordReview", "BeginAutoMerge", "CommitAutoMerge"} {
		if !strings.Contains(trace.String(), wantAction) {
			t.Fatalf("missing action %q in tla_trace:\n%s", wantAction, trace.String())
		}
	}
}

func TestRepoTaskWorkflow_MainDriftAbortsAutoMergeAndEscalates(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	var traceBuf bytes.Buffer
	acts := &activities.Activities{TraceSink: converge.NewNDJSONTraceSink(&traceBuf)}
	registerBaseActivities(env, acts, "main99-drifted")
	wireLeaseGrantCallbacks(env)

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalCIResult, CIResultSignal{HeadSHA: "head2", SourceSHA: "head2", Passed: true})
		env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{
			Decision: converge.ReviewDecision{
				Verdict:         converge.VerdictApproved,
				ApprovedSHA:     "head2",
				AuthorActor:     "converge-bot",
				ApproverActor:   "reviewer-bot",
				MergeConfidence: 5,
			},
		})
	}, 2*time.Second)

	env.ExecuteWorkflow(RepoTaskWorkflow, baseTier0Order())
	if err := env.GetWorkflowError(); err != nil {
		t.Fatal(err)
	}
	var res RepoTaskResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Outcome != "ESCALATED" || res.Reason != "main_branch_drifted" {
		t.Fatalf("got %+v, want ESCALATED main_branch_drifted", res)
	}
	events, err := converge.ParseNDJSONTrace(&traceBuf)
	if err != nil {
		t.Fatalf("parse tla_trace: %v", err)
	}
	if err := converge.ValidateControlPlaneTrace(events); err != nil {
		t.Fatalf("invalid tla_trace: %v", err)
	}
	if last := events[len(events)-1]; last.Action != "AbortStaleMerge" || last.State != "ESCALATED" {
		t.Fatalf("expected final AbortStaleMerge/ESCALATED event, got %+v", last)
	}
}

func TestRepoTaskWorkflow_CIRetryAndPollingFallback(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}
	registerBaseActivities(env, acts, "main1")
	wireLeaseGrantCallbacks(env)

	// Override PollChangeStatus: no webhook signals arrive on attempt 2 -> polling finishes it!
	env.OnActivity(acts.PollChangeStatus, mock.Anything, mock.Anything).Return(activities.ChangeStatusResult{
		CIFinished:        true,
		CIGreen:           true,
		LiveMergeState:    converge.MergeState{ChangeHeadSHA: "head2", CISourceSHA: "head2", LiveMainHeadSHA: "main1"},
		HasReviewDecision: true,
		Review: converge.ReviewDecision{
			Verdict:         converge.VerdictApproved,
			ApprovedSHA:     "head2",
			AuthorActor:     "converge-bot",
			ApproverActor:   "reviewer-bot",
			MergeConfidence: 5,
		},
	}, nil)

	// Fail attempt 1 CI cleanly via signal, forcing RetryBuild -> attempt 2 via polling fallback.
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalCIResult, CIResultSignal{
			HeadSHA:       "head2",
			Passed:        false,
			Diagnostic:    "lint error",
			FailureDigest: "hash-1",
		})
	}, 2*time.Second)

	in := baseTier0Order()
	in.PollInterval = 5 * time.Second
	env.ExecuteWorkflow(RepoTaskWorkflow, in)
	if err := env.GetWorkflowError(); err != nil {
		t.Fatal(err)
	}
	var res RepoTaskResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Outcome != "MERGED" || res.Attempts != 2 {
		t.Fatalf("got %+v, want MERGED in 2 attempts", res)
	}
}

func TestRepoTaskWorkflow_PausedKillSwitchCancelsImmediately(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}
	env.RegisterActivity(acts)
	env.OnActivity(acts.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{Paused: true}, nil)
	env.OnActivity(acts.RecordAudit, mock.Anything, mock.Anything).Return(nil)

	env.ExecuteWorkflow(RepoTaskWorkflow, baseTier0Order())
	if err := env.GetWorkflowError(); err != nil {
		t.Fatal(err)
	}
	var res RepoTaskResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Outcome != "CANCELLED" || res.Reason != "factory_paused" {
		t.Fatalf("got %+v, want CANCELLED factory_paused", res)
	}
}

func TestRepoTaskWorkflow_HumanCommitBlocksFollowUpPushAndEscalates(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	var traceBuf bytes.Buffer
	acts := &activities.Activities{TraceSink: converge.NewNDJSONTraceSink(&traceBuf)}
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
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(converge.SandboxResult{
		ExitCode: 0,
		PatchURI: "https://storage.example/patch",
		MetaURI:  "https://storage.example/meta",
	}, nil)
	// InspectDiffAndPush must only be called once (attempt 1); attempt 2 detects human commit before pushing.
	env.OnActivity(acts.InspectDiffAndPush, mock.Anything, mock.Anything).Return(activities.DiffInspectAndPushResult{
		HeadSHA:           "bot-sha-1",
		ChangedFilesCount: 1,
	}, nil).Once()
	env.OnActivity(acts.OpenDraftChange, mock.Anything, mock.Anything).Return(activities.OpenDraftChangeResult{
		ChangeID: "42",
	}, nil).Once()
	env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
		ChangeHeadSHA:   "human-sha-99",
		CISourceSHA:     "human-sha-99",
		LiveMainHeadSHA: "main1",
	}, nil).Once()
	env.OnActivity(acts.MarkChangeReady, mock.Anything, mock.Anything).Return(nil).Once()
	env.OnActivity(acts.RecordAudit, mock.Anything, mock.Anything).Return(nil)
	wireLeaseGrantCallbacks(env)

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalCIResult, CIResultSignal{
			HeadSHA:       "bot-sha-1",
			Passed:        false,
			Diagnostic:    "ci failed",
			FailureDigest: "hash-1",
		})
	}, 2*time.Second)

	env.ExecuteWorkflow(RepoTaskWorkflow, baseTier0Order())
	if err := env.GetWorkflowError(); err != nil {
		t.Fatal(err)
	}
	var res RepoTaskResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Outcome != "ESCALATED" || res.Reason != "human_commit_detected_on_bot_branch" || res.HeadSHA != "human-sha-99" {
		t.Fatalf("expected ESCALATED human_commit_detected_on_bot_branch, got %+v", res)
	}
	events, err := converge.ParseNDJSONTrace(&traceBuf)
	if err != nil {
		t.Fatalf("parse tla_trace: %v", err)
	}
	if err := converge.ValidateControlPlaneTrace(events); err != nil {
		t.Fatalf("invalid tla_trace: %v", err)
	}
}

type spyLeaseEnsurer struct {
	calls []activities.EnsureRepoLeaseRequest
}

func (s *spyLeaseEnsurer) EnsureRepoLease(_ context.Context, repoPath, leaseWorkflowID string) error {
	s.calls = append(s.calls, activities.EnsureRepoLeaseRequest{
		RepoPath:        repoPath,
		LeaseWorkflowID: leaseWorkflowID,
	})
	return nil
}

func TestRepoTaskWorkflow_EnsuresRepoLeaseBeforeSignaling(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	spy := &spyLeaseEnsurer{}
	acts := &activities.Activities{LeaseEnsurer: spy}
	registerBaseActivities(env, acts, "main1")

	ensuredBeforeSignal := false
	env.OnSignalExternalWorkflow(
		mock.Anything, mock.Anything, mock.Anything, SignalAcquireLease, mock.Anything,
	).Return(func(_, _, _, _ string, arg interface{}) error {
		ensuredBeforeSignal = len(spy.calls) > 0
		sig := arg.(LeaseAcquireSignal)
		env.RegisterDelayedCallback(func() {
			env.SignalWorkflow(SignalLeaseGranted, LeaseGrant{
				RepoPath: "team-a/payments-api",
				Epoch:    1,
				Purpose:  sig.Purpose,
			})
		}, 100*time.Millisecond)
		return nil
	})
	env.OnSignalExternalWorkflow(
		mock.Anything, mock.Anything, mock.Anything, SignalReleaseLease, mock.Anything,
	).Return(nil)

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalCIResult, CIResultSignal{
			HeadSHA:   "head2",
			SourceSHA: "head2",
			Passed:    true,
		})
		env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{
			Decision: converge.ReviewDecision{
				Verdict:         converge.VerdictApproved,
				ApprovedSHA:     "head2",
				AuthorActor:     "converge-bot",
				ApproverActor:   "reviewer-bot",
				MergeConfidence: 5,
			},
		})
	}, 2*time.Second)

	env.ExecuteWorkflow(RepoTaskWorkflow, baseTier0Order())
	if err := env.GetWorkflowError(); err != nil {
		t.Fatal(err)
	}
	if !ensuredBeforeSignal {
		t.Fatal("expected EnsureRepoLease to be called before SignalAcquireLease")
	}
	if len(spy.calls) != 2 {
		t.Fatalf("expected 2 EnsureRepoLease calls (PUBLISHING + MERGING), got %d (%+v)", len(spy.calls), spy.calls)
	}
	for _, c := range spy.calls {
		if c.RepoPath != "team-a/payments-api" || c.LeaseWorkflowID != LeaseWorkflowID("team-a/payments-api") {
			t.Fatalf("unexpected EnsureRepoLease request: %+v", c)
		}
	}
}
