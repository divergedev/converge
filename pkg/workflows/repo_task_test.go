package workflows

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"go.temporal.io/sdk/temporal"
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
	env.OnActivity(acts.TryRetryTransientCI, mock.Anything, mock.Anything).Return(false, nil).Maybe()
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

func TestRepoTaskWorkflow_FixupModeChecksOutExpectedSHAAndUpdatesProofBody(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	var traceBuf bytes.Buffer
	acts := &activities.Activities{TraceSink: converge.NewNDJSONTraceSink(&traceBuf)}
	env.RegisterActivity(acts)
	wireLeaseGrantCallbacks(env)

	var (
		gotPrepReq    activities.PrepareWorkspaceRequest
		gotSandboxReq converge.SandboxRequest
		gotInspectReq activities.DiffInspectAndPushRequest
		gotBodyUpdate activities.UpdateChangeBodyRequest
		openedDraft   bool
	)

	env.OnActivity(acts.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
	env.OnActivity(acts.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(converge.RepoPolicy{
		RepoPath:       "team-a/payments-api",
		AllowAutoMerge: true,
		MinConfidence:  5,
	}, nil)
	env.OnActivity(acts.CreateTaskBudget, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.DeleteTaskBudget, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
		ChangeHeadSHA:   "mr-head-1",
		CISourceSHA:     "mr-head-1",
		LiveMainHeadSHA: "main1",
	}, nil)
	env.OnActivity(acts.PrepareWorkspace, mock.Anything, mock.Anything).Return(
		func(_ context.Context, req activities.PrepareWorkspaceRequest) (activities.PrepareWorkspaceResult, error) {
			gotPrepReq = req
			return activities.PrepareWorkspaceResult{
				MainBaseSHA:    "main1",
				BaseSHA:        req.BaseSHA,
				TarballURL:     "https://storage.example/tarball",
				UploadPatchURL: "https://storage.example/patch",
				UploadMetaURL:  "https://storage.example/meta",
			}, nil
		},
	)
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(
		func(_ context.Context, req converge.SandboxRequest) (converge.SandboxResult, error) {
			gotSandboxReq = req
			return converge.SandboxResult{
				ExitCode: 0,
				PatchURI: "https://storage.example/patch",
				MetaURI:  "https://storage.example/meta",
			}, nil
		},
	)
	env.OnActivity(acts.InspectDiffAndPush, mock.Anything, mock.Anything).Return(
		func(_ context.Context, req activities.DiffInspectAndPushRequest) (activities.DiffInspectAndPushResult, error) {
			gotInspectReq = req
			return activities.DiffInspectAndPushResult{
				HeadSHA:           "mr-head-2",
				ChangedFilesCount: 1,
			}, nil
		},
	)
	env.OnActivity(acts.OpenDraftChange, mock.Anything, mock.Anything).Return(
		func(_ context.Context, _ activities.OpenDraftChangeRequest) (activities.OpenDraftChangeResult, error) {
			openedDraft = true
			return activities.OpenDraftChangeResult{ChangeID: "unexpected"}, nil
		},
	).Maybe()
	env.OnActivity(acts.CollectCIProofs, mock.Anything, mock.Anything).Return([]converge.CriterionProof{
		{
			CriterionID: "unit-tests",
			ProofKind:   "ci",
			Status:      converge.ProofProven,
			Summary:     "go test -race ./... passed",
			Command:     "go test -race ./...",
			SHA256:      "abc123",
		},
	}, nil)
	env.OnActivity(acts.UpdateChangeBody, mock.Anything, mock.Anything).Return(
		func(_ context.Context, req activities.UpdateChangeBodyRequest) error {
			gotBodyUpdate = req
			return nil
		},
	)
	env.OnActivity(acts.MarkChangeReady, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(acts.RecordAudit, mock.Anything, mock.Anything).Return(nil)

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalCIResult, CIResultSignal{
			HeadSHA:   "mr-head-2",
			SourceSHA: "mr-head-2",
			Passed:    true,
		})
		env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{
			Decision: converge.ReviewDecision{
				Verdict:         converge.VerdictApproved,
				ApprovedSHA:     "mr-head-2",
				AuthorActor:     "converge-bot",
				ApproverActor:   "reviewer-1",
				MergeConfidence: 5,
			},
		})
	}, 2*time.Second)

	in := RepoTaskInput{
		Order: converge.WorkOrder{
			RunID:             "fix-run-1",
			Tier:              converge.AutonomyTier1Scoped,
			Priority:          converge.PriorityP1Fleet,
			Team:              "platform",
			SourceRef:         "MR-77",
			IntentSummary:     "fix: address failing lint check",
			BudgetCentsUSD:    100,
			MaxRepairAttempts: 2,
		},
		RepoPath:         "team-a/payments-api",
		EffectiveTier:    converge.AutonomyTier1Scoped,
		Command:          "golangci-lint run",
		ReviewerIDs:      []string{"42"},
		ExistingChangeID: "77",
		ExistingBranch:   "converge/orig-run-77",
		ExpectedHeadSHA:  "mr-head-1",
		SandboxPoolRef:   "warm-go-pool",
		FixInstructions:  "Fix unused return error in handler.go",
		FixActor:         "alice",
		NotProvenNotes:   []string{"Manual load test not executed"},
		PollInterval:     10 * time.Second,
	}

	env.ExecuteWorkflow(RepoTaskWorkflow, in)
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
	var res RepoTaskResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Outcome != "ESCALATED" || res.ChangeID != "77" || res.HeadSHA != "mr-head-2" {
		t.Fatalf("unexpected fixup result: %+v", res)
	}
	if openedDraft {
		t.Fatal("fixup mode must not call OpenDraftChange for existing ChangeID")
	}
	if gotPrepReq.BaseSHA != "mr-head-1" {
		t.Fatalf("expected PrepareWorkspace BaseSHA='mr-head-1', got %q", gotPrepReq.BaseSHA)
	}
	if gotSandboxReq.PoolRef != "warm-go-pool" || !strings.Contains(gotSandboxReq.Command, "Fix unused return error in handler.go") {
		t.Fatalf("expected PoolRef and FixInstructions in SandboxRequest, got %+v", gotSandboxReq)
	}
	if gotInspectReq.WorkingBranch != "converge/orig-run-77" || gotInspectReq.ExpectedHeadSHA != "mr-head-1" {
		t.Fatalf("expected non-force push onto existing branch/head, got %+v", gotInspectReq)
	}
	if gotBodyUpdate.ChangeID != "77" ||
		!strings.Contains(gotBodyUpdate.Body, "## Intent") ||
		!strings.Contains(gotBodyUpdate.Body, "## Proven") ||
		!strings.Contains(gotBodyUpdate.Body, "`unit-tests`") ||
		!strings.Contains(gotBodyUpdate.Body, "## Not proven") ||
		!strings.Contains(gotBodyUpdate.Body, "Manual load test not executed") {
		t.Fatalf("unexpected MR body update: %+v", gotBodyUpdate)
	}
	if len(res.Proof.Results) != 2 {
		t.Fatalf("expected 2 CriterionProofs (out-of-band-guard + unit-tests), got %+v", res.Proof.Results)
	}

	events, err := converge.ParseNDJSONTrace(&traceBuf)
	if err != nil {
		t.Fatalf("parse tla_trace: %v", err)
	}
	if err := converge.ValidateControlPlaneTrace(events); err != nil {
		t.Fatalf("invalid tla_trace: %v", err)
	}
}

func TestRepoTaskWorkflow_FixupPreSandboxHumanCommitGuardEscalatesImmediately(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	var traceBuf bytes.Buffer
	acts := &activities.Activities{TraceSink: converge.NewNDJSONTraceSink(&traceBuf)}
	env.RegisterActivity(acts)

	var (
		sandboxCalled bool
		prepCalled    bool
		budgetCalled  bool
		markedReady   bool
		auditOutcome  string
	)
	env.OnActivity(acts.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
	env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
		ChangeHeadSHA:   "human-commit-sha",
		LiveMainHeadSHA: "main1",
	}, nil).Once()
	env.OnActivity(acts.MarkChangeReady, mock.Anything, mock.Anything).Return(
		func(_ context.Context, req activities.MarkChangeReadyRequest) error {
			markedReady = req.ChangeID == "77"
			return nil
		},
	).Once()
	env.OnActivity(acts.CreateTaskBudget, mock.Anything, mock.Anything).Return(
		func(_ context.Context, _ activities.TaskBudgetRequest) error {
			budgetCalled = true
			return nil
		},
	).Maybe()
	env.OnActivity(acts.PrepareWorkspace, mock.Anything, mock.Anything).Return(
		func(_ context.Context, _ activities.PrepareWorkspaceRequest) (activities.PrepareWorkspaceResult, error) {
			prepCalled = true
			return activities.PrepareWorkspaceResult{}, nil
		},
	).Maybe()
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(
		func(_ context.Context, _ converge.SandboxRequest) (converge.SandboxResult, error) {
			sandboxCalled = true
			return converge.SandboxResult{}, nil
		},
	).Maybe()
	env.OnActivity(acts.RecordAudit, mock.Anything, mock.Anything).Return(
		func(_ context.Context, rec activities.AuditRecord) error {
			auditOutcome = rec.Outcome
			return nil
		},
	)

	in := RepoTaskInput{
		Order: converge.WorkOrder{
			RunID:          "fix-guard-1",
			Tier:           converge.AutonomyTier1Scoped,
			IntentSummary:  "fix: lint",
			BudgetCentsUSD: 100,
		},
		RepoPath:         "team-a/payments-api",
		EffectiveTier:    converge.AutonomyTier1Scoped,
		ExistingChangeID: "77",
		ExistingBranch:   "converge/orig-77",
		ExpectedHeadSHA:  "bot-sha-1",
		ReviewerIDs:      []string{"42"},
	}

	env.ExecuteWorkflow(RepoTaskWorkflow, in)
	if err := env.GetWorkflowError(); err != nil {
		t.Fatal(err)
	}
	var res RepoTaskResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Outcome != "ESCALATED" || res.Reason != "human_commit_detected_on_bot_branch" || res.HeadSHA != "human-commit-sha" {
		t.Fatalf("unexpected guard result: %+v", res)
	}
	if sandboxCalled || prepCalled || budgetCalled {
		t.Fatalf("must not create budget, prepare workspace, or launch sandbox when human commit detected (budget=%v prep=%v sandbox=%v)", budgetCalled, prepCalled, sandboxCalled)
	}
	if !markedReady || auditOutcome != "ESCALATED" {
		t.Fatalf("expected MarkChangeReady and ESCALATED audit, got markedReady=%v auditOutcome=%q", markedReady, auditOutcome)
	}
	events, err := converge.ParseNDJSONTrace(&traceBuf)
	if err != nil {
		t.Fatalf("parse tla_trace: %v", err)
	}
	if err := converge.ValidateControlPlaneTrace(events); err != nil {
		t.Fatalf("invalid tla_trace: %v", err)
	}
}

func TestRepoTaskWorkflow_ImmediateAbortDuringBuildingCancelsSandboxAndArchives(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	var traceBuf bytes.Buffer
	acts := &activities.Activities{TraceSink: converge.NewNDJSONTraceSink(&traceBuf)}
	env.RegisterActivity(acts)

	var (
		closedReq    activities.CloseChangeRequest
		auditRec     activities.AuditRecord
		sandboxCtxOK bool
	)

	env.OnActivity(acts.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
	env.OnActivity(acts.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(converge.RepoPolicy{
		RepoPath: "team-a/payments-api",
	}, nil)
	env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
		ChangeHeadSHA:   "mr-head-1",
		LiveMainHeadSHA: "main1",
	}, nil)
	env.OnActivity(acts.CreateTaskBudget, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(acts.DeleteTaskBudget, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(acts.PrepareWorkspace, mock.Anything, mock.Anything).Return(activities.PrepareWorkspaceResult{
		MainBaseSHA:    "main1",
		BaseSHA:        "mr-head-1",
		TarballURL:     "https://storage.example/tarball",
		UploadPatchURL: "https://storage.example/patch",
		UploadMetaURL:  "https://storage.example/meta",
	}, nil)
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).After(10 * time.Minute).Return(
		func(ctx context.Context, _ converge.SandboxRequest) (converge.SandboxResult, error) {
			sandboxCtxOK = errors.Is(ctx.Err(), context.Canceled)
			return converge.SandboxResult{}, temporal.NewCanceledError("sandbox cancelled")
		},
	)
	env.OnActivity(acts.CloseChangeAndCleanup, mock.Anything, mock.Anything).Return(
		func(_ context.Context, req activities.CloseChangeRequest) error {
			closedReq = req
			return nil
		},
	)
	env.OnActivity(acts.RecordAudit, mock.Anything, mock.Anything).Return(
		func(_ context.Context, rec activities.AuditRecord) error {
			auditRec = rec
			return nil
		},
	)

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalAbort, AbortSignal{
			Reason: "operator_abort_during_build",
			Actor:  "alice",
		})
	}, 2*time.Second)

	in := RepoTaskInput{
		Order: converge.WorkOrder{
			RunID:          "abort-build-1",
			Tier:           converge.AutonomyTier1Scoped,
			IntentSummary:  "fix: something",
			BudgetCentsUSD: 100,
		},
		RepoPath:         "team-a/payments-api",
		EffectiveTier:    converge.AutonomyTier1Scoped,
		ExistingChangeID: "88",
		ExistingBranch:   "converge/orig-88",
		ExpectedHeadSHA:  "mr-head-1",
	}

	env.ExecuteWorkflow(RepoTaskWorkflow, in)
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
	var res RepoTaskResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Outcome != "CANCELLED" || res.Reason != "operator_abort_during_build" || res.ChangeID != "88" {
		t.Fatalf("unexpected abort result: %+v", res)
	}
	if closedReq.ChangeID != "88" || closedReq.Branch != "converge/orig-88" {
		t.Fatalf("expected CloseChangeAndCleanup for existing MR/branch, got %+v", closedReq)
	}
	if auditRec.Outcome != "CANCELLED" || auditRec.ChangeID != "88" {
		t.Fatalf("expected CANCELLED audit record, got %+v", auditRec)
	}
	_ = sandboxCtxOK

	events, err := converge.ParseNDJSONTrace(&traceBuf)
	if err != nil {
		t.Fatalf("parse tla_trace: %v", err)
	}
	if err := converge.ValidateControlPlaneTrace(events); err != nil {
		t.Fatalf("invalid tla_trace: %v", err)
	}
	if last := events[len(events)-1]; last.Action != "CancelRun" || last.State != "CANCELLED" {
		t.Fatalf("expected final CancelRun/CANCELLED trace event, got %+v", last)
	}
}

func TestFormatProofDescription(t *testing.T) {
	body := FormatProofDescription(RepoTaskInput{
		Order: converge.WorkOrder{
			RunID:         "r-1",
			SourceRef:     "TASK-99",
			IntentSummary: "Fix race condition",
		},
		FixActor:        "alice",
		FixInstructions: "Add mutex around cache",
		NotProvenNotes:  []string{"Soak test not executed"},
	}, converge.ProofBundle{
		BaseSHA:               "base1",
		HeadSHA:               "head2",
		CISourceSHA:           "head2",
		TouchedProtectedPaths: true,
		Results: []converge.CriterionProof{
			{CriterionID: "out-of-band-guard", ProofKind: "ci", Status: converge.ProofProven},
			{CriterionID: "e2e-suite", ProofKind: "ci", Status: converge.ProofNotProven, Summary: "skipped in PR pipeline"},
		},
	})

	for _, want := range []string{
		"## Intent",
		"Fix race condition",
		"`TASK-99`",
		"**Fix Actor:** `alice`",
		"Add mutex around cache",
		"## Proven",
		"- [x] `out-of-band-guard` (ci)",
		"## Not proven",
		"- [ ] `e2e-suite` (ci) — skipped in PR pipeline",
		"- [ ] Soak test not executed",
		"Protected paths modified",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected %q in formatted body:\n%s", want, body)
		}
	}
}

func TestRepoTaskWorkflow_RejectsExistingChangeIDWithoutExistingBranch(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()

	env.ExecuteWorkflow(RepoTaskWorkflow, RepoTaskInput{
		Order:            converge.WorkOrder{RunID: "fix-missing-branch"},
		RepoPath:         "team-a/payments-api",
		ExistingChangeID: "77",
	})
	var appErr *temporal.ApplicationError
	if !errors.As(env.GetWorkflowError(), &appErr) || appErr.Type() != "ERR_INPUT" || !appErr.NonRetryable() {
		t.Fatalf("expected non-retryable ERR_INPUT, got %v", env.GetWorkflowError())
	}
}

func TestRepoTaskWorkflow_FixupFailsClosedOnAutoMerge(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}
	env.RegisterActivity(acts)
	wireLeaseGrantCallbacks(env)

	env.OnActivity(acts.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
	env.OnActivity(acts.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(converge.RepoPolicy{
		RepoPath:       "team-a/payments-api",
		AllowAutoMerge: true,
		MinConfidence:  5,
	}, nil)
	env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
		ChangeHeadSHA:   "mr-head-1",
		CISourceSHA:     "mr-head-1",
		LiveMainHeadSHA: "main1",
	}, nil)
	env.OnActivity(acts.PrepareWorkspace, mock.Anything, mock.Anything).Return(activities.PrepareWorkspaceResult{
		MainBaseSHA:    "main1",
		BaseSHA:        "mr-head-1",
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
		HeadSHA:               "mr-head-2",
		TouchedProtectedPaths: false,
		ChangedFilesCount:     1,
	}, nil)
	env.OnActivity(acts.MarkChangeReady, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(acts.RecordAudit, mock.Anything, mock.Anything).Return(nil)

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalCIResult, CIResultSignal{
			HeadSHA:   "mr-head-2",
			SourceSHA: "mr-head-2",
			Passed:    true,
		})
		env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{
			Decision: converge.ReviewDecision{
				Verdict:         converge.VerdictApproved,
				ApprovedSHA:     "mr-head-2",
				AuthorActor:     "converge-bot",
				ApproverActor:   "reviewer-1",
				MergeConfidence: 5,
			},
		})
	}, 2*time.Second)

	// Even with Tier0 + AllowAutoMerge + CodemodOnly + clean incremental diff, fixup must fail closed.
	in := baseTier0Order()
	in.ExistingChangeID = "77"
	in.ExistingBranch = "converge/orig-77"
	in.ExpectedHeadSHA = "mr-head-1"
	in.FixInstructions = "should not be appended in codemodOnly"

	env.ExecuteWorkflow(RepoTaskWorkflow, in)
	if err := env.GetWorkflowError(); err != nil {
		t.Fatal(err)
	}
	var res RepoTaskResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Outcome != "ESCALATED" || res.Reason != "touched_protected_paths" {
		t.Fatalf("expected fixup to fail closed with touched_protected_paths, got %+v", res)
	}
	if res.Proof.MainBaseSHA != "" || !res.Proof.TouchedProtectedPaths {
		t.Fatalf("expected empty MainBaseSHA and TouchedProtectedPaths=true on fixup, got %+v", res.Proof)
	}
}

func TestRepoTaskWorkflow_RepairPreservesMainBaseSHAAndProtectedPathsFlag(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}
	env.RegisterActivity(acts)
	wireLeaseGrantCallbacks(env)

	var prepCall int
	var inspectCall int
	var gotAttempt1Cmd, gotAttempt2Cmd string
	var sbCall int

	env.OnActivity(acts.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
	env.OnActivity(acts.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(converge.RepoPolicy{
		RepoPath:          "team-a/payments-api",
		AllowAutoMerge:    true,
		AllowLLMAutoMerge: true,
		MinConfidence:     5,
	}, nil)
	env.OnActivity(acts.CreateTaskBudget, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.DeleteTaskBudget, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.PrepareWorkspace, mock.Anything, mock.Anything).Return(
		func(_ context.Context, req activities.PrepareWorkspaceRequest) (activities.PrepareWorkspaceResult, error) {
			prepCall++
			if req.Attempt != prepCall {
				t.Fatalf("PrepareWorkspace Attempt = %d, want %d", req.Attempt, prepCall)
			}
			mainSHA := "main-attempt-1"
			baseSHA := mainSHA
			if prepCall > 1 {
				mainSHA = "main-attempt-2-drifted"
				baseSHA = req.BaseSHA
			}
			return activities.PrepareWorkspaceResult{
				MainBaseSHA:    mainSHA,
				BaseSHA:        baseSHA,
				TarballURL:     "https://storage.example/tarball",
				UploadPatchURL: "https://storage.example/patch",
				UploadMetaURL:  "https://storage.example/meta",
			}, nil
		},
	)
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(
		func(_ context.Context, req converge.SandboxRequest) (converge.SandboxResult, error) {
			sbCall++
			if req.Attempt != sbCall {
				t.Fatalf("SandboxRequest Attempt = %d, want %d", req.Attempt, sbCall)
			}
			if sbCall == 1 {
				gotAttempt1Cmd = req.Command
			} else {
				gotAttempt2Cmd = req.Command
			}
			return converge.SandboxResult{
				ExitCode: 0,
				PatchURI: "https://storage.example/patch",
				MetaURI:  "https://storage.example/meta",
			}, nil
		},
	)
	env.OnActivity(acts.InspectDiffAndPush, mock.Anything, mock.Anything).Return(
		func(_ context.Context, _ activities.DiffInspectAndPushRequest) (activities.DiffInspectAndPushResult, error) {
			inspectCall++
			if inspectCall == 1 {
				return activities.DiffInspectAndPushResult{
					HeadSHA:               "sha-1",
					TouchedProtectedPaths: true,
					ChangedFilesCount:     1,
				}, nil
			}
			return activities.DiffInspectAndPushResult{
				HeadSHA:               "sha-2",
				TouchedProtectedPaths: false,
				ChangedFilesCount:     1,
			}, nil
		},
	)
	env.OnActivity(acts.OpenDraftChange, mock.Anything, mock.Anything).Return(activities.OpenDraftChangeResult{
		ChangeID: "42",
	}, nil).Once()
	env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
		ChangeHeadSHA:   "sha-1",
		CISourceSHA:     "sha-1",
		LiveMainHeadSHA: "main-attempt-1",
	}, nil)
	env.OnActivity(acts.MarkChangeReady, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(acts.RecordAudit, mock.Anything, mock.Anything).Return(nil)

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalCIResult, CIResultSignal{
			HeadSHA:       "sha-1",
			Passed:        false,
			Diagnostic:    "lint failed",
			FailureDigest: "digest-1",
		})
	}, time.Second)
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalCIResult, CIResultSignal{
			HeadSHA:   "sha-2",
			SourceSHA: "sha-2",
			Passed:    true,
		})
		env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{
			Decision: converge.ReviewDecision{
				Verdict:         converge.VerdictApproved,
				ApprovedSHA:     "sha-2",
				AuthorActor:     "converge-bot",
				ApproverActor:   "reviewer-1",
				MergeConfidence: 5,
			},
		})
	}, 3*time.Second)

	in := baseTier0Order()
	in.CodemodOnly = false
	in.FixInstructions = "Fix lint"
	env.ExecuteWorkflow(RepoTaskWorkflow, in)
	if err := env.GetWorkflowError(); err != nil {
		t.Fatal(err)
	}
	var res RepoTaskResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Proof.MainBaseSHA != "main-attempt-1" {
		t.Fatalf("expected attempt 1 MainBaseSHA 'main-attempt-1' preserved across repair, got %q", res.Proof.MainBaseSHA)
	}
	if !res.Proof.TouchedProtectedPaths || res.Outcome != "ESCALATED" || res.Reason != "touched_protected_paths" {
		t.Fatalf("expected sticky TouchedProtectedPaths=true forcing ESCALATED, got %+v", res)
	}
	if !strings.Contains(gotAttempt1Cmd, "Fix lint") || !strings.Contains(gotAttempt2Cmd, "lint failed") {
		t.Fatalf("expected prose annotations for non-codemod run: cmd1=%q cmd2=%q", gotAttempt1Cmd, gotAttempt2Cmd)
	}
}

func TestBuildSandboxCommand_CodemodOnlySkipsProse(t *testing.T) {
	got := buildSandboxCommand("gofmt -w .", "fix lint", "prior error", 1, true)
	if got != "gofmt -w ." {
		t.Fatalf("codemodOnly buildSandboxCommand modified command: %q", got)
	}
}

func TestBuildAttemptCommand_ExtraPromptContext(t *testing.T) {
	in := RepoTaskInput{
		Command:            "make test",
		FixInstructions:    "fix unit test",
		ExtraPromptContext: "  Upstream MR org/contracts!42 updated schema.  ",
	}

	got1 := buildAttemptCommand(in, "compile error", 1)
	for _, want := range []string{
		"make test",
		"# Fix instructions:\nfix unit test",
		"# Additional context:\nUpstream MR org/contracts!42 updated schema.",
		"# Prior CI failure diagnostic:\ncompile error",
	} {
		if !strings.Contains(got1, want) {
			t.Fatalf("attempt 1 command missing %q:\n%s", want, got1)
		}
	}

	got2 := buildAttemptCommand(in, "still failing", 2)
	if strings.Contains(got2, "# Fix instructions:") {
		t.Fatalf("attempt 2 should omit Fix instructions, got:\n%s", got2)
	}
	if !strings.Contains(got2, "# Additional context:\nUpstream MR org/contracts!42 updated schema.") {
		t.Fatalf("attempt 2 should keep Additional context, got:\n%s", got2)
	}

	in.CodemodOnly = true
	if gotCodemod := buildAttemptCommand(in, "compile error", 1); gotCodemod != "make test" {
		t.Fatalf("codemodOnly should not modify command, got: %q", gotCodemod)
	}
}

func TestFormatProofDescription_DependsOnAndAdditionalProofs(t *testing.T) {
	body := FormatProofDescription(RepoTaskInput{
		Order: converge.WorkOrder{
			RunID:         "r-train-1",
			IntentSummary: "Propagate schema update",
		},
		DependsOnChanges: []string{" org/contracts!42 ", "", "org/lib!7"},
		AdditionalProofs: []converge.CriterionProof{
			{CriterionID: "out-of-band-guard", ProofKind: "override", Status: converge.ProofNotProven, Summary: "duplicate should be ignored"},
			{CriterionID: "downstream-contract-check", ProofKind: "test", Status: converge.ProofProven, Summary: "contract tests pass"},
			{CriterionID: "manual-smoke-test", ProofKind: "manual", Status: converge.ProofNotProven, Summary: "requires staging check"},
		},
	}, converge.ProofBundle{
		Results: []converge.CriterionProof{
			{CriterionID: "out-of-band-guard", ProofKind: "ci", Status: converge.ProofProven},
		},
	})

	for _, want := range []string{
		"- **Depends-On:** org/contracts!42",
		"- **Depends-On:** org/lib!7",
		"- [x] `out-of-band-guard` (ci)",
		"- [x] `downstream-contract-check` (test) — contract tests pass",
		"- [ ] `manual-smoke-test` (manual) — requires staging check",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected %q in formatted body:\n%s", want, body)
		}
	}
	if strings.Contains(body, "duplicate should be ignored") {
		t.Fatalf("expected duplicate CriterionID in AdditionalProofs to be skipped:\n%s", body)
	}
	if strings.Count(body, "`out-of-band-guard`") != 1 {
		t.Fatalf("expected out-of-band-guard to appear exactly once:\n%s", body)
	}
}

func TestRepoTaskWorkflow_TransientCIRetrySkipsRepairAttempt(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}
	env.RegisterActivity(acts)
	wireLeaseGrantCallbacks(env)

	sandboxCalls := 0
	retryCalls := 0
	pollCalls := 0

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
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(
		func(_ context.Context, _ converge.SandboxRequest) (converge.SandboxResult, error) {
			sandboxCalls++
			return converge.SandboxResult{
				ExitCode: 0,
				PatchURI: "https://storage.example/patch",
				MetaURI:  "https://storage.example/meta",
			}, nil
		},
	)
	env.OnActivity(acts.InspectDiffAndPush, mock.Anything, mock.Anything).Return(activities.DiffInspectAndPushResult{
		HeadSHA:           "head2",
		ChangedFilesCount: 2,
	}, nil)
	env.OnActivity(acts.OpenDraftChange, mock.Anything, mock.Anything).Return(activities.OpenDraftChangeResult{
		ChangeID: "42",
	}, nil)
	env.OnActivity(acts.TryRetryTransientCI, mock.Anything, mock.Anything).Return(
		func(_ context.Context, req activities.RetryTransientCIRequest) (bool, error) {
			retryCalls++
			return req.ChangeID == "42", nil
		},
	)
	env.OnActivity(acts.PollChangeStatus, mock.Anything, mock.Anything).Return(
		func(_ context.Context, _ activities.PollChangeStatusRequest) (activities.ChangeStatusResult, error) {
			pollCalls++
			if pollCalls == 1 {
				return activities.ChangeStatusResult{
					CIFinished:      true,
					CIGreen:         false,
					CIDiagnostic:    "failed checks: node-typecheck (failed)",
					CIFailureDigest: "hash-flake",
				}, nil
			}
			return activities.ChangeStatusResult{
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
			}, nil
		},
	)
	env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
		ChangeHeadSHA:   "head2",
		CISourceSHA:     "head2",
		LiveMainHeadSHA: "main1",
	}, nil)
	env.OnActivity(acts.AtomicMerge, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(acts.RecordAudit, mock.Anything, mock.Anything).Return(nil)

	in := baseTier0Order()
	in.PollInterval = 2 * time.Second
	env.ExecuteWorkflow(RepoTaskWorkflow, in)
	if err := env.GetWorkflowError(); err != nil {
		t.Fatal(err)
	}
	var res RepoTaskResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Outcome != "MERGED" || res.Attempts != 1 || sandboxCalls != 1 || retryCalls != 1 {
		t.Fatalf("expected MERGED in 1 attempt with 1 retry and 1 sandbox run, got res=%+v sandboxCalls=%d retryCalls=%d", res, sandboxCalls, retryCalls)
	}
}

func TestRepoTaskWorkflow_EmptyDiffAfterRedCI_DoesNotReturnNOOP(t *testing.T) {
	setup := func(t *testing.T) (*testsuite.TestWorkflowEnvironment, *activities.Activities) {
		t.Helper()
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		acts := &activities.Activities{}
		env.RegisterActivity(acts)
		wireLeaseGrantCallbacks(env)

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
		inspectCalls := 0
		env.OnActivity(acts.InspectDiffAndPush, mock.Anything, mock.Anything).Return(
			func(_ context.Context, _ activities.DiffInspectAndPushRequest) (activities.DiffInspectAndPushResult, error) {
				inspectCalls++
				if inspectCalls == 1 {
					return activities.DiffInspectAndPushResult{HeadSHA: "head2", ChangedFilesCount: 1}, nil
				}
				return activities.DiffInspectAndPushResult{EmptyDiff: true}, nil
			},
		)
		env.OnActivity(acts.OpenDraftChange, mock.Anything, mock.Anything).Return(activities.OpenDraftChangeResult{
			ChangeID: "42",
		}, nil)
		env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
			ChangeHeadSHA:   "head2",
			CISourceSHA:     "head2",
			LiveMainHeadSHA: "main1",
		}, nil).Maybe()
		env.OnActivity(acts.TryRetryTransientCI, mock.Anything, mock.Anything).Return(false, nil)
		env.OnActivity(acts.PollChangeStatus, mock.Anything, mock.Anything).Return(activities.ChangeStatusResult{
			CIFinished:      true,
			CIGreen:         false,
			CIDiagnostic:    "failed checks: go-test (failed)",
			CIFailureDigest: "hash-test-fail",
		}, nil)
		env.OnActivity(acts.RecordAudit, mock.Anything, mock.Anything).Return(nil)
		return env, acts
	}

	t.Run("tier0 closes draft MR and returns FAILED", func(t *testing.T) {
		env, acts := setup(t)
		closed := false
		env.OnActivity(acts.CloseChangeAndCleanup, mock.Anything, mock.Anything).Return(
			func(_ context.Context, _ activities.CloseChangeRequest) error {
				closed = true
				return nil
			},
		)

		in := baseTier0Order()
		in.PollInterval = 2 * time.Second
		env.ExecuteWorkflow(RepoTaskWorkflow, in)
		if err := env.GetWorkflowError(); err != nil {
			t.Fatal(err)
		}
		var res RepoTaskResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if res.Outcome != "FAILED" || res.Reason != "ci_failed:hash-test-fail" || !closed {
			t.Fatalf("expected FAILED with closed MR, got res=%+v closed=%v", res, closed)
		}
	})

	t.Run("tier1 escalates MR with ci_failed_human_takeover", func(t *testing.T) {
		env, acts := setup(t)
		ready := false
		env.OnActivity(acts.MarkChangeReady, mock.Anything, mock.Anything).Return(
			func(_ context.Context, _ activities.MarkChangeReadyRequest) error {
				ready = true
				return nil
			},
		)

		in := baseTier0Order()
		in.Order.Tier = converge.AutonomyTier1Scoped
		in.EffectiveTier = converge.AutonomyTier1Scoped
		in.PollInterval = 2 * time.Second
		env.ExecuteWorkflow(RepoTaskWorkflow, in)
		if err := env.GetWorkflowError(); err != nil {
			t.Fatal(err)
		}
		var res RepoTaskResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if res.Outcome != "ESCALATED" || res.Reason != "ci_failed_human_takeover" || !ready {
			t.Fatalf("expected ESCALATED ci_failed_human_takeover with ready MR, got res=%+v ready=%v", res, ready)
		}
	})
}

func TestRepoTaskWorkflow_PropagatesPatchSHA256ToInspectDiffAndPush(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}
	env.RegisterActivity(acts)
	wireLeaseGrantCallbacks(env)

	wantSHA := strings.Repeat("a", 64)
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
		ExitCode:    0,
		PatchURI:    "https://storage.example/patch",
		PatchSHA256: wantSHA,
		MetaURI:     "https://storage.example/meta",
	}, nil).Once()

	var gotExpectedSHA string
	env.OnActivity(acts.InspectDiffAndPush, mock.Anything, mock.Anything).Return(
		func(_ context.Context, req activities.DiffInspectAndPushRequest) (activities.DiffInspectAndPushResult, error) {
			gotExpectedSHA = req.ExpectedPatchSHA256
			return activities.DiffInspectAndPushResult{
				HeadSHA:           "head2",
				ChangedFilesCount: 1,
			}, nil
		},
	).Once()
	env.OnActivity(acts.OpenDraftChange, mock.Anything, mock.Anything).Return(activities.OpenDraftChangeResult{ChangeID: "42"}, nil)
	env.OnActivity(acts.PollChangeStatus, mock.Anything, mock.Anything).Return(activities.ChangeStatusResult{
		CIFinished:        true,
		CIGreen:           true,
		HasReviewDecision: true,
		Review: converge.ReviewDecision{
			Verdict:         converge.VerdictApproved,
			ApprovedSHA:     "head2",
			MergeConfidence: 5,
		},
	}, nil)
	env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
		ChangeHeadSHA:   "head2",
		CISourceSHA:     "head2",
		LiveMainHeadSHA: "main1",
	}, nil)
	env.OnActivity(acts.AtomicMerge, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(acts.RecordAudit, mock.Anything, mock.Anything).Return(nil)

	in := baseTier0Order()
	in.PollInterval = 2 * time.Second
	env.ExecuteWorkflow(RepoTaskWorkflow, in)
	if err := env.GetWorkflowError(); err != nil {
		t.Fatal(err)
	}
	if gotExpectedSHA != wantSHA {
		t.Fatalf("InspectDiffAndPush ExpectedPatchSHA256 = %q, want %q", gotExpectedSHA, wantSHA)
	}
}

func TestRepoTaskWorkflow_PropagatesGraphProvenanceToAudit(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}
	genAt := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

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
		MainBaseSHA:      "main1",
		BaseSHA:          "main1",
		TarballURL:       "https://storage.example/tarball",
		UploadPatchURL:   "https://storage.example/patch",
		UploadMetaURL:    "https://storage.example/meta",
		GraphSHA256:      "abc123graph",
		GraphGeneratedAt: genAt,
		GraphStale:       true,
	}, nil)
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(converge.SandboxResult{
		ExitCode: 0,
		PatchURI: "https://storage.example/patch",
		MetaURI:  "https://storage.example/meta",
	}, nil)
	env.OnActivity(acts.InspectDiffAndPush, mock.Anything, mock.Anything).Return(activities.DiffInspectAndPushResult{
		HeadSHA:           "head2",
		ChangedFilesCount: 1,
	}, nil)
	env.OnActivity(acts.OpenDraftChange, mock.Anything, mock.Anything).Return(activities.OpenDraftChangeResult{ChangeID: "42"}, nil)
	env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
		ChangeHeadSHA:   "head2",
		CISourceSHA:     "head2",
		LiveMainHeadSHA: "main1",
	}, nil)
	env.OnActivity(acts.AtomicMerge, mock.Anything, mock.Anything).Return(nil)

	var gotAudit activities.AuditRecord
	env.OnActivity(acts.RecordAudit, mock.Anything, mock.Anything).Return(func(_ context.Context, rec activities.AuditRecord) error {
		gotAudit = rec
		return nil
	})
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
	if err := env.GetWorkflowError(); err != nil {
		t.Fatal(err)
	}
	if gotAudit.GraphSHA256 != "abc123graph" || !gotAudit.GraphGeneratedAt.Equal(genAt) || !gotAudit.GraphStale {
		t.Fatalf("expected graph provenance on AuditRecord, got %+v", gotAudit)
	}
}

func stubArchiveTestActivities(env *testsuite.TestWorkflowEnvironment, acts *activities.Activities) {
	env.RegisterActivity(acts)
	env.OnActivity(acts.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
	env.OnActivity(acts.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(converge.RepoPolicy{
		RepoPath:       "team-a/payments-api",
		AllowAutoMerge: true,
		MinConfidence:  5,
	}, nil)
	env.OnActivity(acts.CreateTaskBudget, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.RefreshTaskBudget, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.DeleteTaskBudget, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.RecordTraceEvent, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.UpsertRunSnapshot, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.AppendRunEvent, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.CollectCIProofs, mock.Anything, mock.Anything).Return([]converge.CriterionProof{}, nil).Maybe()
	env.OnActivity(acts.UpdateChangeBody, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.RecordAudit, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.PollChangeStatus, mock.Anything, mock.Anything).Return(activities.ChangeStatusResult{}, nil).Maybe()
}

func TestRepoTaskWorkflow_AttemptArchiveInfraFailureDoesNotPoisonDeadEnds(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	env.RegisterWorkflow(RepoTaskWorkflow)
	acts := &activities.Activities{}
	stubArchiveTestActivities(env, acts)

	env.OnActivity(acts.PrepareWorkspace, mock.Anything, mock.Anything).Return(activities.PrepareWorkspaceResult{
		MainBaseSHA:    "base-1",
		BaseSHA:        "base-1",
		TarballURL:     "https://storage.example/src.tar.gz",
		UploadPatchURL: "https://storage.example/patch",
		UploadMetaURL:  "https://storage.example/meta",
	}, nil)

	calls := 0
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(func(_ context.Context, _ converge.SandboxRequest) (converge.SandboxResult, error) {
		calls++
		if calls <= 2 {
			return converge.SandboxResult{}, errors.New("gvisor evicted")
		}
		return converge.SandboxResult{
			ExitCode:    0,
			PatchURI:    "https://storage.example/patch-3",
			PatchSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			MetaURI:     "https://storage.example/meta-3",
		}, nil
	})
	env.OnActivity(acts.InspectDiffAndPush, mock.Anything, mock.Anything).Return(activities.DiffInspectAndPushResult{
		HeadSHA:           "head-3",
		ChangedFilesCount: 1,
	}, nil)
	env.OnActivity(acts.OpenDraftChange, mock.Anything, mock.Anything).Return(activities.OpenDraftChangeResult{ChangeID: "77"}, nil)
	env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
		ChangeHeadSHA:   "head-3",
		CISourceSHA:     "head-3",
		LiveMainHeadSHA: "base-1",
	}, nil)
	env.OnActivity(acts.AtomicMerge, mock.Anything, mock.Anything).Return(nil)
	wireLeaseGrantCallbacks(env)

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalCIResult, CIResultSignal{HeadSHA: "head-3", SourceSHA: "head-3", Passed: true})
		env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{
			Decision: converge.ReviewDecision{
				Verdict:         converge.VerdictApproved,
				ApprovedSHA:     "head-3",
				AuthorActor:     "converge-bot",
				ApproverActor:   "reviewer-bot",
				MergeConfidence: 5,
			},
		})
	}, 2*time.Second)

	env.ExecuteWorkflow(RepoTaskWorkflow, baseTier0Order())
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("expected workflow success after transient infra failures, got %v", err)
	}
	qVal, err := env.QueryWorkflow(QueryTaskState)
	if err != nil {
		t.Fatalf("QueryTaskState failed: %v", err)
	}
	var snap TaskStateSnapshot
	if err := qVal.Get(&snap); err != nil {
		t.Fatal(err)
	}
	if len(snap.ArchiveCells) == 0 {
		t.Fatal("expected populated ArchiveCells in TaskStateSnapshot")
	}
	foundPublished := false
	for _, c := range snap.ArchiveCells {
		if c.Status == "DEAD_END" {
			t.Fatalf("infra failures must never produce DEAD_END cells: %+v", snap.ArchiveCells)
		}
		if c.Status == "PUBLISHED" && c.PostCIStatus == "PASSED" {
			foundPublished = true
		}
	}
	if !foundPublished {
		t.Fatalf("expected a PUBLISHED/PASSED cell, got %+v", snap.ArchiveCells)
	}
}

func TestRepoTaskWorkflow_AttemptArchiveDuplicateAliasAndForkFromCell(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	env.RegisterWorkflow(RepoTaskWorkflow)
	acts := &activities.Activities{}
	stubArchiveTestActivities(env, acts)

	const sameDigest = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	var prepReqs []activities.PrepareWorkspaceRequest
	env.OnActivity(acts.PrepareWorkspace, mock.Anything, mock.Anything).Return(func(_ context.Context, req activities.PrepareWorkspaceRequest) (activities.PrepareWorkspaceResult, error) {
		prepReqs = append(prepReqs, req)
		return activities.PrepareWorkspaceResult{
			MainBaseSHA:    "base-1",
			BaseSHA:        "base-1",
			TarballURL:     "https://storage.example/src.tar.gz",
			UploadPatchURL: "https://storage.example/patch",
			UploadMetaURL:  "https://storage.example/meta",
		}, nil
	})

	sbCalls := 0
	var sbReqs []converge.SandboxRequest
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(func(_ context.Context, req converge.SandboxRequest) (converge.SandboxResult, error) {
		sbCalls++
		sbReqs = append(sbReqs, req)
		return converge.SandboxResult{
			ExitCode:    0,
			PatchURI:    "https://storage.example/patch-" + string(rune('0'+sbCalls)),
			PatchSHA256: sameDigest,
			MetaURI:     "https://storage.example/meta",
		}, nil
	})
	env.OnActivity(acts.InspectDiffAndPush, mock.Anything, mock.Anything).Return(activities.DiffInspectAndPushResult{
		HeadSHA:           "head-1",
		ChangedFilesCount: 1,
	}, nil)
	env.OnActivity(acts.OpenDraftChange, mock.Anything, mock.Anything).Return(activities.OpenDraftChangeResult{ChangeID: "88"}, nil)
	env.OnActivity(acts.MarkChangeReady, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
		ChangeHeadSHA:   "head-1",
		CISourceSHA:     "head-1",
		LiveMainHeadSHA: "base-1",
	}, nil).Maybe()
	env.OnActivity(acts.AtomicMerge, mock.Anything, mock.Anything).Return(nil).Maybe()
	wireLeaseGrantCallbacks(env)

	var (
		firstCellID string
		unknownErr  error
	)
	env.RegisterDelayedCallback(func() {
		// Attempt 1 fails CI -> marks cell DEAD_END.
		env.SignalWorkflow(SignalCIResult, CIResultSignal{
			HeadSHA:       "head-1",
			SourceSHA:     "head-1",
			Passed:        false,
			Diagnostic:    "lint failed on foo.go",
			FailureDigest: "fp-lint-1",
		})
	}, 500*time.Millisecond)

	env.RegisterDelayedCallback(func() {
		qVal, err := env.QueryWorkflow(QueryTaskState)
		if err == nil {
			var snap TaskStateSnapshot
			if qVal.Get(&snap) == nil && len(snap.ArchiveCells) > 0 {
				firstCellID = snap.ArchiveCells[0].CellID
			}
		}
		// Unknown fork_from_cell must fail synchronously with CELL_NOT_FOUND.
		env.UpdateWorkflow(UpdateTaskControl, "upd-unknown", &testsuite.TestUpdateCallback{
			OnAccept: func() {},
			OnReject: func(err error) { unknownErr = err },
			OnComplete: func(any, error) {},
		}, TaskControlUpdateRequest{
			Action:       "steer",
			Instructions: "try again",
			ForkFromCell: "nonexistent00000",
		})
		// Fork from first archived cell on attempt 2.
		if firstCellID != "" {
			env.SignalWorkflow(SignalTaskSteer, TaskSteerSignal{
				Instructions: "fix lint only",
				ForkFromCell: firstCellID,
			})
		}
		env.SignalWorkflow(SignalCIResult, CIResultSignal{HeadSHA: "head-1", SourceSHA: "head-1", Passed: true})
		env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{
			Decision: converge.ReviewDecision{
				Verdict:         converge.VerdictApproved,
				ApprovedSHA:     "head-1",
				AuthorActor:     "converge-bot",
				ApproverActor:   "reviewer-bot",
				MergeConfidence: 5,
			},
		})
	}, 1500*time.Millisecond)

	order := baseTier0Order()
	order.Order.MaxRepairAttempts = 2
	env.ExecuteWorkflow(RepoTaskWorkflow, order)
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow failed: %v", err)
	}
	var appErr *temporal.ApplicationError
	if unknownErr == nil || !errors.As(unknownErr, &appErr) || appErr.Type() != UpdateErrCellNotFound {
		t.Fatalf("expected UpdateErrCellNotFound for unknown fork_from_cell, got %v", unknownErr)
	}
	qVal, err := env.QueryWorkflow(QueryTaskState)
	if err != nil {
		t.Fatal(err)
	}
	var snap TaskStateSnapshot
	if err := qVal.Get(&snap); err != nil {
		t.Fatal(err)
	}
	if len(snap.ArchiveCells) < 2 {
		t.Fatalf("expected >= 2 ArchiveCells, got %+v", snap.ArchiveCells)
	}
	if snap.ArchiveCells[1].AliasOf != snap.ArchiveCells[0].CellID {
		t.Fatalf("expected second identical-digest cell to alias %q, got %+v", snap.ArchiveCells[0].CellID, snap.ArchiveCells[1])
	}
	_ = prepReqs
	_ = sbReqs
}

func TestBuildAttemptCommandWithArchive_FreezesPrefixAndHandlesRootFork(t *testing.T) {
	in := RepoTaskInput{
		Command:            "Base objective",
		FixInstructions:    "Keep changes scoped",
		ExtraPromptContext: "Context doc",
	}
	baseCmd := buildAttemptCommandWithArchive(in, "", 1, nil, "root", "minimal_fix", true)
	forkCmd := buildAttemptCommandWithArchive(in, "lint err", 2, []string{"fix lint"}, "abcd1234abcd1234", "test_first", true)
	if !strings.HasPrefix(forkCmd, "Base objective\n# Additional context:\nContext doc\n# Parent cell baseline:\nabcd1234abcd1234\n# Strategy:\ntest_first") {
		t.Fatalf("expected frozen prefix with tail-only parent/strategy blocks, got:\n%s", forkCmd)
	}
	if strings.Contains(baseCmd, "# Parent cell baseline:") || strings.Contains(baseCmd, "# Strategy:") {
		t.Fatalf("expected default root/minimal_fix command unchanged, got:\n%s", baseCmd)
	}
}

func TestRepoTaskWorkflow_SandboxExitMarksDeadEndWithoutBurningInfraRetries(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	env.RegisterWorkflow(RepoTaskWorkflow)
	acts := &activities.Activities{}
	stubArchiveTestActivities(env, acts)

	env.OnActivity(acts.PrepareWorkspace, mock.Anything, mock.Anything).Return(activities.PrepareWorkspaceResult{
		MainBaseSHA:    "base-1",
		BaseSHA:        "base-1",
		TarballURL:     "https://storage.example/src.tar.gz",
		UploadPatchURL: "https://storage.example/patch",
		UploadMetaURL:  "https://storage.example/meta",
	}, nil)

	calls := 0
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(func(_ context.Context, _ converge.SandboxRequest) (converge.SandboxResult, error) {
		calls++
		if calls <= 3 {
			return converge.SandboxResult{ExitCode: 2}, temporal.NewApplicationError("sandbox exited with code 2", "ERR_SANDBOX_EXIT", nil)
		}
		return converge.SandboxResult{
			ExitCode:    0,
			PatchURI:    "https://storage.example/patch-4",
			PatchSHA256: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
			MetaURI:     "https://storage.example/meta-4",
		}, nil
	})
	env.OnActivity(acts.InspectDiffAndPush, mock.Anything, mock.Anything).Return(activities.DiffInspectAndPushResult{
		HeadSHA:           "head-4",
		ChangedFilesCount: 1,
	}, nil)
	env.OnActivity(acts.OpenDraftChange, mock.Anything, mock.Anything).Return(activities.OpenDraftChangeResult{ChangeID: "78"}, nil)
	env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
		ChangeHeadSHA:   "head-4",
		CISourceSHA:     "head-4",
		LiveMainHeadSHA: "base-1",
	}, nil)
	env.OnActivity(acts.AtomicMerge, mock.Anything, mock.Anything).Return(nil)
	wireLeaseGrantCallbacks(env)

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalCIResult, CIResultSignal{HeadSHA: "head-4", SourceSHA: "head-4", Passed: true})
		env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{
			Decision: converge.ReviewDecision{
				Verdict:         converge.VerdictApproved,
				ApprovedSHA:     "head-4",
				AuthorActor:     "converge-bot",
				ApproverActor:   "reviewer-bot",
				MergeConfidence: 5,
			},
		})
	}, 2*time.Second)

	order := baseTier0Order()
	order.Order.MaxRepairAttempts = 4
	env.ExecuteWorkflow(RepoTaskWorkflow, order)
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("expected deterministic sandbox exits not to exhaust InfraRetries, got %v", err)
	}
	qVal, err := env.QueryWorkflow(QueryTaskState)
	if err != nil {
		t.Fatal(err)
	}
	var snap TaskStateSnapshot
	if err := qVal.Get(&snap); err != nil {
		t.Fatal(err)
	}
	deadEnds := 0
	for _, c := range snap.ArchiveCells {
		if c.Status == "INFRA_FAILED" {
			t.Fatalf("deterministic sandbox exit must not be marked INFRA_FAILED: %+v", snap.ArchiveCells)
		}
		if c.Status == "DEAD_END" {
			deadEnds++
		}
	}
	if deadEnds == 0 {
		t.Fatalf("expected DEAD_END cell for sandbox exit, got %+v", snap.ArchiveCells)
	}
}

func TestRepoTaskWorkflow_ForkFromCellPassesParentPatchAndReplaceBranch(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	env.RegisterWorkflow(RepoTaskWorkflow)
	acts := &activities.Activities{}
	stubArchiveTestActivities(env, acts)

	const p1Digest = "1111111111111111111111111111111111111111111111111111111111111111"
	const p2Digest = "2222222222222222222222222222222222222222222222222222222222222222"
	env.OnActivity(acts.PrepareWorkspace, mock.Anything, mock.Anything).Return(func(_ context.Context, req activities.PrepareWorkspaceRequest) (activities.PrepareWorkspaceResult, error) {
		return activities.PrepareWorkspaceResult{
			MainBaseSHA:    "base-1",
			BaseSHA:        "base-1",
			TarballURL:     "https://storage.example/src.tar.gz",
			UploadPatchURL: "https://storage.example/patch",
			UploadMetaURL:  "https://storage.example/meta",
		}, nil
	})
	sbCalls := 0
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(func(_ context.Context, _ converge.SandboxRequest) (converge.SandboxResult, error) {
		sbCalls++
		if sbCalls == 1 {
			return converge.SandboxResult{ExitCode: 0, PatchURI: "https://storage.example/p1", PatchSHA256: p1Digest, MetaURI: "m1"}, nil
		}
		return converge.SandboxResult{ExitCode: 0, PatchURI: "https://storage.example/p2", PatchSHA256: p2Digest, MetaURI: "m2"}, nil
	})
	var inspectReqs []activities.DiffInspectAndPushRequest
	env.OnActivity(acts.InspectDiffAndPush, mock.Anything, mock.Anything).Return(func(_ context.Context, req activities.DiffInspectAndPushRequest) (activities.DiffInspectAndPushResult, error) {
		inspectReqs = append(inspectReqs, req)
		head := "head-1"
		if len(inspectReqs) > 1 {
			head = "head-fork-2"
		}
		return activities.DiffInspectAndPushResult{
			HeadSHA:              head,
			ChangedFilesCount:    1,
			EffectivePatchURI:    "https://storage.example/cum-2",
			EffectivePatchSHA256: "3333333333333333333333333333333333333333333333333333333333333333",
		}, nil
	})
	env.OnActivity(acts.OpenDraftChange, mock.Anything, mock.Anything).Return(activities.OpenDraftChangeResult{ChangeID: "90"}, nil)
	env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(func(_ context.Context, _ activities.PollChangeStatusRequest) (converge.MergeState, error) {
		head := "head-1"
		if len(inspectReqs) > 1 {
			head = "head-fork-2"
		}
		return converge.MergeState{ChangeHeadSHA: head, CISourceSHA: head, LiveMainHeadSHA: "base-1"}, nil
	}).Maybe()
	env.OnActivity(acts.AtomicMerge, mock.Anything, mock.Anything).Return(nil)
	wireLeaseGrantCallbacks(env)

	env.RegisterDelayedCallback(func() {
		qVal, err := env.QueryWorkflow(QueryTaskState)
		if err == nil {
			var snap TaskStateSnapshot
			if qVal.Get(&snap) == nil && len(snap.ArchiveCells) > 0 {
				env.SignalWorkflow(SignalTaskSteer, TaskSteerSignal{
					Instructions: "fork from cell 1",
					ForkFromCell: snap.ArchiveCells[0].CellID,
				})
			}
		}
		env.SignalWorkflow(SignalCIResult, CIResultSignal{HeadSHA: "head-1", SourceSHA: "head-1", Passed: false, FailureDigest: "fp-1", Diagnostic: "boom"})
	}, 500*time.Millisecond)
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalCIResult, CIResultSignal{HeadSHA: "head-fork-2", SourceSHA: "head-fork-2", Passed: true})
		env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{
			Decision: converge.ReviewDecision{
				Verdict:         converge.VerdictApproved,
				ApprovedSHA:     "head-fork-2",
				AuthorActor:     "converge-bot",
				ApproverActor:   "reviewer-bot",
				MergeConfidence: 5,
			},
		})
	}, 1500*time.Millisecond)

	order := baseTier0Order()
	order.Order.MaxRepairAttempts = 2
	env.ExecuteWorkflow(RepoTaskWorkflow, order)
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow failed: %v", err)
	}
	if len(inspectReqs) < 2 {
		t.Fatalf("expected 2 InspectDiffAndPush calls, got %d", len(inspectReqs))
	}
	if inspectReqs[1].ParentPatchURI != "https://storage.example/cum-2" || !inspectReqs[1].ReplaceBranch {
		t.Fatalf("expected fork InspectDiffAndPush to pass ParentPatchURI and ReplaceBranch=true, got %+v", inspectReqs[1])
	}
}

func TestRepoTaskWorkflow_CleanRebaseInvalidatesArchiveCells(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	env.RegisterWorkflow(RepoTaskWorkflow)
	acts := &activities.Activities{}
	stubArchiveTestActivities(env, acts)

	env.OnActivity(acts.PrepareWorkspace, mock.Anything, mock.Anything).Return(activities.PrepareWorkspaceResult{
		MainBaseSHA:    "base-1",
		BaseSHA:        "base-1",
		TarballURL:     "https://storage.example/src.tar.gz",
		UploadPatchURL: "https://storage.example/patch",
		UploadMetaURL:  "https://storage.example/meta",
	}, nil)
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(converge.SandboxResult{
		ExitCode:    0,
		PatchURI:    "https://storage.example/p1",
		PatchSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		MetaURI:     "m1",
	}, nil)
	env.OnActivity(acts.InspectDiffAndPush, mock.Anything, mock.Anything).Return(activities.DiffInspectAndPushResult{
		HeadSHA:           "head-1",
		ChangedFilesCount: 1,
	}, nil)
	env.OnActivity(acts.OpenDraftChange, mock.Anything, mock.Anything).Return(activities.OpenDraftChangeResult{ChangeID: "92"}, nil)
	env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
		ChangeHeadSHA:   "head-1",
		CISourceSHA:     "head-1",
		LiveMainHeadSHA: "main-moved-2",
	}, nil).Once()
	env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
		ChangeHeadSHA:   "head-rebased-2",
		CISourceSHA:     "head-rebased-2",
		LiveMainHeadSHA: "main-moved-2",
	}, nil).Maybe()
	env.OnActivity(acts.TryCleanRebase, mock.Anything, mock.Anything).Return(converge.RebaseResult{
		Rebased:    true,
		NewHeadSHA: "head-rebased-2",
		NewMainSHA: "main-moved-2",
	}, nil)
	env.OnActivity(acts.AtomicMerge, mock.Anything, mock.Anything).Return(nil)
	wireLeaseGrantCallbacks(env)

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalCIResult, CIResultSignal{HeadSHA: "head-1", SourceSHA: "head-1", Passed: true})
		env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{
			Decision: converge.ReviewDecision{
				Verdict:         converge.VerdictApproved,
				ApprovedSHA:     "head-1",
				AuthorActor:     "converge-bot",
				ApproverActor:   "reviewer-bot",
				MergeConfidence: 5,
			},
		})
	}, 500*time.Millisecond)
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalCIResult, CIResultSignal{HeadSHA: "head-rebased-2", SourceSHA: "head-rebased-2", Passed: true})
		env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{
			Decision: converge.ReviewDecision{
				Verdict:         converge.VerdictApproved,
				ApprovedSHA:     "head-rebased-2",
				AuthorActor:     "converge-bot",
				ApproverActor:   "reviewer-bot",
				MergeConfidence: 5,
			},
		})
	}, 1500*time.Millisecond)

	env.ExecuteWorkflow(RepoTaskWorkflow, baseTier0Order())
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow failed: %v", err)
	}
	qVal, err := env.QueryWorkflow(QueryTaskState)
	if err != nil {
		t.Fatal(err)
	}
	var snap TaskStateSnapshot
	if err := qVal.Get(&snap); err != nil {
		t.Fatal(err)
	}
	if len(snap.ArchiveCells) == 0 || snap.ArchiveCells[0].Status != "STALE_BASE" {
		t.Fatalf("expected base-1 archive cell marked STALE_BASE after clean rebase, got %+v", snap.ArchiveCells)
	}
}

func TestRepoTaskWorkflow_ExploreThenRefineK2AndPromoteCell(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	env.RegisterWorkflow(RepoTaskWorkflow)
	acts := &activities.Activities{}
	env.RegisterActivity(acts)
	env.OnActivity(acts.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
	env.OnActivity(acts.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(converge.RepoPolicy{
		RepoPath:       "team-a/payments-api",
		AllowAutoMerge: true,
		MinConfidence:  5,
		ArchiveMode:    "explore_then_refine",
	}, nil)
	env.OnActivity(acts.CreateTaskBudget, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.RefreshTaskBudget, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.DeleteTaskBudget, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.RecordTraceEvent, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.UpsertRunSnapshot, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.AppendRunEvent, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.CollectCIProofs, mock.Anything, mock.Anything).Return([]converge.CriterionProof{}, nil).Maybe()
	env.OnActivity(acts.UpdateChangeBody, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.RecordAudit, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.PollChangeStatus, mock.Anything, mock.Anything).Return(activities.ChangeStatusResult{}, nil).Maybe()

	env.OnActivity(acts.PrepareWorkspace, mock.Anything, mock.Anything).Return(activities.PrepareWorkspaceResult{
		MainBaseSHA:    "base-1",
		BaseSHA:        "base-1",
		TarballURL:     "https://storage.example/src.tar.gz",
		UploadPatchURL: "https://storage.example/patch",
		UploadMetaURL:  "https://storage.example/meta",
	}, nil)

	var (
		sbMu    sync.Mutex
		sbCalls int
		gotSeqs []int
	)
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(func(_ context.Context, req converge.SandboxRequest) (converge.SandboxResult, error) {
		sbMu.Lock()
		sbCalls++
		n := sbCalls
		gotSeqs = append(gotSeqs, req.DispatchSeq)
		sbMu.Unlock()
		patchByte := "a"
		if n == 2 {
			patchByte = "b"
		}
		return converge.SandboxResult{
			ExitCode:    0,
			PatchURI:    "https://storage.example/patch-" + patchByte,
			PatchSHA256: strings.Repeat(patchByte, 64),
			MetaURI:     "https://storage.example/meta",
		}, nil
	})
	openCalls := 0
	env.OnActivity(acts.OpenDraftChange, mock.Anything, mock.Anything).Return(func(_ context.Context, _ activities.OpenDraftChangeRequest) (activities.OpenDraftChangeResult, error) {
		openCalls++
		return activities.OpenDraftChangeResult{ChangeID: "91"}, nil
	})
	env.OnActivity(acts.InspectDiffAndPush, mock.Anything, mock.Anything).Return(activities.DiffInspectAndPushResult{
		HeadSHA:           "head-win-1",
		ChangedFilesCount: 1,
	}, nil)
	env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(func(_ context.Context, _ activities.PollChangeStatusRequest) (converge.MergeState, error) {
		return converge.MergeState{
			ChangeHeadSHA:   "head-win-1",
			CISourceSHA:     "head-win-1",
			LiveMainHeadSHA: "base-1",
		}, nil
	}).Once()
	env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
		ChangeHeadSHA:   "head-replaced-2",
		CISourceSHA:     "head-replaced-2",
		LiveMainHeadSHA: "base-1",
	}, nil).Maybe()
	replaceCalls := 0
	env.OnActivity(acts.ReplaceBranchWithLease, mock.Anything, mock.Anything).Return(func(_ context.Context, req activities.ReplaceBranchWithLeaseRequest) (string, error) {
		replaceCalls++
		return "head-replaced-2", nil
	})
	env.OnActivity(acts.AtomicMerge, mock.Anything, mock.Anything).Return(nil)
	wireLeaseGrantCallbacks(env)

	var (
		altCellID  string
		promoteErr error
	)
	env.RegisterDelayedCallback(func() {
		qVal, err := env.QueryWorkflow(QueryTaskState)
		if err == nil {
			var snap TaskStateSnapshot
			if qVal.Get(&snap) == nil && len(snap.ArchiveCells) == 2 {
				for _, c := range snap.ArchiveCells {
					if c.Status == "CANDIDATE" {
						altCellID = c.CellID
						break
					}
				}
			}
		}
		if altCellID != "" {
			env.UpdateWorkflow(UpdateTaskControl, "upd-promote", &testsuite.TestUpdateCallback{
				OnAccept:   func() {},
				OnReject:   func(err error) { promoteErr = err },
				OnComplete: func(any, error) {},
			}, TaskControlUpdateRequest{
				Action:          "promote_cell",
				CellID:          altCellID,
				ExpectedHeadSHA: "head-win-1",
				Actor:           "lead-1",
			})
		}
	}, 1*time.Second)

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalCIResult, CIResultSignal{HeadSHA: "head-replaced-2", SourceSHA: "head-replaced-2", Passed: true})
		env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{
			Decision: converge.ReviewDecision{
				Verdict:         converge.VerdictApproved,
				ApprovedSHA:     "head-replaced-2",
				AuthorActor:     "converge-bot",
				ApproverActor:   "reviewer-bot",
				MergeConfidence: 5,
			},
		})
	}, 2*time.Second)

	exploreOrder := baseTier0Order()
	exploreOrder.CodemodOnly = false
	env.ExecuteWorkflow(RepoTaskWorkflow, exploreOrder)
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow failed: %v", err)
	}
	if sbCalls != 2 || openCalls != 1 || replaceCalls != 1 || promoteErr != nil {
		t.Fatalf("unexpected K=2 / PromoteCell counts: sbCalls=%d seqs=%v openCalls=%d replaceCalls=%d promoteErr=%v", sbCalls, gotSeqs, openCalls, replaceCalls, promoteErr)
	}
	qVal, err := env.QueryWorkflow(QueryTaskState)
	if err != nil {
		t.Fatal(err)
	}
	var snap TaskStateSnapshot
	if err := qVal.Get(&snap); err != nil {
		t.Fatal(err)
	}
	published := 0
	for _, c := range snap.ArchiveCells {
		if c.Status == "PUBLISHED" {
			published++
			if altCellID != "" && c.CellID != altCellID {
				t.Fatalf("expected promoted cell %q to be PUBLISHED, got %+v", altCellID, snap.ArchiveCells)
			}
		}
	}
	if published != 1 {
		t.Fatalf("expected exactly 1 PUBLISHED cell, got %d (%+v)", published, snap.ArchiveCells)
	}
}
