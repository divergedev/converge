package workflows

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/mock"
	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/testsuite"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
)

func TestExternalRepairChildWorkflowOptionsAndID(t *testing.T) {
	id := ExternalRepairChildWorkflowID("org/notifications-service", "42", "abc123")
	want := "external-repair-org-notifications-service-mr-42-abc123"
	if id != want {
		t.Fatalf("got ID %q, want %q", id, want)
	}
	opts := ExternalRepairChildWorkflowOptions("org/notifications-service", "42", "abc123", "sandbox-q")
	if opts.WorkflowID != want {
		t.Fatalf("got WorkflowID %q, want %q", opts.WorkflowID, want)
	}
	if opts.ParentClosePolicy != enumspb.PARENT_CLOSE_POLICY_REQUEST_CANCEL {
		t.Fatalf("got ParentClosePolicy %v, want REQUEST_CANCEL", opts.ParentClosePolicy)
	}
	if opts.RetryPolicy == nil || opts.RetryPolicy.MaximumAttempts != 1 {
		t.Fatalf("got RetryPolicy %+v, want MaximumAttempts=1", opts.RetryPolicy)
	}
	if opts.TaskQueue != "sandbox-q" {
		t.Fatalf("got TaskQueue %q, want sandbox-q", opts.TaskQueue)
	}
}

func TestExternalRepairState_OptimisticReservationSurvivesNewHead(t *testing.T) {
	var st ExternalRepairState
	if err := st.ReserveAttempt("external-repair-org-svc-mr-42-sha1"); err != nil {
		t.Fatalf("unexpected reserve error: %v", err)
	}
	if st.Attempts != 1 || !st.Repaired {
		t.Fatalf("expected Attempts=1 and Repaired=true before child launch, got %+v", st)
	}
	st.InvalidateForNewHead("sha2")
	if st.Attempts != 1 || !st.Repaired {
		t.Fatalf("expected InvalidateForNewHead to preserve Attempts and Repaired, got %+v", st)
	}
	if err := st.ReserveAttempt("external-repair-org-svc-mr-42-sha2"); err == nil {
		t.Fatal("expected second reserve attempt refused after default MaxAllowed=1")
	}
}

func TestRepairTrailerHelpers(t *testing.T) {
	wfID := "external-repair-org-svc-mr-42-sha1"
	trailer := FormatRepairTrailer(wfID)
	msg := "fix(deps): bump foo\n\n" + trailer + "\n"
	if got := ExtractRepairTrailer(msg); got != wfID {
		t.Fatalf("got trailer %q, want %q", got, wfID)
	}
	if !IsSelfRepairPush(msg, wfID) {
		t.Fatal("expected self-repair push detected")
	}
	if IsSelfRepairPush("chore(deps): update foo", wfID) {
		t.Fatal("expected renovate push without trailer not classified as self-repair")
	}
	if IsSelfRepairPush(msg, "other-id") {
		t.Fatal("expected mismatched trailer ID rejected")
	}
}

func TestExternalRepairChildWorkflow_SetsTrailerCleansUpAndBlocksAutoMerge(t *testing.T) {
	var s testsuite.WorkflowTestSuite
	env := s.NewTestWorkflowEnvironment()
	var actRef *activities.Activities

	var gotCommitTitle string
	var cleanupCalled bool

	env.OnActivity(actRef.PrepareWorkspace, mock.Anything, mock.Anything).Return(activities.PrepareWorkspaceResult{
		TarballURL: "mem://tarball",
		BaseSHA:    "base-1",
	}, nil)
	env.OnActivity(actRef.ExecuteSandbox, mock.Anything, mock.Anything).Return(converge.SandboxResult{
		PatchURI:    "mem://patch",
		PatchSHA256: "deadbeef",
	}, nil)
	env.OnActivity(actRef.InspectDiffAndPush, mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
		req := args.Get(1).(activities.DiffInspectAndPushRequest)
		gotCommitTitle = req.CommitTitle
	}).Return(activities.DiffInspectAndPushResult{
		HeadSHA: "repaired-sha-1",
	}, nil)
	env.OnActivity(actRef.InterruptSandbox, mock.Anything, mock.Anything).Run(func(mock.Arguments) {
		cleanupCalled = true
	}).Return(true, nil)

	env.ExecuteWorkflow(ExternalRepairChildWorkflow, ExternalRepairInput{
		Order:           converge.WorkOrder{RunID: "ext-42", AllowAutoMerge: true},
		RepoPath:        "org/svc",
		ChangeID:        "42",
		Branch:          "renovate/foo",
		BaseSHA:         "base-1",
		ExpectedHeadSHA: "head-1",
		Driver:          "claude",
		Model:           "claude-sonnet",
	})

	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("workflow failed: completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
	var res ExternalRepairResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Outcome != "REPAIRED" || res.NewHeadSHA != "repaired-sha-1" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if !res.Proof.ExternalLLMRepaired {
		t.Fatal("expected Proof.ExternalLLMRepaired=true unconditionally")
	}
	if !cleanupCalled {
		t.Fatal("expected deferred disconnected InterruptSandbox cleanup called")
	}
	if !IsSelfRepairPush(gotCommitTitle, res.ChildWorkflowID) {
		t.Fatalf("expected commit title to include self-repair trailer for %q, got %q", res.ChildWorkflowID, gotCommitTitle)
	}

	// Verify EvaluateAutoMerge unconditionally denies auto-merge even when AllowLLMAutoMerge=true.
	dec := converge.EvaluateAutoMerge(converge.AutoMergeInput{
		EffectiveTier: converge.AutonomyTier0Automated,
		Policy: converge.RepoPolicy{
			AllowAutoMerge:         true,
			AllowLLMAutoMerge:      true,
			AllowExternalAutoMerge: true,
			MinConfidence:          4,
			AllowedExternalAuthors: []converge.ExternalAuthorRule{{Username: "dep-bot", DeterministicBot: true}},
			RequiredCriteria:       []string{"ci"},
		},
		Order: converge.WorkOrder{AllowAutoMerge: true},
		Proof: converge.ProofBundle{
			Origin:              converge.OriginExternal,
			HeadSHA:             "repaired-sha-1",
			MainBaseSHA:         "base-1",
			CISourceSHA:         "repaired-sha-1",
			CommitAuthors:       []string{"dep-bot"},
			ExternalLLMRepaired: res.Proof.ExternalLLMRepaired,
			Results:             []converge.CriterionProof{{CriterionID: "ci", Status: converge.ProofProven}},
		},
		Review: converge.ReviewDecision{
			Verdict:         converge.VerdictApproved,
			ApprovedSHA:     "repaired-sha-1",
			MergeConfidence: 5,
		},
		LiveChange: converge.MergeState{
			ChangeHeadSHA:   "repaired-sha-1",
			CISourceSHA:     "repaired-sha-1",
			LiveMainHeadSHA: "base-1",
		},
	})
	if dec.Allowed || dec.Reason != "external_llm_repaired_requires_human_review" {
		t.Fatalf("expected unconditional human merge requirement, got %+v", dec)
	}
}

func TestExternalRepairChildWorkflow_HumanPushConflict(t *testing.T) {
	var s testsuite.WorkflowTestSuite
	env := s.NewTestWorkflowEnvironment()
	var actRef *activities.Activities

	env.OnActivity(actRef.PrepareWorkspace, mock.Anything, mock.Anything).Return(activities.PrepareWorkspaceResult{
		TarballURL: "mem://tarball",
		BaseSHA:    "base-1",
	}, nil)
	env.OnActivity(actRef.ExecuteSandbox, mock.Anything, mock.Anything).Return(converge.SandboxResult{
		PatchURI:    "mem://patch",
		PatchSHA256: "deadbeef",
	}, nil)
	env.OnActivity(actRef.InspectDiffAndPush, mock.Anything, mock.Anything).Return(
		activities.DiffInspectAndPushResult{},
		temporal.NewNonRetryableApplicationError("human push conflict on branch", "HumanPushConflict", nil),
	)
	env.OnActivity(actRef.InterruptSandbox, mock.Anything, mock.Anything).Return(true, nil)

	env.ExecuteWorkflow(ExternalRepairChildWorkflow, ExternalRepairInput{
		Order:           converge.WorkOrder{RunID: "ext-43"},
		RepoPath:        "org/svc",
		ChangeID:        "43",
		Branch:          "renovate/bar",
		BaseSHA:         "base-1",
		ExpectedHeadSHA: "head-1",
	})
	var res ExternalRepairResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Outcome != "CONFLICT" || !strings.Contains(res.Reason, "human_push_conflict") || !res.Proof.ExternalLLMRepaired {
		t.Fatalf("expected CONFLICT with ExternalLLMRepaired=true, got %+v", res)
	}
}
