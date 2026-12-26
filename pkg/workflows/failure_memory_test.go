package workflows

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"go.temporal.io/sdk/testsuite"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
)

func TestRepoTaskWorkflow_L2FailureMemoryLoop_AndFailOpen(t *testing.T) {
	t.Run("injects tail-only hint on retry and records preventedRetry=true on pass", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		acts := &activities.Activities{}
		env.RegisterActivity(acts)
		env.RegisterWorkflow(RepoTaskWorkflow)

		in := RepoTaskInput{
			Order: converge.WorkOrder{
				RunID:      "run-l2-1",
				Team:       "platform",
				DataRegion: "us",
				Tier:       converge.AutonomyTier2MultiRepo,
			},
			RepoPath:      "acme/api",
			EffectiveTier: converge.AutonomyTier2MultiRepo,
			Command:       "fix the build",
			PollInterval:  10 * time.Second,
		}

		env.OnActivity(acts.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
		env.OnActivity(acts.ValidateRepoRegion, mock.Anything, mock.Anything).Return(nil)
		env.OnActivity(acts.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(converge.RepoPolicy{
			RepoPath:       "acme/api",
			AllowAutoMerge: false,
			MinConfidence:  5,
		}, nil)
		env.OnActivity(acts.UpsertRunSnapshot, mock.Anything, mock.Anything).Return(nil).Maybe()
		env.OnActivity(acts.AppendRunEvent, mock.Anything, mock.Anything).Return(nil).Maybe()
		env.OnActivity(acts.CreateTaskBudget, mock.Anything, mock.Anything).Return(nil).Maybe()
		env.OnActivity(acts.DeleteTaskBudget, mock.Anything, mock.Anything).Return(nil).Maybe()
		env.OnActivity(acts.PrepareWorkspace, mock.Anything, mock.Anything).Return(activities.PrepareWorkspaceResult{
			BaseSHA:        "base111",
			MainBaseSHA:    "main111",
			TarballURL:     "https://example.invalid/tar",
			UploadPatchURL: "https://example.invalid/patch",
			UploadMetaURL:  "https://example.invalid/meta",
		}, nil)
		env.OnActivity(acts.RecordTraceEvent, mock.Anything, mock.Anything).Return(nil).Maybe()
		env.OnActivity(acts.EnsureRepoLease, mock.Anything, mock.Anything).Return(nil).Maybe()
		env.OnActivity(acts.InspectDiffAndPush, mock.Anything, mock.Anything).Return(activities.DiffInspectAndPushResult{
			HeadSHA:           "head111",
			ChangedFilesCount: 1,
		}, nil)
		env.OnActivity(acts.OpenDraftChange, mock.Anything, mock.Anything).Return(activities.OpenDraftChangeResult{
			ChangeID: "42",
		}, nil)
		env.OnActivity(acts.CollectCIProofs, mock.Anything, mock.Anything).Return([]converge.CriterionProof{}, nil).Maybe()
		env.OnActivity(acts.UpdateChangeBody, mock.Anything, mock.Anything).Return(nil).Maybe()
		env.OnActivity(acts.MarkChangeReady, mock.Anything, mock.Anything).Return(nil).Maybe()
		env.OnActivity(acts.TryRetryTransientCI, mock.Anything, mock.Anything).Return(false, nil).Maybe()
		env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
			ChangeHeadSHA:   "head111",
			CISourceSHA:     "head111",
			LiveMainHeadSHA: "main111",
		}, nil).Maybe()
		env.OnActivity(acts.RecordAudit, mock.Anything, mock.Anything).Return(nil)

		var commands []string
		env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.MatchedBy(func(req converge.SandboxRequest) bool {
			commands = append(commands, req.Command)
			return true
		})).Return(converge.SandboxResult{PatchURI: "gs://b/p", MetaURI: "gs://b/m"}, nil)

		pollCount := 0
		env.OnActivity(acts.PollChangeStatus, mock.Anything, mock.Anything).Return(
			func(_ context.Context, _ activities.PollChangeStatusRequest) (activities.ChangeStatusResult, error) {
				pollCount++
				if pollCount == 1 {
					return activities.ChangeStatusResult{
						CIFinished:      true,
						CIGreen:         false,
						CIDiagnostic:    "undefined: FooBar at main.go:42",
						CIFailureDigest: "digest-1",
					}, nil
				}
				return activities.ChangeStatusResult{
					CIFinished: true,
					CIGreen:    true,
					LiveMergeState: converge.MergeState{
						ChangeHeadSHA:   "head111",
						CISourceSHA:     "head111",
						LiveMainHeadSHA: "main111",
					},
					HasReviewDecision: true,
					Review: converge.ReviewDecision{
						Verdict:         converge.VerdictApproved,
						ApprovedSHA:     "head111",
						AuthorActor:     "converge-bot",
						ApproverActor:   "reviewer-bot",
						MergeConfidence: 5,
					},
				}, nil
			},
		)

		var lookupCalls int
		env.OnActivity(acts.LookupFailureHints, mock.Anything, mock.MatchedBy(func(req activities.LookupFailureHintsRequest) bool {
			lookupCalls++
			return req.DataRegion == "us" && req.RepoPath == "acme/api" && strings.Contains(req.RawDiagnostic, "FooBar")
		})).Return(activities.LookupFailureHintsResult{
			HintsBlock: `<historical_hint tool="ci" scope="acme/api" prevented_retries="2">signature: FooBar\nfix: import foo</historical_hint>`,
			MemoryIDs:  []string{"fm-123"},
		}, nil)

		var recordedOutcome *activities.RecordFailureMemoryOutcomeRequest
		env.OnActivity(acts.RecordFailureMemoryOutcome, mock.Anything, mock.Anything).Return(
			func(_ context.Context, req activities.RecordFailureMemoryOutcomeRequest) error {
				cp := req
				recordedOutcome = &cp
				return nil
			},
		)

		wireLeaseGrantCallbacks(env)

		env.ExecuteWorkflow(RepoTaskWorkflow, in)
		if !env.IsWorkflowCompleted() {
			t.Fatal("workflow did not complete")
		}
		if err := env.GetWorkflowError(); err != nil {
			t.Fatalf("workflow error: %v", err)
		}
		if lookupCalls != 1 {
			t.Fatalf("expected 1 LookupFailureHints call on attempt 2, got %d", lookupCalls)
		}
		if len(commands) != 2 {
			t.Fatalf("expected 2 sandbox commands, got %d", len(commands))
		}
		if strings.Contains(commands[0], "<historical_hint") {
			t.Fatalf("attempt 1 must not include historical hints: %q", commands[0])
		}
		if !strings.HasPrefix(commands[1], "fix the build") || !strings.Contains(commands[1], "<historical_hint") {
			t.Fatalf("attempt 2 must keep prefix intact and append historical hint at tail: %q", commands[1])
		}
		if recordedOutcome == nil || !recordedOutcome.PreventedRetry || len(recordedOutcome.MemoryIDs) != 1 || recordedOutcome.MemoryIDs[0] != "fm-123" {
			t.Fatalf("expected RecordFailureMemoryOutcome(preventedRetry=true, [fm-123]), got %+v", recordedOutcome)
		}
	})

	t.Run("fails open when LookupFailureHints returns error", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		acts := &activities.Activities{}
		env.RegisterActivity(acts)
		env.RegisterWorkflow(RepoTaskWorkflow)

		in := RepoTaskInput{
			Order: converge.WorkOrder{
				RunID:      "run-l2-failopen",
				Team:       "platform",
				DataRegion: "us",
				Tier:       converge.AutonomyTier2MultiRepo,
			},
			RepoPath:      "acme/api",
			EffectiveTier: converge.AutonomyTier2MultiRepo,
			Command:       "fix the build",
			PollInterval:  10 * time.Second,
		}

		env.OnActivity(acts.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
		env.OnActivity(acts.ValidateRepoRegion, mock.Anything, mock.Anything).Return(nil)
		env.OnActivity(acts.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(converge.RepoPolicy{
			RepoPath:       "acme/api",
			AllowAutoMerge: false,
			MinConfidence:  5,
		}, nil)
		env.OnActivity(acts.UpsertRunSnapshot, mock.Anything, mock.Anything).Return(nil).Maybe()
		env.OnActivity(acts.AppendRunEvent, mock.Anything, mock.Anything).Return(nil).Maybe()
		env.OnActivity(acts.CreateTaskBudget, mock.Anything, mock.Anything).Return(nil).Maybe()
		env.OnActivity(acts.DeleteTaskBudget, mock.Anything, mock.Anything).Return(nil).Maybe()
		env.OnActivity(acts.PrepareWorkspace, mock.Anything, mock.Anything).Return(activities.PrepareWorkspaceResult{
			BaseSHA: "base111", MainBaseSHA: "main111", TarballURL: "https://example.invalid/tar",
			UploadPatchURL: "https://example.invalid/patch", UploadMetaURL: "https://example.invalid/meta",
		}, nil)
		env.OnActivity(acts.RecordTraceEvent, mock.Anything, mock.Anything).Return(nil).Maybe()
		env.OnActivity(acts.EnsureRepoLease, mock.Anything, mock.Anything).Return(nil).Maybe()
		env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(converge.SandboxResult{PatchURI: "gs://b/p", MetaURI: "gs://b/m"}, nil)
		env.OnActivity(acts.InspectDiffAndPush, mock.Anything, mock.Anything).Return(activities.DiffInspectAndPushResult{
			HeadSHA: "head111", ChangedFilesCount: 1,
		}, nil)
		env.OnActivity(acts.OpenDraftChange, mock.Anything, mock.Anything).Return(activities.OpenDraftChangeResult{ChangeID: "43"}, nil)
		env.OnActivity(acts.CollectCIProofs, mock.Anything, mock.Anything).Return([]converge.CriterionProof{}, nil).Maybe()
		env.OnActivity(acts.UpdateChangeBody, mock.Anything, mock.Anything).Return(nil).Maybe()
		env.OnActivity(acts.MarkChangeReady, mock.Anything, mock.Anything).Return(nil).Maybe()
		env.OnActivity(acts.TryRetryTransientCI, mock.Anything, mock.Anything).Return(false, nil).Maybe()
		env.OnActivity(acts.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
			ChangeHeadSHA:   "head111",
			CISourceSHA:     "head111",
			LiveMainHeadSHA: "main111",
		}, nil).Maybe()
		env.OnActivity(acts.RecordAudit, mock.Anything, mock.Anything).Return(nil)

		pollCount := 0
		env.OnActivity(acts.PollChangeStatus, mock.Anything, mock.Anything).Return(
			func(_ context.Context, _ activities.PollChangeStatusRequest) (activities.ChangeStatusResult, error) {
				pollCount++
				if pollCount == 1 {
					return activities.ChangeStatusResult{
						CIFinished: true, CIGreen: false, CIDiagnostic: "transient err", CIFailureDigest: "d-1",
					}, nil
				}
				return activities.ChangeStatusResult{
					CIFinished: true, CIGreen: true, LiveMergeState: converge.MergeState{ChangeHeadSHA: "head111", CISourceSHA: "head111", LiveMainHeadSHA: "main111"},
					HasReviewDecision: true,
					Review: converge.ReviewDecision{
						Verdict:         converge.VerdictApproved,
						ApprovedSHA:     "head111",
						AuthorActor:     "converge-bot",
						ApproverActor:   "reviewer-bot",
						MergeConfidence: 5,
					},
				}, nil
			},
		)
		env.OnActivity(acts.LookupFailureHints, mock.Anything, mock.Anything).Return(activities.LookupFailureHintsResult{}, errors.New("memory store unavailable"))
		wireLeaseGrantCallbacks(env)

		env.ExecuteWorkflow(RepoTaskWorkflow, in)
		if err := env.GetWorkflowError(); err != nil {
			t.Fatalf("expected fail-open success despite LookupFailureHints error, got %v", err)
		}
	})
}

func TestAppendHistoricalHintsTail_PreservesPrefix(t *testing.T) {
	base := "fix bug\n# Additional context:\nctx"
	got := appendHistoricalHintsTail(base, "<historical_hint>h</historical_hint>")
	if !strings.HasPrefix(got, base+"\n# Historical failure hints") {
		t.Fatalf("expected prefix preserved, got %q", got)
	}
	if appendHistoricalHintsTail(base, "   ") != base {
		t.Fatal("empty hints must leave command unchanged")
	}
}
