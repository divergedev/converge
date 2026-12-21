package workflows

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"go.temporal.io/sdk/testsuite"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
)

func TestExternalTriageWorkflow_PriorityDedupReevaluateAndDefer(t *testing.T) {
	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	env.RegisterWorkflow(AdoptChangeWorkflow)

	var actRef *activities.Activities
	now := time.Now().UTC()
	futureReeval := now.Add(2 * time.Hour)
	pastReeval := now.Add(-1 * time.Hour)

	env.OnActivity(actRef.ListOpenExternalChanges, mock.Anything, mock.Anything).Return([]converge.ExternalChange{
		{RepoPath: "org/a", ChangeID: "10", Title: "Update dependency react to 19.1.0 (minor)", SourceBranch: "renovate/react", HeadSHA: "sha-10", BaseSHA: "m1", Author: "renovate-bot"},
		{RepoPath: "org/a", ChangeID: "11", Title: "Update dependency axios to 1.7.4 [SECURITY]", SourceBranch: "renovate/axios", HeadSHA: "sha-11", BaseSHA: "m1", Author: "renovate-bot", Labels: []string{"security"}},
		{RepoPath: "org/b", ChangeID: "20", Title: "Bump foo from 1.0.0 to 1.0.1", SourceBranch: "dependabot/go_modules/foo", HeadSHA: "sha-20", BaseSHA: "m2", Author: "dependabot[bot]"},
		{RepoPath: "org/c", ChangeID: "30", Title: "Bump bar from 1.0.0 to 1.0.1", SourceBranch: "dependabot/go_modules/bar", HeadSHA: "sha-30", BaseSHA: "m3", Author: "dependabot[bot]"},
	}, nil)

	env.OnActivity(actRef.LookupExternalDedupState, mock.Anything, mock.Anything).Return(
		func(_ context.Context, req activities.LookupExternalDedupStateRequest) (activities.ExternalDedupState, error) {
			switch req.ChangeID {
			case "20":
				return activities.ExternalDedupState{
					Exists:               true,
					WorkflowID:           AdoptChangeWorkflowID(req.RepoPath, req.ChangeID),
					State:                "ESCALATED",
					LastEvaluatedHeadSHA: "sha-20",
					ReevaluateAfter:      &futureReeval,
				}, nil
			case "30":
				return activities.ExternalDedupState{
					Exists:               true,
					WorkflowID:           AdoptChangeWorkflowID(req.RepoPath, req.ChangeID),
					State:                "ESCALATED",
					LastEvaluatedHeadSHA: "sha-30",
					ReevaluateAfter:      &pastReeval,
				}, nil
			default:
				return activities.ExternalDedupState{}, nil
			}
		})
	env.OnActivity(actRef.UpsertRunSnapshot, mock.Anything, mock.Anything).Return(nil)
	env.OnWorkflow(AdoptChangeWorkflow, mock.Anything, mock.Anything).Return(AdoptChangeResult{Outcome: "SHADOW_EVALUATED"}, nil)

	env.ExecuteWorkflow(ExternalTriageWorkflow, ExternalTriageInput{
		Groups:      []string{"org"},
		Authors:     []string{"renovate-bot", "dependabot[bot]"},
		Team:        "platform",
		DataRegion:  "us",
		DefaultTier: converge.AutonomyTier0Automated,
	})
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("triage workflow failed: completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
	var res ExternalTriageResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Scanned != 4 || res.Started != 2 || res.SkippedDedup != 1 || res.Deferred != 1 {
		t.Fatalf("unexpected triage summary: %+v", res)
	}
	byID := make(map[string]TriageItemResult, len(res.Items))
	for _, it := range res.Items {
		byID[it.ChangeID] = it
	}
	if byID["11"].Action != "STARTED" || byID["11"].Priority != converge.PriorityP0Security {
		t.Fatalf("expected security MR 11 started first at P0, got %+v", byID["11"])
	}
	if byID["10"].Action != "DEFERRED" || byID["10"].Reason != "prerequisite_mr_pending" {
		t.Fatalf("expected lower-priority sibling MR 10 deferred, got %+v", byID["10"])
	}
	if byID["20"].Action != "SKIPPED_DEDUP" {
		t.Fatalf("expected unchanged MR 20 skipped by dedup, got %+v", byID["20"])
	}
	if byID["30"].Action != "STARTED" {
		t.Fatalf("expected expired ReevaluateAfter MR 30 re-triggered, got %+v", byID["30"])
	}
}
