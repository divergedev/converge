package workflows

import (
	"context"
	"slices"
	"testing"

	"github.com/stretchr/testify/mock"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/workflow"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
)

func TestEntropyGardenerWorkflow_GovernanceSortingAndDualLabels(t *testing.T) {
	t.Run("auto_pauses_below_acceptance_floor", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		acts := &activities.Activities{}
		env.RegisterWorkflow(EntropyGardenerWorkflow)
		env.RegisterActivity(acts)
		env.OnActivity(acts.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
		env.OnActivity(acts.GetGardenerAcceptanceStats, mock.Anything, mock.Anything).Return(activities.GardenerAcceptanceStats{
			Accepted: 1,
			Rejected: 2, // 33% < 60% with 3 >= MinSamplesForPause(3)
		}, nil)

		env.ExecuteWorkflow(EntropyGardenerWorkflow, EntropyGardenerInput{
			Team:               "platform",
			MinAcceptPct:       60,
			MinSamplesForPause: 3,
		})
		if err := env.GetWorkflowError(); err != nil {
			t.Fatalf("unexpected workflow error: %v", err)
		}
		var out EntropyGardenerResult
		if err := env.GetWorkflowResult(&out); err != nil {
			t.Fatal(err)
		}
		if !out.Paused || out.Reason != "below_acceptance_floor" || out.Dispatched != 0 {
			t.Fatalf("expected auto-pause below acceptance floor, got %+v", out)
		}
	})

	t.Run("dispatches_sorted_p3_children_awaits_and_stamps_both_labels", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		acts := &activities.Activities{}
		env.RegisterWorkflow(EntropyGardenerWorkflow)
		env.RegisterWorkflow(RepoTaskWorkflow)
		env.RegisterActivity(acts)
		env.OnActivity(acts.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
		env.OnActivity(acts.GetGardenerAcceptanceStats, mock.Anything, mock.Anything).Return(activities.GardenerAcceptanceStats{
			Accepted: 3,
			Rejected: 1,
		}, nil)
		env.OnActivity(acts.CountOpenGardenerMRs, mock.Anything, mock.Anything).Return(0, nil)
		env.OnActivity(acts.CountOpenHumanReviews, mock.Anything, mock.Anything).Return(1, nil)
		env.OnActivity(acts.DetectFlakes, mock.Anything, mock.Anything).Return([]activities.FlakeCandidate{
			{RepoPath: "acme/b", TestID: "TestSlow", FlakeRateBps: 500, SampleCount: 30},
			{RepoPath: "acme/a", TestID: "TestZ", FlakeRateBps: 900, SampleCount: 25},
			{RepoPath: "acme/a", TestID: "TestA", FlakeRateBps: 900, SampleCount: 25},
		}, nil)

		var dispatched []RepoTaskInput
		env.OnWorkflow(RepoTaskWorkflow, mock.Anything, mock.Anything).Return(func(_ workflow.Context, in RepoTaskInput) (RepoTaskResult, error) {
			dispatched = append(dispatched, in)
			return RepoTaskResult{
				RunID:    in.Order.RunID,
				RepoPath: in.RepoPath,
				Outcome:  "ESCALATED",
				ChangeID: "mr-" + in.Order.RunID,
			}, nil
		})

		var labelCalls []activities.AddChangeLabelsRequest
		env.OnActivity(acts.AddChangeLabels, mock.Anything, mock.Anything).Return(func(_ context.Context, req activities.AddChangeLabelsRequest) error {
			labelCalls = append(labelCalls, req)
			return nil
		})

		env.ExecuteWorkflow(EntropyGardenerWorkflow, EntropyGardenerInput{
			RunIDPrefix:    "gardener-test",
			Team:           "platform",
			BotLabel:       "factory-bot",
			MaxGardenerMRs: 2,
			TeamWIPCap:     3, // teamSlack = 3 - 1 = 2; gardenerSlack = 2 - 0 = 2
		})
		if err := env.GetWorkflowError(); err != nil {
			t.Fatalf("workflow failed: %v", err)
		}
		var out EntropyGardenerResult
		if err := env.GetWorkflowResult(&out); err != nil {
			t.Fatal(err)
		}
		if out.Dispatched != 2 || len(dispatched) != 2 || len(out.Outcomes) != 2 {
			t.Fatalf("expected 2 awaited children, got out=%+v dispatched=%d", out, len(dispatched))
		}
		if dispatched[0].RepoPath != "acme/a" || !slices.Contains(labelCalls[0].Labels, "factory-bot") || !slices.Contains(labelCalls[0].Labels, activities.GardenerLabel) {
			t.Fatalf("unexpected first dispatch/labels: in=%+v labels=%+v", dispatched[0], labelCalls[0])
		}
		for _, in := range dispatched {
			if in.Order.Kind != converge.WorkOrderKindFlakeQuarantine || in.Order.Priority != converge.PriorityP3Backlog || in.Order.AllowAutoMerge {
				t.Fatalf("gardener child violated policy invariants: %+v", in.Order)
			}
		}
	})
}
