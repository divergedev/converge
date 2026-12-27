package workflows

import (
	"testing"

	"github.com/stretchr/testify/mock"
	"go.temporal.io/sdk/testsuite"

	"github.com/divergedev/converge/pkg/activities"
)

func TestEscalationDigestWorkflow(t *testing.T) {
	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}
	env.RegisterActivity(acts.RunEscalationDigest)
	env.OnActivity(acts.RunEscalationDigest, mock.Anything, mock.Anything).Return(activities.RunEscalationDigestResult{
		BatchesPlanned:   2,
		BatchesDelivered: 2,
		EscalatedRepos:   map[string]int{"ci_failed": 5},
	}, nil)

	env.ExecuteWorkflow(EscalationDigestWorkflow, EscalationDigestInput{
		DataRegion: "us",
		Origin:     "external",
	})
	if !env.IsWorkflowCompleted() {
		t.Fatal("workflow did not complete")
	}
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow error: %v", err)
	}
	var res activities.RunEscalationDigestResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatalf("workflow result: %v", err)
	}
	if res.BatchesDelivered != 2 {
		t.Fatalf("expected 2 delivered batches, got %+v", res)
	}
}
