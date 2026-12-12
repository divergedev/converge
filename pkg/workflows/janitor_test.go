package workflows

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/stretchr/testify/mock"
	"go.temporal.io/sdk/testsuite"
)

func TestJanitorWorkflow_AllPassesSuccess(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}

	env.OnActivity(acts.SweepOrphanDrafts, mock.Anything, mock.Anything).Return(
		func(ctx context.Context, req activities.JanitorSweepRequest) (activities.JanitorSweepResult, error) {
			if req.MaxAge != 12*time.Hour {
				t.Fatalf("unexpected MaxAge: %v", req.MaxAge)
			}
			return activities.JanitorSweepResult{Scanned: 5, Cleaned: 2, Targets: []string{"draft-1", "draft-2"}}, nil
		},
	)
	env.OnActivity(acts.SweepOrphanSandboxes, mock.Anything, mock.Anything).Return(
		activities.JanitorSweepResult{Scanned: 3, Cleaned: 1, Targets: []string{"sb-9"}}, nil,
	)
	env.OnActivity(acts.SweepAbandonedChanges, mock.Anything, mock.Anything).Return(
		activities.JanitorSweepResult{Scanned: 4, Cleaned: 1}, nil,
	)
	env.OnActivity(acts.SweepResolvedDigests, mock.Anything, mock.Anything).Return(
		activities.JanitorSweepResult{Scanned: 2, Cleaned: 2}, nil,
	)
	env.OnActivity(acts.SweepHealthAudit, mock.Anything, mock.Anything).Return(
		activities.JanitorSweepResult{Scanned: 4, Cleaned: 1, Targets: []string{"webhook:platform:9:disabled"}}, nil,
	)

	env.ExecuteWorkflow(JanitorWorkflow, JanitorInput{
		MaxAge:                 12 * time.Hour,
		RepoPrefixes:           []string{"platform/"},
		EnableOrphanDrafts:     true,
		EnableOrphanSandboxes:  true,
		EnableAbandonedChanges: true,
		EnableResolvedDigests:  true,
		EnableHealthAudit:      true,
	})
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("unexpected workflow error: %v", err)
	}

	var res JanitorResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if len(res.PassErrors) != 0 {
		t.Fatalf("expected no pass errors, got %+v", res.PassErrors)
	}
	if res.OrphanDrafts.Cleaned != 2 || res.OrphanSandboxes.Cleaned != 1 || res.AbandonedChanges.Cleaned != 1 || res.ResolvedDigests.Cleaned != 2 || res.HealthAudit.Cleaned != 1 {
		t.Fatalf("unexpected sweep counts: %+v", res)
	}
}

func TestJanitorWorkflow_PartialFailureContinues(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}

	env.OnActivity(acts.SweepOrphanDrafts, mock.Anything, mock.Anything).Return(
		activities.JanitorSweepResult{}, errors.New("vcs rate limit"),
	)
	env.OnActivity(acts.SweepOrphanSandboxes, mock.Anything, mock.Anything).Return(
		activities.JanitorSweepResult{Scanned: 4, Cleaned: 3}, nil,
	)
	env.OnActivity(acts.SweepResolvedDigests, mock.Anything, mock.Anything).Return(
		activities.JanitorSweepResult{Scanned: 1, Cleaned: 1}, nil,
	)

	env.ExecuteWorkflow(JanitorWorkflow, JanitorInput{
		EnableOrphanDrafts:     true,
		EnableOrphanSandboxes:  true,
		EnableAbandonedChanges: false,
		EnableResolvedDigests:  true,
	})
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("janitor workflow should survive single-pass failure, got: %v", err)
	}

	var res JanitorResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if _, ok := res.PassErrors["orphan_drafts"]; !ok {
		t.Fatalf("expected orphan_drafts error recorded in PassErrors, got %+v", res.PassErrors)
	}
	if res.OrphanSandboxes.Cleaned != 3 || res.ResolvedDigests.Cleaned != 1 {
		t.Fatalf("expected remaining passes to complete cleanly, got %+v", res)
	}
}
