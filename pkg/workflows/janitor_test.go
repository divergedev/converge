package workflows

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/stretchr/testify/mock"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/workflow"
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

func TestJanitorWorkflow_StalePreviewsDefaultAndCustomMaxAge(t *testing.T) {
	t.Run("defaults PreviewMaxAge to 4h when unset", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		acts := &activities.Activities{}

		var gotReq activities.JanitorSweepRequest
		env.OnActivity(acts.SweepStalePreviews, mock.Anything, mock.Anything).Return(
			func(_ context.Context, req activities.JanitorSweepRequest) (activities.JanitorSweepResult, error) {
				gotReq = req
				return activities.JanitorSweepResult{Scanned: 5, Cleaned: 2, Targets: []string{"preview-1", "preview-2"}}, nil
			},
		)

		env.ExecuteWorkflow(JanitorWorkflow, JanitorInput{
			MaxAge:              24 * time.Hour,
			RepoPrefixes:        []string{"org/"},
			DryRun:              true,
			EnableStalePreviews: true,
		})
		if err := env.GetWorkflowError(); err != nil {
			t.Fatalf("unexpected workflow error: %v", err)
		}

		var res JanitorResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if gotReq.MaxAge != 4*time.Hour || !gotReq.DryRun {
			t.Fatalf("unexpected stale preview request: %+v", gotReq)
		}
		if res.StalePreviews.Cleaned != 2 || res.StalePreviews.Scanned != 5 {
			t.Fatalf("unexpected stale previews result: %+v", res.StalePreviews)
		}
	})

	t.Run("honors explicit PreviewMaxAge", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		acts := &activities.Activities{}

		var gotMaxAge time.Duration
		env.OnActivity(acts.SweepStalePreviews, mock.Anything, mock.Anything).Return(
			func(_ context.Context, req activities.JanitorSweepRequest) (activities.JanitorSweepResult, error) {
				gotMaxAge = req.MaxAge
				return activities.JanitorSweepResult{Scanned: 3, Cleaned: 1}, nil
			},
		)

		env.ExecuteWorkflow(JanitorWorkflow, JanitorInput{
			EnableStalePreviews: true,
			PreviewMaxAge:       90 * time.Minute,
		})
		if err := env.GetWorkflowError(); err != nil {
			t.Fatalf("unexpected workflow error: %v", err)
		}

		var res JanitorResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if gotMaxAge != 90*time.Minute {
			t.Fatalf("got MaxAge=%v, want 90m", gotMaxAge)
		}
		if res.StalePreviews.Cleaned != 1 {
			t.Fatalf("unexpected stale previews result: %+v", res.StalePreviews)
		}
	})

	t.Run("legacy GetVersion DefaultVersion skips stale_previews on replay", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		env.OnGetVersion("janitor-stale-previews", workflow.DefaultVersion, 1).Return(workflow.DefaultVersion)

		env.ExecuteWorkflow(JanitorWorkflow, JanitorInput{
			EnableStalePreviews: true,
		})
		if err := env.GetWorkflowError(); err != nil {
			t.Fatalf("unexpected workflow error: %v", err)
		}
		var res JanitorResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if res.StalePreviews.Scanned != 0 || res.StalePreviews.Cleaned != 0 {
			t.Fatalf("expected stale_previews skipped on DefaultVersion replay, got %+v", res.StalePreviews)
		}
	})
}

func TestJanitorWorkflow_ExpiredContentPurge(t *testing.T) {
	t.Run("runs SweepExpiredContent when enabled", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		acts := &activities.Activities{}
		env.OnActivity(acts.SweepExpiredContent, mock.Anything, mock.Anything).Return(
			activities.JanitorSweepResult{Scanned: 3, Cleaned: 3}, nil,
		)
		env.ExecuteWorkflow(JanitorWorkflow, JanitorInput{
			EnableExpiredContentPurge: true,
		})
		if err := env.GetWorkflowError(); err != nil {
			t.Fatalf("unexpected workflow error: %v", err)
		}
		var res JanitorResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if res.ExpiredContent.Cleaned != 3 {
			t.Fatalf("expected 3 cleaned expired content records, got %+v", res.ExpiredContent)
		}
	})

	t.Run("legacy DefaultVersion skips expired_content on replay", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		env.OnGetVersion("janitor-purge-expired-content", workflow.DefaultVersion, 1).Return(workflow.DefaultVersion)
		env.ExecuteWorkflow(JanitorWorkflow, JanitorInput{
			EnableExpiredContentPurge: true,
		})
		if err := env.GetWorkflowError(); err != nil {
			t.Fatalf("unexpected workflow error: %v", err)
		}
		var res JanitorResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if res.ExpiredContent.Cleaned != 0 {
			t.Fatalf("expected expired_content skipped on DefaultVersion replay, got %+v", res.ExpiredContent)
		}
	})
}

func TestJanitorWorkflow_DailyAuditManifest(t *testing.T) {
	t.Run("runs SweepDailyAuditManifest when enabled", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		acts := &activities.Activities{}
		env.OnActivity(acts.SweepDailyAuditManifest, mock.Anything, mock.Anything).Return(
			activities.JanitorSweepResult{Scanned: 2, Cleaned: 1, Targets: []string{"audit/2026/12/18/_manifest.json"}}, nil,
		)
		env.ExecuteWorkflow(JanitorWorkflow, JanitorInput{
			EnableDailyAuditManifest: true,
		})
		if err := env.GetWorkflowError(); err != nil {
			t.Fatalf("unexpected workflow error: %v", err)
		}
		var res JanitorResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if res.DailyAuditManifest.Cleaned != 1 || res.DailyAuditManifest.Scanned != 2 {
			t.Fatalf("unexpected DailyAuditManifest result: %+v", res.DailyAuditManifest)
		}
	})

	t.Run("legacy DefaultVersion skips daily_audit_manifest on replay", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		env.OnGetVersion("janitor-daily-audit-manifest", workflow.DefaultVersion, 1).Return(workflow.DefaultVersion)
		env.ExecuteWorkflow(JanitorWorkflow, JanitorInput{
			EnableDailyAuditManifest: true,
		})
		if err := env.GetWorkflowError(); err != nil {
			t.Fatalf("unexpected workflow error: %v", err)
		}
		var res JanitorResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if res.DailyAuditManifest.Cleaned != 0 || res.DailyAuditManifest.Scanned != 0 {
			t.Fatalf("expected daily_audit_manifest skipped on DefaultVersion replay, got %+v", res.DailyAuditManifest)
		}
	})
}
