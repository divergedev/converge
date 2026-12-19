package workflows

import (
	"time"

	"github.com/divergedev/converge/pkg/activities"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"
)

// JanitorInput configures a scheduled or one-shot hygiene sweep across factory resources.
type JanitorInput struct {
	MaxAge                 time.Duration `json:"maxAge"`
	RepoPrefixes           []string      `json:"repoPrefixes,omitempty"`
	DryRun                 bool          `json:"dryRun,omitempty"`
	EnableOrphanDrafts     bool          `json:"enableOrphanDrafts"`
	EnableOrphanSandboxes  bool          `json:"enableOrphanSandboxes"`
	EnableAbandonedChanges bool          `json:"enableAbandonedChanges"`
	EnableResolvedDigests  bool          `json:"enableResolvedDigests"`
	EnableHealthAudit      bool          `json:"enableHealthAudit,omitempty"`
	EnableStalePreviews       bool          `json:"enableStalePreviews,omitempty"`
	PreviewMaxAge             time.Duration `json:"previewMaxAge,omitempty"`
	EnableExpiredContentPurge bool          `json:"enableExpiredContentPurge,omitempty"`
	EnableDailyAuditManifest  bool          `json:"enableDailyAuditManifest,omitempty"`
}

// JanitorResult aggregates sweep counts and per-pass non-fatal errors across janitor passes.
type JanitorResult struct {
	OrphanDrafts       activities.JanitorSweepResult `json:"orphanDrafts"`
	OrphanSandboxes    activities.JanitorSweepResult `json:"orphanSandboxes"`
	AbandonedChanges   activities.JanitorSweepResult `json:"abandonedChanges"`
	ResolvedDigests    activities.JanitorSweepResult `json:"resolvedDigests"`
	HealthAudit        activities.JanitorSweepResult `json:"healthAudit"`
	StalePreviews      activities.JanitorSweepResult `json:"stalePreviews"`
	ExpiredContent     activities.JanitorSweepResult `json:"expiredContent"`
	DailyAuditManifest activities.JanitorSweepResult `json:"dailyAuditManifest"`
	PassErrors         map[string]string             `json:"passErrors,omitempty"`
}

// JanitorWorkflow executes enabled cleanup passes independently so a failure in one subsystem
// does not prevent reclaiming leaked resources in the remaining subsystems.
func JanitorWorkflow(ctx workflow.Context, in JanitorInput) (JanitorResult, error) {
	if in.MaxAge <= 0 {
		in.MaxAge = 24 * time.Hour
	}

	actCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 3 * time.Minute,
		RetryPolicy: &temporal.RetryPolicy{
			InitialInterval:    5 * time.Second,
			BackoffCoefficient: 2.0,
			MaximumInterval:    1 * time.Minute,
			MaximumAttempts:    3,
			NonRetryableErrorTypes: []string{
				"ERR_CONFIG",
				"ERR_POLICY",
			},
		},
	})

	req := activities.JanitorSweepRequest{
		MaxAge:       in.MaxAge,
		RepoPrefixes: in.RepoPrefixes,
		DryRun:       in.DryRun,
	}

	var acts *activities.Activities
	res := JanitorResult{
		PassErrors: make(map[string]string),
	}

	previewVer := workflow.GetVersion(ctx, "janitor-stale-previews", workflow.DefaultVersion, 1)
	expiredContentVer := workflow.GetVersion(ctx, "janitor-purge-expired-content", workflow.DefaultVersion, 1)
	dailyManifestVer := workflow.GetVersion(ctx, "janitor-daily-audit-manifest", workflow.DefaultVersion, 1)
	previewMaxAge := in.PreviewMaxAge
	if previewMaxAge <= 0 {
		previewMaxAge = 4 * time.Hour
	}
	previewReq := activities.JanitorSweepRequest{
		MaxAge:       previewMaxAge,
		RepoPrefixes: in.RepoPrefixes,
		DryRun:       in.DryRun,
	}

	type sweepPass struct {
		name    string
		enabled bool
		fn      interface{}
		req     activities.JanitorSweepRequest
		target  *activities.JanitorSweepResult
	}
	passes := []sweepPass{
		{
			name:    "orphan_drafts",
			enabled: in.EnableOrphanDrafts,
			fn:      acts.SweepOrphanDrafts,
			req:     req,
			target:  &res.OrphanDrafts,
		},
		{
			name:    "orphan_sandboxes",
			enabled: in.EnableOrphanSandboxes,
			fn:      acts.SweepOrphanSandboxes,
			req:     req,
			target:  &res.OrphanSandboxes,
		},
		{
			name:    "abandoned_changes",
			enabled: in.EnableAbandonedChanges,
			fn:      acts.SweepAbandonedChanges,
			req:     req,
			target:  &res.AbandonedChanges,
		},
		{
			name:    "resolved_digests",
			enabled: in.EnableResolvedDigests,
			fn:      acts.SweepResolvedDigests,
			req:     req,
			target:  &res.ResolvedDigests,
		},
		{
			name:    "health_audit",
			enabled: in.EnableHealthAudit,
			fn:      acts.SweepHealthAudit,
			req:     req,
			target:  &res.HealthAudit,
		},
		{
			name:    "stale_previews",
			enabled: previewVer != workflow.DefaultVersion && in.EnableStalePreviews,
			fn:      acts.SweepStalePreviews,
			req:     previewReq,
			target:  &res.StalePreviews,
		},
		{
			name:    "expired_content",
			enabled: expiredContentVer != workflow.DefaultVersion && in.EnableExpiredContentPurge,
			fn:      acts.SweepExpiredContent,
			req:     req,
			target:  &res.ExpiredContent,
		},
		{
			name:    "daily_audit_manifest",
			enabled: dailyManifestVer != workflow.DefaultVersion && in.EnableDailyAuditManifest,
			fn:      acts.SweepDailyAuditManifest,
			req:     req,
			target:  &res.DailyAuditManifest,
		},
	}

	for _, pass := range passes {
		if !pass.enabled {
			continue
		}
		var out activities.JanitorSweepResult
		if err := workflow.ExecuteActivity(actCtx, pass.fn, pass.req).Get(ctx, &out); err != nil {
			res.PassErrors[pass.name] = err.Error()
			continue
		}
		*pass.target = out
	}

	if len(res.PassErrors) == 0 {
		res.PassErrors = nil
	}
	return res, nil
}
