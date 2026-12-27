package workflows

import (
	"time"

	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"

	"github.com/divergedev/converge/pkg/activities"
)

// EscalationDigestInput configures a single EscalationDigestWorkflow execution.
type EscalationDigestInput struct {
	DataRegion string `json:"dataRegion,omitempty"`
	Origin     string `json:"origin,omitempty"`
	DryRun     bool   `json:"dryRun,omitempty"`
}

// EscalationDigestWorkflow runs a scheduled, zero-PII escalation digest sweep over RunIndex.
func EscalationDigestWorkflow(ctx workflow.Context, in EscalationDigestInput) (activities.RunEscalationDigestResult, error) {
	var actRef *activities.Activities
	actCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 5 * time.Minute,
		RetryPolicy:         &temporal.RetryPolicy{MaximumAttempts: 2},
	})
	var res activities.RunEscalationDigestResult
	err := workflow.ExecuteActivity(actCtx, actRef.RunEscalationDigest, activities.RunEscalationDigestRequest{
		DataRegion: in.DataRegion,
		Origin:     in.Origin,
		DryRun:     in.DryRun,
		Now:        workflow.Now(ctx).UTC(),
	}).Get(ctx, &res)
	return res, err
}
