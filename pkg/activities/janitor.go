package activities

import (
	"context"
	"fmt"
	"time"

	"go.temporal.io/sdk/temporal"
)

// JanitorSweepRequest bounds a periodic cleanup sweep pass.
type JanitorSweepRequest struct {
	MaxAge       time.Duration `json:"maxAge"`
	RepoPrefixes []string      `json:"repoPrefixes,omitempty"`
	DryRun       bool          `json:"dryRun,omitempty"`
}

// JanitorSweepResult summarizes items cleaned up by a single sweep pass.
type JanitorSweepResult struct {
	Scanned int      `json:"scanned"`
	Cleaned int      `json:"cleaned"`
	Skipped int      `json:"skipped"`
	Targets []string `json:"targets,omitempty"`
}

// JanitorSweeper cleans up orphaned drafts, sandbox runs, abandoned change requests,
// and resolved digest issues across repositories.
type JanitorSweeper interface {
	SweepOrphanDrafts(ctx context.Context, req JanitorSweepRequest) (JanitorSweepResult, error)
	SweepOrphanSandboxes(ctx context.Context, req JanitorSweepRequest) (JanitorSweepResult, error)
	SweepAbandonedChanges(ctx context.Context, req JanitorSweepRequest) (JanitorSweepResult, error)
	SweepResolvedDigests(ctx context.Context, req JanitorSweepRequest) (JanitorSweepResult, error)
}

// HealthAuditSweeper is an optional extension to JanitorSweeper that checks webhook health
// and bot credential expiration.
type HealthAuditSweeper interface {
	AuditHealth(ctx context.Context, req JanitorSweepRequest) (JanitorSweepResult, error)
}

func (a *Activities) requireJanitor(op string) (JanitorSweeper, error) {
	if a.Janitor == nil {
		return nil, temporal.NewNonRetryableApplicationError(
			fmt.Sprintf("janitor sweeper not configured for %s", op),
			"ERR_CONFIG",
			nil,
		)
	}
	return a.Janitor, nil
}

// SweepOrphanDrafts removes stale temporary feature branches or scratch drafts left behind by failed runs.
func (a *Activities) SweepOrphanDrafts(ctx context.Context, req JanitorSweepRequest) (JanitorSweepResult, error) {
	j, err := a.requireJanitor("SweepOrphanDrafts")
	if err != nil {
		return JanitorSweepResult{}, err
	}
	return j.SweepOrphanDrafts(ctx, req)
}

// SweepOrphanSandboxes terminates and reclaims sandbox runs whose parent workflows no longer exist.
func (a *Activities) SweepOrphanSandboxes(ctx context.Context, req JanitorSweepRequest) (JanitorSweepResult, error) {
	j, err := a.requireJanitor("SweepOrphanSandboxes")
	if err != nil {
		return JanitorSweepResult{}, err
	}
	return j.SweepOrphanSandboxes(ctx, req)
}

// SweepAbandonedChanges closes stale bot-authored draft changes after the configured inactivity TTL.
func (a *Activities) SweepAbandonedChanges(ctx context.Context, req JanitorSweepRequest) (JanitorSweepResult, error) {
	j, err := a.requireJanitor("SweepAbandonedChanges")
	if err != nil {
		return JanitorSweepResult{}, err
	}
	return j.SweepAbandonedChanges(ctx, req)
}

// SweepResolvedDigests closes resolved fleet digest threads whose constituent changes have settled.
func (a *Activities) SweepResolvedDigests(ctx context.Context, req JanitorSweepRequest) (JanitorSweepResult, error) {
	j, err := a.requireJanitor("SweepResolvedDigests")
	if err != nil {
		return JanitorSweepResult{}, err
	}
	return j.SweepResolvedDigests(ctx, req)
}

// SweepHealthAudit checks enrolled group webhooks and bot token expiration when supported by Janitor.
func (a *Activities) SweepHealthAudit(ctx context.Context, req JanitorSweepRequest) (JanitorSweepResult, error) {
	j, err := a.requireJanitor("SweepHealthAudit")
	if err != nil {
		return JanitorSweepResult{}, err
	}
	if hs, ok := j.(HealthAuditSweeper); ok {
		return hs.AuditHealth(ctx, req)
	}
	return JanitorSweepResult{}, nil
}
