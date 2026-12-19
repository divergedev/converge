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

// PreviewSweeper is an optional extension to JanitorSweeper that cleans up stale
// ephemeral preview environments.
type PreviewSweeper interface {
	SweepStalePreviews(ctx context.Context, req JanitorSweepRequest) (JanitorSweepResult, error)
}

// AuditManifestEmitter seals completed UTC day WORM audit objects into a daily chained _manifest.json.
type AuditManifestEmitter interface {
	EmitDailyAuditManifest(ctx context.Context, req JanitorSweepRequest) (JanitorSweepResult, error)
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

func (a *Activities) recordJanitorSweep(sweep string, res JanitorSweepResult, err error) {
	if a.OnJanitorSweep != nil {
		a.OnJanitorSweep(sweep, res, err)
	}
}

// SweepOrphanDrafts removes stale temporary feature branches or scratch drafts left behind by failed runs.
func (a *Activities) SweepOrphanDrafts(ctx context.Context, req JanitorSweepRequest) (JanitorSweepResult, error) {
	j, err := a.requireJanitor("SweepOrphanDrafts")
	if err != nil {
		return JanitorSweepResult{}, err
	}
	res, err := j.SweepOrphanDrafts(ctx, req)
	a.recordJanitorSweep("orphan_drafts", res, err)
	return res, err
}

// SweepOrphanSandboxes terminates and reclaims sandbox runs whose parent workflows no longer exist.
func (a *Activities) SweepOrphanSandboxes(ctx context.Context, req JanitorSweepRequest) (JanitorSweepResult, error) {
	j, err := a.requireJanitor("SweepOrphanSandboxes")
	if err != nil {
		return JanitorSweepResult{}, err
	}
	res, err := j.SweepOrphanSandboxes(ctx, req)
	a.recordJanitorSweep("orphan_sandboxes", res, err)
	return res, err
}

// SweepAbandonedChanges closes stale bot-authored draft changes after the configured inactivity TTL.
func (a *Activities) SweepAbandonedChanges(ctx context.Context, req JanitorSweepRequest) (JanitorSweepResult, error) {
	j, err := a.requireJanitor("SweepAbandonedChanges")
	if err != nil {
		return JanitorSweepResult{}, err
	}
	res, err := j.SweepAbandonedChanges(ctx, req)
	a.recordJanitorSweep("abandoned_changes", res, err)
	return res, err
}

// SweepResolvedDigests closes resolved fleet digest threads whose constituent changes have settled.
func (a *Activities) SweepResolvedDigests(ctx context.Context, req JanitorSweepRequest) (JanitorSweepResult, error) {
	j, err := a.requireJanitor("SweepResolvedDigests")
	if err != nil {
		return JanitorSweepResult{}, err
	}
	res, err := j.SweepResolvedDigests(ctx, req)
	a.recordJanitorSweep("resolved_digests", res, err)
	return res, err
}

// SweepHealthAudit checks enrolled group webhooks and bot token expiration when supported by Janitor.
func (a *Activities) SweepHealthAudit(ctx context.Context, req JanitorSweepRequest) (JanitorSweepResult, error) {
	j, err := a.requireJanitor("SweepHealthAudit")
	if err != nil {
		return JanitorSweepResult{}, err
	}
	if hs, ok := j.(HealthAuditSweeper); ok {
		res, err := hs.AuditHealth(ctx, req)
		a.recordJanitorSweep("health_audit", res, err)
		return res, err
	}
	res := JanitorSweepResult{}
	a.recordJanitorSweep("health_audit", res, nil)
	return res, nil
}

// SweepStalePreviews cleans up expired ephemeral preview environments when supported by Janitor.
func (a *Activities) SweepStalePreviews(ctx context.Context, req JanitorSweepRequest) (JanitorSweepResult, error) {
	j, err := a.requireJanitor("SweepStalePreviews")
	if err != nil {
		return JanitorSweepResult{}, err
	}
	if ps, ok := j.(PreviewSweeper); ok {
		res, err := ps.SweepStalePreviews(ctx, req)
		a.recordJanitorSweep("stale_previews", res, err)
		return res, err
	}
	res := JanitorSweepResult{}
	a.recordJanitorSweep("stale_previews", res, nil)
	return res, nil
}

// SweepExpiredContent purges expired Class A operational content from RunIndex while preserving
// Class B metadata. It is a no-op when RunIndex is unset or when req.DryRun is true.
func (a *Activities) SweepExpiredContent(ctx context.Context, req JanitorSweepRequest) (JanitorSweepResult, error) {
	if a.RunIndex == nil || req.DryRun {
		res := JanitorSweepResult{}
		a.recordJanitorSweep("expired_content", res, nil)
		return res, nil
	}
	purged, err := a.RunIndex.PurgeExpiredContent(ctx, time.Now().UTC())
	res := JanitorSweepResult{
		Scanned: int(purged),
		Cleaned: int(purged),
	}
	a.recordJanitorSweep("expired_content", res, err)
	if err != nil {
		return JanitorSweepResult{}, err
	}
	return res, nil
}

// SweepDailyAuditManifest seals completed UTC day WORM audit objects into a daily chained _manifest.json
// when AuditManifestEmitter is configured. Returns non-retryable ERR_CONFIG when invoked without an emitter.
func (a *Activities) SweepDailyAuditManifest(ctx context.Context, req JanitorSweepRequest) (JanitorSweepResult, error) {
	if a.AuditManifestEmitter == nil {
		err := temporal.NewNonRetryableApplicationError(
			"audit manifest emitter not configured for SweepDailyAuditManifest",
			"ERR_CONFIG",
			nil,
		)
		a.recordJanitorSweep("daily_audit_manifest", JanitorSweepResult{}, err)
		return JanitorSweepResult{}, err
	}
	res, err := a.AuditManifestEmitter.EmitDailyAuditManifest(ctx, req)
	a.recordJanitorSweep("daily_audit_manifest", res, err)
	return res, err
}
