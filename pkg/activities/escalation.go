package activities

import (
	"context"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/converge"
)

// RunEscalationDigestRequest configures a scheduled escalation digest execution.
type RunEscalationDigestRequest struct {
	DataRegion string    `json:"dataRegion,omitempty"`
	Origin     string    `json:"origin,omitempty"`
	DryRun     bool      `json:"dryRun,omitempty"`
	Now        time.Time `json:"now,omitempty"`
}

// RunEscalationDigestResult summarizes a completed escalation digest execution.
type RunEscalationDigestResult struct {
	BatchesPlanned   int            `json:"batchesPlanned"`
	BatchesDelivered int            `json:"batchesDelivered"`
	BatchesFailed    int            `json:"batchesFailed"`
	BatchesSkipped   int            `json:"batchesSkipped"`
	SuppressedSilent int            `json:"suppressedSilent"`
	SuppressedDedup  int            `json:"suppressedDedup"`
	ClusteredItems   int            `json:"clusteredItems"`
	EscalatedRepos   map[string]int `json:"escalatedRepos,omitempty"`
}

// EscalationDigestRunner executes a digest build/delivery sweep over RunIndex.
type EscalationDigestRunner interface {
	RunEscalationDigest(ctx context.Context, req RunEscalationDigestRequest) (RunEscalationDigestResult, error)
}

// ImmediateEscalationRequest requests immediate notification routing for high-priority escalations.
type ImmediateEscalationRequest struct {
	WorkflowID string    `json:"workflowId"`
	DataRegion string    `json:"dataRegion,omitempty"`
	Team       string    `json:"team,omitempty"`
	RepoPath   string    `json:"repoPath"`
	ChangeID   string    `json:"changeId"`
	ChangeURL  string    `json:"changeUrl,omitempty"`
	HeadSHA    string    `json:"headSha,omitempty"`
	Origin     string    `json:"origin,omitempty"`
	Priority   string    `json:"priority,omitempty"`
	ReasonCode     string    `json:"reasonCode"`
	ProofsVerified bool      `json:"proofsVerified,omitempty"`
	Timestamp      time.Time `json:"timestamp,omitempty"`
}

// ImmediateEscalationSender dispatches immediate notifications when policy routes match mode=immediate.
type ImmediateEscalationSender interface {
	SendImmediateEscalation(ctx context.Context, req ImmediateEscalationRequest) error
}

// ResolveChangeAlertsRequest requests immediate resolution of active stateful alerts for one change.
type ResolveChangeAlertsRequest struct {
	DataRegion string    `json:"dataRegion,omitempty"`
	RepoPath   string    `json:"repoPath"`
	ChangeID   string    `json:"changeId"`
	Reason     string    `json:"reason,omitempty"`
	Now        time.Time `json:"now,omitempty"`
}

// OpenChangeRef identifies one currently open external PR/MR seen during a triage sweep.
type OpenChangeRef struct {
	RepoPath string `json:"repoPath"`
	ChangeID string `json:"changeId"`
}

// ClosedChangeRef identifies an external PR/MR confirmed merged or closed via live VCS check.
type ClosedChangeRef struct {
	RepoPath string `json:"repoPath"`
	ChangeID string `json:"changeId"`
	State    string `json:"state"`
}

// ListUnseenAlertChangesRequest queries active alerts or verified human-gate runs omitted from OpenChanges.
type ListUnseenAlertChangesRequest struct {
	DataRegion  string          `json:"dataRegion,omitempty"`
	Groups      []string        `json:"groups,omitempty"`
	OpenChanges []OpenChangeRef `json:"openChanges,omitempty"`
}

// ReconcileClosedExternalAlertsRequest closes active external alerts for confirmed-closed changes
// (or omitted changes only when CompleteInventory is explicitly guaranteed).
type ReconcileClosedExternalAlertsRequest struct {
	DataRegion        string            `json:"dataRegion,omitempty"`
	OpenChanges       []OpenChangeRef   `json:"openChanges,omitempty"`
	ScannedRepos      []string          `json:"scannedRepos,omitempty"`
	ConfirmedClosed   []ClosedChangeRef `json:"confirmedClosed,omitempty"`
	CompleteInventory bool              `json:"completeInventory,omitempty"`
	Now               time.Time         `json:"now,omitempty"`
}

// AlertResolver resolves stateful alerts when changes merge, close, rebase, or regress.
type AlertResolver interface {
	ResolveChangeAlerts(ctx context.Context, req ResolveChangeAlertsRequest) error
	ReconcileClosedExternalAlerts(ctx context.Context, req ReconcileClosedExternalAlertsRequest) error
	ListUnseenAlertChanges(ctx context.Context, req ListUnseenAlertChangesRequest) ([]OpenChangeRef, error)
}

// SyncChangeReasonLabelsRequest updates reason labels under Prefix on a pull/merge request.
type SyncChangeReasonLabelsRequest struct {
	RepoPath      string   `json:"repoPath"`
	ChangeID      string   `json:"changeId"`
	Prefix        string   `json:"prefix"`
	CurrentLabels []string `json:"currentLabels,omitempty"`
	ActiveLabel   string   `json:"activeLabel,omitempty"`
}

// SyncChangeReasonLabels adds ActiveLabel (if non-empty) and removes stale labels starting with Prefix.
func (a *Activities) SyncChangeReasonLabels(ctx context.Context, req SyncChangeReasonLabelsRequest) error {
	prefix := strings.TrimSpace(req.Prefix)
	if prefix == "" {
		return nil
	}
	active := strings.TrimSpace(req.ActiveLabel)
	var toRemove []string
	for _, lbl := range req.CurrentLabels {
		t := strings.TrimSpace(lbl)
		if strings.HasPrefix(t, prefix) && t != active {
			toRemove = append(toRemove, t)
		}
	}
	if len(toRemove) > 0 {
		if lr, ok := a.VCS.(converge.LabelRemover); ok {
			if err := lr.RemoveLabels(ctx, req.RepoPath, req.ChangeID, toRemove); err != nil {
				return err
			}
		}
	}
	if active != "" {
		if la, ok := a.VCS.(converge.LabelAdder); ok {
			if err := la.AddLabels(ctx, req.RepoPath, req.ChangeID, []string{active}); err != nil {
				return err
			}
		}
	}
	return nil
}

// RecordExternalOutcomeRequest carries a normalized terminal outcome for external adoption metrics.
type RecordExternalOutcomeRequest struct {
	Outcome string `json:"outcome"`
	Reason  string `json:"reason"`
}

// RecordExternalOutcomeMetric forwards terminal external run outcomes to OnExternalRunOutcome.
func (a *Activities) RecordExternalOutcomeMetric(_ context.Context, req RecordExternalOutcomeRequest) error {
	if a.OnExternalRunOutcome != nil {
		a.OnExternalRunOutcome(req.Outcome, req.Reason)
	}
	return nil
}

// RecordExternalTriageMetricsRequest summarizes a completed ExternalTriageWorkflow sweep.
type RecordExternalTriageMetricsRequest struct {
	Scanned  int `json:"scanned"`
	Started  int `json:"started"`
	Deferred int `json:"deferred"`
}

// RecordExternalTriageMetrics records completion of an external triage sweep.
func (a *Activities) RecordExternalTriageMetrics(_ context.Context, req RecordExternalTriageMetricsRequest) error {
	if a.OnExternalTriageComplete != nil {
		a.OnExternalTriageComplete(req.Scanned, req.Started, req.Deferred)
	}
	return nil
}

// RunEscalationDigest delegates digest planning and delivery to EscalationDigest and emits repo gauge metrics.
func (a *Activities) RunEscalationDigest(ctx context.Context, req RunEscalationDigestRequest) (RunEscalationDigestResult, error) {
	if a.EscalationDigest == nil {
		return RunEscalationDigestResult{}, nil
	}
	res, err := a.EscalationDigest.RunEscalationDigest(ctx, req)
	if err != nil {
		return res, err
	}
	if a.OnEscalatedReposSnapshot != nil && res.EscalatedRepos != nil {
		a.OnEscalatedReposSnapshot(res.EscalatedRepos)
	}
	return res, nil
}

// SendImmediateEscalation delegates immediate high-priority escalation delivery to ImmediateEscalation.
func (a *Activities) SendImmediateEscalation(ctx context.Context, req ImmediateEscalationRequest) error {
	if a.ImmediateEscalation == nil {
		return nil
	}
	return a.ImmediateEscalation.SendImmediateEscalation(ctx, req)
}

// ResolveChangeAlerts delegates immediate alert resolution to AlertResolver (no-op when nil).
func (a *Activities) ResolveChangeAlerts(ctx context.Context, req ResolveChangeAlertsRequest) error {
	if a.AlertResolver == nil {
		return nil
	}
	return a.AlertResolver.ResolveChangeAlerts(ctx, req)
}

// ReconcileClosedExternalAlerts delegates closed-MR alert reconciliation to AlertResolver (no-op when nil).
func (a *Activities) ReconcileClosedExternalAlerts(ctx context.Context, req ReconcileClosedExternalAlertsRequest) error {
	if a.AlertResolver == nil {
		return nil
	}
	return a.AlertResolver.ReconcileClosedExternalAlerts(ctx, req)
}

// ListUnseenExternalAlertChanges delegates unseen alert/verified-run lookup to AlertResolver (no-op when nil).
func (a *Activities) ListUnseenExternalAlertChanges(ctx context.Context, req ListUnseenAlertChangesRequest) ([]OpenChangeRef, error) {
	if a.AlertResolver == nil {
		return nil, nil
	}
	return a.AlertResolver.ListUnseenAlertChanges(ctx, req)
}
