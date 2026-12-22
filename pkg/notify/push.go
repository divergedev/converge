package notify

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/index"
)

// PushEventKind enumerates bounded, zero-PII push notification event categories.
type PushEventKind string

const (
	PushKindPlanApproval     PushEventKind = "plan_approval"
	PushKindClarification    PushEventKind = "clarification"
	PushKindMissionEscalated PushEventKind = "mission_escalated"
	PushKindMissionMerged    PushEventKind = "mission_merged"
	PushKindMissionConverged PushEventKind = "mission_converged"
	PushKindEscalation       PushEventKind = "escalation"
	PushKindRunMerged        PushEventKind = "run_merged"
	PushKindRunConverged     PushEventKind = "run_converged"
)

var (
	cellIDPattern   = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
	targetIDPattern = regexp.MustCompile(`^[a-zA-Z0-9._:-]{1,128}$`)
)

// ErrInvalidDeviceToken signals that the upstream push provider (APNs/FCM) permanently rejected a device token.
var ErrInvalidDeviceToken = errors.New("notify: invalid or unregistered push device token")

// PushPayload is a strictly zero-PII, zero-snippet notification payload.
// Clients fetch localized details directly from their paired cell over authenticated RPC.
type PushPayload struct {
	CellID   string        `json:"cell_id"`
	Kind     PushEventKind `json:"kind"`
	TargetID string        `json:"target_id"`
}

// Validate enforces strict bounds so free-text PII, paths, or unexpected fields cannot enter push egress.
func (p PushPayload) Validate() error {
	if !cellIDPattern.MatchString(p.CellID) {
		return fmt.Errorf("notify: invalid cell_id %q", p.CellID)
	}
	switch p.Kind {
	case PushKindPlanApproval,
		PushKindClarification,
		PushKindMissionEscalated,
		PushKindMissionMerged,
		PushKindMissionConverged,
		PushKindEscalation,
		PushKindRunMerged,
		PushKindRunConverged:
	default:
		return fmt.Errorf("notify: invalid push kind %q", p.Kind)
	}
	if !targetIDPattern.MatchString(p.TargetID) || strings.Contains(p.TargetID, "..") {
		return fmt.Errorf("notify: invalid target_id %q", p.TargetID)
	}
	return nil
}

// PushNotifier delivers a single validated zero-PII push notification to one registered device.
type PushNotifier interface {
	SendPush(ctx context.Context, device index.PushDeviceRecord, payload PushPayload) error
}

// NoopPushNotifier discards all push notifications cleanly (default when APNs/FCM is not configured).
type NoopPushNotifier struct{}

// SendPush implements PushNotifier.
func (NoopPushNotifier) SendPush(context.Context, index.PushDeviceRecord, PushPayload) error {
	return nil
}

// DispatchReport summarizes a region-pinned push fan-out.
type DispatchReport struct {
	Attempted    int
	Sent         int
	PrunedTokens int
	Failed       int
}

// Dispatcher fans out validated zero-PII push payloads to devices strictly scoped to payload.CellID.
type Dispatcher struct {
	Store    index.PushDeviceStore
	Notifier PushNotifier
}

// NotifyPrincipals delivers payload to all registered devices for principalIDs inside payload.CellID.
// Tokens rejected with ErrInvalidDeviceToken are automatically pruned from Store.
func (d *Dispatcher) NotifyPrincipals(ctx context.Context, principalIDs []string, payload PushPayload) (DispatchReport, error) {
	var report DispatchReport
	payload.CellID = strings.ToLower(strings.TrimSpace(payload.CellID))
	payload.TargetID = strings.TrimSpace(payload.TargetID)
	if err := payload.Validate(); err != nil {
		return report, err
	}
	if d == nil || d.Store == nil || d.Notifier == nil {
		return report, nil
	}

	seen := make(map[string]struct{}, len(principalIDs))
	var errs []error
	for _, rawID := range principalIDs {
		pid := strings.TrimSpace(rawID)
		if pid == "" {
			continue
		}
		if _, dup := seen[pid]; dup {
			continue
		}
		seen[pid] = struct{}{}

		devices, err := d.Store.ListPushDevices(ctx, pid, payload.CellID)
		if err != nil {
			errs = append(errs, fmt.Errorf("list push devices for %q: %w", pid, err))
			continue
		}
		for _, dev := range devices {
			// Defense-in-depth: never send cross-region notifications even if a store misbehaves.
			if strings.ToLower(strings.TrimSpace(dev.DataRegion)) != payload.CellID {
				continue
			}
			report.Attempted++
			if err := d.Notifier.SendPush(ctx, dev, payload); err != nil {
				if errors.Is(err, ErrInvalidDeviceToken) {
					pruned, delErr := d.Store.DeletePushDeviceByToken(ctx, dev.PrincipalID, dev.DataRegion, dev.PushToken)
					if delErr != nil {
						errs = append(errs, fmt.Errorf("prune push token for %q/%q: %w", dev.PrincipalID, dev.DeviceID, delErr))
					} else if pruned {
						report.PrunedTokens++
					}
					continue
				}
				report.Failed++
				errs = append(errs, fmt.Errorf("send push to %q/%q: %w", dev.PrincipalID, dev.DeviceID, err))
				continue
			}
			report.Sent++
		}
	}
	return report, errors.Join(errs...)
}

// PushMilestoneNotifier wraps an optional MilestoneNotifier and dispatches zero-PII push alerts
// to resolved recipients within the event's pinned data region.
type PushMilestoneNotifier struct {
	Inner             activities.MilestoneNotifier
	Dispatcher        *Dispatcher
	DefaultRegion     string
	ResolveRecipients func(ctx context.Context, ev activities.MilestoneEvent) ([]string, error)
}

var _ activities.MilestoneNotifier = (*PushMilestoneNotifier)(nil)

// NotifyMilestone invokes Inner (if set) and fans out a zero-PII push payload for ev.
func (n *PushMilestoneNotifier) NotifyMilestone(ctx context.Context, ev activities.MilestoneEvent) error {
	var errs []error
	if n.Inner != nil {
		if err := n.Inner.NotifyMilestone(ctx, ev); err != nil {
			errs = append(errs, err)
		}
	}
	if n.Dispatcher == nil || n.ResolveRecipients == nil {
		return errors.Join(errs...)
	}

	kind, targetID := mapMilestoneToPush(ev)
	if kind == "" || targetID == "" {
		return errors.Join(errs...)
	}
	cellID := strings.ToLower(strings.TrimSpace(ev.DataRegion))
	if cellID == "" {
		cellID = strings.ToLower(strings.TrimSpace(n.DefaultRegion))
	}
	recipients, err := n.ResolveRecipients(ctx, ev)
	if err != nil {
		errs = append(errs, fmt.Errorf("resolve push recipients: %w", err))
		return errors.Join(errs...)
	}
	if len(recipients) == 0 {
		return errors.Join(errs...)
	}
	if _, err := n.Dispatcher.NotifyPrincipals(ctx, recipients, PushPayload{
		CellID:   cellID,
		Kind:     kind,
		TargetID: targetID,
	}); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func mapMilestoneToPush(ev activities.MilestoneEvent) (PushEventKind, string) {
	missionID := strings.TrimSpace(ev.MissionID)
	workflowID := strings.TrimSpace(ev.WorkflowID)
	switch ev.Stage {
	case activities.MilestoneStagePlanReady:
		if missionID != "" {
			return PushKindPlanApproval, missionID
		}
		return "", ""
	case activities.MilestoneStageEscalated:
		if missionID != "" {
			return PushKindMissionEscalated, missionID
		}
		if workflowID != "" {
			return PushKindEscalation, workflowID
		}
		return "", ""
	case activities.MilestoneStageMerged:
		if missionID != "" {
			return PushKindMissionMerged, missionID
		}
		if workflowID != "" {
			return PushKindRunMerged, workflowID
		}
		return "", ""
	case activities.MilestoneStageConverged:
		if missionID != "" {
			return PushKindMissionConverged, missionID
		}
		if workflowID != "" {
			return PushKindRunConverged, workflowID
		}
		return "", ""
	default:
		return "", ""
	}
}
