package index

import (
	"context"
	"time"

	"github.com/divergedev/converge/pkg/auth"
)

// RunIndex stores multi-tenant workflow projections, run event timelines, and Class B audit trails.
type RunIndex interface {
	UpsertRun(ctx context.Context, rec RunRecord) error
	GetRun(ctx context.Context, scope auth.ReadScope, workflowID string) (RunRecord, error)
	ListRuns(ctx context.Context, scope auth.ReadScope, filter ListRunsFilter) (ListRunsPage, error)
	ListActionInbox(ctx context.Context, scope auth.ReadScope, limit int) ([]ActionInboxItem, error)
	GetFactorySummary(ctx context.Context, scope auth.ReadScope, window time.Duration) (FactorySummary, error)
	AppendRunEvent(ctx context.Context, workflowID, eventType string, payload []byte) (RunEvent, error)
	ListRunEvents(ctx context.Context, scope auth.ReadScope, workflowID string, afterSeq int64, limit int) ([]RunEvent, error)
	AppendAuthzAudit(ctx context.Context, ev AuthzAuditEvent) error
	RedactMissionContent(ctx context.Context, scope auth.ReadScope, targetID, actor, reason string) (RedactResult, error)
	PurgeExpiredContent(ctx context.Context, now time.Time) (int64, error)
	Close() error
}

// ActionInboxPager is an optional RunIndex extension supporting server-side inbox filtering, pagination, and summary counts.
type ActionInboxPager interface {
	ListActionInboxPage(ctx context.Context, scope auth.ReadScope, filter ActionInboxFilter) (ActionInboxPage, error)
}

// StreamBroker delivers live RunEvent notifications across in-process or multi-replica workers.
type StreamBroker interface {
	Publish(ctx context.Context, workflowID string, ev RunEvent) error
	Subscribe(ctx context.Context, workflowID string, afterSeq int64) (<-chan RunEvent, func(), error)
}

// MissionIndex stores mission headers, source snapshots, versioned specs, message timelines, review threads, and templates.
type MissionIndex interface {
	UpsertMission(ctx context.Context, rec MissionRecord) error
	GetMission(ctx context.Context, scope auth.ReadScope, missionID string) (MissionRecord, error)
	ListMissions(ctx context.Context, scope auth.ReadScope, filter ListMissionsFilter) (ListMissionsPage, error)
	UpsertMissionSource(ctx context.Context, src MissionSourceRecord) error
	ListMissionSources(ctx context.Context, scope auth.ReadScope, missionID string) ([]MissionSourceRecord, error)
	SaveSpecVersion(ctx context.Context, spec MissionSpecVersionRecord) error
	ListSpecVersions(ctx context.Context, scope auth.ReadScope, missionID string) ([]MissionSpecVersionRecord, error)
	AppendMissionMessage(ctx context.Context, msg MissionMessageRecord) (MissionMessageRecord, error)
	ListMissionMessages(ctx context.Context, scope auth.ReadScope, missionID string, afterSeq int64, limit int) ([]MissionMessageRecord, error)
	UpsertReviewThread(ctx context.Context, thread ReviewThreadRecord) error
	ListReviewThreads(ctx context.Context, scope auth.ReadScope, missionID string) ([]ReviewThreadRecord, error)
	SaveTemplate(ctx context.Context, tpl MissionTemplateRecord) error
	ListTemplates(ctx context.Context) ([]MissionTemplateRecord, error)
}

// MissionStreamBroker delivers live MissionMessageRecord updates across in-process or multi-replica workers.
type MissionStreamBroker interface {
	PublishMission(ctx context.Context, missionID string, msg MissionMessageRecord) error
	SubscribeMission(ctx context.Context, missionID string, afterSeq int64) (<-chan MissionMessageRecord, func(), error)
}

// PushDeviceStore persists residency-scoped mobile push notification tokens for zero-PII alerts.
type PushDeviceStore interface {
	UpsertPushDevice(ctx context.Context, rec PushDeviceRecord) error
	DeletePushDevice(ctx context.Context, principalID, dataRegion, deviceID string) (bool, error)
	DeletePushDeviceByToken(ctx context.Context, principalID, dataRegion, pushToken string) (bool, error)
	ListPushDevices(ctx context.Context, principalID, dataRegion string) ([]PushDeviceRecord, error)
}

// DigestDeliveryStore persists per-(data_region, sink_key, repo_path, change_id) escalation digest checkpoints
// so repeated sweeps deduplicate unchanged escalations while tracking first_notified_at for SLA reminders.
type DigestDeliveryStore interface {
	ListDigestDeliveries(ctx context.Context, dataRegion string) ([]DigestDeliveryRecord, error)
	ListActiveDigestDeliveries(ctx context.Context, dataRegion string) ([]DigestDeliveryRecord, error)
	UpsertDigestDeliveries(ctx context.Context, records []DigestDeliveryRecord) error
	MarkDigestDeliveriesResolved(ctx context.Context, dataRegion string, keys []DigestDeliveryKey, resolvedAt time.Time) error
	DeleteDigestDeliveriesBefore(ctx context.Context, dataRegion string, cutoff time.Time) (int64, error)
}
