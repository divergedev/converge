package index

import (
	"embed"
	"errors"
	"time"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// ErrNotFound is returned when a record does not exist or falls outside the caller's ReadScope.
var ErrNotFound = errors.New("index: not found")

// ErrContentRedacted is returned when mutating operational Class A content on an already-redacted run or mission.
var ErrContentRedacted = errors.New("index: content has been redacted")

// ErrConflict is returned when inserting or updating an identifier owned by a different mission.
var ErrConflict = errors.New("index: record belongs to a different mission")

// RunRecord stores projected workflow execution state and Class B scoping metadata.
type RunRecord struct {
	WorkflowID            string     `json:"workflowId"`
	RunID                 string     `json:"runId"`
	MissionID             string     `json:"missionId,omitempty"`
	Kind                  string     `json:"kind"`
	WorkOrderKind         string     `json:"workOrderKind,omitempty"`
	DataRegion            string     `json:"dataRegion"`
	Team                  string     `json:"team"`
	Environment           string     `json:"environment,omitempty"`
	TenantID              string     `json:"tenantId,omitempty"`
	RepoPath              string     `json:"repoPath"`
	Visibility            string     `json:"visibility"`
	Tier                  string     `json:"tier,omitempty"`
	Priority              string     `json:"priority,omitempty"`
	State                 string     `json:"state"`
	Outcome               string     `json:"outcome,omitempty"`
	ActiveStep            string     `json:"activeStep,omitempty"`
	ReasonCode            string     `json:"reasonCode,omitempty"`
	WaitingOn             string     `json:"waitingOn,omitempty"`
	Attempts              int        `json:"attempts"`
	MaxAttempts           int        `json:"maxAttempts"`
	ChangeID              string     `json:"changeId,omitempty"`
	ChangeURL             string     `json:"changeUrl,omitempty"`
	PreviewURL            string     `json:"previewUrl,omitempty"`
	HeadSHA               string     `json:"headSha,omitempty"`
	CISourceSHA           string     `json:"ciSourceSha,omitempty"`
	CodemodOnly           bool       `json:"codemodOnly"`
	TouchedProtectedPaths bool       `json:"touchedProtectedPaths"`
	ProofsVerified        bool       `json:"proofsVerified,omitempty"`
	MergeConfidence       int        `json:"mergeConfidence"`
	SpendCentsUSD         int        `json:"spendCentsUsd"`
	BudgetLimitCentsUSD   int        `json:"budgetLimitCentsUsd"`
	Actor                 string     `json:"actor,omitempty"`
	IntentSummarySHA256   string     `json:"intentSummarySha256,omitempty"`
	SnapshotJSON          []byte     `json:"snapshotJson,omitempty"`
	ContentRedacted       bool       `json:"contentRedacted"`
	StateVersion          int64      `json:"stateVersion"`
	Origin                string     `json:"origin,omitempty"`
	LastEvaluatedHeadSHA  string     `json:"lastEvaluatedHeadSha,omitempty"`
	ReevaluateAfter       *time.Time `json:"reevaluateAfter,omitempty"`
	ContentExpiresAt      *time.Time `json:"contentExpiresAt,omitempty"`
	CreatedAt             time.Time  `json:"createdAt"`
	UpdatedAt             time.Time  `json:"updatedAt"`
}

// ListRunsFilter scopes and paginates ListRuns queries.
type ListRunsFilter struct {
	States      []string `json:"states,omitempty"`
	RepoPath    string   `json:"repoPath,omitempty"`
	Team        string   `json:"team,omitempty"`
	TenantID    string   `json:"tenantId,omitempty"`
	Environment string   `json:"environment,omitempty"`
	DataRegion  string   `json:"dataRegion,omitempty"`
	MissionID   string   `json:"missionId,omitempty"`
	Origin      string   `json:"origin,omitempty"`
	ChangeID    string   `json:"changeId,omitempty"`
	PageSize    int      `json:"pageSize,omitempty"`
	PageToken   string   `json:"pageToken,omitempty"`
}

// ListRunsPage returns a scoped page of run records.
type ListRunsPage struct {
	Runs          []RunRecord `json:"runs"`
	NextPageToken string      `json:"nextPageToken,omitempty"`
	TotalCount    int         `json:"totalCount"`
}

// ActionInboxItem represents a run currently waiting on human action.
type ActionInboxItem struct {
	Run             RunRecord `json:"run"`
	RequiredAction  string    `json:"requiredAction"`
	WaitingOn       string    `json:"waitingOn"`
	ReasonCode      string    `json:"reasonCode,omitempty"`
	ConfirmationURL string    `json:"confirmationUrl,omitempty"`
	Since           time.Time `json:"since"`
}

// ActionInboxFilter scopes, filters, and paginates Action Inbox queries.
type ActionInboxFilter struct {
	Filter    string `json:"filter,omitempty"` // "", "all", "escalated", "approvals", "paused", "external"
	Limit     int    `json:"limit,omitempty"`
	PageToken string `json:"pageToken,omitempty"`
}

// ActionInboxSummary aggregates full scoped inbox counts independent of pagination or active filter.
type ActionInboxSummary struct {
	TotalCount     int       `json:"totalCount"`
	EscalatedCount int       `json:"escalatedCount"`
	ApprovalsCount int       `json:"approvalsCount"`
	PausedCount    int       `json:"pausedCount"`
	ExternalCount  int       `json:"externalCount"`
	OldestSince    time.Time `json:"oldestSince,omitempty"`
}

// ActionInboxPage returns a filtered, paginated Action Inbox slice plus full scoped summary counts.
type ActionInboxPage struct {
	Items         []ActionInboxItem  `json:"items"`
	NextPageToken string             `json:"nextPageToken,omitempty"`
	TotalCount    int                `json:"totalCount"`
	Summary       ActionInboxSummary `json:"summary"`
}

// FactorySummary aggregates scoped fleet metrics over a rolling window.
type FactorySummary struct {
	ActiveRuns          int       `json:"activeRuns"`
	QueuedRuns          int       `json:"queuedRuns"`
	PausedRuns          int       `json:"pausedRuns"`
	EscalatedRuns       int       `json:"escalatedRuns"`
	WaitingApprovalRuns int       `json:"waitingApprovalRuns"`
	MergedRuns          int       `json:"mergedRuns"`
	FailedRuns          int       `json:"failedRuns"`
	TotalRuns           int       `json:"totalRuns"`
	SpendCentsUSD       int64     `json:"spendCentsUsd"`
	AvgAttempts         float64   `json:"avgAttempts"`
	WindowStart         time.Time `json:"windowStart"`
	WindowEnd           time.Time `json:"windowEnd"`
}

// RunEvent is a monotonically ordered execution event for a single workflow run.
type RunEvent struct {
	Seq         int64     `json:"seq"`
	WorkflowID  string    `json:"workflowId"`
	EventType   string    `json:"eventType"`
	PayloadJSON []byte    `json:"payloadJson"`
	CreatedAt   time.Time `json:"createdAt"`
}

// AuthzAuditEvent records an authorization decision as Class B metadata (zero free-text snippets).
type AuthzAuditEvent struct {
	ID               string    `json:"id"`
	DataRegion       string    `json:"dataRegion"`
	PrincipalID      string    `json:"principalId"`
	PrincipalKind    string    `json:"principalKind"`
	CallerChannel    string    `json:"callerChannel"`
	DelegatedByAgent string    `json:"delegatedByAgent,omitempty"`
	Action           string    `json:"action"`
	ResourceRef      string    `json:"resourceRef"`
	Allowed          bool      `json:"allowed"`
	RuleMatched      string    `json:"ruleMatched"`
	Reason           string    `json:"reason"`
	CreatedAt        time.Time `json:"createdAt"`
}

// RedactResult summarizes Class A operational content scrubbing for a mission or workflow.
type RedactResult struct {
	TargetID     string    `json:"targetId"`
	Redacted     bool      `json:"redacted"`
	RowsAffected int64     `json:"rowsAffected"`
	RedactedAt   time.Time `json:"redactedAt"`
}

// MissionRecord stores Class B mission metadata and current governance state.
type MissionRecord struct {
	MissionID           string     `json:"missionId"`
	DataRegion          string     `json:"dataRegion"`
	Team                string     `json:"team"`
	Environment         string     `json:"environment,omitempty"`
	TenantID            string     `json:"tenantId,omitempty"`
	Visibility          string     `json:"visibility"`
	Lane                string     `json:"lane"`
	State               string     `json:"state"`
	Tier                string     `json:"tier"`
	Priority            string     `json:"priority"`
	Title               string     `json:"title"`
	TargetRepos         []string   `json:"targetRepos,omitempty"`
	WaitingOn           string     `json:"waitingOn,omitempty"`
	ActiveSpecVersion   int32      `json:"activeSpecVersion"`
	ActiveSpecSHA256    string     `json:"activeSpecSha256,omitempty"`
	WorkflowID          string     `json:"workflowId,omitempty"`
	CreatedBy           string     `json:"createdBy"`
	PlanningBudgetCents int32      `json:"planningBudgetCents"`
	PlanningSpendCents  int32      `json:"planningSpendCents"`
	ExecutionSpendCents int32      `json:"executionSpendCents"`
	ContentRedacted     bool       `json:"contentRedacted"`
	ContentExpiresAt    *time.Time `json:"contentExpiresAt,omitempty"`
	CreatedAt           time.Time  `json:"createdAt"`
	UpdatedAt           time.Time  `json:"updatedAt"`
}

// ListMissionsFilter scopes and paginates ListMissions queries.
type ListMissionsFilter struct {
	States     []string `json:"states,omitempty"`
	Team       string   `json:"team,omitempty"`
	TenantID   string   `json:"tenantId,omitempty"`
	DataRegion string   `json:"dataRegion,omitempty"`
	Lane       string   `json:"lane,omitempty"`
	PageSize   int      `json:"pageSize,omitempty"`
	PageToken  string   `json:"pageToken,omitempty"`
}

// ListMissionsPage returns a scoped page of mission records.
type ListMissionsPage struct {
	Missions      []MissionRecord `json:"missions"`
	NextPageToken string          `json:"nextPageToken,omitempty"`
	TotalCount    int             `json:"totalCount"`
}

// MissionSourceRecord persists an attached external context snapshot for a mission.
type MissionSourceRecord struct {
	ID               string    `json:"id"`
	MissionID        string    `json:"missionId"`
	Kind             string    `json:"kind"`
	CanonicalURI     string    `json:"canonicalUri"`
	ExternalRevision string    `json:"externalRevision"`
	ContentSHA256    string    `json:"contentSha256"`
	Title            string    `json:"title"`
	SanitizedSummary string    `json:"sanitizedSummary"`
	ArtifactID       string    `json:"artifactId,omitempty"`
	DriftDetected    bool      `json:"driftDetected"`
	FetchedBy        string    `json:"fetchedBy"`
	FetchedAt        time.Time `json:"fetchedAt"`
}

// MissionSpecVersionRecord records one versioned, SHA-pinned spec + plan snapshot.
type MissionSpecVersionRecord struct {
	MissionID   string     `json:"missionId"`
	Version     int32      `json:"version"`
	SpecSHA256  string     `json:"specSha256"`
	SpecJSON    []byte     `json:"specJson"`
	AuthorActor string     `json:"authorActor"`
	ApprovedBy  string     `json:"approvedBy,omitempty"`
	ApprovedAt  *time.Time `json:"approvedAt,omitempty"`
}

// MissionMessageRecord stores one ordered turn in a mission conversation timeline.
type MissionMessageRecord struct {
	ID                 string    `json:"id"`
	MissionID          string    `json:"missionId"`
	Seq                int64     `json:"seq"`
	Role               string    `json:"role"` // human | planner | system
	Actor              string    `json:"actor"`
	BodyMarkdown       string    `json:"bodyMarkdown"`
	StructuredCardJSON []byte    `json:"structuredCardJson,omitempty"`
	CreatedAt          time.Time `json:"createdAt"`
}

// ReviewThreadRecord anchors collaborative review discussion to spec/diff/screenshot/criterion artifacts.
type ReviewThreadRecord struct {
	ID          string    `json:"id"`
	MissionID   string    `json:"missionId"`
	WorkflowID  string    `json:"workflowId,omitempty"`
	AnchorKind  string    `json:"anchorKind"` // spec | diff | screenshot | criterion
	AnchorRef   string    `json:"anchorRef"`
	AuthorActor string    `json:"authorActor"`
	Body        string    `json:"body"`
	Status      string    `json:"status"` // open | resolved | steered
	CreatedAt   time.Time `json:"createdAt"`
}

// MissionTemplateRecord persists a reusable Converge Studio mission starter template.
type MissionTemplateRecord struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Description    string    `json:"description,omitempty"`
	Lane           string    `json:"lane"`
	DefaultTier    string    `json:"defaultTier"`
	PromptTemplate string    `json:"promptTemplate"`
	TargetRepos    []string  `json:"targetRepos,omitempty"`
	CreatedBy      string    `json:"createdBy,omitempty"`
	UpdatedAt      time.Time `json:"updatedAt"`
}

// PushDeviceRecord registers a single mobile device token scoped by (PrincipalID, DataRegion, DeviceID).
type PushDeviceRecord struct {
	PrincipalID string    `json:"principalId"`
	DataRegion  string    `json:"dataRegion"`
	DeviceID    string    `json:"deviceId"`
	Platform    string    `json:"platform"` // ios | android
	PushToken   string    `json:"-"`        // never serialize push tokens into JSON logs/snapshots
	AppVersion  string    `json:"appVersion,omitempty"`
	CreatedAt   time.Time `json:"createdAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

// DigestDeliveryKey identifies a single (DataRegion, SinkKey, RepoPath, ChangeID) delivery checkpoint.
type DigestDeliveryKey struct {
	DataRegion string `json:"dataRegion"`
	SinkKey    string `json:"sinkKey"`
	RepoPath   string `json:"repoPath"`
	ChangeID   string `json:"changeId"`
}

// DigestDeliveryRecord tracks the last escalated state delivered for one (DataRegion, SinkKey, RepoPath, ChangeID).
type DigestDeliveryRecord struct {
	DataRegion      string     `json:"dataRegion"`
	SinkKey         string     `json:"sinkKey"`
	RepoPath        string     `json:"repoPath"`
	ChangeID        string     `json:"changeId"`
	LastHeadSHA     string     `json:"lastHeadSha"`
	LastReasonCode  string     `json:"lastReasonCode"`
	AlertDedupKey   string     `json:"alertDedupKey,omitempty"`
	FirstNotifiedAt time.Time  `json:"firstNotifiedAt"`
	LastNotifiedAt  time.Time  `json:"lastNotifiedAt"`
	ResolvedAt      *time.Time `json:"resolvedAt,omitempty"`
}
