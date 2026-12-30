package workflows

import (
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/repair"
)

const (
	// SignalAcquireLease requests an exclusive short-lived repository write lease.
	SignalAcquireLease = "converge.lease.acquire"
	// SignalReleaseLease releases a previously granted repository write lease.
	SignalReleaseLease = "converge.lease.release"
	// SignalLeaseGranted notifies a waiting workflow that it holds the repository lease at Epoch.
	SignalLeaseGranted = "converge.lease.granted"
	// QueryLeaseState returns a read-only snapshot of the current lease holder and queue depth.
	QueryLeaseState = "converge.lease.state"

	// SignalCIResult delivers an authoritative CI verification outcome to RepoTaskWorkflow.
	SignalCIResult = "converge.task.ci_result"
	// SignalReviewVerdict delivers an independent judge decision to RepoTaskWorkflow.
	SignalReviewVerdict = "converge.task.review_verdict"
	// SignalHeadAdvanced notifies AdoptChangeWorkflow that the external change head SHA moved.
	SignalHeadAdvanced = "converge.external.head_advanced"
	// SignalAbort cancels an active RepoTaskWorkflow gracefully.
	SignalAbort = "converge.task.abort"
	// SignalTaskPause pauses an active RepoTaskWorkflow at a safe lease-free boundary.
	SignalTaskPause = "converge.task.pause"
	// SignalTaskResume resumes a paused RepoTaskWorkflow with optional steering instructions.
	SignalTaskResume = "converge.task.resume"
	// SignalTaskSteer queues or preemptively injects operator steering instructions into RepoTaskWorkflow.
	SignalTaskSteer = "converge.task.steer"
	// SignalTaskPromoteCell promotes an archived candidate cell under the exclusive PUBLISHING lease.
	SignalTaskPromoteCell = "converge.task.promote_cell"
	// QueryTaskState returns a read-only state snapshot matching FactoryControlPlane.tla.
	QueryTaskState = "converge.task.state"

	// SignalRolloutPause pauses a FleetRolloutWorkflow or FactoryRunWorkflow.
	SignalRolloutPause = "converge.rollout.pause"
	// SignalRolloutResume resumes a paused FleetRolloutWorkflow or FactoryRunWorkflow.
	SignalRolloutResume = "converge.rollout.resume"
	// SignalRolloutAbort aborts an active FleetRolloutWorkflow or FactoryRunWorkflow.
	SignalRolloutAbort = "converge.rollout.abort"
	// QueryRolloutState returns progress counters for FleetRolloutWorkflow or FactoryRunWorkflow.
	QueryRolloutState = "converge.rollout.state"

	// UpdateTaskControl is the synchronous Temporal Update name for RepoTaskWorkflow control actions.
	UpdateTaskControl = "update_task_control"
	// UpdateMissionControl is the synchronous Temporal Update name for MissionWorkflow control actions.
	UpdateMissionControl = "update_mission_control"

	// Synchronous Update rejection error codes returned via temporal.NewNonRetryableApplicationError.
	UpdateErrSpecSHAMismatch       = "SPEC_SHA_MISMATCH"
	UpdateErrHeadSHAStale          = "HEAD_SHA_STALE"
	UpdateErrSelfApprovalForbidden = "SELF_APPROVAL_FORBIDDEN"
	UpdateErrAgentOBODenied        = "AGENT_OBO_DENIED"
	UpdateErrInvalidState          = "INVALID_STATE"
	UpdateErrAlreadyPaused         = "ALREADY_PAUSED"
	UpdateErrStaleBase             = "STALE_BASE"
	UpdateErrCellNotFound          = "CELL_NOT_FOUND"
)

// LeaseAcquireSignal requests the short-lived per-repo mutation lock.
type LeaseAcquireSignal struct {
	RequesterWorkflowID string            `json:"requesterWorkflowId"`
	Priority            converge.Priority `json:"priority"`
	Purpose             string            `json:"purpose"` // "PUBLISHING" | "MERGING"
	AcquireID           string            `json:"acquireId,omitempty"`
	WaiterSeq           uint64            `json:"waiterSeq,omitempty"`
}

// LeaseReleaseSignal relinquishes a granted lease for a matching Epoch.
type LeaseReleaseSignal struct {
	RequesterWorkflowID string `json:"requesterWorkflowId"`
	Epoch               uint64 `json:"epoch"`
	AcquireID           string `json:"acquireId,omitempty"`
	WaiterSeq           uint64 `json:"waiterSeq,omitempty"`
}

// LeaseGrant notifies the requester workflow that it now holds the repo write lease.
type LeaseGrant struct {
	RepoPath  string `json:"repoPath"`
	Epoch     uint64 `json:"epoch"`
	Purpose   string `json:"purpose"`
	AcquireID string `json:"acquireId,omitempty"`
	WaiterSeq uint64 `json:"waiterSeq,omitempty"`
}

// LeaseStateSnapshot is returned by QueryLeaseState.
type LeaseStateSnapshot struct {
	RepoPath        string `json:"repoPath"`
	Holder          string `json:"holder,omitempty"`
	Epoch           uint64 `json:"epoch"`
	QueueDepth      int    `json:"queueDepth"`
	EventsProcessed int    `json:"eventsProcessed"`
}

// CIResultSignal carries authoritative CI verification results for a head commit SHA.
type CIResultSignal struct {
	HeadSHA       string `json:"headSha"`
	SourceSHA     string `json:"sourceSha"`
	Passed        bool   `json:"passed"`
	Diagnostic    string `json:"diagnostic,omitempty"`
	FailureDigest string `json:"failureDigest,omitempty"`
}

// ReviewVerdictSignal carries an independent judge verdict for a pull/merge request head SHA.
type ReviewVerdictSignal struct {
	Decision converge.ReviewDecision `json:"decision"`
	// PreserveConfidence indicates the signal originates from a VCS approval/unapproval webhook
	// that does not carry an AI confidence score, so receivers must preserve any existing positive
	// MergeConfidence recorded for the same ApprovedSHA instead of clobbering it to zero.
	PreserveConfidence bool   `json:"preserveConfidence,omitempty"`
	VerdictSeq         int64  `json:"verdictSeq,omitempty"`
	IdempotencyKey     string `json:"idempotencyKey,omitempty"`
}

// HeadAdvancedSignal notifies AdoptChangeWorkflow that an external PR/MR was pushed or rebased.
type HeadAdvancedSignal struct {
	NewHeadSHA string `json:"newHeadSha"`
	NewBaseSHA string `json:"newBaseSha,omitempty"`
}

// AbortSignal requests graceful cancellation of a running task.
type AbortSignal struct {
	Reason string `json:"reason"`
	Actor  string `json:"actor,omitempty"`
}

// PauseSignal requests pausing a running task at a lease-free boundary.
type PauseSignal struct {
	Reason             string `json:"reason,omitempty"`
	Actor              string `json:"actor,omitempty"`
	PreserveCheckpoint bool   `json:"preserveCheckpoint,omitempty"`
}

// ResumeSignal resumes a paused task, optionally queuing follow-up instructions.
type ResumeSignal struct {
	Reason          string `json:"reason,omitempty"`
	Actor           string `json:"actor,omitempty"`
	Instructions    string `json:"instructions,omitempty"`
	ExpectedHeadSHA string `json:"expectedHeadSha,omitempty"`
	KeepWIP         bool   `json:"keepWip,omitempty"`
}

// CheckpointSummary records out-of-band metadata for a validated paused wip.patch checkpoint
// (never containing raw diff bytes).
type CheckpointSummary struct {
	URI          string   `json:"uri"`
	SHA256       string   `json:"sha256"`
	BaseSHA      string   `json:"baseSha"`
	DiffBytes    int      `json:"diffBytes,omitempty"`
	FilesChanged []string `json:"filesChanged,omitempty"`
}

// TaskSteerSignal delivers operator steering instructions to a running or paused task.
type TaskSteerSignal struct {
	Instructions       string `json:"instructions"`
	ExpectedHeadSHA    string `json:"expectedHeadSha,omitempty"`
	Actor              string `json:"actor,omitempty"`
	PreemptCurrent     bool   `json:"preemptCurrent,omitempty"`
	PreserveCheckpoint bool   `json:"preserveCheckpoint,omitempty"`
	ForkFromCell       string `json:"forkFromCell,omitempty"` // "" | "root" | <cellId>
}

// PromoteCellSignal requests lease-guarded promotion of an archived candidate cell.
type PromoteCellSignal struct {
	CellID          string `json:"cellId"`
	ExpectedHeadSHA string `json:"expectedHeadSha,omitempty"`
	Actor           string `json:"actor,omitempty"`
}

// RolloutControlSignal pauses, resumes, or aborts a FleetRolloutWorkflow or FactoryRunWorkflow.
type RolloutControlSignal struct {
	Mode   string `json:"mode,omitempty"` // "" | "drain_and_hold" | "freeze_all"
	Reason string `json:"reason,omitempty"`
	Actor  string `json:"actor,omitempty"`
}

// TaskStateSnapshot reflects live RepoTaskWorkflow progress (read-only query).
type TaskStateSnapshot struct {
	RunID       string `json:"runId"`
	RepoPath    string `json:"repoPath"`
	State       string `json:"state"`
	Attempts    int    `json:"attempts"`
	ChangeID    string `json:"changeId,omitempty"`
	HeadSHA        string `json:"headSha,omitempty"`
	TrustedBaseSHA string `json:"trustedBaseSha,omitempty"`
	ChangeURL      string `json:"changeUrl,omitempty"`
	PreviewURL  string `json:"previewUrl,omitempty"`
	WaitingOn   string `json:"waitingOn,omitempty"`
	DataRegion  string `json:"dataRegion,omitempty"`
	Environment string `json:"environment,omitempty"`
	TenantID    string `json:"tenantId,omitempty"`
	Visibility  string `json:"visibility,omitempty"`
	PausedFrom   string               `json:"pausedFrom,omitempty"`
	PauseReason  string               `json:"pauseReason,omitempty"`
	ArchiveCells []repair.AttemptCell `json:"archiveCells,omitempty"`
	Checkpoint   *CheckpointSummary   `json:"checkpoint,omitempty"`
}

// RolloutStateSnapshot tracks wave/level progress for FleetRolloutWorkflow and FactoryRunWorkflow.
type RolloutStateSnapshot struct {
	RunID              string   `json:"runId"`
	TotalRepos         int      `json:"totalRepos"`
	Completed          int      `json:"completed"`
	Merged             int      `json:"merged"`
	Escalated          int      `json:"escalated"`
	Failed             int      `json:"failed"`
	Cancelled          int      `json:"cancelled"`
	HaltedReason       string   `json:"haltedReason,omitempty"`
	Paused             bool     `json:"paused,omitempty"`
	StaleUpstreamRepos []string `json:"staleUpstreamRepos,omitempty"`
}

// TaskControlUpdateRequest carries a synchronously validated control command for RepoTaskWorkflow.
type TaskControlUpdateRequest struct {
	Action             string `json:"action"` // pause | resume | steer | abort | promote_cell | handback
	Reason             string `json:"reason,omitempty"`
	Actor              string `json:"actor,omitempty"`
	CallerChannel      string `json:"callerChannel,omitempty"`
	Instructions       string `json:"instructions,omitempty"`
	PreemptCurrent     bool   `json:"preemptCurrent,omitempty"`
	PreserveCheckpoint bool   `json:"preserveCheckpoint,omitempty"`
	KeepWIP            bool   `json:"keepWip,omitempty"`
	ExpectedHeadSHA    string `json:"expectedHeadSha,omitempty"`
	ForkFromCell       string `json:"forkFromCell,omitempty"` // "" | "root" | <cellId>
	CellID             string `json:"cellId,omitempty"`
}

// TaskControlUpdateResponse reports accepted execution metadata from UpdateTaskControl.
type TaskControlUpdateResponse struct {
	Accepted    bool   `json:"accepted"`
	State       string `json:"state"`
	HeadSHA     string `json:"headSha,omitempty"`
	Attempt     int    `json:"attempt"`
	DispatchSeq int    `json:"dispatchSeq"`
}

// MissionControlUpdateRequest carries a synchronously validated governance command for MissionWorkflow.
type MissionControlUpdateRequest struct {
	Action             string `json:"action"` // pause | resume | approve_plan | approve_and_merge | steer | abort
	SpecVersion        int32  `json:"specVersion,omitempty"`
	SpecSHA256         string `json:"specSha256,omitempty"`
	ExpectedHeadSHA    string `json:"expectedHeadSha,omitempty"`
	RepoPath           string `json:"repoPath,omitempty"`
	TargetWorkflowID   string `json:"targetWorkflowId,omitempty"`
	Mode               string `json:"mode,omitempty"`
	Reason             string `json:"reason,omitempty"`
	Actor              string `json:"actor,omitempty"`
	CallerKind         string `json:"callerKind,omitempty"`
	CallerChannel      string `json:"callerChannel,omitempty"`
	Instructions       string `json:"instructions,omitempty"`
	PreemptCurrent     bool   `json:"preemptCurrent,omitempty"`
	PreserveCheckpoint bool   `json:"preserveCheckpoint,omitempty"`
	CodemodOnly        bool   `json:"codemodOnly,omitempty"`
	Command            string `json:"command,omitempty"`
	Model              string `json:"model,omitempty"`
	Concurrency        int    `json:"concurrency,omitempty"`
	TrainMode          string `json:"trainMode,omitempty"`
}

// MissionControlUpdateResponse reports accepted mission governance metadata from UpdateMissionControl.
type MissionControlUpdateResponse struct {
	Accepted    bool   `json:"accepted"`
	State       string `json:"state"`
	SpecVersion int32  `json:"specVersion,omitempty"`
	SpecSHA256  string `json:"specSha256,omitempty"`
}
