package workflows

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/driver"
	"github.com/divergedev/converge/pkg/holdout"
	"github.com/divergedev/converge/pkg/index"
	"github.com/divergedev/converge/pkg/repair"
)

const (
	defaultMaxRepairAttempts = 3
	defaultPollInterval      = 2 * time.Minute
	defaultLeaseWaitTimeout  = 5 * time.Minute
	defaultVerifyTimeout     = 45 * time.Minute
	defaultMaxPauseDuration  = 72 * time.Hour
)

// TaskQueues optionally routes activity categories to isolated edge-worker Temporal task queues.
type TaskQueues struct {
	VCS     string `json:"vcs,omitempty"`
	Sandbox string `json:"sandbox,omitempty"`
	Ingest  string `json:"ingest,omitempty"`
}

// RepoTaskInput supplies all bounded inputs for executing a single repository work order.
type RepoTaskInput struct {
	Order              converge.WorkOrder        `json:"order"`
	RepoPath           string                    `json:"repoPath"`
	EffectiveTier      converge.AutonomyTier     `json:"effectiveTier"`
	CodemodOnly        bool                      `json:"codemodOnly"`
	Command            string                    `json:"command,omitempty"`
	Model              string                    `json:"model,omitempty"`
	ReviewerIDs        []string                  `json:"reviewerIds,omitempty"`
	LeaseWorkflowID    string                    `json:"leaseWorkflowId,omitempty"`
	PollInterval       time.Duration             `json:"pollInterval,omitempty"`
	LeaseWaitTimeout   time.Duration             `json:"leaseWaitTimeout,omitempty"`
	VerifyTimeout      time.Duration             `json:"verifyTimeout,omitempty"`
	MaxPauseDuration   time.Duration             `json:"maxPauseDuration,omitempty"`
	ExistingChangeID   string                    `json:"existingChangeId,omitempty"`
	ExistingBranch     string                    `json:"existingBranch,omitempty"`
	ExpectedHeadSHA    string                    `json:"expectedHeadSha,omitempty"`
	SandboxPoolRef     string                    `json:"sandboxPoolRef,omitempty"`
	FixInstructions    string                    `json:"fixInstructions,omitempty"`
	FixActor           string                    `json:"fixActor,omitempty"`
	NotProvenNotes     []string                  `json:"notProvenNotes,omitempty"`
	DependsOnChanges   []string                  `json:"dependsOnChanges,omitempty"`
	ExtraPromptContext string                    `json:"extraPromptContext,omitempty"`
	ContextDir                     string                    `json:"contextDir,omitempty"`
	ContextPreamble                string                    `json:"contextPreamble,omitempty"`
	AdditionalProofs               []converge.CriterionProof `json:"additionalProofs,omitempty"`
	TaskQueues                     TaskQueues                `json:"taskQueues,omitempty"`
	AllowHighAssuranceAutoEscalate bool                      `json:"allowHighAssuranceAutoEscalate,omitempty"`
	EscalationRungs                []driver.EscalationRung   `json:"escalationRungs,omitempty"`
	EnablePrePushCritic            bool                      `json:"enablePrePushCritic,omitempty"`
	CriticModel                    string                    `json:"criticModel,omitempty"`
	SkillRules                     []string                  `json:"skillRules,omitempty"`
	HoldoutBundleRef               string                    `json:"holdoutBundleRef,omitempty"`
	HoldoutBundleSHA256            string                    `json:"holdoutBundleSha256,omitempty"`
	HoldoutStage                   string                    `json:"holdoutStage,omitempty"`
	HoldoutTargetURL               string                    `json:"holdoutTargetUrl,omitempty"`
	HoldoutPreviewEnv              string                    `json:"holdoutPreviewEnv,omitempty"`
	HardBlockedPatterns            []string                  `json:"hardBlockedPatterns,omitempty"`
}

// RepoTaskResult captures the terminal outcome of RepoTaskWorkflow.
type RepoTaskResult struct {
	RunID    string               `json:"runId"`
	RepoPath string               `json:"repoPath"`
	Outcome  string               `json:"outcome"` // MERGED | ESCALATED | FAILED | CANCELLED | NOOP
	MergedBy string               `json:"mergedBy,omitempty"`
	ChangeID string               `json:"changeId,omitempty"`
	HeadSHA  string               `json:"headSha,omitempty"`
	Attempts int                  `json:"attempts"`
	Reason   string               `json:"reason,omitempty"`
	Proof    converge.ProofBundle `json:"proofBundle"`
}

// RepoTaskWorkflow executes the proof-carrying loop for one repository, matching the
// state transitions and safety fences proven in specs/tla/FactoryControlPlane.tla.
func RepoTaskWorkflow(ctx workflow.Context, in RepoTaskInput) (res RepoTaskResult, retErr error) {
	if workflow.GetVersion(ctx, "converge-context-preamble-v1", workflow.DefaultVersion, 1) != workflow.DefaultVersion {
		if !in.CodemodOnly && strings.TrimSpace(in.ContextPreamble) != "" &&
			!strings.Contains(in.ExtraPromptContext, strings.TrimSpace(in.ContextPreamble)) &&
			!strings.Contains(in.Command, strings.TrimSpace(in.ContextPreamble)) {
			if strings.TrimSpace(in.ExtraPromptContext) == "" {
				in.ExtraPromptContext = strings.TrimSpace(in.ContextPreamble)
			} else {
				in.ExtraPromptContext = strings.TrimSpace(in.ContextPreamble) + "\n\n" + in.ExtraPromptContext
			}
		}
	}

	actRef := &activities.Activities{}

	shortOpts := workflow.ActivityOptions{
		StartToCloseTimeout: 30 * time.Second,
		RetryPolicy: &temporal.RetryPolicy{
			InitialInterval:    time.Second,
			BackoffCoefficient: 2.0,
			MaximumAttempts:    3,
		},
	}
	closeOpts := workflow.ActivityOptions{
		StartToCloseTimeout:    30 * time.Second,
		ScheduleToCloseTimeout: 2 * time.Minute,
		RetryPolicy: &temporal.RetryPolicy{
			InitialInterval:    time.Second,
			BackoffCoefficient: 2.0,
			MaximumAttempts:    3,
		},
	}
	sandboxOpts := workflow.ActivityOptions{
		StartToCloseTimeout: 30 * time.Minute,
		HeartbeatTimeout:    2 * time.Minute,
		RetryPolicy: &temporal.RetryPolicy{
			InitialInterval:    5 * time.Second,
			BackoffCoefficient: 2.0,
			MaximumAttempts:    2,
		},
	}
	if tq := strings.TrimSpace(in.TaskQueues.Sandbox); tq != "" {
		sandboxOpts.TaskQueue = tq
	}
	vcsShortOpts := shortOpts
	vcsCloseOpts := closeOpts
	if tq := strings.TrimSpace(in.TaskQueues.VCS); tq != "" {
		vcsShortOpts.TaskQueue = tq
		vcsCloseOpts.TaskQueue = tq
	}
	sandboxShortOpts := shortOpts
	if tq := strings.TrimSpace(in.TaskQueues.Sandbox); tq != "" {
		sandboxShortOpts.TaskQueue = tq
	}

	shortCtx := workflow.WithActivityOptions(ctx, shortOpts)
	vcsCtx := workflow.WithActivityOptions(ctx, vcsShortOpts)
	vcsCloseCtx := workflow.WithActivityOptions(ctx, vcsCloseOpts)
	sandboxCtx := workflow.WithActivityOptions(ctx, sandboxOpts)
	sandboxShortCtx := workflow.WithActivityOptions(ctx, sandboxShortOpts)
	criticOpts := workflow.ActivityOptions{
		StartToCloseTimeout:    90 * time.Second,
		ScheduleToCloseTimeout: 6 * time.Minute,
		RetryPolicy: &temporal.RetryPolicy{
			InitialInterval:    2 * time.Second,
			BackoffCoefficient: 2.0,
			MaximumInterval:    30 * time.Second,
			MaximumAttempts:    3,
		},
	}
	criticCtx := workflow.WithActivityOptions(ctx, criticOpts)
	holdoutOpts := workflow.ActivityOptions{
		StartToCloseTimeout:    3 * time.Minute,
		ScheduleToCloseTimeout: 8 * time.Minute,
		RetryPolicy: &temporal.RetryPolicy{
			InitialInterval:    5 * time.Second,
			BackoffCoefficient: 2.0,
			MaximumInterval:    30 * time.Second,
			MaximumAttempts:    2,
		},
	}
	holdoutCtx := workflow.WithActivityOptions(ctx, holdoutOpts)

	if strings.TrimSpace(in.ExistingChangeID) != "" && strings.TrimSpace(in.ExistingBranch) == "" {
		return RepoTaskResult{}, temporal.NewNonRetryableApplicationError("ExistingBranch is required when ExistingChangeID is set", "ERR_INPUT", nil)
	}

	pollInterval := in.PollInterval
	if pollInterval <= 0 {
		pollInterval = defaultPollInterval
	}
	leaseWaitTimeout := in.LeaseWaitTimeout
	if leaseWaitTimeout <= 0 {
		leaseWaitTimeout = defaultLeaseWaitTimeout
	}
	verifyTimeout := in.VerifyTimeout
	if verifyTimeout <= 0 {
		verifyTimeout = defaultVerifyTimeout
	}
	maxAttempts := in.Order.MaxRepairAttempts
	if maxAttempts <= 0 {
		maxAttempts = defaultMaxRepairAttempts
	}
	leaseWFID := in.LeaseWorkflowID
	if leaseWFID == "" {
		leaseWFID = LeaseWorkflowID(in.RepoPath)
	}
	workingBranch := fmt.Sprintf("converge/%s", in.Order.RunID)
	if trimmedBranch := strings.TrimSpace(in.ExistingBranch); trimmedBranch != "" {
		workingBranch = trimmedBranch
	}

	snap := TaskStateSnapshot{
		RunID:       in.Order.RunID,
		RepoPath:    in.RepoPath,
		State:       "INIT",
		ChangeID:    strings.TrimSpace(in.ExistingChangeID),
		HeadSHA:     strings.TrimSpace(in.ExpectedHeadSHA),
		DataRegion:  in.Order.DataRegion,
		Environment: in.Order.Environment,
		TenantID:    in.Order.TenantID,
	}
	if err := workflow.SetQueryHandler(ctx, QueryTaskState, func() (TaskStateSnapshot, error) {
		return snap, nil
	}); err != nil {
		return RepoTaskResult{}, err
	}

	var (
		dispatchSeq             int
		pendingSteers           []string
		appliedSteers           []string
		nextBuildIsPreempt      bool
		archiveEnabled          bool
		archiveV2Enabled        bool
		archive                 = repair.NewAttemptArchive(repair.DefaultMaxArchiveCells, repair.DefaultMaxInfraRetries)
		pendingForkFromCell            string
		pendingForkExpectedPatchSHA256 string
		hasPendingFork                 bool
		activeStrategy                 = repair.StrategyMinimalFix
		activeParentCellID             = repair.RootCellID
		activeParentBaseSHA            string
		activeParentPatchURI           string
		activeParentPatchSHA256        string
		activeSteerSHA256              string
		currentCell                    *repair.AttemptCell
		stashedCheckpoint              *CheckpointSummary
		lastFailureDigest              string
		reviewDecision                 converge.ReviewDecision
		hasReview                      bool
		ciPassed                       bool
		ciSourceSHA                    string
		proof                          = converge.ProofBundle{
			RepoPath:              in.RepoPath,
			CodemodOnly:           in.CodemodOnly,
			TouchedProtectedPaths: strings.TrimSpace(in.ExistingChangeID) != "",
		}
	)
	if in.CodemodOnly {
		activeStrategy = repair.StrategyCodemod
	}
	archiveVer := workflow.GetVersion(ctx, "repo-task-attempt-archive-v1", workflow.DefaultVersion, 1)
	archiveEnabled = archiveVer != workflow.DefaultVersion
	syncArchiveSnapshot := func() {
		if archiveEnabled {
			snap.ArchiveCells = archive.OrderedCells()
		}
	}

	updPauseCh := workflow.NewBufferedChannel(ctx, 16)
	updResumeCh := workflow.NewBufferedChannel(ctx, 16)
	updSteerCh := workflow.NewBufferedChannel(ctx, 16)
	updAbortCh := workflow.NewBufferedChannel(ctx, 16)
	updPromoteCh := workflow.NewBufferedChannel(ctx, 16)
	updHandbackCh := workflow.NewBufferedChannel(ctx, 16)

	isTaskTerminal := func(state string) bool {
		switch state {
		case "MERGED", "ESCALATED", "CANCELLED", "FAILED":
			return true
		default:
			return false
		}
	}

	if err := workflow.SetUpdateHandlerWithOptions(
		ctx,
		UpdateTaskControl,
		func(updCtx workflow.Context, req TaskControlUpdateRequest) (TaskControlUpdateResponse, error) {
			action := strings.ToLower(strings.TrimSpace(req.Action))
			switch action {
			case "pause":
				updPauseCh.SendAsync(PauseSignal{
					Reason:             req.Reason,
					Actor:              req.Actor,
					PreserveCheckpoint: req.PreserveCheckpoint,
				})
			case "resume":
				updResumeCh.SendAsync(ResumeSignal{
					Reason:          req.Reason,
					Actor:           req.Actor,
					Instructions:    req.Instructions,
					ExpectedHeadSHA: req.ExpectedHeadSHA,
					KeepWIP:         req.KeepWIP,
				})
			case "steer":
				updSteerCh.SendAsync(TaskSteerSignal{
					Instructions:       req.Instructions,
					ExpectedHeadSHA:    req.ExpectedHeadSHA,
					Actor:              req.Actor,
					PreemptCurrent:     req.PreemptCurrent,
					PreserveCheckpoint: req.PreserveCheckpoint,
					ForkFromCell:       req.ForkFromCell,
				})
			case "abort":
				updAbortCh.SendAsync(AbortSignal{
					Reason: req.Reason,
					Actor:  req.Actor,
				})
			case "promote_cell":
				updPromoteCh.SendAsync(PromoteCellSignal{
					CellID:          req.CellID,
					ExpectedHeadSHA: req.ExpectedHeadSHA,
					Actor:           req.Actor,
				})
			case "handback":
				expectedSHA := strings.ToLower(strings.TrimSpace(req.ExpectedHeadSHA))
				actor := strings.TrimSpace(req.Actor)
				instr := strings.TrimSpace(req.Instructions)
				if snap.ChangeID != "" || strings.TrimSpace(in.ExistingBranch) != "" {
					updVCSCtx := workflow.WithActivityOptions(updCtx, vcsShortOpts)
					var live converge.MergeState
					if err := workflow.ExecuteActivity(updVCSCtx, actRef.GetLiveMergeState, activities.PollChangeStatusRequest{
						RepoPath: in.RepoPath,
						ChangeID: snap.ChangeID,
					}).Get(updCtx, &live); err != nil {
						return TaskControlUpdateResponse{}, err
					}
					liveSHA := strings.ToLower(strings.TrimSpace(live.ChangeHeadSHA))
					if liveSHA == "" || liveSHA != expectedSHA {
						return TaskControlUpdateResponse{}, temporal.NewNonRetryableApplicationError(
							fmt.Sprintf("live head SHA %q does not match expected %s", live.ChangeHeadSHA, expectedSHA),
							UpdateErrHeadSHAStale,
							nil,
						)
					}
				}
				snap.TrustedBaseSHA = expectedSHA
				snap.HeadSHA = expectedSHA
				proof.BaseSHA = expectedSHA
				proof.HeadSHA = expectedSHA
				proof.CISourceSHA = ""
				stashedCheckpoint = nil
				snap.Checkpoint = nil
				activeParentCellID = repair.RootCellID
				activeParentBaseSHA = ""
				activeParentPatchURI = ""
				activeParentPatchSHA256 = ""
				archive.InvalidateBaseSHA(expectedSHA)
				syncArchiveSnapshot()
				ciPassed = false
				ciSourceSHA = ""
				hasReview = false
				reviewDecision = converge.ReviewDecision{}
				lastFailureDigest = ""
				instructionsSHA256 := ""
				if instr != "" {
					instructionsSHA256 = converge.ComputeInstructionsSHA256(instr)
					pendingSteers = append(pendingSteers, instr)
				}
				auditProof := proof
				auditProof.BaseSHA = expectedSHA
				auditProof.HeadSHA = expectedSHA
				updShortCtx := workflow.WithActivityOptions(updCtx, shortOpts)
				_ = workflow.ExecuteActivity(updShortCtx, actRef.RecordAudit, activities.AuditRecord{
					Timestamp:          workflow.Now(updCtx),
					Order:              in.Order,
					Proof:              auditProof,
					Outcome:            "human_handback",
					ChangeID:           snap.ChangeID,
					Reason:             "human_handback",
					ReasonCode:         "human_handback",
					DataRegion:         in.Order.DataRegion,
					Actor:              actor,
					AuthMode:           strings.TrimSpace(req.CallerChannel),
					ExpectedHeadSHA:    expectedSHA,
					InstructionsSHA256: instructionsSHA256,
				}).Get(updCtx, nil)
				updHandbackCh.SendAsync(ResumeSignal{
					Reason:          req.Reason,
					Actor:           actor,
					ExpectedHeadSHA: expectedSHA,
					KeepWIP:         false,
				})
			}
			return TaskControlUpdateResponse{
				Accepted:    true,
				State:       snap.State,
				HeadSHA:     snap.HeadSHA,
				Attempt:     snap.Attempts,
				DispatchSeq: dispatchSeq,
			}, nil
		},
		workflow.UpdateHandlerOptions{
			Validator: func(_ workflow.Context, req TaskControlUpdateRequest) error {
				if isTaskTerminal(snap.State) {
					return temporal.NewNonRetryableApplicationError(
						fmt.Sprintf("task is in terminal state %s", snap.State),
						UpdateErrInvalidState,
						nil,
					)
				}
				switch strings.ToLower(strings.TrimSpace(req.Action)) {
				case "pause":
					if snap.State == "PAUSED" {
						return temporal.NewNonRetryableApplicationError("task is already paused", UpdateErrAlreadyPaused, nil)
					}
				case "resume":
					if snap.State != "PAUSED" {
						return temporal.NewNonRetryableApplicationError(
							fmt.Sprintf("cannot resume task in state %s", snap.State),
							UpdateErrInvalidState,
							nil,
						)
					}
				case "steer":
					if strings.TrimSpace(req.Instructions) == "" {
						return temporal.NewNonRetryableApplicationError("steer instructions are required", UpdateErrInvalidState, nil)
					}
					if expected := strings.TrimSpace(req.ExpectedHeadSHA); expected != "" && snap.HeadSHA != "" && expected != snap.HeadSHA {
						return temporal.NewNonRetryableApplicationError(
							fmt.Sprintf("expected head SHA %s does not match current %s", expected, snap.HeadSHA),
							UpdateErrHeadSHAStale,
							nil,
						)
					}
					if archiveEnabled {
						if fork := strings.TrimSpace(req.ForkFromCell); fork != "" && !strings.EqualFold(fork, repair.RootCellID) {
							target, ok := archive.ResolveCanonical(fork)
							if !ok {
								return temporal.NewNonRetryableApplicationError(
									fmt.Sprintf("fork_from_cell %q not found in archive", fork),
									UpdateErrCellNotFound,
									nil,
								)
							}
							if target.Status == repair.CellStaleBase ||
								(proof.BaseSHA != "" && strings.TrimSpace(target.Key.BaseSHA) != "" && strings.TrimSpace(target.Key.BaseSHA) != strings.TrimSpace(proof.BaseSHA)) {
								return temporal.NewNonRetryableApplicationError(
									fmt.Sprintf("fork_from_cell %q is stale due to base SHA drift", fork),
									UpdateErrStaleBase,
									nil,
								)
							}
						}
					}
				case "abort":
					// Allowed in any non-terminal state.
				case "handback":
					if snap.State != "PAUSED" {
						return temporal.NewNonRetryableApplicationError(
							fmt.Sprintf("cannot handback task in state %s", snap.State),
							UpdateErrInvalidState,
							nil,
						)
					}
					if strings.EqualFold(strings.TrimSpace(req.CallerChannel), "AGENT_OBO") {
						return temporal.NewNonRetryableApplicationError(
							"handback is forbidden for AGENT_OBO callers",
							UpdateErrAgentOBODenied,
							nil,
						)
					}
					if strings.TrimSpace(req.Actor) == "" {
						return temporal.NewNonRetryableApplicationError(
							"handback actor is required",
							UpdateErrInvalidState,
							nil,
						)
					}
					if !isValidGitHexSHA(req.ExpectedHeadSHA) {
						return temporal.NewNonRetryableApplicationError(
							"handback expected_head_sha must be a valid hex commit SHA",
							UpdateErrInvalidState,
							nil,
						)
					}
				case "promote_cell":
					if snap.State != "PUBLISHED" {
						return temporal.NewNonRetryableApplicationError(
							fmt.Sprintf("cannot promote cell in state %s", snap.State),
							UpdateErrInvalidState,
							nil,
						)
					}
					if expected := strings.TrimSpace(req.ExpectedHeadSHA); expected != "" && snap.HeadSHA != "" && expected != snap.HeadSHA {
						return temporal.NewNonRetryableApplicationError(
							fmt.Sprintf("expected head SHA %s does not match current %s", expected, snap.HeadSHA),
							UpdateErrHeadSHAStale,
							nil,
						)
					}
					cellID := strings.TrimSpace(req.CellID)
					if cellID == "" {
						return temporal.NewNonRetryableApplicationError("cell_id is required", UpdateErrInvalidState, nil)
					}
					if archiveEnabled {
						target, ok := archive.ResolveCanonical(cellID)
						if !ok {
							return temporal.NewNonRetryableApplicationError(
								fmt.Sprintf("cell %q not found in archive", cellID),
								UpdateErrCellNotFound,
								nil,
							)
						}
						if target.Status == repair.CellStaleBase ||
							(proof.BaseSHA != "" && strings.TrimSpace(target.Key.BaseSHA) != "" && strings.TrimSpace(target.Key.BaseSHA) != strings.TrimSpace(proof.BaseSHA)) {
							return temporal.NewNonRetryableApplicationError(
								fmt.Sprintf("cell %q is stale due to base SHA drift", cellID),
								UpdateErrStaleBase,
								nil,
							)
						}
						if target.Status == repair.CellDeadEnd || !target.InspectorOK {
							return temporal.NewNonRetryableApplicationError(
								fmt.Sprintf("cell %q is not eligible for promotion", cellID),
								UpdateErrInvalidState,
								nil,
							)
						}
					}
				default:
					return temporal.NewNonRetryableApplicationError(
						fmt.Sprintf("unsupported task control action %q", req.Action),
						UpdateErrInvalidState,
						nil,
					)
				}
				return nil
			},
		},
	); err != nil {
		return RepoTaskResult{}, err
	}

	var (
		budgetCreated        bool
		heldLeaseEpoch       uint64
		heldLeaseAcquireID   string
		heldLeaseWaiterSeq   uint64
		leaseWaiterSeq       uint64
		heldLease            bool
		stateVersion         int64
		lastGraphSHA256      string
		lastGraphGeneratedAt time.Time
		lastGraphStale       bool
		lastVerdictSeq       int64
		seenIdempotencyKeys  = make(map[string]struct{})
		seenFailureDigests   = make(map[string]struct{})
	)

	useRunIndexProjection := false

	buildRunRecord := func(state, activeStep, reasonCode string, attempt int) index.RunRecord {
		stateVersion++
		info := workflow.GetInfo(ctx)
		snapBytes, _ := json.Marshal(snap)
		intentSum := sha256.Sum256([]byte(in.Order.IntentSummary))
		intentHash := ""
		if strings.TrimSpace(in.Order.IntentSummary) != "" {
			intentHash = hex.EncodeToString(intentSum[:])
		}
		waitingOn := snap.WaitingOn
		if state == "ESCALATED" && waitingOn == "" {
			waitingOn = "reviewer"
		}
		return index.RunRecord{
			WorkflowID:            info.WorkflowExecution.ID,
			RunID:                 in.Order.RunID,
			MissionID:             in.Order.MissionID,
			Kind:                  "repo_task",
			WorkOrderKind:         string(in.Order.Kind),
			DataRegion:            in.Order.DataRegion,
			Team:                  in.Order.Team,
			Environment:           in.Order.Environment,
			TenantID:              in.Order.TenantID,
			RepoPath:              in.RepoPath,
			Visibility:            snap.Visibility,
			Tier:                  converge.AutonomyTierToProto(in.EffectiveTier).String(),
			Priority:              converge.PriorityToProto(in.Order.Priority).String(),
			State:                 state,
			Outcome:               res.Outcome,
			ActiveStep:            activeStep,
			ReasonCode:            reasonCode,
			WaitingOn:             waitingOn,
			Attempts:              attempt,
			MaxAttempts:           maxAttempts,
			ChangeID:              snap.ChangeID,
			ChangeURL:             snap.ChangeURL,
			PreviewURL:            snap.PreviewURL,
			HeadSHA:               snap.HeadSHA,
			CISourceSHA:           proof.CISourceSHA,
			CodemodOnly:           proof.CodemodOnly,
			TouchedProtectedPaths: proof.TouchedProtectedPaths,
			SpendCentsUSD:         proof.SpendCentsUSD,
			BudgetLimitCentsUSD:   in.Order.BudgetCentsUSD,
			IntentSummarySHA256:   intentHash,
			SnapshotJSON:          snapBytes,
			StateVersion:          stateVersion,
			UpdatedAt:             workflow.Now(ctx),
		}
	}

	projectIndex := func(projCtx workflow.Context, action, state string, attempt int, outcomeReason string) {
		if !useRunIndexProjection {
			return
		}
		info := workflow.GetInfo(ctx)
		if err := workflow.ExecuteActivity(projCtx, actRef.UpsertRunSnapshot, buildRunRecord(state, action, outcomeReason, attempt)).Get(projCtx, nil); err != nil {
			workflow.GetLogger(ctx).Warn("UpsertRunSnapshot failed",
				"workflow_id", info.WorkflowExecution.ID, "state", state, "action", action, "error", err)
		}
		payload, _ := json.Marshal(map[string]any{
			"action":   action,
			"state":    state,
			"attempt":  attempt,
			"changeId": snap.ChangeID,
			"headSha":  snap.HeadSHA,
		})
		_ = workflow.ExecuteActivity(projCtx, actRef.AppendRunEvent, activities.AppendRunEventRequest{
			WorkflowID:  info.WorkflowExecution.ID,
			EventType:   action,
			PayloadJSON: payload,
		}).Get(projCtx, nil)
	}

	emitTrace := func(traceCtx workflow.Context, action, state string, attempt int, epoch uint64) {
		_ = workflow.ExecuteActivity(traceCtx, actRef.RecordTraceEvent, converge.TraceEvent{
			Timestamp: workflow.Now(ctx),
			RunID:     in.Order.RunID,
			Action:    action,
			State:     state,
			Repo:      in.RepoPath,
			Attempt:   attempt,
			Epoch:     epoch,
		}).Get(traceCtx, nil)
		projectIndex(traceCtx, action, state, attempt, "")
	}

	releaseLease := func(releaseCtx workflow.Context) {
		if !heldLease {
			return
		}
		wfID := workflow.GetInfo(ctx).WorkflowExecution.ID
		_ = workflow.SignalExternalWorkflow(releaseCtx, leaseWFID, "", SignalReleaseLease, LeaseReleaseSignal{
			RequesterWorkflowID: wfID,
			Epoch:               heldLeaseEpoch,
			AcquireID:           heldLeaseAcquireID,
			WaiterSeq:           heldLeaseWaiterSeq,
		}).Get(releaseCtx, nil)
		heldLease = false
		heldLeaseEpoch = 0
		heldLeaseAcquireID = ""
		heldLeaseWaiterSeq = 0
	}

	defer func() {
		disconnCtx, _ := workflow.NewDisconnectedContext(ctx)
		cleanCtx := workflow.WithActivityOptions(disconnCtx, shortOpts)
		if heldLease {
			wfID := workflow.GetInfo(ctx).WorkflowExecution.ID
			_ = workflow.SignalExternalWorkflow(disconnCtx, leaseWFID, "", SignalReleaseLease, LeaseReleaseSignal{
				RequesterWorkflowID: wfID,
				Epoch:               heldLeaseEpoch,
				AcquireID:           heldLeaseAcquireID,
				WaiterSeq:           heldLeaseWaiterSeq,
			}).Get(disconnCtx, nil)
			heldLease = false
		}
		if budgetCreated {
			_ = workflow.ExecuteActivity(cleanCtx, actRef.DeleteTaskBudget, activities.TaskBudgetRequest{
				RunID: in.Order.RunID,
			}).Get(cleanCtx, nil)
		}
		if res.Outcome != "" {
			_ = workflow.ExecuteActivity(cleanCtx, actRef.RecordAudit, activities.AuditRecord{
				Timestamp:        workflow.Now(ctx),
				Order:            in.Order,
				Proof:            proof,
				Outcome:          res.Outcome,
				ChangeID:         snap.ChangeID,
				Reason:           res.Reason,
				DataRegion:       in.Order.DataRegion,
				GraphSHA256:      lastGraphSHA256,
				GraphGeneratedAt: lastGraphGeneratedAt,
				GraphStale:       lastGraphStale,
			}).Get(cleanCtx, nil)
			projectIndex(cleanCtx, "FinishRun", snap.State, res.Attempts, res.Reason)
		}
	}()

	if workflow.GetVersion(ctx, "repo-task-data-region", workflow.DefaultVersion, 1) != workflow.DefaultVersion {
		if region := strings.TrimSpace(in.Order.DataRegion); region != "" {
			proof.DataRegion = region
			if err := workflow.ExecuteActivity(vcsCtx, actRef.ValidateRepoRegion, activities.ValidateRepoRegionRequest{
				RepoPath:   in.RepoPath,
				DataRegion: region,
			}).Get(ctx, nil); err != nil {
				return RepoTaskResult{}, err
			}
		}
	}

	if workflow.GetVersion(ctx, "phase2-run-index-projection", workflow.DefaultVersion, 1) != workflow.DefaultVersion {
		useRunIndexProjection = true
		projectIndex(shortCtx, "StartRun", snap.State, 0, "")
	}

	leaseGrantCh := workflow.GetSignalChannel(ctx, SignalLeaseGranted)
	ciCh := workflow.GetSignalChannel(ctx, SignalCIResult)
	reviewCh := workflow.GetSignalChannel(ctx, SignalReviewVerdict)
	abortCh := workflow.GetSignalChannel(ctx, SignalAbort)
	liveControlVer := workflow.GetVersion(ctx, "repo-task-live-control-v1", workflow.DefaultVersion, 1)
	liveControlEnabled := liveControlVer != workflow.DefaultVersion
	useCheckpointInterrupt := liveControlEnabled &&
		workflow.GetVersion(ctx, "repo-task-checkpoint-interrupt", workflow.DefaultVersion, 1) != workflow.DefaultVersion
	var (
		activeCheckpoint      *CheckpointSummary
		resumedFromCheckpoint bool
	)
	var (
		pauseCh  workflow.ReceiveChannel
		resumeCh workflow.ReceiveChannel
		steerCh  workflow.ReceiveChannel
	)
	if liveControlEnabled {
		pauseCh = workflow.GetSignalChannel(ctx, SignalTaskPause)
		resumeCh = workflow.GetSignalChannel(ctx, SignalTaskResume)
		steerCh = workflow.GetSignalChannel(ctx, SignalTaskSteer)
	}
	maxPauseDuration := in.MaxPauseDuration
	if maxPauseDuration <= 0 {
		maxPauseDuration = defaultMaxPauseDuration
	}
	attemptLimit := maxAttempts
	hardMaxAttempts := maxAttempts + 2
	outerLoopVer := workflow.GetVersion(ctx, "repo-task-outer-loop-v1", workflow.DefaultVersion, 1)
	outerLoopEnabled := outerLoopVer != workflow.DefaultVersion
	archiveV2Ver := workflow.GetVersion(ctx, "repo-task-attempt-archive-v2", workflow.DefaultVersion, 1)
	archiveV2Enabled = archiveV2Ver != workflow.DefaultVersion
	l2MemoryEnabled := workflow.GetVersion(ctx, "repo-task-l2-failure-memory-v1", workflow.DefaultVersion, 1) != workflow.DefaultVersion
	var appliedHintMemoryIDs []string
	var attemptHistoricalHints string
	var promoteCh workflow.ReceiveChannel
	if archiveV2Enabled {
		promoteCh = workflow.GetSignalChannel(ctx, SignalTaskPromoteCell)
	}

	acceptSteer := func(sig TaskSteerSignal) bool {
		instr := strings.TrimSpace(sig.Instructions)
		if instr == "" {
			return false
		}
		if expected := strings.TrimSpace(sig.ExpectedHeadSHA); expected != "" && snap.HeadSHA != "" && expected != snap.HeadSHA {
			return false
		}
		if archiveEnabled {
			if fork := strings.TrimSpace(sig.ForkFromCell); fork != "" {
				if strings.EqualFold(fork, repair.RootCellID) {
					if hasPendingFork && !strings.EqualFold(pendingForkFromCell, repair.RootCellID) {
						pendingSteers = nil
					}
					pendingForkFromCell = repair.RootCellID
					pendingForkExpectedPatchSHA256 = ""
					hasPendingFork = true
				} else {
					target, ok := archive.ResolveCanonical(fork)
					if !ok || target.Status == repair.CellStaleBase ||
						(proof.BaseSHA != "" && strings.TrimSpace(target.Key.BaseSHA) != "" && strings.TrimSpace(target.Key.BaseSHA) != strings.TrimSpace(proof.BaseSHA)) {
						return false
					}
					if hasPendingFork && pendingForkFromCell != target.CellID {
						pendingSteers = nil
					}
					pendingForkFromCell = target.CellID
					pendingForkExpectedPatchSHA256 = target.PatchSHA256
					hasPendingFork = true
				}
			}
		}
		pendingSteers = append(pendingSteers, instr)
		return true
	}

	flushPendingSteers := func() {
		if len(pendingSteers) == 0 {
			return
		}
		if archiveEnabled {
			sum := sha256.Sum256([]byte(strings.Join(pendingSteers, "\n")))
			activeSteerSHA256 = hex.EncodeToString(sum[:])
		}
		appliedSteers = append(appliedSteers, pendingSteers...)
		pendingSteers = nil
	}

	drainControlSignalsBeforeMerge := func() (action string, reason string) {
		if !liveControlEnabled {
			return "", ""
		}
		var sigAbort AbortSignal
		if abortCh.ReceiveAsync(&sigAbort) || updAbortCh.ReceiveAsync(&sigAbort) {
			return "abort", strings.TrimSpace(sigAbort.Reason)
		}
		var sigPause PauseSignal
		if pauseCh.ReceiveAsync(&sigPause) || updPauseCh.ReceiveAsync(&sigPause) {
			r := strings.TrimSpace(sigPause.Reason)
			if r == "" {
				r = "operator_pause"
			}
			return "pause", r
		}
		var sigSteer TaskSteerSignal
		if steerCh.ReceiveAsync(&sigSteer) || updSteerCh.ReceiveAsync(&sigSteer) {
			if acceptSteer(sigSteer) {
				return "steer", "operator_steer"
			}
		}
		return "", ""
	}

	waitWhilePaused := func(fromState string, attempt int, reason string) (*RepoTaskResult, error) {
		pauseReason := strings.TrimSpace(reason)
		if pauseReason == "" {
			pauseReason = "operator_pause"
		}
		snap.PausedFrom = fromState
		snap.PauseReason = pauseReason
		snap.State = "PAUSED"
		snap.WaitingOn = "operator_resume"
		emitTrace(shortCtx, "PauseRun", "PAUSED", attempt, 0)

		timerCtx, cancelTimer := workflow.WithCancel(ctx)
		defer cancelTimer()
		pauseTimer := workflow.NewTimer(timerCtx, maxPauseDuration)

		var (
			resumed     bool
			aborted     bool
			abortReason string
			timedOut    bool
		)
		for !resumed && !aborted && !timedOut {
			sel := workflow.NewSelector(ctx)
			handleResume := func(c workflow.ReceiveChannel, _ bool) {
				var sig ResumeSignal
				c.Receive(ctx, &sig)
				if instr := strings.TrimSpace(sig.Instructions); instr != "" {
					if expected := strings.TrimSpace(sig.ExpectedHeadSHA); expected == "" || snap.HeadSHA == "" || expected == snap.HeadSHA {
						pendingSteers = append(pendingSteers, instr)
					}
				}
				if !sig.KeepWIP {
					stashedCheckpoint = nil
					snap.Checkpoint = nil
				}
				resumed = true
			}
			handleSteer := func(c workflow.ReceiveChannel, _ bool) {
				var sig TaskSteerSignal
				c.Receive(ctx, &sig)
				acceptSteer(sig)
			}
			handleAbort := func(c workflow.ReceiveChannel, _ bool) {
				var sig AbortSignal
				c.Receive(ctx, &sig)
				aborted = true
				abortReason = strings.TrimSpace(sig.Reason)
			}
			handleHandback := func(c workflow.ReceiveChannel, _ bool) {
				var sig ResumeSignal
				c.Receive(ctx, &sig)
				stashedCheckpoint = nil
				snap.Checkpoint = nil
				resumed = true
			}
			sel.AddReceive(resumeCh, handleResume)
			sel.AddReceive(updResumeCh, handleResume)
			sel.AddReceive(updHandbackCh, handleHandback)
			sel.AddReceive(steerCh, handleSteer)
			sel.AddReceive(updSteerCh, handleSteer)
			sel.AddReceive(abortCh, handleAbort)
			sel.AddReceive(updAbortCh, handleAbort)
			sel.AddFuture(pauseTimer, func(f workflow.Future) {
				if f.Get(ctx, nil) == nil {
					timedOut = true
				}
			})
			sel.AddReceive(ctx.Done(), func(c workflow.ReceiveChannel, _ bool) {
				c.Receive(ctx, nil)
				aborted = true
				abortReason = "workflow_cancelled"
			})
			sel.Select(ctx)
		}

		snap.PausedFrom = ""
		snap.PauseReason = ""
		snap.WaitingOn = ""

		if aborted {
			if abortReason == "" {
				abortReason = "cancelled"
			}
			traceCtx := shortCtx
			closeActCtx := vcsCloseCtx
			if ctx.Err() != nil {
				disconnCtx, _ := workflow.NewDisconnectedContext(ctx)
				traceCtx = workflow.WithActivityOptions(disconnCtx, shortOpts)
				closeActCtx = workflow.WithActivityOptions(disconnCtx, vcsCloseOpts)
			}
			snap.State = "CANCELLED"
			emitTrace(traceCtx, "CancelRun", "CANCELLED", attempt, 0)
			if snap.ChangeID != "" {
				_ = workflow.ExecuteActivity(closeActCtx, actRef.CloseChangeAndCleanup, activities.CloseChangeRequest{
					RepoPath: in.RepoPath,
					ChangeID: snap.ChangeID,
					Branch:   branchForCleanup(workingBranch),
					Reason:   abortReason,
				}).Get(closeActCtx, nil)
			}
			r := RepoTaskResult{RunID: in.Order.RunID, RepoPath: in.RepoPath, Outcome: "CANCELLED", ChangeID: snap.ChangeID, HeadSHA: snap.HeadSHA, Attempts: attempt, Reason: abortReason, Proof: proof}
			return &r, nil
		}

		if timedOut {
			if snap.ChangeID != "" && in.EffectiveTier >= converge.AutonomyTier1Scoped {
				_ = workflow.ExecuteActivity(vcsCtx, actRef.MarkChangeReady, activities.MarkChangeReadyRequest{
					RepoPath:    in.RepoPath,
					ChangeID:    snap.ChangeID,
					ReviewerIDs: in.ReviewerIDs,
				}).Get(ctx, nil)
				snap.State = "ESCALATED"
				emitTrace(shortCtx, "EscalateDraft", "ESCALATED", attempt, 0)
				r := RepoTaskResult{
					RunID:    in.Order.RunID,
					RepoPath: in.RepoPath,
					Outcome:  "ESCALATED",
					ChangeID: snap.ChangeID,
					HeadSHA:  snap.HeadSHA,
					Attempts: attempt,
					Reason:   "pause_timeout",
					Proof:    proof,
				}
				return &r, nil
			}
			if snap.ChangeID != "" {
				_ = workflow.ExecuteActivity(vcsCloseCtx, actRef.CloseChangeAndCleanup, activities.CloseChangeRequest{
					RepoPath: in.RepoPath,
					ChangeID: snap.ChangeID,
					Branch:   branchForCleanup(workingBranch),
					Reason:   "pause_timeout",
				}).Get(vcsCloseCtx, nil)
			}
			snap.State = "CANCELLED"
			emitTrace(shortCtx, "PauseTimeoutCancel", "CANCELLED", attempt, 0)
			r := RepoTaskResult{
				RunID:    in.Order.RunID,
				RepoPath: in.RepoPath,
				Outcome:  "CANCELLED",
				ChangeID: snap.ChangeID,
				HeadSHA:  snap.HeadSHA,
				Attempts: attempt,
				Reason:   "pause_timeout",
				Proof:    proof,
			}
			return &r, nil
		}

		if snap.ChangeID != "" && snap.HeadSHA != "" {
			var live converge.MergeState
			if err := workflow.ExecuteActivity(vcsCtx, actRef.GetLiveMergeState, activities.PollChangeStatusRequest{
				RepoPath: in.RepoPath,
				ChangeID: snap.ChangeID,
			}).Get(ctx, &live); err != nil {
				return nil, err
			}
			if live.ChangeHeadSHA != "" && live.ChangeHeadSHA != snap.HeadSHA {
				_ = workflow.ExecuteActivity(vcsCtx, actRef.MarkChangeReady, activities.MarkChangeReadyRequest{
					RepoPath:    in.RepoPath,
					ChangeID:    snap.ChangeID,
					ReviewerIDs: in.ReviewerIDs,
				}).Get(ctx, nil)
				snap.State = "ESCALATED"
				emitTrace(shortCtx, "EscalateDraft", "ESCALATED", attempt, 0)
				r := RepoTaskResult{
					RunID:    in.Order.RunID,
					RepoPath: in.RepoPath,
					Outcome:  "ESCALATED",
					ChangeID: snap.ChangeID,
					HeadSHA:  live.ChangeHeadSHA,
					Attempts: attempt,
					Reason:   "human_commit_detected_on_bot_branch",
					Proof:    proof,
				}
				return &r, nil
			}
		}

		if !in.CodemodOnly && in.Order.BudgetCentsUSD > 0 {
			if err := workflow.ExecuteActivity(shortCtx, actRef.RefreshTaskBudget, activities.TaskBudgetRequest{
				RunID:          in.Order.RunID,
				BudgetCentsUSD: in.Order.BudgetCentsUSD,
			}).Get(ctx, nil); err != nil {
				return nil, err
			}
		}

		snap.State = fromState
		emitTrace(shortCtx, "ResumeRun", fromState, attempt, 0)
		return nil, nil
	}

	acquireLease := func(purpose string) (uint64, string, error) {
		if err := workflow.ExecuteActivity(shortCtx, actRef.EnsureRepoLease, activities.EnsureRepoLeaseRequest{
			RepoPath:        in.RepoPath,
			LeaseWorkflowID: leaseWFID,
		}).Get(ctx, nil); err != nil {
			return 0, "", err
		}
		wfID := workflow.GetInfo(ctx).WorkflowExecution.ID
		leaseWaiterSeq++
		waiterSeq := leaseWaiterSeq
		acquireID := fmt.Sprintf("%s:%d", in.Order.RunID, waiterSeq)
		if err := workflow.SignalExternalWorkflow(ctx, leaseWFID, "", SignalAcquireLease, LeaseAcquireSignal{
			RequesterWorkflowID: wfID,
			Priority:            in.Order.Priority,
			Purpose:             purpose,
			AcquireID:           acquireID,
			WaiterSeq:           waiterSeq,
		}).Get(ctx, nil); err != nil {
			return 0, "", err
		}

		leaseReleaseV1 := workflow.GetVersion(ctx, "repo-task-lease-timeout-release-v1", workflow.DefaultVersion, 1) != workflow.DefaultVersion

		timerCtx, cancelTimer := workflow.WithCancel(ctx)
		defer cancelTimer()
		timer := workflow.NewTimer(timerCtx, leaseWaitTimeout)

		var (
			grant       LeaseGrant
			gotGrant    bool
			abortReason string
			aborted     bool
			timedOut    bool
		)
		for !gotGrant && !aborted && !timedOut {
			sel := workflow.NewSelector(ctx)
			sel.AddReceive(leaseGrantCh, func(c workflow.ReceiveChannel, _ bool) {
				var candidate LeaseGrant
				c.Receive(ctx, &candidate)
				if leaseReleaseV1 {
					if (candidate.AcquireID != "" && candidate.AcquireID != acquireID) ||
						(candidate.WaiterSeq != 0 && candidate.WaiterSeq != waiterSeq) {
						return
					}
				}
				grant = candidate
				gotGrant = true
			})
			handleAbort := func(c workflow.ReceiveChannel, _ bool) {
				var sig AbortSignal
				c.Receive(ctx, &sig)
				aborted = true
				abortReason = sig.Reason
			}
			sel.AddReceive(abortCh, handleAbort)
			sel.AddReceive(updAbortCh, handleAbort)
			sel.AddFuture(timer, func(f workflow.Future) {
				if f.Get(ctx, nil) == nil {
					timedOut = true
				}
			})
			sel.AddReceive(ctx.Done(), func(c workflow.ReceiveChannel, _ bool) {
				c.Receive(ctx, nil)
				aborted = true
				abortReason = "workflow_cancelled"
			})
			sel.Select(ctx)
		}
		if aborted {
			if leaseReleaseV1 {
				disconnCtx, cancel := workflow.NewDisconnectedContext(ctx)
				_ = workflow.SignalExternalWorkflow(disconnCtx, leaseWFID, "", SignalReleaseLease, LeaseReleaseSignal{
					RequesterWorkflowID: wfID,
					Epoch:               0,
					AcquireID:           acquireID,
					WaiterSeq:           waiterSeq,
				}).Get(disconnCtx, nil)
				cancel()
			}
			return 0, abortReason, temporal.NewCanceledError(abortReason)
		}
		if timedOut {
			if leaseReleaseV1 {
				disconnCtx, cancel := workflow.NewDisconnectedContext(ctx)
				_ = workflow.SignalExternalWorkflow(disconnCtx, leaseWFID, "", SignalReleaseLease, LeaseReleaseSignal{
					RequesterWorkflowID: wfID,
					Epoch:               0,
					AcquireID:           acquireID,
					WaiterSeq:           waiterSeq,
				}).Get(disconnCtx, nil)
				cancel()
			}
			return 0, "lease_acquire_timeout", fmt.Errorf("timed out waiting for repo write lease")
		}
		heldLease = true
		heldLeaseEpoch = grant.Epoch
		heldLeaseAcquireID = acquireID
		heldLeaseWaiterSeq = waiterSeq
		return grant.Epoch, "", nil
	}

	// Pre-flight kill switch & policy resolution.
	var flags activities.ControlFlags
	if err := workflow.ExecuteActivity(shortCtx, actRef.CheckControlFlags).Get(ctx, &flags); err != nil {
		return RepoTaskResult{}, err
	}
	if flags.Paused {
		res = RepoTaskResult{RunID: in.Order.RunID, RepoPath: in.RepoPath, Outcome: "CANCELLED", Reason: "factory_paused"}
		emitTrace(shortCtx, "CancelRun", "CANCELLED", 0, 0)
		return res, nil
	}

	// Pre-sandbox human-commit safety guard for fixup runs targeting an existing change request.
	if snap.ChangeID != "" && snap.HeadSHA != "" {
		var liveStart converge.MergeState
		if err := workflow.ExecuteActivity(vcsCtx, actRef.GetLiveMergeState, activities.PollChangeStatusRequest{
			RepoPath: in.RepoPath,
			ChangeID: snap.ChangeID,
		}).Get(ctx, &liveStart); err != nil {
			return RepoTaskResult{}, err
		}
		if liveStart.ChangeHeadSHA != "" && liveStart.ChangeHeadSHA != snap.HeadSHA {
			_ = workflow.ExecuteActivity(vcsCtx, actRef.MarkChangeReady, activities.MarkChangeReadyRequest{
				RepoPath:    in.RepoPath,
				ChangeID:    snap.ChangeID,
				ReviewerIDs: in.ReviewerIDs,
			}).Get(ctx, nil)
			snap.State = "ESCALATED"
			emitTrace(shortCtx, "EscalateDraft", "ESCALATED", 0, 0)
			res = RepoTaskResult{
				RunID:    in.Order.RunID,
				RepoPath: in.RepoPath,
				Outcome:  "ESCALATED",
				ChangeID: snap.ChangeID,
				HeadSHA:  liveStart.ChangeHeadSHA,
				Attempts: 0,
				Reason:   "human_commit_detected_on_bot_branch",
				Proof:    proof,
			}
			return res, nil
		}
	}

	var policy converge.RepoPolicy
	if err := workflow.ExecuteActivity(shortCtx, actRef.ResolveRepoPolicy, activities.ResolveRepoPolicyRequest{
		RepoPath: in.RepoPath,
	}).Get(ctx, &policy); err != nil {
		return RepoTaskResult{}, err
	}

	if !in.CodemodOnly && in.Order.BudgetCentsUSD > 0 {
		if err := workflow.ExecuteActivity(shortCtx, actRef.CreateTaskBudget, activities.TaskBudgetRequest{
			RunID:          in.Order.RunID,
			BudgetCentsUSD: in.Order.BudgetCentsUSD,
		}).Get(ctx, nil); err != nil {
			return RepoTaskResult{}, err
		}
		budgetCreated = true
	}

	var (
		lastDiagnostic string
		activeDriver   = in.Order.Driver
		activeModel    = in.Model
		activeRungID   string
		stuckDet       = repair.NewStuckLoopDetector(2)
		rebaseGuard    = NewRebaseGuard(DefaultMaxRebases)
	)
	var ladder *driver.EscalationLadder
	if len(in.EscalationRungs) > 0 {
		if custom, err := driver.NewEscalationLadder(in.EscalationRungs); err == nil {
			ladder = custom
		}
	}
	if ladder == nil {
		ladder = driver.DefaultLadder()
	}

	type ciWaitOutcome struct {
		aborted            bool
		abortMsg           string
		steeredInPublished bool
		ciDiag             string
		failDigest         string
		termRes            *RepoTaskResult
	}

	waitForCIAndReview := func(attempt int) (ciWaitOutcome, error) {
		var out ciWaitOutcome
		ciFinished := false
		ciPassed = false
		hasReview = false
		preserveReview := false
		ciRetriedThisAttempt := false
		useTransientCIRetry := workflow.GetVersion(ctx, "repo-task-transient-ci-retry", workflow.DefaultVersion, 1) != workflow.DefaultVersion
		reviewFailClosedV1 := workflow.GetVersion(ctx, "repo-task-review-failclosed-v1", workflow.DefaultVersion, 1) != workflow.DefaultVersion

		for {
			ciFinished = false
			ciPassed = false
			if !preserveReview || !strings.EqualFold(strings.TrimSpace(reviewDecision.ApprovedSHA), snap.HeadSHA) {
				hasReview = false
			}
			preserveReview = false
			out.ciDiag = ""
			out.failDigest = ""
			pausedInPublished := false
			pubPauseReason := ""
			var pendingPromote *PromoteCellSignal

			verifyDeadlineCtx, cancelVerifyDeadline := workflow.WithCancel(ctx)
			verifyDeadlineTimer := workflow.NewTimer(verifyDeadlineCtx, verifyTimeout)

			for (!ciFinished || (ciPassed && !hasReview)) && !out.aborted && !pausedInPublished && !out.steeredInPublished && pendingPromote == nil {
				pollCtx, cancelPoll := workflow.WithCancel(ctx)
				pollTimer := workflow.NewTimer(pollCtx, pollInterval)

				sel := workflow.NewSelector(ctx)
				sel.AddReceive(ciCh, func(c workflow.ReceiveChannel, _ bool) {
					var sig CIResultSignal
					c.Receive(ctx, &sig)
					cancelPoll()
					if sig.HeadSHA == "" || sig.HeadSHA == snap.HeadSHA {
						ciFinished = true
						ciPassed = sig.Passed
						if sig.SourceSHA != "" {
							ciSourceSHA = sig.SourceSHA
						} else {
							ciSourceSHA = snap.HeadSHA
						}
						out.ciDiag = sig.Diagnostic
						out.failDigest = sig.FailureDigest
					}
				})
				sel.AddReceive(reviewCh, func(c workflow.ReceiveChannel, _ bool) {
					var sig ReviewVerdictSignal
					c.Receive(ctx, &sig)
					cancelPoll()
					next := sig.Decision
					approvedSHA := strings.TrimSpace(next.ApprovedSHA)
					if !reviewFailClosedV1 {
						if approvedSHA != "" && !strings.EqualFold(approvedSHA, snap.HeadSHA) {
							return
						}
						if next.MergeConfidence == 0 && sig.PreserveConfidence &&
							reviewDecision.MergeConfidence > 0 &&
							strings.EqualFold(strings.TrimSpace(reviewDecision.ApprovedSHA), approvedSHA) {
							next.MergeConfidence = reviewDecision.MergeConfidence
							next.TruncatedDiff = reviewDecision.TruncatedDiff
						}
						reviewDecision = next
						hasReview = true
						return
					}
					// Fail closed: reject empty ApprovedSHA wildcard.
					if approvedSHA == "" || !strings.EqualFold(approvedSHA, snap.HeadSHA) {
						return
					}
					idemKey := strings.TrimSpace(sig.IdempotencyKey)
					if idemKey == "" {
						idemKey = strings.TrimSpace(next.IdempotencyKey)
					}
					if idemKey != "" {
						if _, dup := seenIdempotencyKeys[idemKey]; dup {
							return
						}
					}
					seq := sig.VerdictSeq
					if seq == 0 {
						seq = next.VerdictSeq
					}
					if seq > 0 && seq <= lastVerdictSeq {
						return
					}
					if next.MergeConfidence == 0 && sig.PreserveConfidence &&
						reviewDecision.MergeConfidence > 0 &&
						strings.EqualFold(strings.TrimSpace(reviewDecision.ApprovedSHA), approvedSHA) {
						next.MergeConfidence = reviewDecision.MergeConfidence
						next.TruncatedDiff = reviewDecision.TruncatedDiff
					}
					if seq > 0 {
						next.VerdictSeq = seq
						lastVerdictSeq = seq
					}
					if idemKey != "" {
						next.IdempotencyKey = idemKey
						seenIdempotencyKeys[idemKey] = struct{}{}
					}
					reviewDecision = next
					hasReview = true
				})
				handleAbort := func(c workflow.ReceiveChannel, _ bool) {
					var sig AbortSignal
					c.Receive(ctx, &sig)
					cancelPoll()
					out.aborted = true
					out.abortMsg = sig.Reason
				}
				sel.AddReceive(abortCh, handleAbort)
				sel.AddReceive(updAbortCh, handleAbort)
				if liveControlEnabled {
					handlePause := func(c workflow.ReceiveChannel, _ bool) {
						var sig PauseSignal
						c.Receive(ctx, &sig)
						cancelPoll()
						pausedInPublished = true
						pubPauseReason = strings.TrimSpace(sig.Reason)
					}
					handleSteer := func(c workflow.ReceiveChannel, _ bool) {
						var sig TaskSteerSignal
						c.Receive(ctx, &sig)
						if acceptSteer(sig) {
							cancelPoll()
							out.steeredInPublished = true
						}
					}
					sel.AddReceive(pauseCh, handlePause)
					sel.AddReceive(updPauseCh, handlePause)
					sel.AddReceive(steerCh, handleSteer)
					sel.AddReceive(updSteerCh, handleSteer)
				}
				if archiveV2Enabled {
					handlePromote := func(c workflow.ReceiveChannel, _ bool) {
						var sig PromoteCellSignal
						c.Receive(ctx, &sig)
						if strings.TrimSpace(sig.CellID) == "" {
							return
						}
						if expected := strings.TrimSpace(sig.ExpectedHeadSHA); expected != "" && snap.HeadSHA != "" && expected != snap.HeadSHA {
							return
						}
						cp := sig
						pendingPromote = &cp
						cancelPoll()
					}
					sel.AddReceive(promoteCh, handlePromote)
					sel.AddReceive(updPromoteCh, handlePromote)
				}
				sel.AddFuture(pollTimer, func(f workflow.Future) {
					if f.Get(ctx, nil) != nil {
						return
					}
					var polled activities.ChangeStatusResult
					if err := workflow.ExecuteActivity(vcsCtx, actRef.PollChangeStatus, activities.PollChangeStatusRequest{
						RepoPath: in.RepoPath,
						ChangeID: snap.ChangeID,
					}).Get(ctx, &polled); err == nil {
						if polled.CIFinished {
							ciFinished = true
							ciPassed = polled.CIGreen
							out.ciDiag = polled.CIDiagnostic
							out.failDigest = polled.CIFailureDigest
							if polled.LiveMergeState.CISourceSHA != "" {
								ciSourceSHA = polled.LiveMergeState.CISourceSHA
							} else {
								ciSourceSHA = snap.HeadSHA
							}
						}
						if polled.HasReviewDecision &&
							(!reviewFailClosedV1 ||
								(strings.TrimSpace(polled.Review.ApprovedSHA) != "" &&
									strings.EqualFold(strings.TrimSpace(polled.Review.ApprovedSHA), snap.HeadSHA))) {
							reviewDecision = polled.Review
							hasReview = true
						}
					}
				})
				sel.AddFuture(verifyDeadlineTimer, func(f workflow.Future) {
					if f.Get(ctx, nil) == nil {
						cancelPoll()
						out.aborted = true
						out.abortMsg = "verification_timeout"
					}
				})
				sel.AddReceive(ctx.Done(), func(c workflow.ReceiveChannel, _ bool) {
					c.Receive(ctx, nil)
					cancelPoll()
					out.aborted = true
					out.abortMsg = "workflow_cancelled"
				})
				sel.Select(ctx)
			}
			cancelVerifyDeadline()

			if pausedInPublished {
				if termRes, err := waitWhilePaused("PUBLISHED", attempt, pubPauseReason); err != nil {
					return out, err
				} else if termRes != nil {
					out.termRes = termRes
					return out, nil
				}
				if len(pendingSteers) > 0 {
					out.steeredInPublished = true
					break
				}
				preserveReview = true
				continue
			}
			if pendingPromote != nil {
				target, ok := archive.ResolveCanonical(pendingPromote.CellID)
				if !ok || target.Status == repair.CellStaleBase || target.Status == repair.CellDeadEnd || !target.InspectorOK || strings.TrimSpace(target.PatchURI) == "" {
					continue
				}
				var live converge.MergeState
				if err := workflow.ExecuteActivity(vcsCtx, actRef.GetLiveMergeState, activities.PollChangeStatusRequest{
					RepoPath: in.RepoPath,
					ChangeID: snap.ChangeID,
				}).Get(ctx, &live); err != nil {
					continue
				}
				if (live.ChangeHeadSHA != "" && live.ChangeHeadSHA != snap.HeadSHA) ||
					(live.LiveMainHeadSHA != "" && target.Key.BaseSHA != "" && live.LiveMainHeadSHA != target.Key.BaseSHA) {
					continue
				}
				ep, _, leaseErr := acquireLease("PUBLISHING")
				if leaseErr != nil || !heldLease {
					continue
				}
				snap.State = "PUBLISHING"
				emitTrace(shortCtx, "BeginPromoteCellReplace", "PUBLISHING", attempt, ep)
				var newHeadSHA string
				repErr := workflow.ExecuteActivity(vcsCtx, actRef.ReplaceBranchWithLease, activities.ReplaceBranchWithLeaseRequest{
					RepoPath:        in.RepoPath,
					Branch:          workingBranch,
					ExpectedHeadSHA: snap.HeadSHA,
					BaseSHA:         target.Key.BaseSHA,
					PatchURI:        target.PatchURI,
					PatchSHA256:     target.PatchSHA256,
				}).Get(ctx, &newHeadSHA)
				releaseLease(ctx)
				snap.State = "PUBLISHED"
				if repErr == nil && strings.TrimSpace(newHeadSHA) != "" {
					snap.HeadSHA = strings.TrimSpace(newHeadSHA)
					proof.HeadSHA = snap.HeadSHA
					proof.CISourceSHA = ""
					ciPassed = false
					ciSourceSHA = ""
					hasReview = false
					reviewDecision = converge.ReviewDecision{}
					lastFailureDigest = ""
					for _, prev := range archive.OrderedCells() {
						if prev.Status == repair.CellPublished && prev.CellID != target.CellID {
							demoted := prev
							demoted.Status = repair.CellCandidate
							_, _ = archive.Upsert(demoted)
						}
					}
					promoted := *target
					promoted.Status = repair.CellPublished
					promoted.PostCIStatus = "PENDING"
					if _, upErr := archive.Upsert(promoted); upErr == nil {
						if saved, found := archive.Get(promoted.CellID); found {
							currentCell = saved
						}
					}
					syncArchiveSnapshot()
				}
				emitTrace(shortCtx, "CommitPublishMR", "PUBLISHED", attempt, ep)
				continue
			}
			if out.aborted || out.steeredInPublished || ciPassed || !useTransientCIRetry || ciRetriedThisAttempt {
				break
			}
			var retried bool
			retryErr := workflow.ExecuteActivity(vcsCtx, actRef.TryRetryTransientCI, activities.RetryTransientCIRequest{
				RepoPath: in.RepoPath,
				ChangeID: snap.ChangeID,
				HeadSHA:  snap.HeadSHA,
			}).Get(ctx, &retried)
			if retryErr != nil || !retried {
				break
			}
			ciRetriedThisAttempt = true
		}
		return out, nil
	}

	startAttempt := 1
taskLoop:
	for {
		for attempt := startAttempt; attempt <= attemptLimit; attempt++ {
			snap.Attempts = attempt
			currentCell = nil

			if liveControlEnabled {
				var sigPause PauseSignal
				if pauseCh.ReceiveAsync(&sigPause) || updPauseCh.ReceiveAsync(&sigPause) {
					fromState := snap.State
					if fromState == "" || fromState == "PAUSED" {
						fromState = "INIT"
					}
					if termRes, err := waitWhilePaused(fromState, attempt-1, sigPause.Reason); err != nil {
						return RepoTaskResult{}, err
					} else if termRes != nil {
						return *termRes, nil
					}
				}
			}

			var (
				ws               activities.PrepareWorkspaceResult
				sbRes            converge.SandboxResult
				sbErr            error
				sbAborted        bool
				sbAbortWhy       string
				sbPreempted      bool
				resumedInBuild   bool
				dispatchCellKey  repair.CellKey
			)
			for {
				if liveControlEnabled {
					dispatchSeq++
				}
				if archiveEnabled && hasPendingFork {
					fork := strings.TrimSpace(pendingForkFromCell)
					expectedPatchSHA := strings.ToLower(strings.TrimSpace(pendingForkExpectedPatchSHA256))
					pendingForkFromCell = ""
					pendingForkExpectedPatchSHA256 = ""
					hasPendingFork = false
					stashedCheckpoint = nil
					snap.Checkpoint = nil
					if strings.EqualFold(fork, repair.RootCellID) {
						activeParentCellID = repair.RootCellID
						activeParentBaseSHA = ""
						activeParentPatchURI = ""
						activeParentPatchSHA256 = ""
						lastFailureDigest = ""
						lastDiagnostic = ""
						activeStrategy = repair.StrategyMinimalFix
						if in.CodemodOnly {
							activeStrategy = repair.StrategyCodemod
						}
					} else {
						target, ok := archive.ResolveCanonical(fork)
						if !ok || target.Status == repair.CellStaleBase ||
							(proof.BaseSHA != "" && strings.TrimSpace(target.Key.BaseSHA) != "" && strings.TrimSpace(target.Key.BaseSHA) != strings.TrimSpace(proof.BaseSHA)) ||
							(expectedPatchSHA != "" && strings.ToLower(strings.TrimSpace(target.PatchSHA256)) != expectedPatchSHA) {
							if snap.ChangeID != "" {
								_ = workflow.ExecuteActivity(vcsCtx, actRef.MarkChangeReady, activities.MarkChangeReadyRequest{
									RepoPath:    in.RepoPath,
									ChangeID:    snap.ChangeID,
									ReviewerIDs: in.ReviewerIDs,
								}).Get(ctx, nil)
							}
							snap.State = "ESCALATED"
							emitTrace(shortCtx, "EscalateDraft", "ESCALATED", attempt, 0)
							res = RepoTaskResult{
								RunID:    in.Order.RunID,
								RepoPath: in.RepoPath,
								Outcome:  "ESCALATED",
								ChangeID: snap.ChangeID,
								HeadSHA:  snap.HeadSHA,
								Attempts: attempt,
								Reason:   "fork_target_stale",
								Proof:    proof,
							}
							return res, nil
						}
						activeParentCellID = target.CellID
						activeParentBaseSHA = target.Key.BaseSHA
						activeParentPatchURI = target.PatchURI
						activeParentPatchSHA256 = target.PatchSHA256
					}
				}
				prepReq := activities.PrepareWorkspaceRequest{
					RunID:       in.Order.RunID,
					Attempt:     attempt,
					DispatchSeq: dispatchSeq,
					RepoPath:    in.RepoPath,
				}
				activeCheckpoint = nil
				resumedFromCheckpoint = false
				if useCheckpointInterrupt && stashedCheckpoint != nil {
					prepReq.BaseSHA = stashedCheckpoint.BaseSHA
					prepReq.ParentPatchURI = stashedCheckpoint.URI
					prepReq.ParentPatchSHA256 = stashedCheckpoint.SHA256
					activeCheckpoint = stashedCheckpoint
					resumedFromCheckpoint = true
					stashedCheckpoint = nil
					snap.Checkpoint = nil
				} else if archiveEnabled && activeParentCellID != repair.RootCellID && activeParentPatchURI != "" {
					prepReq.BaseSHA = activeParentBaseSHA
					prepReq.ParentPatchURI = activeParentPatchURI
					prepReq.ParentPatchSHA256 = activeParentPatchSHA256
				} else if snap.ChangeID != "" && snap.HeadSHA != "" {
					prepReq.BaseSHA = snap.HeadSHA
				}
				if err := workflow.ExecuteActivity(vcsCtx, actRef.PrepareWorkspace, prepReq).Get(ctx, &ws); err != nil {
					return RepoTaskResult{}, err
				}
				proof.BaseSHA = ws.BaseSHA
				if prepReq.BaseSHA == "" {
					proof.MainBaseSHA = ws.MainBaseSHA
				}
				if archiveEnabled {
					archive.InvalidateBaseSHA(ws.BaseSHA)
					syncArchiveSnapshot()
				}
				if ws.GraphSHA256 != "" || !ws.GraphGeneratedAt.IsZero() {
					lastGraphSHA256 = ws.GraphSHA256
					lastGraphGeneratedAt = ws.GraphGeneratedAt
					lastGraphStale = ws.GraphStale
				}

				flushPendingSteers()
				var cellKey repair.CellKey
				if archiveEnabled {
					fp := strings.TrimSpace(lastFailureDigest)
					if fp == "" {
						fp = repair.RootCellID
					}
					rung := strings.TrimSpace(activeRungID)
					if rung == "" {
						rung = strings.TrimSpace(activeModel)
					}
					cellKey = repair.CellKey{
						BaseSHA:      ws.BaseSHA,
						ParentCellID: activeParentCellID,
						Strategy:     activeStrategy,
						ModelRung:    rung,
						FailureFP:    fp,
						SteerSHA256:  activeSteerSHA256,
					}
					for range 4 {
						if !archive.IsDeadEnd(cellKey) {
							break
						}
						if nextStrat, ok := repair.NextStrategy(activeStrategy); ok && !in.CodemodOnly {
							activeStrategy = nextStrat
							cellKey.Strategy = nextStrat
							continue
						}
						if nextRung, ok := ladder.NextRung(activeRungID, activeDriver, activeModel); ok {
							activeDriver = nextRung.Driver
							activeModel = nextRung.Model
							activeRungID = nextRung.ID
							cellKey.ModelRung = nextRung.ID
							continue
						}
						break
					}
				}
				if !resumedInBuild {
					action := startBuildAction(attempt)
					if nextBuildIsPreempt {
						action = "PreemptSteer"
						nextBuildIsPreempt = false
					}
					snap.State = "BUILDING"
					emitTrace(shortCtx, action, "BUILDING", attempt, 0)
				}
				resumedInBuild = false

				useParallelExplore := archiveV2Enabled &&
					strings.EqualFold(strings.TrimSpace(policy.ArchiveMode), "explore_then_refine") &&
					!in.CodemodOnly &&
					attempt == 1 &&
					activeParentCellID == repair.RootCellID

				if useParallelExplore {
					seqA := dispatchSeq
					seqB := dispatchSeq + 1
					dispatchSeq = seqB
					var wsB activities.PrepareWorkspaceResult
					prepReqB := prepReq
					prepReqB.DispatchSeq = seqB
					prepReqB.BaseSHA = ws.BaseSHA
					if err := workflow.ExecuteActivity(vcsCtx, actRef.PrepareWorkspace, prepReqB).Get(ctx, &wsB); err != nil {
						return RepoTaskResult{}, err
					}
					stratA := repair.StrategyMinimalFix
					stratB := repair.StrategyTestFirst
					buildReq := func(seq int, w activities.PrepareWorkspaceResult, strat repair.StrategyKind) converge.SandboxRequest {
						r := converge.SandboxRequest{
							RunID:          in.Order.RunID,
							Attempt:        attempt,
							DispatchSeq:    seq,
							RepoPath:       in.RepoPath,
							BaseSHA:        w.BaseSHA,
							TarballURL:     w.TarballURL,
							UploadPatchURL:      w.UploadPatchURL,
							UploadMetaURL:       w.UploadMetaURL,
							UploadPatchRef:      w.UploadPatchRef,
							UploadMetaRef:       w.UploadMetaRef,
							UploadCheckpointRef: w.UploadCheckpointRef,
							CodemodOnly:         false,
							Driver:         activeDriver,
							Model:          activeModel,
							PoolRef:        in.SandboxPoolRef,
							Priority:       in.Order.Priority,
							Command:        buildAttemptCommandWithArchive(in, lastDiagnostic, attempt, appliedSteers, activeParentCellID, strat, true),
						}
						if strings.TrimSpace(policy.SandboxPreverifyCmd) != "" {
							r.PreverifyCmd = strings.TrimSpace(policy.SandboxPreverifyCmd)
							r.PreverifyMaxIterations = 2
							r.PreverifyTimeoutSeconds = 180
						}
						return r
					}
					sbCtxA, cancelA := workflow.WithCancel(sandboxCtx)
					sbCtxB, cancelB := workflow.WithCancel(sandboxCtx)
					futA := workflow.ExecuteActivity(sbCtxA, actRef.ExecuteSandbox, buildReq(seqA, ws, stratA))
					futB := workflow.ExecuteActivity(sbCtxB, actRef.ExecuteSandbox, buildReq(seqB, wsB, stratB))
					emitTrace(shortCtx, "DispatchCandidateCell", "BUILDING", attempt, 0)

					var (
						resA, resB     converge.SandboxResult
						errA, errB     error
						doneA, doneB   bool
						sbPaused       bool
						sbPauseReason  string
						sbCanceled     bool
					)
					sbAborted = false
					sbAbortWhy = ""
					sbPreempted = false
					cancelBoth := func() {
						sbCanceled = true
						cancelA()
						cancelB()
					}
					for !doneA || !doneB {
						sel := workflow.NewSelector(ctx)
						if !doneA {
							sel.AddFuture(futA, func(f workflow.Future) {
								errA = f.Get(ctx, &resA)
								doneA = true
							})
						}
						if !doneB {
							sel.AddFuture(futB, func(f workflow.Future) {
								errB = f.Get(ctx, &resB)
								doneB = true
							})
						}
						if !sbCanceled {
							handleAbort := func(c workflow.ReceiveChannel, _ bool) {
								var sig AbortSignal
								c.Receive(ctx, &sig)
								sbAborted = true
								sbAbortWhy = strings.TrimSpace(sig.Reason)
								cancelBoth()
							}
							sel.AddReceive(abortCh, handleAbort)
							sel.AddReceive(updAbortCh, handleAbort)
							if liveControlEnabled {
								handlePause := func(c workflow.ReceiveChannel, _ bool) {
									var sig PauseSignal
									c.Receive(ctx, &sig)
									sbPaused = true
									sbPauseReason = strings.TrimSpace(sig.Reason)
									cancelBoth()
								}
								sel.AddReceive(pauseCh, handlePause)
								sel.AddReceive(updPauseCh, handlePause)
							}
							sel.AddReceive(ctx.Done(), func(c workflow.ReceiveChannel, _ bool) {
								c.Receive(ctx, nil)
								sbAborted = true
								sbAbortWhy = "workflow_cancelled"
								cancelBoth()
							})
						}
						sel.Select(ctx)
					}
					cancelA()
					cancelB()

					if sbAborted || (!sbPaused && temporal.IsCanceledError(errA) && temporal.IsCanceledError(errB)) {
						sbErr = errA
						break
					}
					if sbPaused {
						if termRes, err := waitWhilePaused("BUILDING", attempt, sbPauseReason); err != nil {
							return RepoTaskResult{}, err
						} else if termRes != nil {
							return *termRes, nil
						}
						resumedInBuild = true
						continue
					}

					rung := strings.TrimSpace(activeRungID)
					if rung == "" {
						rung = strings.TrimSpace(activeModel)
					}
					resByCell := make(map[string]converge.SandboxResult, 2)
					recordParallel := func(seq int, strat repair.StrategyKind, r converge.SandboxResult, e error) {
						k := repair.CellKey{
							BaseSHA:      ws.BaseSHA,
							ParentCellID: activeParentCellID,
							Strategy:     strat,
							ModelRung:    rung,
							FailureFP:    cellKey.FailureFP,
							SteerSHA256:  activeSteerSHA256,
						}
						c := repair.AttemptCell{
							Key:         k,
							DispatchSeq: seq,
							Status:      repair.CellCandidate,
						}
						if e != nil {
							c.Status = repair.CellInfraFailed
						} else {
							c.PatchURI = r.PatchURI
							c.PatchSHA256 = r.PatchSHA256
							c.InspectorOK = true
							resByCell[k.CanonicalID()] = r
						}
						_, _ = archive.Upsert(c)
					}
					recordParallel(seqA, stratA, resA, errA)
					recordParallel(seqB, stratB, resB, errB)
					syncArchiveSnapshot()

					ranked := archive.RankCandidates()
					if len(ranked) > 0 {
						winner := ranked[0]
						activeStrategy = winner.Key.Strategy
						dispatchCellKey = winner.Key
						currentCell = winner
						sbRes = resByCell[winner.CellID]
						sbErr = nil
					} else {
						dispatchCellKey = cellKey
						if errA != nil {
							sbErr = errA
						} else {
							sbErr = errB
						}
					}
					break
				}

				sbCtx, cancelSB := workflow.WithCancel(sandboxCtx)
				attemptHistoricalHints = ""
				if l2MemoryEnabled && attempt > 1 && !in.CodemodOnly && strings.TrimSpace(lastDiagnostic) != "" {
					var hintRes activities.LookupFailureHintsResult
					hintErr := workflow.ExecuteActivity(shortCtx, actRef.LookupFailureHints, activities.LookupFailureHintsRequest{
						DataRegion:        strings.TrimSpace(in.Order.DataRegion),
						RepoPath:          in.RepoPath,
						ToolName:          "ci",
						RawDiagnostic:     lastDiagnostic,
						LockfileMajorHash: "default",
						MaxTokens:         index.DefaultHistoricalHintsMaxTokens,
					}).Get(ctx, &hintRes)
					if hintErr != nil {
						workflow.GetLogger(ctx).Warn("l2 failure memory lookup failed", "error", hintErr)
						appliedHintMemoryIDs = nil
					} else if strings.TrimSpace(hintRes.HintsBlock) != "" {
						attemptHistoricalHints = hintRes.HintsBlock
						appliedHintMemoryIDs = hintRes.MemoryIDs
					} else {
						appliedHintMemoryIDs = nil
					}
				} else if l2MemoryEnabled {
					appliedHintMemoryIDs = nil
				}
				sbCmd := buildAttemptCommandWithArchive(in, lastDiagnostic, attempt, appliedSteers, activeParentCellID, activeStrategy, archiveEnabled)
				sbCmd = appendHistoricalHintsTail(sbCmd, attemptHistoricalHints)
				if resumedFromCheckpoint && !in.CodemodOnly {
					sbCmd = strings.TrimSpace(sbCmd) + "\n# Resumed from paused checkpoint:\nA validated wip.patch from your prior paused attempt is already applied in the working tree. Review git diff and continue from this state."
				}
				sbReq := converge.SandboxRequest{
					RunID:               in.Order.RunID,
					Attempt:             attempt,
					DispatchSeq:         dispatchSeq,
					RepoPath:            in.RepoPath,
					BaseSHA:             proof.BaseSHA,
					TarballURL:          ws.TarballURL,
					UploadPatchURL:      ws.UploadPatchURL,
					UploadMetaURL:       ws.UploadMetaURL,
					UploadCheckpointURL: ws.UploadCheckpointURL,
					UploadPatchRef:      ws.UploadPatchRef,
					UploadMetaRef:       ws.UploadMetaRef,
					UploadCheckpointRef: ws.UploadCheckpointRef,
					CodemodOnly:         in.CodemodOnly,
					Driver:              activeDriver,
					Model:               activeModel,
					PoolRef:             in.SandboxPoolRef,
					Priority:            in.Order.Priority,
					Command:             sbCmd,
				}
				if !in.CodemodOnly && strings.TrimSpace(policy.SandboxPreverifyCmd) != "" {
					sbReq.PreverifyCmd = strings.TrimSpace(policy.SandboxPreverifyCmd)
					sbReq.PreverifyMaxIterations = 2
					sbReq.PreverifyTimeoutSeconds = 180
				}
				dispatchCellKey = cellKey
				sbFuture := workflow.ExecuteActivity(sbCtx, actRef.ExecuteSandbox, sbReq)

				sbRes = converge.SandboxResult{}
				sbErr = nil
				sbAborted = false
				sbAbortWhy = ""
				sbPreempted = false
				var (
					sbSettled                  bool
					sbPaused                   bool
					sbPauseReason              string
					sbCanceled                 bool
					pendingCheckpointInterrupt bool
					graceTimerActive           bool
					graceCtx                   workflow.Context
					cancelGrace                workflow.CancelFunc
					graceTimer                 workflow.Future
				)
				const checkpointGraceDuration = 45 * time.Second
				for !sbSettled {
					sel := workflow.NewSelector(ctx)
					sel.AddFuture(sbFuture, func(f workflow.Future) {
						sbErr = f.Get(ctx, &sbRes)
						sbSettled = true
					})
					if graceTimerActive {
						sel.AddFuture(graceTimer, func(f workflow.Future) {
							if f.Get(ctx, nil) == nil && !sbSettled {
								graceTimerActive = false
								cancelSB()
							}
						})
					}
					if !sbCanceled {
						handleAbort := func(c workflow.ReceiveChannel, _ bool) {
							var sig AbortSignal
							c.Receive(ctx, &sig)
							sbAborted = true
							sbCanceled = true
							sbAbortWhy = strings.TrimSpace(sig.Reason)
							cancelSB()
						}
						sel.AddReceive(abortCh, handleAbort)
						sel.AddReceive(updAbortCh, handleAbort)
						if liveControlEnabled {
							handlePause := func(c workflow.ReceiveChannel, _ bool) {
								var sig PauseSignal
								c.Receive(ctx, &sig)
								sbPaused = true
								sbCanceled = true
								sbPauseReason = strings.TrimSpace(sig.Reason)
								if useCheckpointInterrupt && sig.PreserveCheckpoint && strings.TrimSpace(ws.UploadCheckpointURL) != "" {
									pendingCheckpointInterrupt = true
								} else {
									cancelSB()
								}
							}
							handleSteer := func(c workflow.ReceiveChannel, _ bool) {
								var sig TaskSteerSignal
								c.Receive(ctx, &sig)
								if acceptSteer(sig) && sig.PreemptCurrent {
									sbPreempted = true
									sbCanceled = true
									if useCheckpointInterrupt && sig.PreserveCheckpoint && strings.TrimSpace(ws.UploadCheckpointURL) != "" {
										pendingCheckpointInterrupt = true
									} else {
										cancelSB()
									}
								}
							}
							sel.AddReceive(pauseCh, handlePause)
							sel.AddReceive(updPauseCh, handlePause)
							sel.AddReceive(steerCh, handleSteer)
							sel.AddReceive(updSteerCh, handleSteer)
						}
						sel.AddReceive(ctx.Done(), func(c workflow.ReceiveChannel, _ bool) {
							c.Receive(ctx, nil)
							sbAborted = true
							sbCanceled = true
							sbAbortWhy = "workflow_cancelled"
							cancelSB()
						})
					}
					sel.Select(ctx)
					if pendingCheckpointInterrupt && !sbSettled {
						pendingCheckpointInterrupt = false
						var supported bool
						intErr := workflow.ExecuteActivity(sandboxShortCtx, actRef.InterruptSandbox, activities.InterruptSandboxRequest{
							RunID:       in.Order.RunID,
							Attempt:     attempt,
							DispatchSeq: dispatchSeq,
							Mode:        "checkpoint",
						}).Get(ctx, &supported)
						if intErr == nil && supported {
							graceCtx, cancelGrace = workflow.WithCancel(ctx)
							graceTimer = workflow.NewTimer(graceCtx, checkpointGraceDuration)
							graceTimerActive = true
						} else {
							cancelSB()
						}
					}
				}
				if cancelGrace != nil {
					cancelGrace()
				}
				cancelSB()

				if useCheckpointInterrupt && (sbPaused || sbPreempted) && sbRes.Checkpointed &&
					strings.TrimSpace(sbRes.CheckpointURI) != "" && strings.TrimSpace(sbRes.CheckpointSHA256) != "" {
					var chkVal activities.ValidateCheckpointResult
					valErr := workflow.ExecuteActivity(vcsCtx, actRef.ValidateCheckpoint, activities.ValidateCheckpointRequest{
						RepoPath:       in.RepoPath,
						CheckpointURI:  sbRes.CheckpointURI,
						ExpectedSHA256: sbRes.CheckpointSHA256,
					}).Get(ctx, &chkVal)
					if valErr == nil && chkVal.Valid {
						stashedCheckpoint = &CheckpointSummary{
							URI:          sbRes.CheckpointURI,
							SHA256:       sbRes.CheckpointSHA256,
							BaseSHA:      ws.BaseSHA,
							DiffBytes:    chkVal.DiffBytes,
							FilesChanged: chkVal.FilesChanged,
						}
						snap.Checkpoint = stashedCheckpoint
					} else {
						stashedCheckpoint = nil
						snap.Checkpoint = nil
					}
				}

				if sbAborted || (!sbPaused && !sbPreempted && temporal.IsCanceledError(sbErr)) {
					break
				}
				if sbPaused {
					if termRes, err := waitWhilePaused("BUILDING", attempt, sbPauseReason); err != nil {
						return RepoTaskResult{}, err
					} else if termRes != nil {
						return *termRes, nil
					}
					resumedInBuild = true
					continue
				}
				break
			}

			if sbAborted || (!sbPreempted && temporal.IsCanceledError(sbErr)) {
				reason := sbAbortWhy
				if reason == "" {
					reason = "cancelled"
				}
				traceCtx := shortCtx
				closeActCtx := vcsCloseCtx
				if ctx.Err() != nil {
					disconnCtx, _ := workflow.NewDisconnectedContext(ctx)
					traceCtx = workflow.WithActivityOptions(disconnCtx, shortOpts)
					closeActCtx = workflow.WithActivityOptions(disconnCtx, vcsCloseOpts)
				}
				snap.State = "CANCELLED"
				emitTrace(traceCtx, "CancelRun", "CANCELLED", attempt, 0)
				if snap.ChangeID != "" {
					_ = workflow.ExecuteActivity(closeActCtx, actRef.CloseChangeAndCleanup, activities.CloseChangeRequest{
						RepoPath: in.RepoPath,
						ChangeID: snap.ChangeID,
						Branch:   branchForCleanup(workingBranch),
						Reason:   reason,
					}).Get(closeActCtx, nil)
				}
				res = RepoTaskResult{
					RunID:    in.Order.RunID,
					RepoPath: in.RepoPath,
					Outcome:  "CANCELLED",
					ChangeID: snap.ChangeID,
					HeadSHA:  snap.HeadSHA,
					Attempts: attempt,
					Reason:   reason,
					Proof:    proof,
				}
				return res, nil
			}
			if sbPreempted {
				ciPassed = false
				ciSourceSHA = ""
				hasReview = false
				reviewDecision = converge.ReviewDecision{}
				lastFailureDigest = ""
				if attempt < hardMaxAttempts {
					if !in.CodemodOnly && in.Order.BudgetCentsUSD > 0 {
						if err := workflow.ExecuteActivity(shortCtx, actRef.RefreshTaskBudget, activities.TaskBudgetRequest{
							RunID:          in.Order.RunID,
							BudgetCentsUSD: in.Order.BudgetCentsUSD,
						}).Get(ctx, nil); err != nil {
							return RepoTaskResult{}, err
						}
					}
					if attempt+1 > attemptLimit {
						attemptLimit = attempt + 1
						if attemptLimit > hardMaxAttempts {
							attemptLimit = hardMaxAttempts
						}
					}
					nextBuildIsPreempt = true
					continue
				}
				if snap.ChangeID != "" {
					_ = workflow.ExecuteActivity(vcsCtx, actRef.MarkChangeReady, activities.MarkChangeReadyRequest{
						RepoPath:    in.RepoPath,
						ChangeID:    snap.ChangeID,
						ReviewerIDs: in.ReviewerIDs,
					}).Get(ctx, nil)
				}
				snap.State = "ESCALATED"
				emitTrace(shortCtx, "EscalateDraft", "ESCALATED", attempt, 0)
				res = RepoTaskResult{
					RunID:    in.Order.RunID,
					RepoPath: in.RepoPath,
					Outcome:  "ESCALATED",
					ChangeID: snap.ChangeID,
					HeadSHA:  snap.HeadSHA,
					Attempts: attempt,
					Reason:   "max_repair_attempts_exceeded",
					Proof:    proof,
				}
				return res, nil
			}
			if sbErr != nil {
				if archiveEnabled {
					status := repair.CellInfraFailed
					if isSandboxExitError(sbErr) {
						status = repair.CellDeadEnd
					}
					_, upErr := archive.Upsert(repair.AttemptCell{
						Key:         dispatchCellKey,
						DispatchSeq: dispatchSeq,
						Status:      status,
					})
					syncArchiveSnapshot()
					if status == repair.CellInfraFailed && errors.Is(upErr, repair.ErrInfraRetryExceeded) {
						if snap.ChangeID != "" {
							_ = workflow.ExecuteActivity(vcsCtx, actRef.MarkChangeReady, activities.MarkChangeReadyRequest{
								RepoPath:    in.RepoPath,
								ChangeID:    snap.ChangeID,
								ReviewerIDs: in.ReviewerIDs,
							}).Get(ctx, nil)
						}
						snap.State = "ESCALATED"
						emitTrace(shortCtx, "EscalateDraft", "ESCALATED", attempt, 0)
						res = RepoTaskResult{
							RunID:    in.Order.RunID,
							RepoPath: in.RepoPath,
							Outcome:  "ESCALATED",
							ChangeID: snap.ChangeID,
							HeadSHA:  snap.HeadSHA,
							Attempts: attempt,
							Reason:   "max_repair_attempts_exceeded",
							Proof:    proof,
						}
						return res, nil
					}
				}
				lastFailureDigest = fmt.Sprintf("sandbox_err_%d", attempt)
				lastDiagnostic = sbErr.Error()
				continue
			}

			snap.State = "VERIFYING"
			emitTrace(shortCtx, "FinishBuildAndTriggerCI", "VERIFYING", attempt, 0)

			if snap.ChangeID != "" && snap.HeadSHA != "" {
				var liveBeforePush converge.MergeState
				if err := workflow.ExecuteActivity(vcsCtx, actRef.GetLiveMergeState, activities.PollChangeStatusRequest{
					RepoPath: in.RepoPath,
					ChangeID: snap.ChangeID,
				}).Get(ctx, &liveBeforePush); err != nil {
					return RepoTaskResult{}, err
				}
				if liveBeforePush.ChangeHeadSHA != "" && liveBeforePush.ChangeHeadSHA != snap.HeadSHA {
					_ = workflow.ExecuteActivity(vcsCtx, actRef.MarkChangeReady, activities.MarkChangeReadyRequest{
						RepoPath:    in.RepoPath,
						ChangeID:    snap.ChangeID,
						ReviewerIDs: in.ReviewerIDs,
					}).Get(ctx, nil)
					snap.State = "ESCALATED"
					emitTrace(shortCtx, "EscalateDraft", "ESCALATED", attempt, 0)
					res = RepoTaskResult{
						RunID:    in.Order.RunID,
						RepoPath: in.RepoPath,
						Outcome:  "ESCALATED",
						ChangeID: snap.ChangeID,
						HeadSHA:  liveBeforePush.ChangeHeadSHA,
						Attempts: attempt,
						Reason:   "human_commit_detected_on_bot_branch",
						Proof:    proof,
					}
					return res, nil
				}
			}

			if in.EnablePrePushCritic && !in.CodemodOnly && strings.TrimSpace(sbRes.PatchURI) != "" &&
				workflow.GetVersion(ctx, "repo-task-pre-push-critic-v1", workflow.DefaultVersion, 1) != workflow.DefaultVersion {
				criticMaxCost := 0
				if in.Order.BudgetCentsUSD > 0 {
					criticMaxCost = in.Order.BudgetCentsUSD - proof.SpendCentsUSD
					if criticMaxCost <= 0 {
						if archiveEnabled {
							_, _ = archive.Upsert(repair.AttemptCell{
								Key:         dispatchCellKey,
								DispatchSeq: dispatchSeq,
								PatchURI:    sbRes.PatchURI,
								PatchSHA256: sbRes.PatchSHA256,
								InspectorOK: false,
								Status:      repair.CellDeadEnd,
							})
							syncArchiveSnapshot()
						}
						if snap.ChangeID != "" {
							if err := workflow.ExecuteActivity(vcsCtx, actRef.MarkChangeReady, activities.MarkChangeReadyRequest{
								RepoPath:    in.RepoPath,
								ChangeID:    snap.ChangeID,
								ReviewerIDs: in.ReviewerIDs,
							}).Get(ctx, nil); err != nil {
								return RepoTaskResult{}, err
							}
						}
						snap.State = "ESCALATED"
						emitTrace(shortCtx, "EscalateDraft", "ESCALATED", attempt, 0)
						res = RepoTaskResult{
							RunID:    in.Order.RunID,
							RepoPath: in.RepoPath,
							Outcome:  "ESCALATED",
							ChangeID: snap.ChangeID,
							HeadSHA:  snap.HeadSHA,
							Attempts: attempt,
							Reason:   "budget_exhausted",
							Proof:    proof,
						}
						return res, nil
					}
				}
				criticReq := activities.EvaluateDiffCriticRequest{
					RunID:            in.Order.RunID,
					RepoPath:         in.RepoPath,
					PatchURI:         sbRes.PatchURI,
					BuilderModel:     activeModel,
					CriticModel:      in.CriticModel,
					WorkOrderSummary: in.Order.IntentSummary,
					SkillRules:       in.SkillRules,
					MaxCostCents:     criticMaxCost,
				}
				if activeCheckpoint != nil {
					criticReq.ParentPatchURI = activeCheckpoint.URI
				} else if archiveEnabled && activeParentCellID != repair.RootCellID && activeParentPatchURI != "" {
					criticReq.ParentPatchURI = activeParentPatchURI
				}
				var criticRes activities.EvaluateDiffCriticResult
				if err := workflow.ExecuteActivity(criticCtx, actRef.EvaluateDiffCritic, criticReq).Get(ctx, &criticRes); err != nil {
					var timeoutErr *temporal.TimeoutError
					var appErr *temporal.ApplicationError
					criticDegradeV1 := workflow.GetVersion(ctx, "repo-task-critic-degrade-v1", workflow.DefaultVersion, 1) != workflow.DefaultVersion
					if criticDegradeV1 && (errors.As(err, &timeoutErr) || errors.As(err, &appErr)) {
						workflow.GetLogger(ctx).Warn("pre-push critic terminated with error; degrading to skipped",
							"runId", in.Order.RunID, "error", err)
						criticRes = activities.EvaluateDiffCriticResult{
							Skipped:    true,
							SkipReason: fmt.Sprintf("critic_terminal_error:%s", err.Error()),
						}
					} else {
						return RepoTaskResult{}, err
					}
				}
				proof.SpendCentsUSD += criticRes.CostCents
				if criticRes.Skipped {
					if reason := strings.TrimSpace(criticRes.SkipReason); reason != "" {
						workflow.GetLogger(ctx).Warn("pre-push critic skipped", "runId", in.Order.RunID, "reason", reason)
					} else {
						workflow.GetLogger(ctx).Warn("pre-push critic skipped: no DiffCritic configured or no critic model", "runId", in.Order.RunID)
					}
				}
				if !criticRes.Skipped && !criticRes.Approved {
					if archiveEnabled {
						_, _ = archive.Upsert(repair.AttemptCell{
							Key:         dispatchCellKey,
							DispatchSeq: dispatchSeq,
							PatchURI:    sbRes.PatchURI,
							PatchSHA256: sbRes.PatchSHA256,
							InspectorOK: false,
							SpendCents:  proof.SpendCentsUSD,
							Status:      repair.CellDeadEnd,
						})
						syncArchiveSnapshot()
					}
					if strings.TrimSpace(criticRes.Feedback) != "" {
						lastDiagnostic = criticRes.Feedback
					} else {
						lastDiagnostic = "Pre-push critic rejected patch with blocking findings."
					}
					budgetRemaining := in.Order.BudgetCentsUSD <= 0 || proof.SpendCentsUSD < in.Order.BudgetCentsUSD
					if workflow.GetVersion(ctx, "repo-task-prepush-stuck-digest-v1", workflow.DefaultVersion, 1) == workflow.DefaultVersion {
						lastFailureDigest = fmt.Sprintf("critic_rejected_%d", attempt)
						if attempt < attemptLimit && budgetRemaining {
							continue
						}
					} else {
						digest, blockingItems := prePushFailureDigest("critic", lastDiagnostic)
						_, stuck := stuckDet.Record(repair.FailurePacket{
							RunID:      in.Order.RunID,
							Attempt:    attempt,
							Job:        "critic",
							Diagnostic: strings.Join(blockingItems, "\n"),
						})
						if digest != "" {
							if _, seen := seenFailureDigests[digest]; seen {
								stuck = true
							}
							seenFailureDigests[digest] = struct{}{}
						}
						lastFailureDigest = digest
						if attempt < attemptLimit && budgetRemaining && !stuck {
							continue
						}
					}
					escReason := "critic_blocking_findings"
					if !budgetRemaining {
						escReason = "budget_exhausted"
					}
					if snap.ChangeID != "" {
						if err := workflow.ExecuteActivity(vcsCtx, actRef.MarkChangeReady, activities.MarkChangeReadyRequest{
							RepoPath:    in.RepoPath,
							ChangeID:    snap.ChangeID,
							ReviewerIDs: in.ReviewerIDs,
						}).Get(ctx, nil); err != nil {
							return RepoTaskResult{}, err
						}
					}
					snap.State = "ESCALATED"
					emitTrace(shortCtx, "EscalateDraft", "ESCALATED", attempt, 0)
					res = RepoTaskResult{
						RunID:    in.Order.RunID,
						RepoPath: in.RepoPath,
						Outcome:  "ESCALATED",
						ChangeID: snap.ChangeID,
						HeadSHA:  snap.HeadSHA,
						Attempts: attempt,
						Reason:   escReason,
						Proof:    proof,
					}
					return res, nil
				}
			}

			var holdoutOK *bool
			if strings.TrimSpace(in.HoldoutBundleRef) != "" &&
				!strings.EqualFold(strings.TrimSpace(in.HoldoutStage), "post_preview") &&
				!in.CodemodOnly &&
				strings.TrimSpace(sbRes.PatchURI) != "" &&
				workflow.GetVersion(ctx, "repo-task-pre-push-holdout-v1", workflow.DefaultVersion, 1) != workflow.DefaultVersion {
				if in.Order.BudgetCentsUSD > 0 && proof.SpendCentsUSD >= in.Order.BudgetCentsUSD {
					if archiveEnabled {
						_, _ = archive.Upsert(repair.AttemptCell{
							Key:         dispatchCellKey,
							DispatchSeq: dispatchSeq,
							PatchURI:    sbRes.PatchURI,
							PatchSHA256: sbRes.PatchSHA256,
							InspectorOK: false,
							SpendCents:  proof.SpendCentsUSD,
							Status:      repair.CellDeadEnd,
						})
						syncArchiveSnapshot()
					}
					if snap.ChangeID != "" {
						if err := workflow.ExecuteActivity(vcsCtx, actRef.MarkChangeReady, activities.MarkChangeReadyRequest{
							RepoPath:    in.RepoPath,
							ChangeID:    snap.ChangeID,
							ReviewerIDs: in.ReviewerIDs,
						}).Get(ctx, nil); err != nil {
							return RepoTaskResult{}, err
						}
					}
					snap.State = "ESCALATED"
					emitTrace(shortCtx, "EscalateDraft", "ESCALATED", attempt, 0)
					res = RepoTaskResult{
						RunID:    in.Order.RunID,
						RepoPath: in.RepoPath,
						Outcome:  "ESCALATED",
						ChangeID: snap.ChangeID,
						HeadSHA:  snap.HeadSHA,
						Attempts: attempt,
						Reason:   "budget_exhausted",
						Proof:    proof,
					}
					return res, nil
				}
				holdoutReq := activities.EvaluateHoldoutRequest{
					RunID:               in.Order.RunID,
					RepoPath:            in.RepoPath,
					BaseSHA:             proof.BaseSHA,
					PatchURI:            sbRes.PatchURI,
					HoldoutBundleRef:    in.HoldoutBundleRef,
					HoldoutBundleSHA256: in.HoldoutBundleSHA256,
					MaxFeedbackBytes:    holdout.DefaultMaxSanitizedFeedbackBytes,
				}
				if activeCheckpoint != nil {
					holdoutReq.ParentPatchURI = activeCheckpoint.URI
				} else if archiveEnabled && activeParentCellID != repair.RootCellID && activeParentPatchURI != "" {
					holdoutReq.ParentPatchURI = activeParentPatchURI
				}
				var holdoutRes activities.EvaluateHoldoutResult
				if err := workflow.ExecuteActivity(holdoutCtx, actRef.EvaluateHoldout, holdoutReq).Get(ctx, &holdoutRes); err != nil {
					return RepoTaskResult{}, err
				}
				proof.SpendCentsUSD += holdoutRes.CostCents
				if !holdoutRes.Skipped {
					passed := holdoutRes.Passed
					holdoutOK = &passed
					if !holdoutRes.Passed {
						if archiveEnabled {
							_, _ = archive.Upsert(repair.AttemptCell{
								Key:         dispatchCellKey,
								DispatchSeq: dispatchSeq,
								PatchURI:    sbRes.PatchURI,
								PatchSHA256: sbRes.PatchSHA256,
								InspectorOK: false,
								HoldoutOK:   &passed,
								SpendCents:  proof.SpendCentsUSD,
								Status:      repair.CellDeadEnd,
							})
							syncArchiveSnapshot()
						}
						if strings.TrimSpace(holdoutRes.Feedback) != "" {
							lastDiagnostic = holdoutRes.Feedback
						} else {
							lastDiagnostic = "Holdout oracle verification failed."
						}
						budgetRemaining := in.Order.BudgetCentsUSD <= 0 || proof.SpendCentsUSD < in.Order.BudgetCentsUSD
						if workflow.GetVersion(ctx, "repo-task-prepush-stuck-digest-v1", workflow.DefaultVersion, 1) == workflow.DefaultVersion {
							lastFailureDigest = fmt.Sprintf("holdout_failed_%d", attempt)
							if attempt < attemptLimit && budgetRemaining {
								continue
							}
						} else {
							digest, holdoutItems := prePushFailureDigest("holdout", lastDiagnostic)
							_, stuck := stuckDet.Record(repair.FailurePacket{
								RunID:      in.Order.RunID,
								Attempt:    attempt,
								Job:        "holdout",
								Diagnostic: strings.Join(holdoutItems, "\n"),
							})
							if digest != "" {
								if _, seen := seenFailureDigests[digest]; seen {
									stuck = true
								}
								seenFailureDigests[digest] = struct{}{}
							}
							lastFailureDigest = digest
							if attempt < attemptLimit && budgetRemaining && !stuck {
								continue
							}
						}
						escReason := "holdout_verification_failed"
						if !budgetRemaining {
							escReason = "budget_exhausted"
						}
						if snap.ChangeID != "" {
							if err := workflow.ExecuteActivity(vcsCtx, actRef.MarkChangeReady, activities.MarkChangeReadyRequest{
								RepoPath:    in.RepoPath,
								ChangeID:    snap.ChangeID,
								ReviewerIDs: in.ReviewerIDs,
							}).Get(ctx, nil); err != nil {
								return RepoTaskResult{}, err
							}
						}
						snap.State = "ESCALATED"
						emitTrace(shortCtx, "EscalateDraft", "ESCALATED", attempt, 0)
						res = RepoTaskResult{
							RunID:    in.Order.RunID,
							RepoPath: in.RepoPath,
							Outcome:  "ESCALATED",
							ChangeID: snap.ChangeID,
							HeadSHA:  snap.HeadSHA,
							Attempts: attempt,
							Reason:   escReason,
							Proof:    proof,
						}
						return res, nil
					}
				}
			}

			var inspect activities.DiffInspectAndPushResult
			inspectReq := activities.DiffInspectAndPushRequest{
				RunID:               in.Order.RunID,
				RepoPath:            in.RepoPath,
				BaseSHA:             ws.BaseSHA,
				ExpectedHeadSHA:     snap.HeadSHA,
				WorkingBranch:       workingBranch,
				PatchURI:            sbRes.PatchURI,
				ExpectedPatchSHA256: sbRes.PatchSHA256,
				ReplaceBranch:       snap.ChangeID != "" && snap.HeadSHA != "" && strings.TrimSpace(ws.BaseSHA) != strings.TrimSpace(snap.HeadSHA),
				MetaURI:             sbRes.MetaURI,
				CommitTitle:         in.Order.IntentSummary,
				HardBlockedPatterns: in.HardBlockedPatterns,
			}
			if activeCheckpoint != nil {
				inspectReq.ParentPatchURI = activeCheckpoint.URI
				inspectReq.ExpectedParentPatchSHA256 = activeCheckpoint.SHA256
			} else if archiveEnabled && activeParentCellID != repair.RootCellID && activeParentPatchURI != "" {
				inspectReq.ParentPatchURI = activeParentPatchURI
				inspectReq.ExpectedParentPatchSHA256 = activeParentPatchSHA256
			}
			if err := workflow.ExecuteActivity(vcsCtx, actRef.InspectDiffAndPush, inspectReq).Get(ctx, &inspect); err != nil {
				return RepoTaskResult{}, err
			}
			if inspect.EmptyDiff {
				if attempt > 1 && snap.ChangeID != "" &&
					workflow.GetVersion(ctx, "repo-task-empty-diff-after-red-ci", workflow.DefaultVersion, 1) != workflow.DefaultVersion {
					if lastFailureDigest == "" {
						lastFailureDigest = "repair_empty_diff"
					}
					break
				}
				res = RepoTaskResult{RunID: in.Order.RunID, RepoPath: in.RepoPath, Outcome: "NOOP", Attempts: attempt, Reason: "empty_diff"}
				return res, nil
			}

			proof.HeadSHA = inspect.HeadSHA
			proof.CISourceSHA = inspect.HeadSHA
			proof.TouchedProtectedPaths = proof.TouchedProtectedPaths || inspect.TouchedProtectedPaths
			proof.Results = []converge.CriterionProof{{
				CriterionID: "out-of-band-guard",
				ProofKind:   "ci",
				Status:      converge.ProofProven,
			}}
			snap.HeadSHA = inspect.HeadSHA
			if archiveEnabled {
				currentCell = nil
				patchURI := sbRes.PatchURI
				patchSHA := sbRes.PatchSHA256
				if strings.TrimSpace(inspect.EffectivePatchURI) != "" {
					patchURI = inspect.EffectivePatchURI
				}
				if strings.TrimSpace(inspect.EffectivePatchSHA256) != "" {
					patchSHA = inspect.EffectivePatchSHA256
				}
				cell := repair.AttemptCell{
					Key:          dispatchCellKey,
					DispatchSeq:  dispatchSeq,
					PatchURI:     patchURI,
					PatchSHA256:  patchSHA,
					ChangedFiles: inspect.ChangedFilesCount,
					InspectorOK:  !inspect.TouchedProtectedPaths,
					SpendCents:   proof.SpendCentsUSD,
					Status:       repair.CellCandidate,
				}
				if _, upErr := archive.Upsert(cell); upErr == nil {
					if saved, ok := archive.Get(cell.Key.CanonicalID()); ok {
						currentCell = saved
					}
				}
				syncArchiveSnapshot()
			}

			// Re-check global kill switch immediately prior to VCS write lease.
			if err := workflow.ExecuteActivity(shortCtx, actRef.CheckControlFlags).Get(ctx, &flags); err != nil {
				return RepoTaskResult{}, err
			}
			if flags.Paused {
				snap.State = "CANCELLED"
				emitTrace(shortCtx, "CancelRun", "CANCELLED", attempt, 0)
				res = RepoTaskResult{RunID: in.Order.RunID, RepoPath: in.RepoPath, Outcome: "CANCELLED", Attempts: attempt, Reason: "factory_paused"}
				return res, nil
			}

			epoch, abortReason, err := acquireLease("PUBLISHING")
			if err != nil {
				snap.State = "CANCELLED"
				emitTrace(shortCtx, "CancelRun", "CANCELLED", attempt, 0)
				res = RepoTaskResult{RunID: in.Order.RunID, RepoPath: in.RepoPath, Outcome: "CANCELLED", Attempts: attempt, Reason: abortReason}
				return res, nil
			}
			snap.State = "PUBLISHING"
			emitTrace(shortCtx, "BeginPublishMR", "PUBLISHING", attempt, epoch)

			if snap.ChangeID == "" {
				var draft activities.OpenDraftChangeResult
				err = workflow.ExecuteActivity(vcsCtx, actRef.OpenDraftChange, activities.OpenDraftChangeRequest{
					RepoPath: in.RepoPath,
					Branch:   workingBranch,
					Title:    fmt.Sprintf("Draft: %s", in.Order.IntentSummary),
					Body:     fmt.Sprintf("Run: `%s` · Attempt: `%d`", in.Order.RunID, attempt),
				}).Get(ctx, &draft)
				if err != nil {
					releaseLease(ctx)
					return RepoTaskResult{}, err
				}
				snap.ChangeID = draft.ChangeID
			}
			releaseLease(ctx)
			snap.State = "PUBLISHED"
			if archiveEnabled && currentCell != nil {
				cp := *currentCell
				cp.Status = repair.CellPublished
				cp.PostCIStatus = "PENDING"
				if holdoutOK != nil {
					cp.HoldoutOK = holdoutOK
				}
				if _, upErr := archive.Upsert(cp); upErr == nil {
					if saved, ok := archive.Get(cp.CellID); ok {
						currentCell = saved
					}
				}
				syncArchiveSnapshot()
			}
			emitTrace(shortCtx, "CommitPublishMR", "PUBLISHED", attempt, epoch)

			// Wait for authoritative CI + independent judge verdict (signals + polling fallback).
			waitOut, waitErr := waitForCIAndReview(attempt)
			if waitErr != nil {
				return RepoTaskResult{}, waitErr
			}
			if waitOut.termRes != nil {
				return *waitOut.termRes, nil
			}
			aborted := waitOut.aborted
			abortMsg := waitOut.abortMsg
			steeredInPublished := waitOut.steeredInPublished
			ciDiag := waitOut.ciDiag
			failDigest := waitOut.failDigest

			if aborted {
				traceCtx := shortCtx
				closeActCtx := vcsCloseCtx
				if ctx.Err() != nil {
					disconnCtx, _ := workflow.NewDisconnectedContext(ctx)
					traceCtx = workflow.WithActivityOptions(disconnCtx, shortOpts)
					closeActCtx = workflow.WithActivityOptions(disconnCtx, vcsCloseOpts)
				}
				snap.State = "CANCELLED"
				emitTrace(traceCtx, "CancelRun", "CANCELLED", attempt, 0)
				if snap.ChangeID != "" {
					_ = workflow.ExecuteActivity(closeActCtx, actRef.CloseChangeAndCleanup, activities.CloseChangeRequest{
						RepoPath: in.RepoPath,
						ChangeID: snap.ChangeID,
						Branch:   branchForCleanup(workingBranch),
						Reason:   abortMsg,
					}).Get(closeActCtx, nil)
				}
				res = RepoTaskResult{RunID: in.Order.RunID, RepoPath: in.RepoPath, Outcome: "CANCELLED", ChangeID: snap.ChangeID, HeadSHA: snap.HeadSHA, Attempts: attempt, Reason: abortMsg, Proof: proof}
				return res, nil
			}

			if steeredInPublished {
				ciPassed = false
				ciSourceSHA = ""
				hasReview = false
				reviewDecision = converge.ReviewDecision{}
				lastFailureDigest = ""
				if attempt < hardMaxAttempts {
					if !in.CodemodOnly && in.Order.BudgetCentsUSD > 0 {
						if err := workflow.ExecuteActivity(shortCtx, actRef.RefreshTaskBudget, activities.TaskBudgetRequest{
							RunID:          in.Order.RunID,
							BudgetCentsUSD: in.Order.BudgetCentsUSD,
						}).Get(ctx, nil); err != nil {
							return RepoTaskResult{}, err
						}
					}
					if attempt+1 > attemptLimit {
						attemptLimit = attempt + 1
						if attemptLimit > hardMaxAttempts {
							attemptLimit = hardMaxAttempts
						}
					}
					nextBuildIsPreempt = true
					continue
				}
				break
			}

			if ciPassed {
				if l2MemoryEnabled && len(appliedHintMemoryIDs) > 0 {
					if recErr := workflow.ExecuteActivity(shortCtx, actRef.RecordFailureMemoryOutcome, activities.RecordFailureMemoryOutcomeRequest{
						DataRegion:     strings.TrimSpace(in.Order.DataRegion),
						MemoryIDs:      appliedHintMemoryIDs,
						PreventedRetry: true,
					}).Get(ctx, nil); recErr != nil {
						workflow.GetLogger(ctx).Warn("l2 failure memory outcome record failed", "error", recErr)
					}
					appliedHintMemoryIDs = nil
				}
				if ciSourceSHA != "" {
					proof.CISourceSHA = ciSourceSHA
				}
				if archiveEnabled && currentCell != nil {
					cp := *currentCell
					cp.PostCIStatus = "PASSED"
					_, _ = archive.Upsert(cp)
					syncArchiveSnapshot()
				}
				break
			}

			// CI failed on this attempt: circuit-break identical failure hashes, auto-escalate if policy allows, or retry.
			if l2MemoryEnabled && len(appliedHintMemoryIDs) > 0 {
				if recErr := workflow.ExecuteActivity(shortCtx, actRef.RecordFailureMemoryOutcome, activities.RecordFailureMemoryOutcomeRequest{
					DataRegion:     strings.TrimSpace(in.Order.DataRegion),
					MemoryIDs:      appliedHintMemoryIDs,
					PreventedRetry: false,
				}).Get(ctx, nil); recErr != nil {
					workflow.GetLogger(ctx).Warn("l2 failure memory outcome record failed", "error", recErr)
				}
				appliedHintMemoryIDs = nil
			}
			lastDiagnostic = ciDiag
			stuck := false
			var outFailureFP string
			if strings.TrimSpace(ciDiag) != "" {
				outFailureFP, stuck = stuckDet.Record(repair.FailurePacket{
					RunID:      in.Order.RunID,
					Attempt:    attempt,
					Job:        "ci",
					Diagnostic: ciDiag,
				})
			}
			if outFailureFP == "" {
				outFailureFP = strings.TrimSpace(failDigest)
			}
			if archiveEnabled && currentCell != nil {
				cp := *currentCell
				cp.Status = repair.CellDeadEnd
				cp.PostCIStatus = "FAILED"
				cp.OutFailureFP = outFailureFP
				_, _ = archive.Upsert(cp)
				if archiveV2Enabled && strings.EqualFold(strings.TrimSpace(policy.ArchiveMode), "criterion_repair") && cp.PatchURI != "" {
					activeParentCellID = cp.CellID
					activeParentBaseSHA = cp.Key.BaseSHA
					activeParentPatchURI = cp.PatchURI
					activeParentPatchSHA256 = cp.PatchSHA256
					activeStrategy = repair.StrategyMinimalFix
				}
				syncArchiveSnapshot()
			}
			stuckMonotonicV1 := workflow.GetVersion(ctx, "repo-task-stuck-monotonic-v1", workflow.DefaultVersion, 1) != workflow.DefaultVersion
			if stuckMonotonicV1 && outFailureFP != "" {
				if _, seen := seenFailureDigests[outFailureFP]; seen {
					stuck = true
				}
				seenFailureDigests[outFailureFP] = struct{}{}
			}
			if stuck || (failDigest != "" && failDigest == lastFailureDigest) {
				if outerLoopEnabled &&
					policy.AutoEscalateOnStuck &&
					(in.EffectiveTier != converge.AutonomyTier3HighAssurance || in.AllowHighAssuranceAutoEscalate) &&
					attempt < attemptLimit {
					if nextRung, ok := ladder.NextRung(activeRungID, activeDriver, activeModel); ok {
						withinBudget := (in.Order.BudgetCentsUSD <= 0 || proof.SpendCentsUSD < in.Order.BudgetCentsUSD) &&
							(nextRung.DefaultBudgetCentsUSD <= 0 || in.Order.BudgetCentsUSD <= 0 || int(nextRung.DefaultBudgetCentsUSD) <= in.Order.BudgetCentsUSD)
						if withinBudget {
							activeDriver = nextRung.Driver
							activeModel = nextRung.Model
							activeRungID = nextRung.ID
							lastFailureDigest = ""
							if !stuckMonotonicV1 {
								stuckDet = repair.NewStuckLoopDetector(2)
							}
							// For stuckMonotonicV1, keep stuckDet and seenFailureDigests monotonic across model escalations to prevent oscillation.
							emitTrace(shortCtx, "AutoEscalateStuckLoop", snap.State, attempt, 0)
							continue
						}
					}
				}
				break
			}
			lastFailureDigest = failDigest
		}

	verifyAndMergeLoop:
		for {
			if !ciPassed {
				if in.EffectiveTier == converge.AutonomyTier0Automated && snap.ChangeID != "" {
					_ = workflow.ExecuteActivity(vcsCloseCtx, actRef.CloseChangeAndCleanup, activities.CloseChangeRequest{
						RepoPath: in.RepoPath,
						ChangeID: snap.ChangeID,
						Branch:   branchForCleanup(workingBranch),
						Reason:   "tier0_ci_failed_consolidated_to_digest",
					}).Get(ctx, nil)
					snap.State = "ESCALATED"
					emitTrace(shortCtx, "EscalateDraft", "ESCALATED", snap.Attempts, 0)
					res = RepoTaskResult{
						RunID:    in.Order.RunID,
						RepoPath: in.RepoPath,
						Outcome:  "FAILED",
						ChangeID: snap.ChangeID,
						HeadSHA:  snap.HeadSHA,
						Attempts: snap.Attempts,
						Reason:   fmt.Sprintf("ci_failed:%s", lastFailureDigest),
						Proof:    proof,
					}
					return res, nil
				}
				if snap.ChangeID != "" {
					_ = workflow.ExecuteActivity(vcsCtx, actRef.MarkChangeReady, activities.MarkChangeReadyRequest{
						RepoPath:    in.RepoPath,
						ChangeID:    snap.ChangeID,
						ReviewerIDs: in.ReviewerIDs,
					}).Get(ctx, nil)
				}
				snap.State = "ESCALATED"
				emitTrace(shortCtx, "EscalateDraft", "ESCALATED", snap.Attempts, 0)
				res = RepoTaskResult{
					RunID:    in.Order.RunID,
					RepoPath: in.RepoPath,
					Outcome:  "ESCALATED",
					ChangeID: snap.ChangeID,
					HeadSHA:  snap.HeadSHA,
					Attempts: snap.Attempts,
					Reason:   "ci_failed_human_takeover",
					Proof:    proof,
				}
				return res, nil
			}

			var ciProofs []converge.CriterionProof
			if err := workflow.ExecuteActivity(vcsCtx, actRef.CollectCIProofs, activities.CollectCIProofsRequest{
				RepoPath: in.RepoPath,
				ChangeID: snap.ChangeID,
				HeadSHA:  snap.HeadSHA,
			}).Get(ctx, &ciProofs); err == nil && len(ciProofs) > 0 {
				proof.Results = append(proof.Results, ciProofs...)
			}

			postPreviewVer := workflow.DefaultVersion
			if strings.TrimSpace(in.HoldoutBundleRef) != "" &&
				strings.EqualFold(strings.TrimSpace(in.HoldoutStage), "post_preview") &&
				!in.CodemodOnly {
				postPreviewVer = workflow.GetVersion(ctx, "repo-task-post-preview-holdout-v1", workflow.DefaultVersion, 2)
			}
			if postPreviewVer != workflow.DefaultVersion {
				targetURL := strings.TrimSpace(in.HoldoutTargetURL)
				if targetURL == "" {
					targetURL = strings.TrimSpace(snap.PreviewURL)
				}
				previewEnv := strings.TrimSpace(in.HoldoutPreviewEnv)
				provisionedPreviewName := ""
				cleanupPreview := func() {
					if provisionedPreviewName == "" {
						return
					}
					cleanCtx, _ := workflow.NewDisconnectedContext(shortCtx)
					_ = workflow.ExecuteActivity(cleanCtx, actRef.DeletePreview, provisionedPreviewName).Get(cleanCtx, nil)
					provisionedPreviewName = ""
				}
				if postPreviewVer >= 2 {
					defer cleanupPreview()
				}
				if previewEnv == "" &&
					workflow.GetVersion(ctx, "repo-task-preview-provision-v1", workflow.DefaultVersion, 1) != workflow.DefaultVersion {
					provOpts := workflow.ActivityOptions{
						StartToCloseTimeout: 3 * time.Minute,
						RetryPolicy: &temporal.RetryPolicy{
							InitialInterval:    5 * time.Second,
							BackoffCoefficient: 2.0,
							MaximumAttempts:    2,
						},
					}
					provReq := activities.EnsurePreviewRequest{
						RunID:     in.Order.RunID,
						RepoPath:  in.RepoPath,
						Branch:    workingBranch,
						CommitSHA: snap.HeadSHA,
						ChangeID:  snap.ChangeID,
					}
					if postPreviewVer >= 2 {
						provOpts.HeartbeatTimeout = 30 * time.Second
						provReq.Name = activities.NormalizePreviewName(in.Order.RunID)
						provisionedPreviewName = provReq.Name
					}
					provCtx := workflow.WithActivityOptions(ctx, provOpts)
					var provRes activities.EnsurePreviewResult
					if err := workflow.ExecuteActivity(provCtx, actRef.EnsurePreview, provReq).Get(ctx, &provRes); err != nil {
						return RepoTaskResult{}, err
					}
					if provRes.Skipped {
						provisionedPreviewName = ""
					} else {
						if strings.TrimSpace(provRes.Name) != "" {
							provisionedPreviewName = strings.TrimSpace(provRes.Name)
						}
						if strings.TrimSpace(provRes.PreviewEnvHeader) != "" {
							previewEnv = strings.TrimSpace(provRes.PreviewEnvHeader)
						}
						if targetURL == "" && strings.TrimSpace(provRes.TargetURL) != "" {
							targetURL = strings.TrimSpace(provRes.TargetURL)
						}
						if strings.TrimSpace(snap.PreviewURL) == "" && targetURL != "" {
							snap.PreviewURL = targetURL
						}
					}
				}
				evalCtx := shortCtx
				if postPreviewVer >= 2 {
					evalCtx = workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
						StartToCloseTimeout: 8 * time.Minute,
						HeartbeatTimeout:    45 * time.Second,
						RetryPolicy: &temporal.RetryPolicy{
							InitialInterval:    5 * time.Second,
							BackoffCoefficient: 2.0,
							MaximumInterval:    30 * time.Second,
							MaximumAttempts:    2,
						},
					})
				}
				var holdoutRes activities.EvaluateHoldoutResult
				holdoutErr := workflow.ExecuteActivity(evalCtx, actRef.EvaluateHoldout, activities.EvaluateHoldoutRequest{
					RunID:               in.Order.RunID,
					RepoPath:            in.RepoPath,
					BaseSHA:             proof.BaseSHA,
					HoldoutBundleRef:    in.HoldoutBundleRef,
					HoldoutBundleSHA256: in.HoldoutBundleSHA256,
					Stage:               "post_preview",
					TargetURL:           targetURL,
					PreviewEnvHeader:    previewEnv,
					MaxFeedbackBytes:    holdout.DefaultMaxSanitizedFeedbackBytes,
				}).Get(ctx, &holdoutRes)
				cleanupPreview()
				if holdoutErr != nil {
					return RepoTaskResult{}, holdoutErr
				}
				proof.SpendCentsUSD += holdoutRes.CostCents
				if !holdoutRes.Skipped {
					if holdoutRes.Passed {
						proof.Results = append(proof.Results, converge.CriterionProof{
							CriterionID: "holdout_post_preview",
							ProofKind:   "holdout",
							Status:      converge.ProofProven,
							Summary:     holdoutRes.Feedback,
						})
					} else {
						proof.Results = append(proof.Results, converge.CriterionProof{
							CriterionID: "holdout_post_preview",
							ProofKind:   "holdout",
							Status:      converge.ProofFailed,
							Summary:     holdoutRes.Feedback,
						})
						if snap.ChangeID != "" {
							_ = workflow.ExecuteActivity(vcsCtx, actRef.UpdateChangeBody, activities.UpdateChangeBodyRequest{
								RepoPath: in.RepoPath,
								ChangeID: snap.ChangeID,
								Body:     FormatProofDescription(in, proof),
							}).Get(ctx, nil)
							_ = workflow.ExecuteActivity(vcsCtx, actRef.MarkChangeReady, activities.MarkChangeReadyRequest{
								RepoPath:    in.RepoPath,
								ChangeID:    snap.ChangeID,
								ReviewerIDs: in.ReviewerIDs,
							}).Get(ctx, nil)
						}
						snap.State = "ESCALATED"
						emitTrace(shortCtx, "EscalateDraft", "ESCALATED", snap.Attempts, 0)
						res = RepoTaskResult{
							RunID:    in.Order.RunID,
							RepoPath: in.RepoPath,
							Outcome:  "ESCALATED",
							ChangeID: snap.ChangeID,
							HeadSHA:  snap.HeadSHA,
							Attempts: snap.Attempts,
							Reason:   "holdout_verification_failed",
							Proof:    proof,
						}
						return res, nil
					}
				}
			}

			if snap.ChangeID != "" {
				_ = workflow.ExecuteActivity(vcsCtx, actRef.UpdateChangeBody, activities.UpdateChangeBodyRequest{
					RepoPath: in.RepoPath,
					ChangeID: snap.ChangeID,
					Body:     FormatProofDescription(in, proof),
				}).Get(ctx, nil)
			}

			emitTrace(shortCtx, "RecordReview", "PUBLISHED", snap.Attempts, 0)

			// Re-check AutoMergePaused before acquiring the merge write lease.
			if err := workflow.ExecuteActivity(shortCtx, actRef.CheckControlFlags).Get(ctx, &flags); err != nil {
				return RepoTaskResult{}, err
			}

			wantAutoMerge := in.EffectiveTier == converge.AutonomyTier0Automated &&
				in.Order.Kind.IsValid() &&
				in.Order.Kind.AllowsAutoMerge() &&
				in.Order.AllowAutoMerge &&
				policy.AllowAutoMerge &&
				!flags.AutoMergePaused

			if wantAutoMerge {
				if liveControlEnabled {
					drainAct, drainWhy := drainControlSignalsBeforeMerge()
					if drainAct == "abort" {
						if drainWhy == "" {
							drainWhy = "operator_abort"
						}
						snap.State = "CANCELLED"
						emitTrace(shortCtx, "CancelRun", "CANCELLED", snap.Attempts, 0)
						if snap.ChangeID != "" {
							_ = workflow.ExecuteActivity(vcsCloseCtx, actRef.CloseChangeAndCleanup, activities.CloseChangeRequest{
								RepoPath: in.RepoPath,
								ChangeID: snap.ChangeID,
								Branch:   branchForCleanup(workingBranch),
								Reason:   drainWhy,
							}).Get(vcsCloseCtx, nil)
						}
						res = RepoTaskResult{RunID: in.Order.RunID, RepoPath: in.RepoPath, Outcome: "CANCELLED", ChangeID: snap.ChangeID, HeadSHA: snap.HeadSHA, Attempts: snap.Attempts, Reason: drainWhy, Proof: proof}
						return res, nil
					}
					if drainAct == "pause" {
						if termRes, err := waitWhilePaused("PUBLISHED", snap.Attempts, drainWhy); err != nil {
							return RepoTaskResult{}, err
						} else if termRes != nil {
							return *termRes, nil
						}
						if len(pendingSteers) > 0 {
							drainAct = "steer"
						} else {
							if err := workflow.ExecuteActivity(shortCtx, actRef.CheckControlFlags).Get(ctx, &flags); err != nil {
								return RepoTaskResult{}, err
							}
							wantAutoMerge = ciPassed &&
								in.EffectiveTier == converge.AutonomyTier0Automated &&
								in.Order.Kind.IsValid() &&
								in.Order.Kind.AllowsAutoMerge() &&
								in.Order.AllowAutoMerge &&
								policy.AllowAutoMerge &&
								!flags.AutoMergePaused
						}
					}
					if drainAct == "steer" && snap.Attempts < hardMaxAttempts {
						ciPassed = false
						ciSourceSHA = ""
						hasReview = false
						reviewDecision = converge.ReviewDecision{}
						lastFailureDigest = ""
						if !in.CodemodOnly && in.Order.BudgetCentsUSD > 0 {
							if err := workflow.ExecuteActivity(shortCtx, actRef.RefreshTaskBudget, activities.TaskBudgetRequest{
								RunID:          in.Order.RunID,
								BudgetCentsUSD: in.Order.BudgetCentsUSD,
							}).Get(ctx, nil); err != nil {
								return RepoTaskResult{}, err
							}
						}
						startAttempt = snap.Attempts + 1
						if startAttempt > attemptLimit {
							attemptLimit = startAttempt
							if attemptLimit > hardMaxAttempts {
								attemptLimit = hardMaxAttempts
							}
						}
						nextBuildIsPreempt = true
						continue taskLoop
					}
				}
			}

			if wantAutoMerge {
				epoch, abortReason, err := acquireLease("MERGING")
				if err != nil {
					snap.State = "CANCELLED"
					emitTrace(shortCtx, "CancelRun", "CANCELLED", snap.Attempts, 0)
					res = RepoTaskResult{RunID: in.Order.RunID, RepoPath: in.RepoPath, Outcome: "CANCELLED", ChangeID: snap.ChangeID, Attempts: snap.Attempts, Reason: abortReason, Proof: proof}
					return res, nil
				}
				snap.State = "MERGING"
				emitTrace(shortCtx, "BeginAutoMerge", "MERGING", snap.Attempts, epoch)

				var liveState converge.MergeState
				err = workflow.ExecuteActivity(vcsCtx, actRef.GetLiveMergeState, activities.PollChangeStatusRequest{
					RepoPath: in.RepoPath,
					ChangeID: snap.ChangeID,
				}).Get(ctx, &liveState)
				if err != nil {
					releaseLease(ctx)
					return RepoTaskResult{}, err
				}

				if liveControlEnabled {
					if drainAct, drainWhy := drainControlSignalsBeforeMerge(); drainAct != "" {
						releaseLease(ctx)
						if drainAct == "abort" {
							if drainWhy == "" {
								drainWhy = "operator_abort"
							}
							snap.State = "CANCELLED"
							emitTrace(shortCtx, "CancelRun", "CANCELLED", snap.Attempts, epoch)
							if snap.ChangeID != "" {
								_ = workflow.ExecuteActivity(vcsCloseCtx, actRef.CloseChangeAndCleanup, activities.CloseChangeRequest{
									RepoPath: in.RepoPath,
									ChangeID: snap.ChangeID,
									Branch:   branchForCleanup(workingBranch),
									Reason:   drainWhy,
								}).Get(vcsCloseCtx, nil)
							}
							res = RepoTaskResult{RunID: in.Order.RunID, RepoPath: in.RepoPath, Outcome: "CANCELLED", ChangeID: snap.ChangeID, HeadSHA: snap.HeadSHA, Attempts: snap.Attempts, Reason: drainWhy, Proof: proof}
							return res, nil
						}
						snap.State = "ESCALATED"
						emitTrace(shortCtx, "AbortStaleMerge", "ESCALATED", snap.Attempts, epoch)
						_ = workflow.ExecuteActivity(vcsCtx, actRef.MarkChangeReady, activities.MarkChangeReadyRequest{
							RepoPath:    in.RepoPath,
							ChangeID:    snap.ChangeID,
							ReviewerIDs: in.ReviewerIDs,
						}).Get(ctx, nil)
						res = RepoTaskResult{
							RunID:    in.Order.RunID,
							RepoPath: in.RepoPath,
							Outcome:  "ESCALATED",
							ChangeID: snap.ChangeID,
							HeadSHA:  snap.HeadSHA,
							Attempts: snap.Attempts,
							Reason:   drainWhy,
							Proof:    proof,
						}
						return res, nil
					}
				}

				decision := converge.EvaluateAutoMerge(converge.AutoMergeInput{
					EffectiveTier: in.EffectiveTier,
					Policy:        policy,
					Order:         in.Order,
					Proof:         proof,
					Review:        reviewDecision,
					LiveChange:    liveState,
				})
				if decision.Allowed {
					err = workflow.ExecuteActivity(vcsCtx, actRef.AtomicMerge, activities.AtomicMergeRequest{
						RepoPath:        in.RepoPath,
						ChangeID:        snap.ChangeID,
						ExpectedHeadSHA: liveState.ChangeHeadSHA,
					}).Get(ctx, nil)
					releaseLease(ctx)
					if err != nil {
						snap.State = "ESCALATED"
						emitTrace(shortCtx, "AbortStaleMerge", "ESCALATED", snap.Attempts, epoch)
						_ = workflow.ExecuteActivity(vcsCtx, actRef.MarkChangeReady, activities.MarkChangeReadyRequest{
							RepoPath:    in.RepoPath,
							ChangeID:    snap.ChangeID,
							ReviewerIDs: in.ReviewerIDs,
						}).Get(ctx, nil)
						res = RepoTaskResult{
							RunID:    in.Order.RunID,
							RepoPath: in.RepoPath,
							Outcome:  "ESCALATED",
							ChangeID: snap.ChangeID,
							HeadSHA:  snap.HeadSHA,
							Attempts: snap.Attempts,
							Reason:   fmt.Sprintf("atomic_merge_failed:%v", err),
							Proof:    proof,
						}
						return res, nil
					}
					snap.State = "MERGED"
					emitTrace(shortCtx, "CommitAutoMerge", "MERGED", snap.Attempts, epoch)
					res = RepoTaskResult{
						RunID:    in.Order.RunID,
						RepoPath: in.RepoPath,
						Outcome:  "MERGED",
						MergedBy: "bot",
						ChangeID: snap.ChangeID,
						HeadSHA:  snap.HeadSHA,
						Attempts: snap.Attempts,
						Reason:   "allowed",
						Proof:    proof,
					}
					return res, nil
				}

				releaseLease(ctx)

				if outerLoopEnabled && decision.Reason == "main_branch_drifted" && rebaseGuard.CanRebase(false) {
					pubEpoch, rebAbortWhy, rebLeaseErr := acquireLease("PUBLISHING")
					if rebLeaseErr != nil {
						snap.State = "CANCELLED"
						emitTrace(shortCtx, "CancelRun", "CANCELLED", snap.Attempts, 0)
						res = RepoTaskResult{RunID: in.Order.RunID, RepoPath: in.RepoPath, Outcome: "CANCELLED", ChangeID: snap.ChangeID, HeadSHA: snap.HeadSHA, Attempts: snap.Attempts, Reason: rebAbortWhy, Proof: proof}
						return res, nil
					}
					snap.State = "PUBLISHING"
					emitTrace(shortCtx, "BeginCleanRebase", "PUBLISHING", snap.Attempts, pubEpoch)

					var rebRes converge.RebaseResult
					rebErr := workflow.ExecuteActivity(vcsCtx, actRef.TryCleanRebase, activities.TryCleanRebaseRequest{
						RepoPath:        in.RepoPath,
						Branch:          workingBranch,
						ExpectedHeadSHA: snap.HeadSHA,
						TargetMainSHA:   liveState.LiveMainHeadSHA,
					}).Get(ctx, &rebRes)
					releaseLease(ctx)

					if rebErr == nil && rebRes.Rebased && !rebRes.HasConflict && rebRes.NewHeadSHA != "" && rebRes.NewMainSHA != "" {
						rebaseGuard.RecordRebase()
						proof.MainBaseSHA = rebRes.NewMainSHA
						proof.BaseSHA = rebRes.NewMainSHA
						proof.HeadSHA = rebRes.NewHeadSHA
						snap.HeadSHA = rebRes.NewHeadSHA
						if archiveEnabled {
							archive.InvalidateBaseSHA(rebRes.NewMainSHA)
							syncArchiveSnapshot()
						}
						proof.CISourceSHA = ""
						proof.Results = []converge.CriterionProof{{
							CriterionID: "out-of-band-guard",
							ProofKind:   "ci",
							Status:      converge.ProofProven,
						}}
						ciPassed = false
						ciSourceSHA = ""
						hasReview = false
						reviewDecision = converge.ReviewDecision{}
						snap.State = "PUBLISHED"
						emitTrace(shortCtx, "CommitCleanRebase", "PUBLISHED", snap.Attempts, pubEpoch)

						waitOut, waitErr := waitForCIAndReview(snap.Attempts)
						if waitErr != nil {
							return RepoTaskResult{}, waitErr
						}
						if waitOut.termRes != nil {
							return *waitOut.termRes, nil
						}
						if waitOut.aborted {
							traceCtx := shortCtx
							closeActCtx := vcsCloseCtx
							if ctx.Err() != nil {
								disconnCtx, _ := workflow.NewDisconnectedContext(ctx)
								traceCtx = workflow.WithActivityOptions(disconnCtx, shortOpts)
								closeActCtx = workflow.WithActivityOptions(disconnCtx, vcsCloseOpts)
							}
							snap.State = "CANCELLED"
							emitTrace(traceCtx, "CancelRun", "CANCELLED", snap.Attempts, 0)
							if snap.ChangeID != "" {
								_ = workflow.ExecuteActivity(closeActCtx, actRef.CloseChangeAndCleanup, activities.CloseChangeRequest{
									RepoPath: in.RepoPath,
									ChangeID: snap.ChangeID,
									Branch:   branchForCleanup(workingBranch),
									Reason:   waitOut.abortMsg,
								}).Get(closeActCtx, nil)
							}
							res = RepoTaskResult{RunID: in.Order.RunID, RepoPath: in.RepoPath, Outcome: "CANCELLED", ChangeID: snap.ChangeID, HeadSHA: snap.HeadSHA, Attempts: snap.Attempts, Reason: waitOut.abortMsg, Proof: proof}
							return res, nil
						}
						if waitOut.steeredInPublished && snap.Attempts < hardMaxAttempts {
							ciPassed = false
							ciSourceSHA = ""
							hasReview = false
							reviewDecision = converge.ReviewDecision{}
							lastFailureDigest = ""
							if !in.CodemodOnly && in.Order.BudgetCentsUSD > 0 {
								if err := workflow.ExecuteActivity(shortCtx, actRef.RefreshTaskBudget, activities.TaskBudgetRequest{
									RunID:          in.Order.RunID,
									BudgetCentsUSD: in.Order.BudgetCentsUSD,
								}).Get(ctx, nil); err != nil {
									return RepoTaskResult{}, err
								}
							}
							startAttempt = snap.Attempts + 1
							if startAttempt > attemptLimit {
								attemptLimit = startAttempt
								if attemptLimit > hardMaxAttempts {
									attemptLimit = hardMaxAttempts
								}
							}
							nextBuildIsPreempt = true
							continue taskLoop
						}
						if ciPassed && ciSourceSHA != "" {
							proof.CISourceSHA = ciSourceSHA
						} else if !ciPassed {
							lastFailureDigest = waitOut.failDigest
						}
						continue verifyAndMergeLoop
					}

					snap.State = "ESCALATED"
					emitTrace(shortCtx, "AbortStaleMerge", "ESCALATED", snap.Attempts, pubEpoch)
					_ = workflow.ExecuteActivity(vcsCtx, actRef.MarkChangeReady, activities.MarkChangeReadyRequest{
						RepoPath:    in.RepoPath,
						ChangeID:    snap.ChangeID,
						ReviewerIDs: in.ReviewerIDs,
					}).Get(ctx, nil)
					res = RepoTaskResult{
						RunID:    in.Order.RunID,
						RepoPath: in.RepoPath,
						Outcome:  "ESCALATED",
						ChangeID: snap.ChangeID,
						HeadSHA:  snap.HeadSHA,
						Attempts: snap.Attempts,
						Reason:   decision.Reason,
						Proof:    proof,
					}
					return res, nil
				}

				snap.State = "ESCALATED"
				emitTrace(shortCtx, "AbortStaleMerge", "ESCALATED", snap.Attempts, epoch)
				_ = workflow.ExecuteActivity(vcsCtx, actRef.MarkChangeReady, activities.MarkChangeReadyRequest{
					RepoPath:    in.RepoPath,
					ChangeID:    snap.ChangeID,
					ReviewerIDs: in.ReviewerIDs,
				}).Get(ctx, nil)
				res = RepoTaskResult{
					RunID:    in.Order.RunID,
					RepoPath: in.RepoPath,
					Outcome:  "ESCALATED",
					ChangeID: snap.ChangeID,
					HeadSHA:  snap.HeadSHA,
					Attempts: snap.Attempts,
					Reason:   decision.Reason,
					Proof:    proof,
				}
				return res, nil
			}

			// Non-auto-merge path: strip draft and hand off to human reviewers.
			if err := workflow.ExecuteActivity(vcsCtx, actRef.MarkChangeReady, activities.MarkChangeReadyRequest{
				RepoPath:    in.RepoPath,
				ChangeID:    snap.ChangeID,
				ReviewerIDs: in.ReviewerIDs,
			}).Get(ctx, nil); err != nil {
				return RepoTaskResult{}, err
			}
			snap.State = "ESCALATED"
			emitTrace(shortCtx, "EscalateDraft", "ESCALATED", snap.Attempts, 0)
			res = RepoTaskResult{
				RunID:    in.Order.RunID,
				RepoPath: in.RepoPath,
				Outcome:  "ESCALATED",
				ChangeID: snap.ChangeID,
				HeadSHA:  snap.HeadSHA,
				Attempts: snap.Attempts,
				Reason:   escalationReason(flags, reviewDecision),
				Proof:    proof,
			}
			return res, nil
		}
	}
}

func startBuildAction(attempt int) string {
	if attempt <= 1 {
		return "StartBuild"
	}
	return "RetryBuild"
}

func buildAttemptCommand(in RepoTaskInput, priorDiag string, attempt int) string {
	return buildAttemptCommandWithSteers(in, priorDiag, attempt, nil)
}

func buildAttemptCommandWithSteers(in RepoTaskInput, priorDiag string, attempt int, steers []string) string {
	return buildAttemptCommandWithArchive(in, priorDiag, attempt, steers, repair.RootCellID, repair.StrategyMinimalFix, false)
}

func buildAttemptCommandWithArchive(
	in RepoTaskInput,
	priorDiag string,
	attempt int,
	steers []string,
	parentCellID string,
	strategy repair.StrategyKind,
	archiveEnabled bool,
) string {
	if in.CodemodOnly {
		return in.Command
	}
	hasFix := attempt == 1 && strings.TrimSpace(in.FixInstructions) != ""
	hasExtra := strings.TrimSpace(in.ExtraPromptContext) != ""
	hasParent := archiveEnabled && strings.TrimSpace(parentCellID) != "" && strings.TrimSpace(parentCellID) != repair.RootCellID
	hasStrategy := archiveEnabled && strategy != "" && strategy != repair.StrategyMinimalFix && strategy != repair.StrategyCodemod
	hasDiag := strings.TrimSpace(priorDiag) != ""
	hasSteers := false
	for _, s := range steers {
		if strings.TrimSpace(s) != "" {
			hasSteers = true
			break
		}
	}
	if !hasFix && !hasExtra && !hasParent && !hasStrategy && !hasDiag && !hasSteers {
		return in.Command
	}
	cmd := strings.TrimSpace(in.Command)
	appendBlock := func(header, content string) {
		block := header + "\n" + strings.TrimSpace(content)
		if cmd != "" {
			cmd += "\n" + block
		} else {
			cmd = block
		}
	}
	if hasFix {
		appendBlock("# Fix instructions:", in.FixInstructions)
	}
	if hasExtra {
		appendBlock("# Additional context:", in.ExtraPromptContext)
	}
	// Frozen prefix above; tail-only cell metadata below to preserve prompt prefix caching.
	if hasParent {
		appendBlock("# Parent cell baseline:", parentCellID)
	}
	if hasStrategy {
		appendBlock("# Strategy:", string(strategy))
	}
	if hasDiag {
		appendBlock("# Prior CI failure diagnostic:", priorDiag)
	}
	for _, s := range steers {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			appendBlock("# Operator steering instructions:", trimmed)
		}
	}
	return cmd
}

// appendHistoricalHintsTail appends DLP-clean <historical_hint> blocks strictly at
// the prompt tail so frozen attempt-1 prefixes remain cache-stable.
func appendHistoricalHintsTail(cmd, hints string) string {
	trimmed := strings.TrimSpace(hints)
	if trimmed == "" {
		return cmd
	}
	block := "# Historical failure hints (verified on prior runs):\n" + trimmed
	if strings.TrimSpace(cmd) == "" {
		return block
	}
	return cmd + "\n" + block
}

func buildSandboxCommand(baseCmd, fixInstructions, priorDiag string, attempt int, codemodOnly bool) string {
	return buildAttemptCommand(RepoTaskInput{
		Command:         baseCmd,
		FixInstructions: fixInstructions,
		CodemodOnly:     codemodOnly,
	}, priorDiag, attempt)
}

// FormatProofDescription renders a structured markdown description containing Intent,
// Proven criteria, and Not proven items for the change request body.
func FormatProofDescription(in RepoTaskInput, proof converge.ProofBundle) string {
	var b strings.Builder

	b.WriteString("## Intent\n\n")
	intent := strings.TrimSpace(in.Order.IntentSummary)
	if intent == "" {
		intent = "Automated repository change"
	}
	b.WriteString(intent)
	b.WriteString("\n\n")
	fmt.Fprintf(&b, "- **Run ID:** `%s`\n", strings.TrimSpace(in.Order.RunID))
	if src := strings.TrimSpace(in.Order.SourceRef); src != "" {
		fmt.Fprintf(&b, "- **Source Ref:** `%s`\n", src)
	}
	if proof.BaseSHA != "" {
		fmt.Fprintf(&b, "- **Base SHA:** `%s`\n", proof.BaseSHA)
	}
	if proof.HeadSHA != "" {
		fmt.Fprintf(&b, "- **Head SHA:** `%s`\n", proof.HeadSHA)
	}
	if proof.CISourceSHA != "" {
		fmt.Fprintf(&b, "- **CI Source SHA:** `%s`\n", proof.CISourceSHA)
	}
	fmt.Fprintf(&b, "- **Codemod Only:** `%t`\n", proof.CodemodOnly)
	if actor := strings.TrimSpace(in.FixActor); actor != "" {
		fmt.Fprintf(&b, "- **Fix Actor:** `%s`\n", actor)
	}
	if fix := strings.TrimSpace(in.FixInstructions); fix != "" {
		fmt.Fprintf(&b, "- **Fix Instructions:** %s\n", fix)
	}
	for _, dep := range in.DependsOnChanges {
		if trimmed := strings.TrimSpace(dep); trimmed != "" {
			fmt.Fprintf(&b, "- **Depends-On:** %s\n", trimmed)
		}
	}

	mergedResults := mergeCriterionProofs(proof.Results, in.AdditionalProofs)

	b.WriteString("\n## Proven\n\n")
	provenCount := 0
	for _, r := range mergedResults {
		if r.Status != converge.ProofProven {
			continue
		}
		provenCount++
		writeProofBullet(&b, true, r)
	}
	if provenCount == 0 {
		b.WriteString("- None\n")
	}

	b.WriteString("\n## Not proven\n\n")
	notProvenCount := 0
	for _, r := range mergedResults {
		if r.Status == converge.ProofProven {
			continue
		}
		notProvenCount++
		writeProofBullet(&b, false, r)
	}
	for _, note := range in.NotProvenNotes {
		trimmed := strings.TrimSpace(note)
		if trimmed == "" {
			continue
		}
		notProvenCount++
		fmt.Fprintf(&b, "- [ ] %s\n", trimmed)
	}
	if proof.TouchedProtectedPaths {
		notProvenCount++
		b.WriteString("- [ ] Protected paths modified (requires human review)\n")
	}
	if notProvenCount == 0 {
		b.WriteString("- None\n")
	}

	return b.String()
}

func mergeCriterionProofs(primary, additional []converge.CriterionProof) []converge.CriterionProof {
	if len(additional) == 0 {
		return primary
	}
	merged := make([]converge.CriterionProof, 0, len(primary)+len(additional))
	seen := make(map[string]bool, len(primary)+len(additional))
	for _, r := range primary {
		merged = append(merged, r)
		if id := strings.TrimSpace(r.CriterionID); id != "" {
			seen[id] = true
		}
	}
	for _, r := range additional {
		id := strings.TrimSpace(r.CriterionID)
		if id != "" && seen[id] {
			continue
		}
		if id != "" {
			seen[id] = true
		}
		merged = append(merged, r)
	}
	return merged
}

func writeProofBullet(b *strings.Builder, checked bool, r converge.CriterionProof) {
	mark := " "
	if checked {
		mark = "x"
	}
	kind := strings.TrimSpace(r.ProofKind)
	if kind == "" {
		kind = string(r.Status)
	}
	fmt.Fprintf(b, "- [%s] `%s` (%s)", mark, strings.TrimSpace(r.CriterionID), kind)
	if summary := strings.TrimSpace(r.Summary); summary != "" {
		fmt.Fprintf(b, " — %s", summary)
	}
	if cmd := strings.TrimSpace(r.Command); cmd != "" {
		fmt.Fprintf(b, " · command: `%s`", cmd)
	}
	if sha := strings.TrimSpace(r.SHA256); sha != "" {
		fmt.Fprintf(b, " · sha256: `%s`", sha)
	}
	if uri := strings.TrimSpace(r.ArtifactURI); uri != "" {
		fmt.Fprintf(b, " · artifact: `%s`", uri)
	}
	b.WriteByte('\n')
}

func isSafeFactoryBranchToDelete(branch string) bool {
	b := strings.TrimSpace(branch)
	if b == "" {
		return false
	}
	lower := strings.ToLower(b)
	if lower == "main" || lower == "master" || lower == "trunk" || lower == "develop" || lower == "head" {
		return false
	}
	return strings.HasPrefix(b, "converge/") || strings.HasPrefix(b, "factory/")
}

func branchForCleanup(branch string) string {
	if isSafeFactoryBranchToDelete(branch) {
		return strings.TrimSpace(branch)
	}
	return ""
}

func escalationReason(flags activities.ControlFlags, rev converge.ReviewDecision) string {
	if flags.AutoMergePaused {
		return "auto_merge_paused"
	}
	if rev.Verdict == converge.VerdictChangesRequested {
		return "changes_requested"
	}
	return "human_review_required"
}

func isSandboxExitError(err error) bool {
	if err == nil {
		return false
	}
	var appErr *temporal.ApplicationError
	if errors.As(err, &appErr) && appErr.Type() == "ERR_SANDBOX_EXIT" {
		return true
	}
	return strings.Contains(err.Error(), "sandbox exited with code ")
}

func isValidGitHexSHA(raw string) bool {
	s := strings.TrimSpace(raw)
	if len(s) < 7 || len(s) > 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

// prePushFailureDigest extracts blocking findings/lines from critic or holdout feedback,
// normalizes ephemeral tokens, sorts deterministically, and returns an attempt-independent
// digest alongside the normalized lines for StuckLoopDetector.
func prePushFailureDigest(kind, feedback string) (string, []string) {
	lines := strings.Split(feedback, "\n")
	var items []string
	inBlocking := false
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "<critic_feedback>") || strings.HasPrefix(line, "</critic_feedback>") {
			continue
		}
		lower := strings.ToLower(line)
		if lower == "blocking:" {
			inBlocking = true
			continue
		}
		if lower == "advisory:" {
			inBlocking = false
			continue
		}
		if strings.HasPrefix(lower, "verdict:") {
			continue
		}
		if kind == "critic" {
			if inBlocking || strings.Contains(lower, "[blocking]") {
				items = append(items, repair.NormalizeDiagnostic(line))
			}
			continue
		}
		items = append(items, repair.NormalizeDiagnostic(line))
	}
	if len(items) == 0 {
		if norm := repair.NormalizeDiagnostic(feedback); norm != "" {
			items = append(items, norm)
		} else {
			items = append(items, kind+"_rejected")
		}
	}
	sort.Strings(items)
	sum := sha256.Sum256([]byte(kind + "\n" + strings.Join(items, "\n")))
	return fmt.Sprintf("%s_%s", kind, hex.EncodeToString(sum[:8])), items
}
