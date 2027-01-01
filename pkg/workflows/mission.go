package workflows

import (
	"fmt"
	"strings"
	"time"

	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/index"
	"github.com/divergedev/converge/pkg/planner"
)

const (
	SignalMissionAttachSource        = "converge.mission.attach_source"
	SignalMissionAnswerClarification = "converge.mission.answer_clarification"
	SignalMissionMarkReady           = "converge.mission.mark_ready"
	SignalMissionApprovePlan         = "converge.mission.approve_plan"
	SignalMissionRevisePlan          = "converge.mission.revise_plan"
	SignalMissionSteerTask           = "converge.mission.steer_task"
	SignalMissionApproveAndMerge     = "converge.mission.approve_and_merge"
	SignalMissionAbort               = "converge.mission.abort"
	SignalMissionPause               = "converge.mission.pause"
	SignalMissionResume              = "converge.mission.resume"
	QueryMissionState                = "converge.mission.state"
)

const (
	MissionStateDraft         = "DRAFT"
	MissionStateClarifying    = "CLARIFYING"
	MissionStateReadyForBuild = "READY_FOR_BUILD"
	MissionStatePlanReview    = "PLAN_REVIEW"
	MissionStateExecuting     = "EXECUTING"
	MissionStatePaused        = "PAUSED"
	MissionStateReviewing     = "REVIEWING"
	MissionStateConverged     = "CONVERGED"
	MissionStateAborted       = "ABORTED"
)

// MissionInput initializes a durable MissionWorkflow lifecycle.
type MissionInput struct {
	MissionID           string                `json:"missionId"`
	Title               string                `json:"title"`
	Lane                string                `json:"lane"` // FAST | SPEC | HIGH_ASSURANCE
	RequestedTier       converge.AutonomyTier `json:"requestedTier"`
	Priority            converge.Priority     `json:"priority"`
	DataRegion          string                `json:"dataRegion"`
	Team                string                `json:"team"`
	Environment         string                `json:"environment,omitempty"`
	TenantID            string                `json:"tenantId,omitempty"`
	Visibility          string                `json:"visibility,omitempty"`
	TargetRepos         []string              `json:"targetRepos,omitempty"`
	CreatedBy           string                `json:"createdBy"`
	PlanningBudgetCents int32                 `json:"planningBudgetCents,omitempty"`
	InitialSourceURIs   []string              `json:"initialSourceUris,omitempty"`
	AutoApproveFast        bool                   `json:"autoApproveFast,omitempty"`
	RepoTaskWorkflowName   string                    `json:"repoTaskWorkflowName,omitempty"`
	FactoryRunWorkflowName string                    `json:"factoryRunWorkflowName,omitempty"`
	FactoryChildRouter     *converge.ChildTaskRouter `json:"factoryChildRouter,omitempty"`
	TaskQueues             TaskQueues                `json:"taskQueues,omitempty"`
	ContinueAsNewThreshold int                    `json:"continueAsNewThreshold,omitempty"`
	Carryover              *MissionCarryoverState `json:"carryover,omitempty"`
	HoldoutBundleRef       string                 `json:"holdoutBundleRef,omitempty"`
	HoldoutBundleSHA256    string                 `json:"holdoutBundleSha256,omitempty"`
	HoldoutStage           string                 `json:"holdoutStage,omitempty"`
	HoldoutTargetURL       string                 `json:"holdoutTargetUrl,omitempty"`
	HoldoutPreviewEnv      string                 `json:"holdoutPreviewEnv,omitempty"`
}

// MissionCarryoverState holds compact mission workflow state preserved across ContinueAsNew boundaries.
type MissionCarryoverState struct {
	Snapshot     MissionStateSnapshot  `json:"snapshot"`
	CurrentOrder converge.WorkOrder    `json:"currentOrder"`
	CurrentPlan  planner.ExecutionPlan `json:"currentPlan"`
	ExecAttempt  int                   `json:"execAttempt"`
	SourceCount  int                   `json:"sourceCount"`
}

const defaultMissionContinueAsNewThreshold = 2000

func resolveChildWorkflow(name string, defaultFn any) any {
	if trimmed := strings.TrimSpace(name); trimmed != "" {
		return trimmed
	}
	return defaultFn
}

func firstNonEmpty(a, b string) string {
	if trimmed := strings.TrimSpace(a); trimmed != "" {
		return trimmed
	}
	return strings.TrimSpace(b)
}

// MissionAttachSourceSignal records a validated external context attachment on the mission.
type MissionAttachSourceSignal struct {
	SourceID      string `json:"sourceId"`
	Kind          string `json:"kind"`
	CanonicalURI  string `json:"canonicalUri"`
	ContentSHA256 string `json:"contentSha256"`
	Actor         string `json:"actor"`
}

// MissionAnswerClarificationSignal records an answered structured clarification card.
type MissionAnswerClarificationSignal struct {
	QuestionID       string `json:"questionId"`
	SelectedOptionID string `json:"selectedOptionId,omitempty"`
	FreeText         string `json:"freeText,omitempty"`
	Actor            string `json:"actor"`
}

// MissionMarkReadySignal freezes a SHA256-pinned SpecDraft and ExecutionPlan for review.
type MissionMarkReadySignal struct {
	SpecVersion   int32                 `json:"specVersion"`
	SpecSHA256    string                `json:"specSha256"`
	SpecFrozen    bool                  `json:"specFrozen"`
	ProposerActor string                `json:"proposerActor"`
	Order         converge.WorkOrder    `json:"order"`
	Plan          planner.ExecutionPlan `json:"plan"`
}

// MissionApprovePlanSignal approves a frozen plan and launches child execution workflows.
type MissionApprovePlanSignal struct {
	SpecVersion   int32  `json:"specVersion"`
	SpecSHA256    string `json:"specSha256"`
	ApproverActor string `json:"approverActor"`
	CallerKind    string `json:"callerKind"`
	CallerChannel string `json:"callerChannel"`
	CodemodOnly   bool   `json:"codemodOnly"`
	Command       string `json:"command,omitempty"`
	Model         string `json:"model,omitempty"`
	Concurrency         int    `json:"concurrency,omitempty"`
	TrainMode           string `json:"trainMode,omitempty"`
	HoldoutBundleRef    string `json:"holdoutBundleRef,omitempty"`
	HoldoutBundleSHA256 string `json:"holdoutBundleSha256,omitempty"`
	HoldoutStage        string `json:"holdoutStage,omitempty"`
	HoldoutTargetURL    string `json:"holdoutTargetUrl,omitempty"`
	HoldoutPreviewEnv   string `json:"holdoutPreviewEnv,omitempty"`
}

// MissionRevisePlanSignal unfreezes the spec and returns the mission to CLARIFYING.
type MissionRevisePlanSignal struct {
	Feedback      string                 `json:"feedback"`
	Actor         string                 `json:"actor"`
	SpecVersion   int32                  `json:"specVersion,omitempty"`
	SpecSHA256    string                 `json:"specSha256,omitempty"`
	Plan          *planner.ExecutionPlan `json:"plan,omitempty"`
}

// MissionSteerTaskSignal steers an executing or reviewing child task with CAS ExpectedHeadSHA.
type MissionSteerTaskSignal struct {
	RepoPath           string `json:"repoPath"`
	TargetWorkflowID   string `json:"targetWorkflowId,omitempty"`
	Instructions       string `json:"instructions"`
	ExpectedHeadSHA    string `json:"expectedHeadSha,omitempty"`
	Actor              string `json:"actor"`
	Command            string `json:"command,omitempty"`
	Model              string `json:"model,omitempty"`
	PreemptCurrent     bool   `json:"preemptCurrent,omitempty"`
	PreserveCheckpoint bool   `json:"preserveCheckpoint,omitempty"`
}

// MissionControlSignal pauses or resumes a running mission and cascades to its active child workflow.
type MissionControlSignal struct {
	Mode          string `json:"mode,omitempty"` // "" | "drain_and_hold" | "freeze_all"
	Reason        string `json:"reason,omitempty"`
	Actor         string `json:"actor,omitempty"`
	CallerKind    string `json:"callerKind,omitempty"`
	CallerChannel string `json:"callerChannel,omitempty"`
}

// MissionApproveAndMergeSignal transitions REVIEWING -> CONVERGED after human confirmation.
type MissionApproveAndMergeSignal struct {
	RepoPath        string `json:"repoPath"`
	WorkflowID      string `json:"workflowId,omitempty"`
	ChangeID        string `json:"changeId,omitempty"`
	ExpectedHeadSHA string `json:"expectedHeadSha,omitempty"`
	AuthorActor     string `json:"authorActor,omitempty"`
	ApproverActor   string `json:"approverActor"`
	CallerKind      string `json:"callerKind"`
	CallerChannel   string `json:"callerChannel"`
}

// MissionAbortSignal transitions a non-terminal mission to ABORTED.
type MissionAbortSignal struct {
	Reason        string `json:"reason"`
	Actor         string `json:"actor"`
	CallerKind    string `json:"callerKind"`
	CallerChannel string `json:"callerChannel"`
}

// RepoChangeRef tracks the latest active change request and branch per repository in a mission.
type RepoChangeRef struct {
	ChangeID string `json:"changeId,omitempty"`
	HeadSHA  string `json:"headSha,omitempty"`
	Branch   string `json:"branch,omitempty"`
	RunID    string `json:"runId,omitempty"`
}

// MissionStateSnapshot captures read-only query state matching MissionGovernance.tla.
type MissionStateSnapshot struct {
	MissionID          string                   `json:"missionId"`
	WorkflowID         string                   `json:"workflowId"`
	State              string                   `json:"state"`
	Lane               string                   `json:"lane"`
	DataRegion         string                   `json:"dataRegion"`
	Team               string                   `json:"team"`
	TenantID           string                   `json:"tenantId,omitempty"`
	SpecFrozen         bool                     `json:"specFrozen"`
	SpecVersion        int32                    `json:"specVersion"`
	SpecSHA256         string                   `json:"specSha256,omitempty"`
	ProposerActor      string                   `json:"proposerActor,omitempty"`
	PlanApproverActor  string                   `json:"planApproverActor,omitempty"`
	MergeApproverActor string                   `json:"mergeApproverActor,omitempty"`
	ChildWorkflowIDs   []string                 `json:"childWorkflowIds,omitempty"`
	ChildOutcome       string                   `json:"childOutcome,omitempty"`
	ActiveChangeID     string                   `json:"activeChangeId,omitempty"`
	ActiveHeadSHA      string                   `json:"activeHeadSha,omitempty"`
	ActiveChanges      map[string]RepoChangeRef `json:"activeChanges,omitempty"`
	LastRejectCode     string                   `json:"lastRejectCode,omitempty"`
	WaitingOn          string                   `json:"waitingOn,omitempty"`
}

// MissionResult summarizes the terminal outcome of MissionWorkflow.
type MissionResult struct {
	MissionID string `json:"missionId"`
	State     string `json:"state"`
	Outcome   string `json:"outcome"`
	Reason    string `json:"reason,omitempty"`
}

// MissionWorkflow orchestrates mission specification, interactive governance gates,
// child execution dispatch, and post-execution convergence per specs/tla/MissionGovernance.tla.
func MissionWorkflow(ctx workflow.Context, in MissionInput) (MissionResult, error) {
	actRef := &activities.Activities{}
	shortCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 30 * time.Second,
		RetryPolicy: &temporal.RetryPolicy{
			InitialInterval:    time.Second,
			BackoffCoefficient: 2.0,
			MaximumAttempts:    3,
		},
	})

	if in.Carryover == nil {
		if region := strings.TrimSpace(in.DataRegion); region != "" {
			if err := workflow.ExecuteActivity(shortCtx, actRef.ValidateRepoRegion, activities.ValidateRepoRegionRequest{
				DataRegion: region,
			}).Get(ctx, nil); err != nil {
				return MissionResult{}, err
			}
		}
	}

	wfID := workflow.GetInfo(ctx).WorkflowExecution.ID
	lane := strings.ToUpper(strings.TrimSpace(in.Lane))
	if lane == "" {
		lane = "SPEC"
	}
	var (
		snap         MissionStateSnapshot
		currentOrder converge.WorkOrder
		currentPlan  planner.ExecutionPlan
		execAttempt  int
		sourceCount  int
	)
	if in.Carryover != nil {
		snap = in.Carryover.Snapshot
		snap.WorkflowID = wfID
		if snap.ActiveChanges == nil {
			snap.ActiveChanges = make(map[string]RepoChangeRef)
		}
		currentOrder = in.Carryover.CurrentOrder
		currentPlan = in.Carryover.CurrentPlan
		execAttempt = in.Carryover.ExecAttempt
		sourceCount = in.Carryover.SourceCount
	} else {
		snap = MissionStateSnapshot{
			MissionID:     in.MissionID,
			WorkflowID:    wfID,
			State:         MissionStateDraft,
			Lane:          lane,
			DataRegion:    in.DataRegion,
			Team:          in.Team,
			TenantID:      in.TenantID,
			ActiveChanges: make(map[string]RepoChangeRef),
		}
		sourceCount = len(in.InitialSourceURIs)
	}

	if err := workflow.SetQueryHandler(ctx, QueryMissionState, func() (MissionStateSnapshot, error) {
		out := snap
		out.ChildWorkflowIDs = append([]string(nil), snap.ChildWorkflowIDs...)
		if len(snap.ActiveChanges) > 0 {
			out.ActiveChanges = make(map[string]RepoChangeRef, len(snap.ActiveChanges))
			for k, v := range snap.ActiveChanges {
				out.ActiveChanges[k] = v
			}
		}
		return out, nil
	}); err != nil {
		return MissionResult{}, err
	}

	updMissionCh := workflow.NewBufferedChannel(ctx, 16)
	if err := workflow.SetUpdateHandlerWithOptions(
		ctx,
		UpdateMissionControl,
		func(_ workflow.Context, req MissionControlUpdateRequest) (MissionControlUpdateResponse, error) {
			updMissionCh.SendAsync(req)
			return MissionControlUpdateResponse{
				Accepted:    true,
				State:       snap.State,
				SpecVersion: snap.SpecVersion,
				SpecSHA256:  snap.SpecSHA256,
			}, nil
		},
		workflow.UpdateHandlerOptions{
			Validator: func(_ workflow.Context, req MissionControlUpdateRequest) error {
				if snap.State == MissionStateConverged || snap.State == MissionStateAborted {
					return temporal.NewNonRetryableApplicationError(
						fmt.Sprintf("mission is in terminal state %s", snap.State),
						UpdateErrInvalidState,
						nil,
					)
				}
				switch strings.ToLower(strings.TrimSpace(req.Action)) {
				case "pause":
					if snap.State == MissionStatePaused {
						return temporal.NewNonRetryableApplicationError("mission is already paused", UpdateErrAlreadyPaused, nil)
					}
					if snap.State != MissionStateExecuting {
						return temporal.NewNonRetryableApplicationError(
							fmt.Sprintf("cannot pause mission in state %s", snap.State),
							UpdateErrInvalidState,
							nil,
						)
					}
				case "resume":
					if snap.State != MissionStatePaused {
						return temporal.NewNonRetryableApplicationError(
							fmt.Sprintf("cannot resume mission in state %s", snap.State),
							UpdateErrInvalidState,
							nil,
						)
					}
				case "approve_plan":
					if snap.State != MissionStatePlanReview {
						return temporal.NewNonRetryableApplicationError(
							fmt.Sprintf("cannot approve plan in state %s", snap.State),
							UpdateErrInvalidState,
							nil,
						)
					}
					if !snap.SpecFrozen || req.SpecSHA256 != snap.SpecSHA256 || (req.SpecVersion > 0 && req.SpecVersion != snap.SpecVersion) {
						return temporal.NewNonRetryableApplicationError(
							"spec SHA or version does not match frozen spec",
							UpdateErrSpecSHAMismatch,
							nil,
						)
					}
					proposer := strings.TrimSpace(snap.ProposerActor)
					if proposer == "" {
						proposer = strings.TrimSpace(in.CreatedBy)
					}
					if snap.Lane == "HIGH_ASSURANCE" && req.Actor != "" && strings.EqualFold(req.Actor, proposer) {
						return temporal.NewNonRetryableApplicationError(
							"HIGH_ASSURANCE mission forbids self plan approval",
							UpdateErrSelfApprovalForbidden,
							nil,
						)
					}
				case "approve_and_merge":
					if snap.State != MissionStateReviewing {
						return temporal.NewNonRetryableApplicationError(
							fmt.Sprintf("cannot approve merge in state %s", snap.State),
							UpdateErrInvalidState,
							nil,
						)
					}
					proposer := strings.TrimSpace(snap.ProposerActor)
					if proposer == "" {
						proposer = strings.TrimSpace(in.CreatedBy)
					}
					if req.Actor != "" && strings.EqualFold(req.Actor, proposer) {
						return temporal.NewNonRetryableApplicationError(
							"author cannot self-approve merge",
							UpdateErrSelfApprovalForbidden,
							nil,
						)
					}
					if expected := strings.TrimSpace(req.ExpectedHeadSHA); expected != "" && snap.ActiveHeadSHA != "" && expected != snap.ActiveHeadSHA {
						return temporal.NewNonRetryableApplicationError(
							fmt.Sprintf("expected head SHA %s does not match active %s", expected, snap.ActiveHeadSHA),
							UpdateErrHeadSHAStale,
							nil,
						)
					}
				case "steer":
					if snap.State != MissionStateExecuting && snap.State != MissionStateReviewing {
						return temporal.NewNonRetryableApplicationError(
							fmt.Sprintf("cannot steer mission in state %s", snap.State),
							UpdateErrInvalidState,
							nil,
						)
					}
					if expected := strings.TrimSpace(req.ExpectedHeadSHA); expected != "" && snap.ActiveHeadSHA != "" && expected != snap.ActiveHeadSHA {
						return temporal.NewNonRetryableApplicationError(
							fmt.Sprintf("expected head SHA %s does not match active %s", expected, snap.ActiveHeadSHA),
							UpdateErrHeadSHAStale,
							nil,
						)
					}
				case "abort":
					// Allowed in any non-terminal state.
				default:
					return temporal.NewNonRetryableApplicationError(
						fmt.Sprintf("unsupported mission control action %q", req.Action),
						UpdateErrInvalidState,
						nil,
					)
				}
				return nil
			},
		},
	); err != nil {
		return MissionResult{}, err
	}

	isTerminal := func() bool {
		return snap.State == MissionStateConverged || snap.State == MissionStateAborted
	}

	projectMission := func(waitingOn string) {
		snap.WaitingOn = waitingOn
		effectiveTier := in.RequestedTier
		if currentPlan.EffectiveTier > effectiveTier {
			effectiveTier = currentPlan.EffectiveTier
		}
		_ = workflow.ExecuteActivity(shortCtx, actRef.UpsertMissionSnapshot, index.MissionRecord{
			MissionID:           snap.MissionID,
			DataRegion:          in.DataRegion,
			Team:                in.Team,
			Environment:         in.Environment,
			TenantID:            in.TenantID,
			Visibility:          in.Visibility,
			Lane:                snap.Lane,
			State:               snap.State,
			Tier:                tierLabel(effectiveTier),
			Priority:            priorityLabel(in.Priority),
			Title:               in.Title,
			TargetRepos:         append([]string(nil), in.TargetRepos...),
			WaitingOn:           waitingOn,
			ActiveSpecVersion:   snap.SpecVersion,
			ActiveSpecSHA256:    snap.SpecSHA256,
			WorkflowID:          wfID,
			CreatedBy:           in.CreatedBy,
			PlanningBudgetCents: in.PlanningBudgetCents,
		}).Get(ctx, nil)
	}
	emitSystemMsg := func(actor, body string) {
		_ = workflow.ExecuteActivity(shortCtx, actRef.AppendMissionEvent, activities.AppendMissionEventRequest{
			MissionID:    snap.MissionID,
			Role:         "system",
			Actor:        actor,
			BodyMarkdown: body,
		}).Get(ctx, nil)
	}

	if in.Carryover == nil {
		projectMission("clarification")
	}
	canVer := workflow.GetVersion(ctx, "mission-continue-as-new", workflow.DefaultVersion, 1)
	nonBlockingVer := workflow.GetVersion(ctx, "mission-nonblocking-child-v1", workflow.DefaultVersion, 1)
	nonBlocking := nonBlockingVer != workflow.DefaultVersion

	attachCh := workflow.GetSignalChannel(ctx, SignalMissionAttachSource)
	answerCh := workflow.GetSignalChannel(ctx, SignalMissionAnswerClarification)
	readyCh := workflow.GetSignalChannel(ctx, SignalMissionMarkReady)
	approvePlanCh := workflow.GetSignalChannel(ctx, SignalMissionApprovePlan)
	revisePlanCh := workflow.GetSignalChannel(ctx, SignalMissionRevisePlan)
	steerCh := workflow.GetSignalChannel(ctx, SignalMissionSteerTask)
	approveMergeCh := workflow.GetSignalChannel(ctx, SignalMissionApproveAndMerge)
	abortCh := workflow.GetSignalChannel(ctx, SignalMissionAbort)
	var (
		pauseCh  workflow.ReceiveChannel
		resumeCh workflow.ReceiveChannel
	)
	if nonBlocking {
		pauseCh = workflow.GetSignalChannel(ctx, SignalMissionPause)
		resumeCh = workflow.GetSignalChannel(ctx, SignalMissionResume)
	}

	type activeMissionChild struct {
		future         workflow.ChildWorkflowFuture
		childID        string
		kind           string // "repo_task" | "factory_run"
		repo           string
		orderRunID     string
		existingBranch string
		isSteer        bool
		actor          string
	}
	var activeChild *activeMissionChild

	finalizeRepoTaskChild := func(ac *activeMissionChild, taskRes RepoTaskResult, err error) {
		if err != nil {
			snap.ChildOutcome = "FAILED"
		} else {
			snap.ChildOutcome = taskRes.Outcome
			if taskRes.ChangeID != "" || !ac.isSteer {
				snap.ActiveChangeID = taskRes.ChangeID
			}
			if taskRes.HeadSHA != "" || !ac.isSteer {
				snap.ActiveHeadSHA = taskRes.HeadSHA
			}
			refRepo := taskRes.RepoPath
			if refRepo == "" {
				refRepo = ac.repo
			}
			if refRepo != "" && (!ac.isSteer || taskRes.ChangeID != "" || taskRes.HeadSHA != "") {
				runRef := taskRes.RunID
				if runRef == "" {
					runRef = ac.orderRunID
				}
				br := ac.existingBranch
				if br == "" {
					br = "converge/" + runRef
				}
				snap.ActiveChanges[refRepo] = RepoChangeRef{
					ChangeID: taskRes.ChangeID,
					HeadSHA:  taskRes.HeadSHA,
					Branch:   br,
					RunID:    runRef,
				}
			}
		}
		snap.State = MissionStateReviewing
		projectMission("human_merge_review")
		if ac.isSteer {
			emitSystemMsg(ac.actor, fmt.Sprintf("Steer run completed with outcome %s.", snap.ChildOutcome))
			return
		}
		emitSystemMsg("converge-mission", fmt.Sprintf("Execution finished with outcome %s; awaiting human review.", snap.ChildOutcome))
		if snap.ChildOutcome == "ESCALATED" || snap.ChildOutcome == "MERGED" {
			stage := activities.MilestoneStageEscalated
			if snap.ChildOutcome == "MERGED" {
				stage = activities.MilestoneStageMerged
			}
			_ = workflow.ExecuteActivity(shortCtx, actRef.NotifyMilestone, activities.MilestoneEvent{
				EventID:    fmt.Sprintf("%s-%s-%d", snap.MissionID, stage, execAttempt),
				MissionID:  snap.MissionID,
				WorkflowID: wfID,
				Stage:      stage,
				Outcome:    snap.ChildOutcome,
				DataRegion: in.DataRegion,
				OccurredAt: workflow.Now(ctx),
			}).Get(ctx, nil)
		}
	}

	finalizeFactoryChild := func(ac *activeMissionChild, factoryRes FactoryRunResult, err error) {
		if err != nil {
			snap.ChildOutcome = "FAILED"
		} else if factoryRes.Snapshot.Failed > 0 {
			snap.ChildOutcome = "FAILED"
		} else if factoryRes.Snapshot.Escalated > 0 {
			snap.ChildOutcome = "ESCALATED"
		} else {
			snap.ChildOutcome = "MERGED"
		}
		for _, r := range factoryRes.Results {
			if r.RepoPath != "" && (r.ChangeID != "" || r.HeadSHA != "") {
				snap.ActiveChanges[r.RepoPath] = RepoChangeRef{
					ChangeID: r.ChangeID,
					HeadSHA:  r.HeadSHA,
					Branch:   "converge/" + ac.orderRunID,
					RunID:    ac.orderRunID,
				}
			}
			if r.ChangeID != "" && snap.ActiveChangeID == "" {
				snap.ActiveChangeID = r.ChangeID
				snap.ActiveHeadSHA = r.HeadSHA
			}
		}
		snap.State = MissionStateReviewing
		projectMission("human_merge_review")
		emitSystemMsg("converge-mission", fmt.Sprintf("Execution finished with outcome %s; awaiting human review.", snap.ChildOutcome))
		if snap.ChildOutcome == "ESCALATED" || snap.ChildOutcome == "MERGED" {
			stage := activities.MilestoneStageEscalated
			if snap.ChildOutcome == "MERGED" {
				stage = activities.MilestoneStageMerged
			}
			_ = workflow.ExecuteActivity(shortCtx, actRef.NotifyMilestone, activities.MilestoneEvent{
				EventID:    fmt.Sprintf("%s-%s-%d", snap.MissionID, stage, execAttempt),
				MissionID:  snap.MissionID,
				WorkflowID: wfID,
				Stage:      stage,
				Outcome:    snap.ChildOutcome,
				DataRegion: in.DataRegion,
				OccurredAt: workflow.Now(ctx),
			}).Get(ctx, nil)
		}
	}

	var abortReason string
	var signalCount int

	executePlan := func(sig MissionApprovePlanSignal) {
		execAttempt++
		snap.State = MissionStateExecuting
		snap.LastRejectCode = ""
		projectMission("execution")

		order := currentOrder
		if strings.TrimSpace(order.RunID) == "" {
			order.RunID = fmt.Sprintf("%s-exec-%d", snap.MissionID, execAttempt)
		} else {
			order.RunID = fmt.Sprintf("%s-exec-%d", order.RunID, execAttempt)
		}
		if order.DataRegion == "" {
			order.DataRegion = in.DataRegion
		}
		if order.Team == "" {
			order.Team = in.Team
		}
		if order.TenantID == "" {
			order.TenantID = in.TenantID
		}
		if order.Environment == "" {
			order.Environment = in.Environment
		}
		if order.MissionID == "" {
			order.MissionID = snap.MissionID
		}
		if len(order.TargetRepos) == 0 {
			order.TargetRepos = append([]string(nil), in.TargetRepos...)
		}

		steps := currentPlan.Steps
		if len(steps) == 0 && len(order.TargetRepos) > 0 {
			for i, r := range order.TargetRepos {
				steps = append(steps, planner.ExecutionStep{
					StepID:   fmt.Sprintf("step-%d", i+1),
					RepoPath: r,
				})
			}
		}

		if len(steps) <= 1 && len(order.TargetRepos) <= 1 {
			repo := ""
			if len(steps) == 1 {
				repo = steps[0].RepoPath
			} else if len(order.TargetRepos) == 1 {
				repo = order.TargetRepos[0]
			}
			childID := fmt.Sprintf("%s/task-%d", wfID, execAttempt)
			snap.ChildWorkflowIDs = append(snap.ChildWorkflowIDs, childID)
			cCtx := workflow.WithChildOptions(ctx, workflow.ChildWorkflowOptions{
				WorkflowID:        childID,
				ParentClosePolicy: enumspb.PARENT_CLOSE_POLICY_REQUEST_CANCEL,
			})
			holdoutRef := firstNonEmpty(sig.HoldoutBundleRef, in.HoldoutBundleRef)
			holdoutSHA := firstNonEmpty(sig.HoldoutBundleSHA256, in.HoldoutBundleSHA256)
			holdoutStage := firstNonEmpty(sig.HoldoutStage, in.HoldoutStage)
			holdoutTargetURL := firstNonEmpty(sig.HoldoutTargetURL, in.HoldoutTargetURL)
			holdoutPreviewEnv := firstNonEmpty(sig.HoldoutPreviewEnv, in.HoldoutPreviewEnv)
			fut := workflow.ExecuteChildWorkflow(cCtx, resolveChildWorkflow(in.RepoTaskWorkflowName, RepoTaskWorkflow), RepoTaskInput{
				Order:               order,
				RepoPath:            repo,
				EffectiveTier:       currentPlan.EffectiveTier,
				CodemodOnly:         sig.CodemodOnly,
				Command:             sig.Command,
				Model:               sig.Model,
				TaskQueues:          in.TaskQueues,
				HoldoutBundleRef:    holdoutRef,
				HoldoutBundleSHA256: holdoutSHA,
				HoldoutStage:        holdoutStage,
				HoldoutTargetURL:    holdoutTargetURL,
				HoldoutPreviewEnv:   holdoutPreviewEnv,
			})
			ac := &activeMissionChild{
				future:     fut,
				childID:    childID,
				kind:       "repo_task",
				repo:       repo,
				orderRunID: order.RunID,
			}
			if nonBlocking {
				activeChild = ac
				return
			}
			var taskRes RepoTaskResult
			err := fut.Get(ctx, &taskRes)
			finalizeRepoTaskChild(ac, taskRes, err)
			return
		} else {
			childID := fmt.Sprintf("%s/factory-%d", wfID, execAttempt)
			snap.ChildWorkflowIDs = append(snap.ChildWorkflowIDs, childID)
			repoSteps := make([]converge.RepoStep, 0, len(steps))
			idToRepo := make(map[string]string, len(steps))
			for _, st := range steps {
				idToRepo[st.StepID] = st.RepoPath
			}
			for _, st := range steps {
				var deps []string
				for _, d := range st.DependsOn {
					if r, ok := idToRepo[d]; ok {
						deps = append(deps, r)
					} else {
						deps = append(deps, d)
					}
				}
				repoSteps = append(repoSteps, converge.RepoStep{
					RepoPath:           st.RepoPath,
					DependsOn:          deps,
					RequiredProofKinds: st.RequiredProofKinds,
				})
			}
			cCtx := workflow.WithChildOptions(ctx, workflow.ChildWorkflowOptions{
				WorkflowID:        childID,
				ParentClosePolicy: enumspb.PARENT_CLOSE_POLICY_REQUEST_CANCEL,
			})
			fut := workflow.ExecuteChildWorkflow(cCtx, resolveChildWorkflow(in.FactoryRunWorkflowName, FactoryRunWorkflow), FactoryRunInput{
				Order:         order,
				EffectiveTier: currentPlan.EffectiveTier,
				Steps:         repoSteps,
				CodemodOnly:   sig.CodemodOnly,
				Command:       sig.Command,
				Model:         sig.Model,
				Concurrency:   sig.Concurrency,
				TrainMode:     sig.TrainMode,
				TaskQueues:    in.TaskQueues,
				ChildRouter:   in.FactoryChildRouter,
			})
			ac := &activeMissionChild{
				future:     fut,
				childID:    childID,
				kind:       "factory_run",
				orderRunID: order.RunID,
			}
			if nonBlocking {
				activeChild = ac
				return
			}
			var factoryRes FactoryRunResult
			err := fut.Get(ctx, &factoryRes)
			finalizeFactoryChild(ac, factoryRes, err)
			return
		}
	}

	handlePause := func(sig MissionControlSignal) {
		if isTerminal() || snap.State != MissionStateExecuting {
			return
		}
		snap.State = MissionStatePaused
		snap.LastRejectCode = ""
		projectMission("rollout_paused")
		if activeChild != nil {
			if activeChild.kind == "factory_run" {
				_ = workflow.SignalExternalWorkflow(ctx, activeChild.childID, "", SignalRolloutPause, RolloutControlSignal{
					Mode:   sig.Mode,
					Reason: sig.Reason,
					Actor:  sig.Actor,
				}).Get(ctx, nil)
			} else {
				_ = workflow.SignalExternalWorkflow(ctx, activeChild.childID, "", SignalTaskPause, PauseSignal{
					Reason: sig.Reason,
					Actor:  sig.Actor,
				}).Get(ctx, nil)
			}
		}
		emitSystemMsg(sig.Actor, fmt.Sprintf("Mission execution paused (%s).", sig.Reason))
	}

	handleResume := func(sig MissionControlSignal) {
		if isTerminal() || snap.State != MissionStatePaused {
			return
		}
		snap.State = MissionStateExecuting
		snap.LastRejectCode = ""
		projectMission("execution")
		if activeChild != nil {
			if activeChild.kind == "factory_run" {
				_ = workflow.SignalExternalWorkflow(ctx, activeChild.childID, "", SignalRolloutResume, RolloutControlSignal{
					Reason: sig.Reason,
					Actor:  sig.Actor,
				}).Get(ctx, nil)
			} else {
				_ = workflow.SignalExternalWorkflow(ctx, activeChild.childID, "", SignalTaskResume, ResumeSignal{
					Reason: sig.Reason,
					Actor:  sig.Actor,
				}).Get(ctx, nil)
			}
		}
		emitSystemMsg(sig.Actor, "Mission execution resumed.")
	}

	handleApprovePlan := func(sig MissionApprovePlanSignal) {
		if isTerminal() {
			return
		}
		if snap.State != MissionStatePlanReview && snap.State != MissionStateReadyForBuild {
			snap.LastRejectCode = "INVALID_STATE"
			return
		}
		if !snap.SpecFrozen || strings.TrimSpace(snap.SpecSHA256) == "" {
			snap.LastRejectCode = "SPEC_NOT_FROZEN"
			return
		}
		if strings.TrimSpace(sig.SpecSHA256) == "" {
			snap.LastRejectCode = "SPEC_SHA_REQUIRED"
			return
		}
		if sig.SpecSHA256 != snap.SpecSHA256 {
			snap.LastRejectCode = "SPEC_SHA_MISMATCH"
			return
		}
		if sig.CallerKind != "HUMAN" || sig.CallerChannel != "WEB_INTERACTIVE" {
			snap.LastRejectCode = "HUMAN_CONFIRMATION_REQUIRED"
			emitSystemMsg("converge-policy", "Plan approval requires interactive WEB_INTERACTIVE human session.")
			return
		}
		requiresSoD := snap.Lane == "HIGH_ASSURANCE" || currentPlan.EffectiveTier >= converge.AutonomyTier3HighAssurance || in.RequestedTier >= converge.AutonomyTier3HighAssurance
		if requiresSoD {
			proposer := strings.TrimSpace(snap.ProposerActor)
			if proposer == "" {
				proposer = strings.TrimSpace(in.CreatedBy)
			}
			if proposer == "" || strings.EqualFold(sig.ApproverActor, proposer) {
				snap.LastRejectCode = "SELF_APPROVAL_FORBIDDEN"
				emitSystemMsg("converge-policy", "HIGH_ASSURANCE / Tier 3 missions forbid self plan approval.")
				return
			}
		}
		snap.PlanApproverActor = sig.ApproverActor
		executePlan(sig)
	}

	handleSteer := func(sig MissionSteerTaskSignal) {
		if isTerminal() {
			return
		}
		if snap.State != MissionStateReviewing && snap.State != MissionStateExecuting && snap.State != MissionStatePaused {
			snap.LastRejectCode = "INVALID_STATE"
			return
		}
		if nonBlocking && activeChild != nil {
			targetWF := strings.TrimSpace(sig.TargetWorkflowID)
			if activeChild.kind == "repo_task" {
				targetWF = activeChild.childID
			}
			if targetWF == "" {
				snap.LastRejectCode = "TARGET_WORKFLOW_REQUIRED"
				return
			}
			_ = workflow.SignalExternalWorkflow(ctx, targetWF, "", SignalTaskSteer, TaskSteerSignal{
				Instructions:       sig.Instructions,
				ExpectedHeadSHA:    strings.TrimSpace(sig.ExpectedHeadSHA),
				Actor:              sig.Actor,
				PreemptCurrent:     sig.PreemptCurrent,
				PreserveCheckpoint: sig.PreserveCheckpoint,
			}).Get(ctx, nil)
			snap.LastRejectCode = ""
			emitSystemMsg(sig.Actor, fmt.Sprintf("Forwarded live steer to `%s`.", targetWF))
			return
		}
		targetRepo := strings.TrimSpace(sig.RepoPath)
		if targetRepo == "" && len(in.TargetRepos) == 1 {
			targetRepo = in.TargetRepos[0]
		}
		activeRef, hasRepoRef := snap.ActiveChanges[targetRepo]
		expectedSHA := strings.TrimSpace(sig.ExpectedHeadSHA)
		if expectedSHA == "" {
			snap.LastRejectCode = "HEAD_SHA_REQUIRED"
			emitSystemMsg("converge-mission", "Steer rejected: expected_head_sha is required.")
			return
		}
		currentSHA := snap.ActiveHeadSHA
		if hasRepoRef && activeRef.HeadSHA != "" {
			currentSHA = activeRef.HeadSHA
		}
		if currentSHA != "" && expectedSHA != currentSHA {
			snap.LastRejectCode = "HEAD_SHA_STALE"
			emitSystemMsg("converge-mission", "Steer rejected due to stale head SHA.")
			return
		}
		existingChangeID := snap.ActiveChangeID
		existingBranch := ""
		if hasRepoRef {
			if activeRef.ChangeID != "" {
				existingChangeID = activeRef.ChangeID
			}
			existingBranch = activeRef.Branch
		}
		if existingBranch == "" && existingChangeID != "" {
			if activeRef.RunID != "" {
				existingBranch = "converge/" + activeRef.RunID
			} else {
				existingBranch = fmt.Sprintf("converge/%s-exec-%d", snap.MissionID, max(execAttempt, 1))
			}
		}
		execAttempt++
		snap.State = MissionStateExecuting
		snap.LastRejectCode = ""
		projectMission("steering_execution")
		order := currentOrder
		order.RunID = fmt.Sprintf("%s-steer-%d", snap.MissionID, execAttempt)
		order.MissionID = snap.MissionID
		if order.DataRegion == "" {
			order.DataRegion = in.DataRegion
		}
		if order.Team == "" {
			order.Team = in.Team
		}
		if order.TenantID == "" {
			order.TenantID = in.TenantID
		}
		childID := fmt.Sprintf("%s/steer-%d", wfID, execAttempt)
		snap.ChildWorkflowIDs = append(snap.ChildWorkflowIDs, childID)
		cCtx := workflow.WithChildOptions(ctx, workflow.ChildWorkflowOptions{
			WorkflowID:        childID,
			ParentClosePolicy: enumspb.PARENT_CLOSE_POLICY_REQUEST_CANCEL,
		})
		fut := workflow.ExecuteChildWorkflow(cCtx, resolveChildWorkflow(in.RepoTaskWorkflowName, RepoTaskWorkflow), RepoTaskInput{
			Order:            order,
			RepoPath:         targetRepo,
			EffectiveTier:    currentPlan.EffectiveTier,
			Command:          sig.Command,
			Model:            sig.Model,
			ExistingChangeID: existingChangeID,
			ExistingBranch:   existingBranch,
			ExpectedHeadSHA:  expectedSHA,
			FixInstructions:  sig.Instructions,
			FixActor:         sig.Actor,
			TaskQueues:       in.TaskQueues,
		})
		ac := &activeMissionChild{
			future:         fut,
			childID:        childID,
			kind:           "repo_task",
			repo:           targetRepo,
			orderRunID:     order.RunID,
			existingBranch: existingBranch,
			isSteer:        true,
			actor:          sig.Actor,
		}
		if nonBlocking {
			activeChild = ac
			return
		}
		var taskRes RepoTaskResult
		err := fut.Get(ctx, &taskRes)
		finalizeRepoTaskChild(ac, taskRes, err)
	}

	handleApproveAndMerge := func(sig MissionApproveAndMergeSignal) {
		if isTerminal() {
			return
		}
		if snap.State != MissionStateReviewing {
			snap.LastRejectCode = "INVALID_STATE"
			return
		}
		if sig.CallerKind != "HUMAN" || sig.CallerChannel != "WEB_INTERACTIVE" {
			snap.LastRejectCode = "HUMAN_CONFIRMATION_REQUIRED"
			emitSystemMsg("converge-policy", "Merge approval requires interactive WEB_INTERACTIVE human session.")
			return
		}
		author := strings.TrimSpace(sig.AuthorActor)
		if author == "" {
			author = strings.TrimSpace(snap.ProposerActor)
		}
		if author == "" {
			author = strings.TrimSpace(in.CreatedBy)
		}
		if author == "" || strings.EqualFold(author, sig.ApproverActor) {
			snap.LastRejectCode = "SELF_APPROVAL_FORBIDDEN"
			emitSystemMsg("converge-policy", "Author cannot self-approve merge.")
			return
		}
		expectedSHA := strings.TrimSpace(sig.ExpectedHeadSHA)
		if expectedSHA == "" {
			snap.LastRejectCode = "HEAD_SHA_REQUIRED"
			emitSystemMsg("converge-policy", "Merge approval requires expected_head_sha.")
			return
		}
		currentSHA := snap.ActiveHeadSHA
		if ref, ok := snap.ActiveChanges[strings.TrimSpace(sig.RepoPath)]; ok && ref.HeadSHA != "" {
			currentSHA = ref.HeadSHA
		}
		if currentSHA != "" && expectedSHA != currentSHA {
			snap.LastRejectCode = "HEAD_SHA_STALE"
			emitSystemMsg("converge-policy", "Merge approval head SHA is stale.")
			return
		}
		snap.MergeApproverActor = sig.ApproverActor
		snap.State = MissionStateConverged
		snap.LastRejectCode = ""
		projectMission("")
		emitSystemMsg(sig.ApproverActor, "Mission converged and approved.")
		_ = workflow.ExecuteActivity(shortCtx, actRef.NotifyMilestone, activities.MilestoneEvent{
			EventID:    fmt.Sprintf("%s-converged", snap.MissionID),
			MissionID:  snap.MissionID,
			WorkflowID: wfID,
			RepoPath:   sig.RepoPath,
			Stage:      activities.MilestoneStageConverged,
			Outcome:    "CONVERGED",
			DataRegion: in.DataRegion,
			OccurredAt: workflow.Now(ctx),
		}).Get(ctx, nil)
	}

	handleAbort := func(sig MissionAbortSignal) {
		if isTerminal() {
			return
		}
		if sig.CallerKind != "HUMAN" || sig.CallerChannel != "WEB_INTERACTIVE" {
			snap.LastRejectCode = "HUMAN_CONFIRMATION_REQUIRED"
			return
		}
		if nonBlocking && activeChild != nil {
			if activeChild.kind == "factory_run" {
				_ = workflow.SignalExternalWorkflow(ctx, activeChild.childID, "", SignalRolloutAbort, RolloutControlSignal{
					Reason: sig.Reason,
					Actor:  sig.Actor,
				}).Get(ctx, nil)
			} else {
				_ = workflow.SignalExternalWorkflow(ctx, activeChild.childID, "", SignalAbort, AbortSignal{
					Reason: sig.Reason,
					Actor:  sig.Actor,
				}).Get(ctx, nil)
			}
			activeChild = nil
		}
		abortReason = sig.Reason
		snap.State = MissionStateAborted
		snap.LastRejectCode = ""
		projectMission("")
		emitSystemMsg(sig.Actor, fmt.Sprintf("Mission aborted: %s", sig.Reason))
	}

	dispatchUpdateReq := func(req MissionControlUpdateRequest) {
		switch strings.ToLower(strings.TrimSpace(req.Action)) {
		case "pause":
			handlePause(MissionControlSignal{
				Mode:          req.Mode,
				Reason:        req.Reason,
				Actor:         req.Actor,
				CallerKind:    req.CallerKind,
				CallerChannel: req.CallerChannel,
			})
		case "resume":
			handleResume(MissionControlSignal{
				Reason:        req.Reason,
				Actor:         req.Actor,
				CallerKind:    req.CallerKind,
				CallerChannel: req.CallerChannel,
			})
		case "approve_plan":
			handleApprovePlan(MissionApprovePlanSignal{
				SpecVersion:   req.SpecVersion,
				SpecSHA256:    req.SpecSHA256,
				ApproverActor: req.Actor,
				CallerKind:    req.CallerKind,
				CallerChannel: req.CallerChannel,
				CodemodOnly:   req.CodemodOnly,
				Command:       req.Command,
				Model:         req.Model,
				Concurrency:   req.Concurrency,
				TrainMode:     req.TrainMode,
			})
		case "steer":
			handleSteer(MissionSteerTaskSignal{
				RepoPath:           req.RepoPath,
				TargetWorkflowID:   req.TargetWorkflowID,
				Instructions:       req.Instructions,
				ExpectedHeadSHA:    req.ExpectedHeadSHA,
				Actor:              req.Actor,
				Command:            req.Command,
				Model:              req.Model,
				PreemptCurrent:     req.PreemptCurrent,
				PreserveCheckpoint: req.PreserveCheckpoint,
			})
		case "approve_and_merge":
			handleApproveAndMerge(MissionApproveAndMergeSignal{
				RepoPath:        req.RepoPath,
				WorkflowID:      req.TargetWorkflowID,
				ExpectedHeadSHA: req.ExpectedHeadSHA,
				ApproverActor:   req.Actor,
				CallerKind:      req.CallerKind,
				CallerChannel:   req.CallerChannel,
			})
		case "abort":
			handleAbort(MissionAbortSignal{
				Reason:        req.Reason,
				Actor:         req.Actor,
				CallerKind:    req.CallerKind,
				CallerChannel: req.CallerChannel,
			})
		}
	}

	for !isTerminal() {
		sel := workflow.NewSelector(ctx)

		sel.AddReceive(updMissionCh, func(c workflow.ReceiveChannel, _ bool) {
			var req MissionControlUpdateRequest
			c.Receive(ctx, &req)
			dispatchUpdateReq(req)
		})

		if nonBlocking && activeChild != nil {
			ac := activeChild
			sel.AddFuture(ac.future, func(f workflow.Future) {
				activeChild = nil
				if ac.kind == "factory_run" {
					var factoryRes FactoryRunResult
					err := f.Get(ctx, &factoryRes)
					finalizeFactoryChild(ac, factoryRes, err)
					return
				}
				var taskRes RepoTaskResult
				err := f.Get(ctx, &taskRes)
				finalizeRepoTaskChild(ac, taskRes, err)
			})
		}

		if nonBlocking {
			sel.AddReceive(pauseCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig MissionControlSignal
				c.Receive(ctx, &sig)
				handlePause(sig)
			})

			sel.AddReceive(resumeCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig MissionControlSignal
				c.Receive(ctx, &sig)
				handleResume(sig)
			})
		}

		sel.AddReceive(attachCh, func(c workflow.ReceiveChannel, _ bool) {
			var sig MissionAttachSourceSignal
			c.Receive(ctx, &sig)
			if isTerminal() {
				return
			}
			sourceCount++
			if sig.Actor != "" && snap.ProposerActor == "" {
				snap.ProposerActor = sig.Actor
			}
			if snap.State == MissionStateDraft || snap.State == MissionStateClarifying {
				snap.State = MissionStateClarifying
				projectMission("clarification")
			}
			emitSystemMsg(sig.Actor, fmt.Sprintf("Attached source `%s` (%s sha256:%s)", sig.Kind, sig.SourceID, shortSHA(sig.ContentSHA256)))
		})

		sel.AddReceive(answerCh, func(c workflow.ReceiveChannel, _ bool) {
			var sig MissionAnswerClarificationSignal
			c.Receive(ctx, &sig)
			if isTerminal() {
				return
			}
			if sig.Actor != "" && snap.ProposerActor == "" {
				snap.ProposerActor = sig.Actor
			}
			if snap.State == MissionStateDraft || snap.State == MissionStateClarifying {
				snap.State = MissionStateClarifying
				projectMission("spec_ready")
			}
			emitSystemMsg(sig.Actor, fmt.Sprintf("Answered clarification `%s`", sig.QuestionID))
		})

		sel.AddReceive(readyCh, func(c workflow.ReceiveChannel, _ bool) {
			var sig MissionMarkReadySignal
			c.Receive(ctx, &sig)
			if isTerminal() {
				return
			}
			if snap.State != MissionStateDraft && snap.State != MissionStateClarifying && snap.State != MissionStateReadyForBuild {
				snap.LastRejectCode = "INVALID_STATE"
				return
			}
			if strings.TrimSpace(sig.SpecSHA256) == "" || !sig.SpecFrozen {
				snap.LastRejectCode = "SPEC_NOT_FROZEN"
				return
			}
			snap.SpecFrozen = true
			snap.SpecVersion = sig.SpecVersion
			snap.SpecSHA256 = sig.SpecSHA256
			if sig.ProposerActor != "" {
				snap.ProposerActor = sig.ProposerActor
			}
			currentOrder = sig.Order
			currentPlan = sig.Plan
			if currentPlan.EffectiveTier < in.RequestedTier {
				currentPlan.EffectiveTier = in.RequestedTier
			}
			snap.State = MissionStatePlanReview
			snap.LastRejectCode = ""
			projectMission("plan_approval")
			emitSystemMsg(sig.ProposerActor, fmt.Sprintf("Spec v%d frozen (%s); awaiting plan approval.", sig.SpecVersion, shortSHA(sig.SpecSHA256)))
			_ = workflow.ExecuteActivity(shortCtx, actRef.NotifyMilestone, activities.MilestoneEvent{
				EventID:    fmt.Sprintf("%s-plan-ready-v%d", snap.MissionID, snap.SpecVersion),
				MissionID:  snap.MissionID,
				WorkflowID: wfID,
				Stage:      activities.MilestoneStagePlanReady,
				DataRegion: in.DataRegion,
				OccurredAt: workflow.Now(ctx),
			}).Get(ctx, nil)
		})

		sel.AddReceive(revisePlanCh, func(c workflow.ReceiveChannel, _ bool) {
			var sig MissionRevisePlanSignal
			c.Receive(ctx, &sig)
			if isTerminal() {
				return
			}
			if snap.State != MissionStateReadyForBuild && snap.State != MissionStatePlanReview {
				snap.LastRejectCode = "INVALID_STATE"
				return
			}
			snap.SpecFrozen = false
			snap.PlanApproverActor = ""
			if sig.SpecVersion > 0 {
				snap.SpecVersion = sig.SpecVersion
			}
			if sig.SpecSHA256 != "" {
				snap.SpecSHA256 = sig.SpecSHA256
			}
			if sig.Plan != nil {
				currentPlan = *sig.Plan
			}
			snap.State = MissionStateClarifying
			snap.LastRejectCode = ""
			projectMission("clarification")
			emitSystemMsg(sig.Actor, "Plan revision requested; spec unfrozen.")
		})

		sel.AddReceive(approvePlanCh, func(c workflow.ReceiveChannel, _ bool) {
			var sig MissionApprovePlanSignal
			c.Receive(ctx, &sig)
			handleApprovePlan(sig)
		})

		sel.AddReceive(steerCh, func(c workflow.ReceiveChannel, _ bool) {
			var sig MissionSteerTaskSignal
			c.Receive(ctx, &sig)
			handleSteer(sig)
		})

		sel.AddReceive(approveMergeCh, func(c workflow.ReceiveChannel, _ bool) {
			var sig MissionApproveAndMergeSignal
			c.Receive(ctx, &sig)
			handleApproveAndMerge(sig)
		})

		sel.AddReceive(abortCh, func(c workflow.ReceiveChannel, _ bool) {
			var sig MissionAbortSignal
			c.Receive(ctx, &sig)
			handleAbort(sig)
		})

		sel.Select(ctx)
		signalCount++
		for !isTerminal() && sel.HasPending() {
			sel.Select(ctx)
			signalCount++
		}
		if canVer != workflow.DefaultVersion && !isTerminal() && activeChild == nil {
			threshold := in.ContinueAsNewThreshold
			if threshold <= 0 {
				threshold = defaultMissionContinueAsNewThreshold
			}
			info := workflow.GetInfo(ctx)
			hitCustomSignalLimit := in.ContinueAsNewThreshold > 0 && signalCount >= in.ContinueAsNewThreshold
			if info.GetContinueAsNewSuggested() || info.GetCurrentHistoryLength() >= threshold || hitCustomSignalLimit {
				for !isTerminal() {
					var req MissionControlUpdateRequest
					if !updMissionCh.ReceiveAsync(&req) {
						break
					}
					dispatchUpdateReq(req)
				}
				if isTerminal() {
					break
				}
				nextIn := in
				nextIn.Carryover = &MissionCarryoverState{
					Snapshot:     snap,
					CurrentOrder: currentOrder,
					CurrentPlan:  currentPlan,
					ExecAttempt:  execAttempt,
					SourceCount:  sourceCount,
				}
				return MissionResult{}, workflow.NewContinueAsNewError(ctx, MissionWorkflow, nextIn)
			}
		}
	}

	_ = sourceCount
	if snap.State == MissionStateAborted {
		return MissionResult{
			MissionID: snap.MissionID,
			State:     snap.State,
			Outcome:   "ABORTED",
			Reason:    abortReason,
		}, nil
	}
	return MissionResult{
		MissionID: snap.MissionID,
		State:     snap.State,
		Outcome:   "CONVERGED",
	}, nil
}

func shortSHA(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func tierLabel(t converge.AutonomyTier) string {
	switch t {
	case converge.AutonomyTier0Automated:
		return "tier_0_automated"
	case converge.AutonomyTier1Scoped:
		return "tier_1_scoped"
	case converge.AutonomyTier2MultiRepo:
		return "tier_2_multi_repo"
	case converge.AutonomyTier3HighAssurance:
		return "tier_3_high_assurance"
	default:
		return "tier_unspecified"
	}
}

func priorityLabel(p converge.Priority) string {
	switch p {
	case converge.PriorityP0Security:
		return "p0_security"
	case converge.PriorityP1Fleet:
		return "p1_fleet"
	case converge.PriorityP2Product:
		return "p2_product"
	case converge.PriorityP3Backlog:
		return "p3_backlog"
	default:
		return "p_unspecified"
	}
}
