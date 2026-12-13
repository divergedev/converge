package workflows

import (
	"fmt"
	"strings"
	"time"

	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
)

const (
	defaultMaxRepairAttempts = 3
	defaultPollInterval      = 2 * time.Minute
	defaultLeaseWaitTimeout  = 5 * time.Minute
	defaultVerifyTimeout     = 45 * time.Minute
)

// RepoTaskInput supplies all bounded inputs for executing a single repository work order.
type RepoTaskInput struct {
	Order            converge.WorkOrder    `json:"order"`
	RepoPath         string                `json:"repoPath"`
	EffectiveTier    converge.AutonomyTier `json:"effectiveTier"`
	CodemodOnly      bool                  `json:"codemodOnly"`
	Command          string                `json:"command,omitempty"`
	Model            string                `json:"model,omitempty"`
	ReviewerIDs      []string              `json:"reviewerIds,omitempty"`
	LeaseWorkflowID  string                `json:"leaseWorkflowId,omitempty"`
	PollInterval     time.Duration         `json:"pollInterval,omitempty"`
	LeaseWaitTimeout time.Duration         `json:"leaseWaitTimeout,omitempty"`
	VerifyTimeout    time.Duration         `json:"verifyTimeout,omitempty"`
	ExistingChangeID string                `json:"existingChangeId,omitempty"`
	ExistingBranch   string                `json:"existingBranch,omitempty"`
	ExpectedHeadSHA  string                `json:"expectedHeadSha,omitempty"`
	SandboxPoolRef   string                `json:"sandboxPoolRef,omitempty"`
	FixInstructions  string                `json:"fixInstructions,omitempty"`
	FixActor         string                `json:"fixActor,omitempty"`
	NotProvenNotes   []string              `json:"notProvenNotes,omitempty"`
}

// RepoTaskResult captures the terminal outcome of RepoTaskWorkflow.
type RepoTaskResult struct {
	RunID         string               `json:"runId"`
	RepoPath      string               `json:"repoPath"`
	Outcome       string               `json:"outcome"` // MERGED | ESCALATED | FAILED | CANCELLED | NOOP
	MergedBy      string               `json:"mergedBy,omitempty"`
	ChangeID      string               `json:"changeId,omitempty"`
	HeadSHA       string               `json:"headSha,omitempty"`
	Attempts      int                  `json:"attempts"`
	Reason        string               `json:"reason,omitempty"`
	Proof         converge.ProofBundle `json:"proofBundle"`
}

// RepoTaskWorkflow executes the proof-carrying loop for one repository, matching the
// state transitions and safety fences proven in specs/tla/FactoryControlPlane.tla.
func RepoTaskWorkflow(ctx workflow.Context, in RepoTaskInput) (res RepoTaskResult, retErr error) {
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

	shortCtx := workflow.WithActivityOptions(ctx, shortOpts)
	closeCtx := workflow.WithActivityOptions(ctx, closeOpts)
	sandboxCtx := workflow.WithActivityOptions(ctx, sandboxOpts)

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
		RunID:    in.Order.RunID,
		RepoPath: in.RepoPath,
		State:    "INIT",
		ChangeID: strings.TrimSpace(in.ExistingChangeID),
		HeadSHA:  strings.TrimSpace(in.ExpectedHeadSHA),
	}
	if err := workflow.SetQueryHandler(ctx, QueryTaskState, func() (TaskStateSnapshot, error) {
		return snap, nil
	}); err != nil {
		return RepoTaskResult{}, err
	}

	var (
		budgetCreated bool
		heldLeaseEpoch uint64
		heldLease     bool
		proof         = converge.ProofBundle{
			RepoPath:              in.RepoPath,
			CodemodOnly:           in.CodemodOnly,
			TouchedProtectedPaths: strings.TrimSpace(in.ExistingChangeID) != "",
		}
	)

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
	}

	releaseLease := func(releaseCtx workflow.Context) {
		if !heldLease {
			return
		}
		wfID := workflow.GetInfo(ctx).WorkflowExecution.ID
		_ = workflow.SignalExternalWorkflow(releaseCtx, leaseWFID, "", SignalReleaseLease, LeaseReleaseSignal{
			RequesterWorkflowID: wfID,
			Epoch:               heldLeaseEpoch,
		}).Get(releaseCtx, nil)
		heldLease = false
		heldLeaseEpoch = 0
	}

	defer func() {
		disconnCtx, _ := workflow.NewDisconnectedContext(ctx)
		cleanCtx := workflow.WithActivityOptions(disconnCtx, shortOpts)
		if heldLease {
			wfID := workflow.GetInfo(ctx).WorkflowExecution.ID
			_ = workflow.SignalExternalWorkflow(disconnCtx, leaseWFID, "", SignalReleaseLease, LeaseReleaseSignal{
				RequesterWorkflowID: wfID,
				Epoch:               heldLeaseEpoch,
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
				Timestamp: workflow.Now(ctx),
				Order:     in.Order,
				Proof:     proof,
				Outcome:   res.Outcome,
				ChangeID:  snap.ChangeID,
				Reason:    res.Reason,
			}).Get(cleanCtx, nil)
		}
	}()

	leaseGrantCh := workflow.GetSignalChannel(ctx, SignalLeaseGranted)
	ciCh := workflow.GetSignalChannel(ctx, SignalCIResult)
	reviewCh := workflow.GetSignalChannel(ctx, SignalReviewVerdict)
	abortCh := workflow.GetSignalChannel(ctx, SignalAbort)

	acquireLease := func(purpose string) (uint64, string, error) {
		if err := workflow.ExecuteActivity(shortCtx, actRef.EnsureRepoLease, activities.EnsureRepoLeaseRequest{
			RepoPath:        in.RepoPath,
			LeaseWorkflowID: leaseWFID,
		}).Get(ctx, nil); err != nil {
			return 0, "", err
		}
		wfID := workflow.GetInfo(ctx).WorkflowExecution.ID
		if err := workflow.SignalExternalWorkflow(ctx, leaseWFID, "", SignalAcquireLease, LeaseAcquireSignal{
			RequesterWorkflowID: wfID,
			Priority:            in.Order.Priority,
			Purpose:             purpose,
		}).Get(ctx, nil); err != nil {
			return 0, "", err
		}

		timerCtx, cancelTimer := workflow.WithCancel(ctx)
		defer cancelTimer()
		timer := workflow.NewTimer(timerCtx, leaseWaitTimeout)

		var (
			grant      LeaseGrant
			gotGrant   bool
			abortReason string
			aborted    bool
			timedOut   bool
		)
		for !gotGrant && !aborted && !timedOut {
			sel := workflow.NewSelector(ctx)
			sel.AddReceive(leaseGrantCh, func(c workflow.ReceiveChannel, _ bool) {
				c.Receive(ctx, &grant)
				gotGrant = true
			})
			sel.AddReceive(abortCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig AbortSignal
				c.Receive(ctx, &sig)
				aborted = true
				abortReason = sig.Reason
			})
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
			return 0, abortReason, temporal.NewCanceledError(abortReason)
		}
		if timedOut {
			return 0, "lease_acquire_timeout", fmt.Errorf("timed out waiting for repo write lease")
		}
		heldLease = true
		heldLeaseEpoch = grant.Epoch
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
		if err := workflow.ExecuteActivity(shortCtx, actRef.GetLiveMergeState, activities.PollChangeStatusRequest{
			RepoPath: in.RepoPath,
			ChangeID: snap.ChangeID,
		}).Get(ctx, &liveStart); err != nil {
			return RepoTaskResult{}, err
		}
		if liveStart.ChangeHeadSHA != "" && liveStart.ChangeHeadSHA != snap.HeadSHA {
			_ = workflow.ExecuteActivity(shortCtx, actRef.MarkChangeReady, activities.MarkChangeReadyRequest{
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
		lastFailureDigest string
		lastDiagnostic    string
		reviewDecision    converge.ReviewDecision
		hasReview         bool
		ciPassed          bool
		ciSourceSHA       string
	)

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		snap.Attempts = attempt

		prepReq := activities.PrepareWorkspaceRequest{
			RunID:    in.Order.RunID,
			Attempt:  attempt,
			RepoPath: in.RepoPath,
		}
		if snap.ChangeID != "" && snap.HeadSHA != "" {
			prepReq.BaseSHA = snap.HeadSHA
		}
		var ws activities.PrepareWorkspaceResult
		if err := workflow.ExecuteActivity(shortCtx, actRef.PrepareWorkspace, prepReq).Get(ctx, &ws); err != nil {
			return RepoTaskResult{}, err
		}
		proof.BaseSHA = ws.BaseSHA
		if prepReq.BaseSHA == "" {
			proof.MainBaseSHA = ws.MainBaseSHA
		}

		snap.State = "BUILDING"
		emitTrace(shortCtx, startBuildAction(attempt), "BUILDING", attempt, 0)

		sbCtx, cancelSB := workflow.WithCancel(sandboxCtx)
		sbFuture := workflow.ExecuteActivity(sbCtx, actRef.ExecuteSandbox, converge.SandboxRequest{
			RunID:          in.Order.RunID,
			Attempt:        attempt,
			RepoPath:       in.RepoPath,
			BaseSHA:        ws.BaseSHA,
			TarballURL:     ws.TarballURL,
			UploadPatchURL: ws.UploadPatchURL,
			UploadMetaURL:  ws.UploadMetaURL,
			CodemodOnly:    in.CodemodOnly,
			Driver:         in.Order.Driver,
			Model:          in.Model,
			PoolRef:        in.SandboxPoolRef,
			Command:        buildSandboxCommand(in.Command, in.FixInstructions, lastDiagnostic, attempt, in.CodemodOnly),
		})

		var (
			sbRes      converge.SandboxResult
			sbErr      error
			sbSettled  bool
			sbAborted  bool
			sbAbortWhy string
		)
		for !sbSettled {
			sel := workflow.NewSelector(ctx)
			sel.AddFuture(sbFuture, func(f workflow.Future) {
				sbErr = f.Get(ctx, &sbRes)
				sbSettled = true
			})
			if !sbAborted {
				sel.AddReceive(abortCh, func(c workflow.ReceiveChannel, _ bool) {
					var sig AbortSignal
					c.Receive(ctx, &sig)
					sbAborted = true
					sbAbortWhy = strings.TrimSpace(sig.Reason)
					cancelSB()
				})
				sel.AddReceive(ctx.Done(), func(c workflow.ReceiveChannel, _ bool) {
					c.Receive(ctx, nil)
					sbAborted = true
					sbAbortWhy = "workflow_cancelled"
					cancelSB()
				})
			}
			sel.Select(ctx)
		}
		cancelSB()

		if sbAborted || temporal.IsCanceledError(sbErr) {
			reason := sbAbortWhy
			if reason == "" {
				reason = "cancelled"
			}
			traceCtx := shortCtx
			closeActCtx := closeCtx
			if ctx.Err() != nil {
				disconnCtx, _ := workflow.NewDisconnectedContext(ctx)
				traceCtx = workflow.WithActivityOptions(disconnCtx, shortOpts)
				closeActCtx = workflow.WithActivityOptions(disconnCtx, closeOpts)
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
		if sbErr != nil {
			lastFailureDigest = fmt.Sprintf("sandbox_err_%d", attempt)
			lastDiagnostic = sbErr.Error()
			continue
		}

		snap.State = "VERIFYING"
		emitTrace(shortCtx, "FinishBuildAndTriggerCI", "VERIFYING", attempt, 0)

		if snap.ChangeID != "" && snap.HeadSHA != "" {
			var liveBeforePush converge.MergeState
			if err := workflow.ExecuteActivity(shortCtx, actRef.GetLiveMergeState, activities.PollChangeStatusRequest{
				RepoPath: in.RepoPath,
				ChangeID: snap.ChangeID,
			}).Get(ctx, &liveBeforePush); err != nil {
				return RepoTaskResult{}, err
			}
			if liveBeforePush.ChangeHeadSHA != "" && liveBeforePush.ChangeHeadSHA != snap.HeadSHA {
				_ = workflow.ExecuteActivity(shortCtx, actRef.MarkChangeReady, activities.MarkChangeReadyRequest{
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

		var inspect activities.DiffInspectAndPushResult
		if err := workflow.ExecuteActivity(shortCtx, actRef.InspectDiffAndPush, activities.DiffInspectAndPushRequest{
			RunID:           in.Order.RunID,
			RepoPath:        in.RepoPath,
			BaseSHA:         ws.BaseSHA,
			ExpectedHeadSHA: snap.HeadSHA,
			WorkingBranch:   workingBranch,
			PatchURI:        sbRes.PatchURI,
			MetaURI:         sbRes.MetaURI,
			CommitTitle:     in.Order.IntentSummary,
		}).Get(ctx, &inspect); err != nil {
			return RepoTaskResult{}, err
		}
		if inspect.EmptyDiff {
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
			err = workflow.ExecuteActivity(shortCtx, actRef.OpenDraftChange, activities.OpenDraftChangeRequest{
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
		emitTrace(shortCtx, "CommitPublishMR", "PUBLISHED", attempt, epoch)

		// Wait for authoritative CI + independent judge verdict (signals + polling fallback).
		ciFinished := false
		ciPassed = false
		hasReview = false
		var ciDiag, failDigest string
		aborted := false
		abortMsg := ""

		verifyDeadlineCtx, cancelVerifyDeadline := workflow.WithCancel(ctx)
		verifyDeadlineTimer := workflow.NewTimer(verifyDeadlineCtx, verifyTimeout)

		for (!ciFinished || (ciPassed && !hasReview)) && !aborted {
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
					ciDiag = sig.Diagnostic
					failDigest = sig.FailureDigest
				}
			})
			sel.AddReceive(reviewCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig ReviewVerdictSignal
				c.Receive(ctx, &sig)
				cancelPoll()
				if sig.Decision.ApprovedSHA == "" || sig.Decision.ApprovedSHA == snap.HeadSHA {
					reviewDecision = sig.Decision
					if reviewDecision.ApprovedSHA == "" {
						reviewDecision.ApprovedSHA = snap.HeadSHA
					}
					hasReview = true
				}
			})
			sel.AddReceive(abortCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig AbortSignal
				c.Receive(ctx, &sig)
				cancelPoll()
				aborted = true
				abortMsg = sig.Reason
			})
			sel.AddFuture(pollTimer, func(f workflow.Future) {
				if f.Get(ctx, nil) != nil {
					return
				}
				var polled activities.ChangeStatusResult
				if err := workflow.ExecuteActivity(shortCtx, actRef.PollChangeStatus, activities.PollChangeStatusRequest{
					RepoPath: in.RepoPath,
					ChangeID: snap.ChangeID,
				}).Get(ctx, &polled); err == nil {
					if polled.CIFinished {
						ciFinished = true
						ciPassed = polled.CIGreen
						ciDiag = polled.CIDiagnostic
						failDigest = polled.CIFailureDigest
						if polled.LiveMergeState.CISourceSHA != "" {
							ciSourceSHA = polled.LiveMergeState.CISourceSHA
						} else {
							ciSourceSHA = snap.HeadSHA
						}
					}
					if polled.HasReviewDecision {
						reviewDecision = polled.Review
						hasReview = true
					}
				}
			})
			sel.AddFuture(verifyDeadlineTimer, func(f workflow.Future) {
				if f.Get(ctx, nil) == nil {
					cancelPoll()
					aborted = true
					abortMsg = "verification_timeout"
				}
			})
			sel.AddReceive(ctx.Done(), func(c workflow.ReceiveChannel, _ bool) {
				c.Receive(ctx, nil)
				cancelPoll()
				aborted = true
				abortMsg = "workflow_cancelled"
			})
			sel.Select(ctx)
		}
		cancelVerifyDeadline()

		if aborted {
			traceCtx := shortCtx
			closeActCtx := closeCtx
			if ctx.Err() != nil {
				disconnCtx, _ := workflow.NewDisconnectedContext(ctx)
				traceCtx = workflow.WithActivityOptions(disconnCtx, shortOpts)
				closeActCtx = workflow.WithActivityOptions(disconnCtx, closeOpts)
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

		if ciPassed {
			if ciSourceSHA != "" {
				proof.CISourceSHA = ciSourceSHA
			}
			break
		}

		// CI failed on this attempt: circuit-break identical failure hashes or retry.
		lastDiagnostic = ciDiag
		if failDigest != "" && failDigest == lastFailureDigest {
			break
		}
		lastFailureDigest = failDigest
	}

	if !ciPassed {
		if in.EffectiveTier == converge.AutonomyTier0Automated && snap.ChangeID != "" {
			_ = workflow.ExecuteActivity(closeCtx, actRef.CloseChangeAndCleanup, activities.CloseChangeRequest{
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
			_ = workflow.ExecuteActivity(shortCtx, actRef.MarkChangeReady, activities.MarkChangeReadyRequest{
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
	if err := workflow.ExecuteActivity(shortCtx, actRef.CollectCIProofs, activities.CollectCIProofsRequest{
		RepoPath: in.RepoPath,
		ChangeID: snap.ChangeID,
		HeadSHA:  snap.HeadSHA,
	}).Get(ctx, &ciProofs); err == nil && len(ciProofs) > 0 {
		proof.Results = append(proof.Results, ciProofs...)
	}

	if snap.ChangeID != "" {
		_ = workflow.ExecuteActivity(shortCtx, actRef.UpdateChangeBody, activities.UpdateChangeBodyRequest{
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
		in.Order.AllowAutoMerge &&
		policy.AllowAutoMerge &&
		!flags.AutoMergePaused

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
		err = workflow.ExecuteActivity(shortCtx, actRef.GetLiveMergeState, activities.PollChangeStatusRequest{
			RepoPath: in.RepoPath,
			ChangeID: snap.ChangeID,
		}).Get(ctx, &liveState)
		if err != nil {
			releaseLease(ctx)
			return RepoTaskResult{}, err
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
			err = workflow.ExecuteActivity(shortCtx, actRef.AtomicMerge, activities.AtomicMergeRequest{
				RepoPath:        in.RepoPath,
				ChangeID:        snap.ChangeID,
				ExpectedHeadSHA: liveState.ChangeHeadSHA,
			}).Get(ctx, nil)
			releaseLease(ctx)
			if err != nil {
				snap.State = "ESCALATED"
				emitTrace(shortCtx, "AbortStaleMerge", "ESCALATED", snap.Attempts, epoch)
				_ = workflow.ExecuteActivity(shortCtx, actRef.MarkChangeReady, activities.MarkChangeReadyRequest{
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
		snap.State = "ESCALATED"
		emitTrace(shortCtx, "AbortStaleMerge", "ESCALATED", snap.Attempts, epoch)
		_ = workflow.ExecuteActivity(shortCtx, actRef.MarkChangeReady, activities.MarkChangeReadyRequest{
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
	if err := workflow.ExecuteActivity(shortCtx, actRef.MarkChangeReady, activities.MarkChangeReadyRequest{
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

func startBuildAction(attempt int) string {
	if attempt <= 1 {
		return "StartBuild"
	}
	return "RetryBuild"
}

func buildSandboxCommand(baseCmd, fixInstructions, priorDiag string, attempt int, codemodOnly bool) string {
	if codemodOnly {
		return baseCmd
	}
	hasFix := attempt == 1 && strings.TrimSpace(fixInstructions) != ""
	hasDiag := strings.TrimSpace(priorDiag) != ""
	if !hasFix && !hasDiag {
		return baseCmd
	}
	cmd := strings.TrimSpace(baseCmd)
	if hasFix {
		fixBlock := "# Fix instructions:\n" + strings.TrimSpace(fixInstructions)
		if cmd != "" {
			cmd += "\n" + fixBlock
		} else {
			cmd = fixBlock
		}
	}
	if hasDiag {
		diagBlock := "# Prior CI failure diagnostic:\n" + strings.TrimSpace(priorDiag)
		if cmd != "" {
			cmd += "\n" + diagBlock
		} else {
			cmd = diagBlock
		}
	}
	return cmd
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

	b.WriteString("\n## Proven\n\n")
	provenCount := 0
	for _, r := range proof.Results {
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
	for _, r := range proof.Results {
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
