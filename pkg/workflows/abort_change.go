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

// AbortChangeInput supplies bounded parameters to abort and clean up a completed or
// escalated change request after RepoTaskWorkflow has finished.
type AbortChangeInput struct {
	Order            converge.WorkOrder `json:"order"`
	RepoPath         string             `json:"repoPath"`
	ChangeID         string             `json:"changeId"`
	Branch           string             `json:"branch"`
	Reason           string             `json:"reason,omitempty"`
	Actor            string             `json:"actor,omitempty"`
	LeaseWorkflowID  string             `json:"leaseWorkflowId,omitempty"`
	LeaseWaitTimeout time.Duration      `json:"leaseWaitTimeout,omitempty"`
	TaskQueues       TaskQueues         `json:"taskQueues,omitempty"`
}

// AbortChangeResult captures the outcome of AbortChangeWorkflow.
type AbortChangeResult struct {
	RunID         string `json:"runId"`
	RepoPath      string `json:"repoPath"`
	ChangeID      string `json:"changeId"`
	Branch        string `json:"branch,omitempty"`
	BranchDeleted bool   `json:"branchDeleted"`
	Outcome       string `json:"outcome"`
	Reason        string `json:"reason,omitempty"`
}

// AbortChangeWorkflow acquires the repository write lease, closes the change request,
// deletes its factory branch when safe (refusing default/non-factory branches such as
// main, master, or empty), and archives a CANCELLED WORM audit record.
func AbortChangeWorkflow(ctx workflow.Context, in AbortChangeInput) (AbortChangeResult, error) {
	repoPath := strings.TrimSpace(in.RepoPath)
	changeID := strings.TrimSpace(in.ChangeID)
	if repoPath == "" {
		return AbortChangeResult{}, temporal.NewNonRetryableApplicationError("RepoPath is required", "ERR_INPUT", nil)
	}
	if changeID == "" {
		return AbortChangeResult{}, temporal.NewNonRetryableApplicationError("ChangeID is required", "ERR_INPUT", nil)
	}

	leaseWaitTimeout := in.LeaseWaitTimeout
	if leaseWaitTimeout <= 0 {
		leaseWaitTimeout = defaultLeaseWaitTimeout
	}
	leaseWFID := strings.TrimSpace(in.LeaseWorkflowID)
	if leaseWFID == "" {
		leaseWFID = LeaseWorkflowID(repoPath)
	}

	reason := strings.TrimSpace(in.Reason)
	if reason == "" {
		reason = "aborted"
	}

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
	if tq := strings.TrimSpace(in.TaskQueues.VCS); tq != "" {
		closeOpts.TaskQueue = tq
	}
	shortCtx := workflow.WithActivityOptions(ctx, shortOpts)
	closeCtx := workflow.WithActivityOptions(ctx, closeOpts)
	actRef := &activities.Activities{}

	var (
		heldLease      bool
		leaseRequested bool
		heldLeaseEpoch uint64
	)
	releaseLease := func(releaseCtx workflow.Context) {
		if !heldLease && !leaseRequested {
			return
		}
		wfID := workflow.GetInfo(ctx).WorkflowExecution.ID
		_ = workflow.SignalExternalWorkflow(releaseCtx, leaseWFID, "", SignalReleaseLease, LeaseReleaseSignal{
			RequesterWorkflowID: wfID,
			Epoch:               heldLeaseEpoch,
		}).Get(releaseCtx, nil)
		heldLease = false
		leaseRequested = false
		heldLeaseEpoch = 0
	}
	defer func() {
		if heldLease || leaseRequested {
			disconnCtx, _ := workflow.NewDisconnectedContext(ctx)
			releaseLease(disconnCtx)
		}
	}()

	if err := workflow.ExecuteActivity(shortCtx, actRef.EnsureRepoLease, activities.EnsureRepoLeaseRequest{
		RepoPath:        repoPath,
		LeaseWorkflowID: leaseWFID,
	}).Get(ctx, nil); err != nil {
		return AbortChangeResult{}, err
	}

	priority := in.Order.Priority
	if priority == converge.PriorityUnspecified {
		priority = converge.PriorityP1Fleet
	}
	wfID := workflow.GetInfo(ctx).WorkflowExecution.ID
	if err := workflow.SignalExternalWorkflow(ctx, leaseWFID, "", SignalAcquireLease, LeaseAcquireSignal{
		RequesterWorkflowID: wfID,
		Priority:            priority,
		Purpose:             "ABORTING",
	}).Get(ctx, nil); err != nil {
		return AbortChangeResult{}, err
	}
	leaseRequested = true

	leaseGrantCh := workflow.GetSignalChannel(ctx, SignalLeaseGranted)
	timerCtx, cancelTimer := workflow.WithCancel(ctx)
	defer cancelTimer()
	timer := workflow.NewTimer(timerCtx, leaseWaitTimeout)

	var (
		grant    LeaseGrant
		gotGrant bool
		timedOut bool
		aborted  bool
	)
	for !gotGrant && !timedOut && !aborted {
		sel := workflow.NewSelector(ctx)
		sel.AddReceive(leaseGrantCh, func(c workflow.ReceiveChannel, _ bool) {
			c.Receive(ctx, &grant)
			gotGrant = true
		})
		sel.AddFuture(timer, func(f workflow.Future) {
			if f.Get(ctx, nil) == nil {
				timedOut = true
			}
		})
		sel.AddReceive(ctx.Done(), func(c workflow.ReceiveChannel, _ bool) {
			c.Receive(ctx, nil)
			aborted = true
		})
		sel.Select(ctx)
	}
	if aborted {
		return AbortChangeResult{}, temporal.NewCanceledError("workflow_cancelled")
	}
	if timedOut {
		return AbortChangeResult{}, fmt.Errorf("timed out waiting for repo write lease")
	}
	heldLease = true
	leaseRequested = false
	heldLeaseEpoch = grant.Epoch

	branchToDelete := branchForCleanup(in.Branch)
	closeErr := workflow.ExecuteActivity(closeCtx, actRef.CloseChangeAndCleanup, activities.CloseChangeRequest{
		RepoPath: repoPath,
		ChangeID: changeID,
		Branch:   branchToDelete,
		Reason:   reason,
	}).Get(ctx, nil)
	releaseLease(ctx)
	if closeErr != nil {
		return AbortChangeResult{}, closeErr
	}

	auditReason := reason
	if actor := strings.TrimSpace(in.Actor); actor != "" {
		auditReason = fmt.Sprintf("%s (actor: %s)", reason, actor)
	}
	if err := workflow.ExecuteActivity(shortCtx, actRef.RecordAudit, activities.AuditRecord{
		Timestamp: workflow.Now(ctx),
		Order:     in.Order,
		Proof:     converge.ProofBundle{RepoPath: repoPath},
		Outcome:   "CANCELLED",
		ChangeID:  changeID,
		Reason:    auditReason,
	}).Get(ctx, nil); err != nil {
		return AbortChangeResult{}, err
	}

	return AbortChangeResult{
		RunID:         in.Order.RunID,
		RepoPath:      repoPath,
		ChangeID:      changeID,
		Branch:        branchToDelete,
		BranchDeleted: branchToDelete != "",
		Outcome:       "CANCELLED",
		Reason:        reason,
	}, nil
}
