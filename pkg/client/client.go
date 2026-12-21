package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/workflows"
	"go.temporal.io/api/enums/v1"
	"go.temporal.io/api/serviceerror"
	sdkclient "go.temporal.io/sdk/client"
	"go.temporal.io/sdk/converter"
)

const defaultTaskQueue = "converge-control-plane"

var _ activities.LeaseEnsurer = (*Client)(nil)

// TemporalClient defines the subset of Temporal SDK client.Client operations used by Converge.
type TemporalClient interface {
	ExecuteWorkflow(ctx context.Context, options sdkclient.StartWorkflowOptions, workflow interface{}, args ...interface{}) (sdkclient.WorkflowRun, error)
	QueryWorkflow(ctx context.Context, workflowID string, runID string, queryType string, args ...interface{}) (converter.EncodedValue, error)
	SignalWorkflow(ctx context.Context, workflowID string, runID string, signalName string, arg interface{}) error
}

// TemporalUpdater is optionally implemented by TemporalClient backends that support
// synchronous Temporal Update calls (e.g., *sdkclient.Client).
type TemporalUpdater interface {
	UpdateWorkflow(ctx context.Context, options sdkclient.UpdateWorkflowOptions) (sdkclient.WorkflowUpdateHandle, error)
}

// Client is a typed launcher and control handle for Converge Temporal workflows.
type Client struct {
	temporal  TemporalClient
	taskQueue string
}

// New constructs a typed Converge control-plane Client.
func New(c TemporalClient, taskQueue string) (*Client, error) {
	if c == nil {
		return nil, errors.New("TemporalClient is required")
	}
	tq := strings.TrimSpace(taskQueue)
	if tq == "" {
		tq = defaultTaskQueue
	}
	return &Client{
		temporal:  c,
		taskQueue: tq,
	}, nil
}

// RepoTaskWorkflowID returns the deterministic workflow ID for a single-repo task.
func RepoTaskWorkflowID(runID string) string {
	return fmt.Sprintf("converge-task-%s", strings.TrimSpace(runID))
}

// FleetRolloutWorkflowID returns the deterministic workflow ID for a fleet rollout wave.
func FleetRolloutWorkflowID(waveID string) string {
	return fmt.Sprintf("converge-fleet-%s", strings.TrimSpace(waveID))
}

// FactoryRunWorkflowID returns the deterministic workflow ID for a cross-repo DAG run.
func FactoryRunWorkflowID(runID string) string {
	return fmt.Sprintf("converge-factory-%s", strings.TrimSpace(runID))
}

// JanitorWorkflowID returns the deterministic workflow ID for a cleanup sweep run.
func JanitorWorkflowID(runID string) string {
	return fmt.Sprintf("converge-janitor-%s", strings.TrimSpace(runID))
}

// AbortChangeWorkflowID returns the deterministic workflow ID for a post-completion abort run.
func AbortChangeWorkflowID(runID string) string {
	return fmt.Sprintf("converge-abort-%s", strings.TrimSpace(runID))
}

func (c *Client) startOptions(id string) sdkclient.StartWorkflowOptions {
	return sdkclient.StartWorkflowOptions{
		ID:                    id,
		TaskQueue:             c.taskQueue,
		WorkflowIDReusePolicy: enums.WORKFLOW_ID_REUSE_POLICY_REJECT_DUPLICATE,
	}
}

// StartRepoTask starts workflows.RepoTaskWorkflow with duplicate-ID rejection.
func (c *Client) StartRepoTask(ctx context.Context, in workflows.RepoTaskInput) (sdkclient.WorkflowRun, error) {
	runID := strings.TrimSpace(in.Order.RunID)
	if runID == "" {
		return nil, errors.New("RepoTaskInput Order.RunID is required")
	}
	if strings.TrimSpace(in.RepoPath) == "" {
		return nil, errors.New("RepoTaskInput RepoPath is required")
	}
	return c.temporal.ExecuteWorkflow(ctx, c.startOptions(RepoTaskWorkflowID(runID)), workflows.RepoTaskWorkflow, in)
}

// StartFleetRollout starts workflows.FleetRolloutWorkflow with duplicate-ID rejection.
func (c *Client) StartFleetRollout(ctx context.Context, in workflows.FleetRolloutInput) (sdkclient.WorkflowRun, error) {
	waveID := strings.TrimSpace(in.Order.RunID)
	if waveID == "" {
		return nil, errors.New("FleetRolloutInput Order.RunID is required")
	}
	return c.temporal.ExecuteWorkflow(ctx, c.startOptions(FleetRolloutWorkflowID(waveID)), workflows.FleetRolloutWorkflow, in)
}

// StartFactoryRun starts workflows.FactoryRunWorkflow with duplicate-ID rejection.
func (c *Client) StartFactoryRun(ctx context.Context, in workflows.FactoryRunInput) (sdkclient.WorkflowRun, error) {
	runID := strings.TrimSpace(in.Order.RunID)
	if runID == "" {
		return nil, errors.New("FactoryRunInput Order.RunID is required")
	}
	return c.temporal.ExecuteWorkflow(ctx, c.startOptions(FactoryRunWorkflowID(runID)), workflows.FactoryRunWorkflow, in)
}

// StartJanitor starts workflows.JanitorWorkflow with duplicate-ID rejection.
func (c *Client) StartJanitor(ctx context.Context, runID string, in workflows.JanitorInput) (sdkclient.WorkflowRun, error) {
	trimmed := strings.TrimSpace(runID)
	if trimmed == "" {
		return nil, errors.New("janitor runID is required")
	}
	return c.temporal.ExecuteWorkflow(ctx, c.startOptions(JanitorWorkflowID(trimmed)), workflows.JanitorWorkflow, in)
}

// StartAbortChange starts workflows.AbortChangeWorkflow with failed-only duplicate reuse.
func (c *Client) StartAbortChange(ctx context.Context, in workflows.AbortChangeInput) (sdkclient.WorkflowRun, error) {
	repoPath := strings.TrimSpace(in.RepoPath)
	if repoPath == "" {
		return nil, errors.New("AbortChangeInput RepoPath is required")
	}
	changeID := strings.TrimSpace(in.ChangeID)
	if changeID == "" {
		return nil, errors.New("AbortChangeInput ChangeID is required")
	}
	idKey := strings.TrimSpace(in.Order.RunID)
	if idKey == "" {
		sum := sha256.Sum256([]byte(strings.Trim(repoPath, "/") + "\x00" + changeID))
		idKey = hex.EncodeToString(sum[:8])
	}
	opts := c.startOptions(AbortChangeWorkflowID(idKey))
	opts.WorkflowIDReusePolicy = enums.WORKFLOW_ID_REUSE_POLICY_ALLOW_DUPLICATE_FAILED_ONLY
	return c.temporal.ExecuteWorkflow(ctx, opts, workflows.AbortChangeWorkflow, in)
}

// QueryTaskState reads live state from a running RepoTaskWorkflow.
func (c *Client) QueryTaskState(ctx context.Context, workflowID string) (workflows.TaskStateSnapshot, error) {
	if strings.TrimSpace(workflowID) == "" {
		return workflows.TaskStateSnapshot{}, errors.New("workflowID is required")
	}
	val, err := c.temporal.QueryWorkflow(ctx, workflowID, "", workflows.QueryTaskState)
	if err != nil {
		return workflows.TaskStateSnapshot{}, err
	}
	var snap workflows.TaskStateSnapshot
	if err := val.Get(&snap); err != nil {
		return workflows.TaskStateSnapshot{}, fmt.Errorf("decode task state snapshot: %w", err)
	}
	return snap, nil
}

// QueryRolloutState reads live progress counters from FleetRolloutWorkflow or FactoryRunWorkflow.
func (c *Client) QueryRolloutState(ctx context.Context, workflowID string) (workflows.RolloutStateSnapshot, error) {
	if strings.TrimSpace(workflowID) == "" {
		return workflows.RolloutStateSnapshot{}, errors.New("workflowID is required")
	}
	val, err := c.temporal.QueryWorkflow(ctx, workflowID, "", workflows.QueryRolloutState)
	if err != nil {
		return workflows.RolloutStateSnapshot{}, err
	}
	var snap workflows.RolloutStateSnapshot
	if err := val.Get(&snap); err != nil {
		return workflows.RolloutStateSnapshot{}, fmt.Errorf("decode rollout state snapshot: %w", err)
	}
	return snap, nil
}

// AbortTask sends a graceful abort signal to a running RepoTaskWorkflow.
func (c *Client) AbortTask(ctx context.Context, workflowID, reason, actor string) error {
	if strings.TrimSpace(workflowID) == "" {
		return errors.New("workflowID is required")
	}
	return c.temporal.SignalWorkflow(ctx, workflowID, "", workflows.SignalAbort, workflows.AbortSignal{
		Reason: reason,
		Actor:  actor,
	})
}

// PauseTask sends a lease-free pause signal to a running RepoTaskWorkflow.
func (c *Client) PauseTask(ctx context.Context, workflowID, reason, actor string) error {
	return c.PauseTaskWithCheckpoint(ctx, workflowID, reason, actor, false)
}

// PauseTaskWithCheckpoint sends a pause signal optionally requesting declarative wip.patch capture.
func (c *Client) PauseTaskWithCheckpoint(ctx context.Context, workflowID, reason, actor string, preserveCheckpoint bool) error {
	if strings.TrimSpace(workflowID) == "" {
		return errors.New("workflowID is required")
	}
	return c.temporal.SignalWorkflow(ctx, workflowID, "", workflows.SignalTaskPause, workflows.PauseSignal{
		Reason:             reason,
		Actor:              actor,
		PreserveCheckpoint: preserveCheckpoint,
	})
}

// ResumeTask sends a resume signal to a paused RepoTaskWorkflow.
func (c *Client) ResumeTask(ctx context.Context, workflowID string, sig workflows.ResumeSignal) error {
	if strings.TrimSpace(workflowID) == "" {
		return errors.New("workflowID is required")
	}
	return c.temporal.SignalWorkflow(ctx, workflowID, "", workflows.SignalTaskResume, sig)
}

// SteerTask sends a queued or preemptive steering signal to a RepoTaskWorkflow.
func (c *Client) SteerTask(ctx context.Context, workflowID string, sig workflows.TaskSteerSignal) error {
	if strings.TrimSpace(workflowID) == "" {
		return errors.New("workflowID is required")
	}
	return c.temporal.SignalWorkflow(ctx, workflowID, "", workflows.SignalTaskSteer, sig)
}

// PromoteCell sends a cell promotion signal to a published RepoTaskWorkflow.
func (c *Client) PromoteCell(ctx context.Context, workflowID string, sig workflows.PromoteCellSignal) error {
	if strings.TrimSpace(workflowID) == "" {
		return errors.New("workflowID is required")
	}
	if strings.TrimSpace(sig.CellID) == "" {
		return errors.New("cellID is required")
	}
	return c.temporal.SignalWorkflow(ctx, workflowID, "", workflows.SignalTaskPromoteCell, sig)
}

// ControlRollout sends a pause, resume, or abort signal to a FleetRolloutWorkflow or FactoryRunWorkflow.
func (c *Client) ControlRollout(ctx context.Context, workflowID, action string, sig workflows.RolloutControlSignal) error {
	if strings.TrimSpace(workflowID) == "" {
		return errors.New("workflowID is required")
	}
	var signalName string
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "pause":
		signalName = workflows.SignalRolloutPause
	case "resume":
		signalName = workflows.SignalRolloutResume
	case "abort":
		signalName = workflows.SignalRolloutAbort
	default:
		return fmt.Errorf("unsupported rollout control action %q", action)
	}
	return c.temporal.SignalWorkflow(ctx, workflowID, "", signalName, sig)
}

// EnsureRepoLease idempotently ensures RepoWriteLeaseWorkflow is running for repoPath.
func (c *Client) EnsureRepoLease(ctx context.Context, repoPath, leaseWorkflowID string) error {
	repo := strings.TrimSpace(repoPath)
	if repo == "" {
		return errors.New("repoPath is required")
	}
	wfID := strings.TrimSpace(leaseWorkflowID)
	if wfID == "" {
		wfID = workflows.LeaseWorkflowID(repo)
	}
	opts := sdkclient.StartWorkflowOptions{
		ID:                    wfID,
		TaskQueue:             c.taskQueue,
		WorkflowIDReusePolicy: enums.WORKFLOW_ID_REUSE_POLICY_ALLOW_DUPLICATE_FAILED_ONLY,
	}
	_, err := c.temporal.ExecuteWorkflow(ctx, opts, workflows.RepoWriteLeaseWorkflow, workflows.RepoWriteLeaseInput{
		RepoPath: repo,
	})
	if err != nil {
		var alreadyStarted *serviceerror.WorkflowExecutionAlreadyStarted
		if errors.As(err, &alreadyStarted) {
			return nil
		}
		return err
	}
	return nil
}

// StartMission starts workflows.MissionWorkflow with duplicate-ID rejection.
func (c *Client) StartMission(ctx context.Context, in workflows.MissionInput) (sdkclient.WorkflowRun, error) {
	id := strings.TrimSpace(in.MissionID)
	if id == "" {
		return nil, errors.New("MissionInput MissionID is required")
	}
	return c.temporal.ExecuteWorkflow(ctx, c.startOptions("wf-"+id), workflows.MissionWorkflow, in)
}

// SignalMission forwards a lifecycle governance signal to a running MissionWorkflow.
func (c *Client) SignalMission(ctx context.Context, workflowID, signalName string, arg any) error {
	if strings.TrimSpace(workflowID) == "" || strings.TrimSpace(signalName) == "" {
		return errors.New("workflowID and signalName are required")
	}
	return c.temporal.SignalWorkflow(ctx, workflowID, "", signalName, arg)
}

// QueryMissionState reads live governance state from a running MissionWorkflow.
func (c *Client) QueryMissionState(ctx context.Context, workflowID string) (workflows.MissionStateSnapshot, error) {
	if strings.TrimSpace(workflowID) == "" {
		return workflows.MissionStateSnapshot{}, errors.New("workflowID is required")
	}
	val, err := c.temporal.QueryWorkflow(ctx, workflowID, "", workflows.QueryMissionState)
	if err != nil {
		return workflows.MissionStateSnapshot{}, err
	}
	var snap workflows.MissionStateSnapshot
	if err := val.Get(&snap); err != nil {
		return workflows.MissionStateSnapshot{}, fmt.Errorf("decode mission state snapshot: %w", err)
	}
	return snap, nil
}

// UpdateTaskControl sends a synchronously validated UpdateTaskControl Update to RepoTaskWorkflow.
func (c *Client) UpdateTaskControl(ctx context.Context, workflowID string, req workflows.TaskControlUpdateRequest) (workflows.TaskControlUpdateResponse, error) {
	if strings.TrimSpace(workflowID) == "" {
		return workflows.TaskControlUpdateResponse{}, errors.New("workflowID is required")
	}
	updater, ok := c.temporal.(TemporalUpdater)
	if !ok || updater == nil {
		return workflows.TaskControlUpdateResponse{}, errors.New("temporal client does not support UpdateWorkflow")
	}
	handle, err := updater.UpdateWorkflow(ctx, sdkclient.UpdateWorkflowOptions{
		WorkflowID:   workflowID,
		UpdateName:   workflows.UpdateTaskControl,
		Args:         []any{req},
		WaitForStage: sdkclient.WorkflowUpdateStageCompleted,
	})
	if err != nil {
		return workflows.TaskControlUpdateResponse{}, err
	}
	var resp workflows.TaskControlUpdateResponse
	if err := handle.Get(ctx, &resp); err != nil {
		return workflows.TaskControlUpdateResponse{}, err
	}
	return resp, nil
}

// UpdateMissionControl sends a synchronously validated UpdateMissionControl Update to MissionWorkflow.
func (c *Client) UpdateMissionControl(ctx context.Context, workflowID string, req workflows.MissionControlUpdateRequest) (workflows.MissionControlUpdateResponse, error) {
	if strings.TrimSpace(workflowID) == "" {
		return workflows.MissionControlUpdateResponse{}, errors.New("workflowID is required")
	}
	updater, ok := c.temporal.(TemporalUpdater)
	if !ok || updater == nil {
		return workflows.MissionControlUpdateResponse{}, errors.New("temporal client does not support UpdateWorkflow")
	}
	handle, err := updater.UpdateWorkflow(ctx, sdkclient.UpdateWorkflowOptions{
		WorkflowID:   workflowID,
		UpdateName:   workflows.UpdateMissionControl,
		Args:         []any{req},
		WaitForStage: sdkclient.WorkflowUpdateStageCompleted,
	})
	if err != nil {
		return workflows.MissionControlUpdateResponse{}, err
	}
	var resp workflows.MissionControlUpdateResponse
	if err := handle.Get(ctx, &resp); err != nil {
		return workflows.MissionControlUpdateResponse{}, err
	}
	return resp, nil
}
