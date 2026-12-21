package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/workflows"
	"go.temporal.io/api/enums/v1"
	"go.temporal.io/api/serviceerror"
	sdkclient "go.temporal.io/sdk/client"
	"go.temporal.io/sdk/converter"
)

type fakeRun struct {
	sdkclient.WorkflowRun
	id string
}

func (f fakeRun) GetID() string { return f.id }

type fakeEncodedValue struct {
	payload []byte
	err     error
}

func (f fakeEncodedValue) HasValue() bool { return len(f.payload) > 0 }
func (f fakeEncodedValue) Get(valuePtr interface{}) error {
	if f.err != nil {
		return f.err
	}
	return json.Unmarshal(f.payload, valuePtr)
}

type recordedCall struct {
	opts       sdkclient.StartWorkflowOptions
	workflow   interface{}
	workflowID string
	signalName string
	arg        interface{}
}

type fakeUpdateHandle struct {
	sdkclient.WorkflowUpdateHandle
	val any
	err error
}

func (h fakeUpdateHandle) Get(_ context.Context, valuePtr interface{}) error {
	if h.err != nil {
		return h.err
	}
	raw, err := json.Marshal(h.val)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, valuePtr)
}

type fakeTemporal struct {
	execs      []recordedCall
	execErr    error
	signals    []recordedCall
	querySnap  interface{}
	queryErr   error
	updateOpts []sdkclient.UpdateWorkflowOptions
	updateVal  any
	updateErr  error
}

func (f *fakeTemporal) UpdateWorkflow(_ context.Context, opts sdkclient.UpdateWorkflowOptions) (sdkclient.WorkflowUpdateHandle, error) {
	f.updateOpts = append(f.updateOpts, opts)
	return fakeUpdateHandle{val: f.updateVal, err: f.updateErr}, nil
}

func (f *fakeTemporal) ExecuteWorkflow(ctx context.Context, options sdkclient.StartWorkflowOptions, workflow interface{}, args ...interface{}) (sdkclient.WorkflowRun, error) {
	f.execs = append(f.execs, recordedCall{opts: options, workflow: workflow, arg: args})
	if f.execErr != nil {
		return nil, f.execErr
	}
	return fakeRun{id: options.ID}, nil
}

func (f *fakeTemporal) QueryWorkflow(ctx context.Context, workflowID string, runID string, queryType string, args ...interface{}) (converter.EncodedValue, error) {
	if f.queryErr != nil {
		return nil, f.queryErr
	}
	raw, err := json.Marshal(f.querySnap)
	return fakeEncodedValue{payload: raw, err: err}, nil
}

func (f *fakeTemporal) SignalWorkflow(ctx context.Context, workflowID string, runID string, signalName string, arg interface{}) error {
	f.signals = append(f.signals, recordedCall{workflowID: workflowID, signalName: signalName, arg: arg})
	return nil
}

func TestClient_WorkflowStartQueryAndAbort(t *testing.T) {
	if _, err := New(nil, ""); err == nil {
		t.Fatal("expected error when TemporalClient is nil")
	}

	ft := &fakeTemporal{}
	c, err := New(ft, "")
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	ctx := t.Context()

	// Validation errors
	if _, err := c.StartRepoTask(ctx, workflows.RepoTaskInput{}); err == nil {
		t.Fatal("expected error for missing RunID")
	}
	if _, err := c.StartFleetRollout(ctx, workflows.FleetRolloutInput{}); err == nil {
		t.Fatal("expected error for missing Order.RunID")
	}
	if _, err := c.StartFactoryRun(ctx, workflows.FactoryRunInput{}); err == nil {
		t.Fatal("expected error for missing RunID")
	}
	if _, err := c.StartJanitor(ctx, "", workflows.JanitorInput{}); err == nil {
		t.Fatal("expected error for missing janitor runID")
	}
	if _, err := c.StartAbortChange(ctx, workflows.AbortChangeInput{ChangeID: "42"}); err == nil {
		t.Fatal("expected error for missing AbortChangeInput RepoPath")
	}
	if _, err := c.StartAbortChange(ctx, workflows.AbortChangeInput{RepoPath: "org/app"}); err == nil {
		t.Fatal("expected error for missing AbortChangeInput ChangeID")
	}

	run, err := c.StartRepoTask(ctx, workflows.RepoTaskInput{
		Order:    converge.WorkOrder{RunID: "r1"},
		RepoPath: "org/app",
	})
	if err != nil || run.GetID() != "converge-task-r1" {
		t.Fatalf("StartRepoTask got run=%v err=%v", run, err)
	}

	fleetRun, err := c.StartFleetRollout(ctx, workflows.FleetRolloutInput{Order: converge.WorkOrder{RunID: "w1"}})
	if err != nil || fleetRun.GetID() != "converge-fleet-w1" {
		t.Fatalf("StartFleetRollout got run=%v err=%v", fleetRun, err)
	}

	facRun, err := c.StartFactoryRun(ctx, workflows.FactoryRunInput{Order: converge.WorkOrder{RunID: "f1"}})
	if err != nil || facRun.GetID() != "converge-factory-f1" {
		t.Fatalf("StartFactoryRun got run=%v err=%v", facRun, err)
	}

	janRun, err := c.StartJanitor(ctx, "j1", workflows.JanitorInput{EnableOrphanDrafts: true})
	if err != nil || janRun.GetID() != "converge-janitor-j1" {
		t.Fatalf("StartJanitor got run=%v err=%v", janRun, err)
	}

	abortRun, err := c.StartAbortChange(ctx, workflows.AbortChangeInput{
		Order:    converge.WorkOrder{RunID: "a1"},
		RepoPath: "org/app",
		ChangeID: "42",
		Branch:   "converge/r1",
		Reason:   "operator abort",
		Actor:    "alice",
	})
	if err != nil || abortRun.GetID() != "converge-abort-a1" {
		t.Fatalf("StartAbortChange got run=%v err=%v", abortRun, err)
	}

	abortFallbackRun, err := c.StartAbortChange(ctx, workflows.AbortChangeInput{
		RepoPath: "org/app",
		ChangeID: "99",
	})
	sum := sha256.Sum256([]byte("org/app\x0099"))
	wantFallbackID := AbortChangeWorkflowID(hex.EncodeToString(sum[:8]))
	if err != nil || abortFallbackRun.GetID() != wantFallbackID {
		t.Fatalf("StartAbortChange fallback ID got run=%v want=%q err=%v", abortFallbackRun, wantFallbackID, err)
	}

	// Collision resistance: "org/a-b" + "1" vs "org-a/b" + "1" must produce distinct IDs.
	rA, err := c.StartAbortChange(ctx, workflows.AbortChangeInput{RepoPath: "/org/a-b/", ChangeID: "1"})
	if err != nil {
		t.Fatal(err)
	}
	rB, err := c.StartAbortChange(ctx, workflows.AbortChangeInput{RepoPath: "org-a/b", ChangeID: "1"})
	if err != nil {
		t.Fatal(err)
	}
	if rA.GetID() == rB.GetID() {
		t.Fatalf("expected distinct hashed abort IDs, both got %q", rA.GetID())
	}

	if len(ft.execs) != 8 {
		t.Fatalf("expected 8 workflow executions, got %d", len(ft.execs))
	}
	for _, ex := range ft.execs {
		if ex.opts.TaskQueue != defaultTaskQueue {
			t.Fatalf("expected task queue %q, got %q", defaultTaskQueue, ex.opts.TaskQueue)
		}
		wantPolicy := enums.WORKFLOW_ID_REUSE_POLICY_REJECT_DUPLICATE
		if strings.HasPrefix(ex.opts.ID, "converge-abort-") {
			wantPolicy = enums.WORKFLOW_ID_REUSE_POLICY_ALLOW_DUPLICATE_FAILED_ONLY
		}
		if ex.opts.WorkflowIDReusePolicy != wantPolicy {
			t.Fatalf("workflow %q reuse policy = %v, want %v", ex.opts.ID, ex.opts.WorkflowIDReusePolicy, wantPolicy)
		}
	}

	// QueryTaskState
	ft.querySnap = workflows.TaskStateSnapshot{RunID: "r1", RepoPath: "org/app", State: "VERIFYING", Attempts: 1}
	taskSnap, err := c.QueryTaskState(ctx, "converge-task-r1")
	if err != nil || taskSnap.State != "VERIFYING" {
		t.Fatalf("QueryTaskState got %+v err=%v", taskSnap, err)
	}

	// QueryRolloutState
	ft.querySnap = workflows.RolloutStateSnapshot{RunID: "w1", TotalRepos: 5, Merged: 3}
	rollSnap, err := c.QueryRolloutState(ctx, "converge-fleet-w1")
	if err != nil || rollSnap.Merged != 3 {
		t.Fatalf("QueryRolloutState got %+v err=%v", rollSnap, err)
	}

	// Query error propagation
	ft.queryErr = errors.New("rpc timeout")
	if _, err := c.QueryTaskState(ctx, "converge-task-r1"); err == nil {
		t.Fatal("expected query error propagation")
	}

	// AbortTask
	if err := c.AbortTask(ctx, "converge-task-r1", "operator halt", "alice"); err != nil {
		t.Fatal(err)
	}
	if len(ft.signals) != 1 || ft.signals[0].signalName != workflows.SignalAbort {
		t.Fatalf("expected SignalAbort dispatched, got %+v", ft.signals)
	}

	// PromoteCell validation & dispatch
	if err := c.PromoteCell(ctx, "", workflows.PromoteCellSignal{CellID: "c1"}); err == nil {
		t.Fatal("expected error for empty workflowID")
	}
	if err := c.PromoteCell(ctx, "converge-task-r1", workflows.PromoteCellSignal{}); err == nil {
		t.Fatal("expected error for empty cellID")
	}
	if err := c.PromoteCell(ctx, "converge-task-r1", workflows.PromoteCellSignal{
		CellID:          "cell-2",
		ExpectedHeadSHA: "sha-1",
		Actor:           "lead-1",
	}); err != nil {
		t.Fatal(err)
	}
	if len(ft.signals) != 2 || ft.signals[1].signalName != workflows.SignalTaskPromoteCell {
		t.Fatalf("expected SignalTaskPromoteCell dispatched, got %+v", ft.signals)
	}
}

func TestClient_EnsureRepoLease(t *testing.T) {
	ft := &fakeTemporal{}
	c, err := New(ft, "factory-worker")
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	ctx := t.Context()

	if err := c.EnsureRepoLease(ctx, "   ", ""); err == nil {
		t.Fatal("expected error for empty repoPath")
	}

	// Fresh start with default leaseWorkflowID
	if err := c.EnsureRepoLease(ctx, "org/app", ""); err != nil {
		t.Fatalf("EnsureRepoLease fresh start failed: %v", err)
	}
	if len(ft.execs) != 1 {
		t.Fatalf("expected 1 ExecuteWorkflow call, got %d", len(ft.execs))
	}
	call := ft.execs[0]
	if call.opts.ID != workflows.LeaseWorkflowID("org/app") {
		t.Fatalf("got ID %q, want %q", call.opts.ID, workflows.LeaseWorkflowID("org/app"))
	}
	if call.opts.WorkflowIDReusePolicy != enums.WORKFLOW_ID_REUSE_POLICY_ALLOW_DUPLICATE_FAILED_ONLY {
		t.Fatalf("expected ALLOW_DUPLICATE_FAILED_ONLY policy, got %v", call.opts.WorkflowIDReusePolicy)
	}

	// Custom leaseWorkflowID + already-started idempotency
	ft.execErr = serviceerror.NewWorkflowExecutionAlreadyStarted("already running", "", "")
	if err := c.EnsureRepoLease(ctx, "org/app", "custom-lease-id"); err != nil {
		t.Fatalf("EnsureRepoLease already-started should be idempotent, got: %v", err)
	}
	if ft.execs[1].opts.ID != "custom-lease-id" {
		t.Fatalf("got ID %q, want custom-lease-id", ft.execs[1].opts.ID)
	}

	// Unexpected error propagates
	ft.execErr = errors.New("temporal unavailable")
	if err := c.EnsureRepoLease(ctx, "org/app", ""); err == nil {
		t.Fatal("expected non-already-started error to propagate")
	}
}

func TestClient_Updates(t *testing.T) {
	ft := &fakeTemporal{
		updateVal: workflows.TaskControlUpdateResponse{Accepted: true, State: "PAUSED", Attempt: 1, DispatchSeq: 2},
	}
	c, err := New(ft, "converge")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.UpdateTaskControl(t.Context(), "converge-task-r1", workflows.TaskControlUpdateRequest{Action: "pause", Actor: "alice"})
	if err != nil || !resp.Accepted || resp.State != "PAUSED" {
		t.Fatalf("UpdateTaskControl got resp=%+v err=%v", resp, err)
	}
	if len(ft.updateOpts) != 1 || ft.updateOpts[0].UpdateName != workflows.UpdateTaskControl || ft.updateOpts[0].WaitForStage != sdkclient.WorkflowUpdateStageCompleted {
		t.Fatalf("unexpected update opts: %+v", ft.updateOpts)
	}

	ft.updateVal = workflows.MissionControlUpdateResponse{Accepted: true, State: workflows.MissionStateExecuting, SpecVersion: 2, SpecSHA256: "abc"}
	mResp, err := c.UpdateMissionControl(t.Context(), "wf-m1", workflows.MissionControlUpdateRequest{Action: "approve_plan", SpecSHA256: "abc"})
	if err != nil || !mResp.Accepted || mResp.SpecSHA256 != "abc" {
		t.Fatalf("UpdateMissionControl got resp=%+v err=%v", mResp, err)
	}
}
