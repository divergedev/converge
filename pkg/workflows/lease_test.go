package workflows

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/workflow"

	"github.com/divergedev/converge/pkg/converge"
)

func TestRepoWriteLeaseWorkflow_PriorityAndMonotonicEpochs(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()

	var grants []string
	env.OnSignalExternalWorkflow(
		mock.Anything, mock.Anything, mock.Anything, SignalLeaseGranted, mock.Anything,
	).Return(func(_ string, wfID, _, _ string, arg interface{}) error {
		g := arg.(LeaseGrant)
		grants = append(grants, wfID)
		_ = g
		return nil
	})

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalAcquireLease, LeaseAcquireSignal{
			RequesterWorkflowID: "wf-low-p2",
			Priority:            converge.PriorityP2Product,
			Purpose:             "PUBLISHING",
		})
	}, time.Second)

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalAcquireLease, LeaseAcquireSignal{
			RequesterWorkflowID: "wf-p1-waiter",
			Priority:            converge.PriorityP1Fleet,
			Purpose:             "MERGING",
		})
		env.SignalWorkflow(SignalAcquireLease, LeaseAcquireSignal{
			RequesterWorkflowID: "wf-p0-urgent",
			Priority:            converge.PriorityP0Security,
			Purpose:             "MERGING",
		})
	}, 2*time.Second)

	// Query state while wf-low-p2 holds lease and 2 waiters are queued.
	env.RegisterDelayedCallback(func() {
		val, err := env.QueryWorkflow(QueryLeaseState)
		if err != nil {
			t.Fatalf("query failed: %v", err)
		}
		var snap LeaseStateSnapshot
		if err := val.Get(&snap); err != nil {
			t.Fatal(err)
		}
		if snap.Holder != "wf-low-p2" || snap.Epoch != 1 || snap.QueueDepth != 2 {
			t.Fatalf("unexpected snapshot: %+v", snap)
		}
	}, 3*time.Second)

	// Release wf-low-p2 -> P0 must preempt P1 even though P1 arrived earlier!
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalReleaseLease, LeaseReleaseSignal{
			RequesterWorkflowID: "wf-low-p2",
			Epoch:               1,
		})
	}, 4*time.Second)

	// Release wf-p0-urgent -> P1 runs next.
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalReleaseLease, LeaseReleaseSignal{
			RequesterWorkflowID: "wf-p0-urgent",
			Epoch:               2,
		})
	}, 5*time.Second)

	env.RegisterDelayedCallback(func() {
		env.CancelWorkflow()
	}, 6*time.Second)

	env.ExecuteWorkflow(RepoWriteLeaseWorkflow, RepoWriteLeaseInput{
		RepoPath: "team-a/payments-api",
		LeaseTTL: 5 * time.Minute,
	})

	want := []string{"wf-low-p2", "wf-p0-urgent", "wf-p1-waiter"}
	if len(grants) != len(want) {
		t.Fatalf("grants = %v, want %v", grants, want)
	}
	for i := range want {
		if grants[i] != want[i] {
			t.Fatalf("grant[%d] = %q, want %q (full=%v)", i, grants[i], want[i], grants)
		}
	}
}

func TestRepoWriteLeaseWorkflow_TTLExpiresAndContinuesAsNew(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()

	var granted []LeaseGrant
	var grantOrder []string
	env.OnSignalExternalWorkflow(
		mock.Anything, mock.Anything, mock.Anything, SignalLeaseGranted, mock.Anything,
	).Return(func(_ string, wfID, _, _ string, arg interface{}) error {
		grantOrder = append(grantOrder, wfID)
		granted = append(granted, arg.(LeaseGrant))
		return nil
	})

	// Holder 1 never releases; TTL (30s) expires and waiter 2 gets epoch 2.
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalAcquireLease, LeaseAcquireSignal{
			RequesterWorkflowID: "wf-stuck",
			Priority:            converge.PriorityP1Fleet,
			Purpose:             "MERGING",
		})
		env.SignalWorkflow(SignalAcquireLease, LeaseAcquireSignal{
			RequesterWorkflowID: "wf-next",
			Priority:            converge.PriorityP1Fleet,
			Purpose:             "MERGING",
		})
	}, time.Second)

	// Stale release with wrong epoch (1) after TTL expired must NOT release epoch 2!
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalReleaseLease, LeaseReleaseSignal{
			RequesterWorkflowID: "wf-stuck",
			Epoch:               1,
		})
	}, 35*time.Second)

	// MaxEventsBeforeCAN=3 will trigger ContinueAsNew right after the 3rd signal above.
	env.ExecuteWorkflow(RepoWriteLeaseWorkflow, RepoWriteLeaseInput{
		RepoPath:           "team-a/payments-api",
		LeaseTTL:           30 * time.Second,
		MaxEventsBeforeCAN: 3,
	})

	if !env.IsWorkflowCompleted() {
		t.Fatal("expected workflow to complete via ContinueAsNew")
	}
	var canErr *workflow.ContinueAsNewError
	if !errors.As(env.GetWorkflowError(), &canErr) {
		t.Fatalf("expected ContinueAsNewError, got %v", env.GetWorkflowError())
	}
	if len(grantOrder) != 2 || grantOrder[0] != "wf-stuck" || grantOrder[1] != "wf-next" {
		t.Fatalf("unexpected grantOrder: %v", grantOrder)
	}
	if granted[1].Epoch != 2 {
		t.Fatalf("expected second grant epoch 2, got %+v", granted)
	}
}

func TestRepoWriteLeaseWorkflow_IgnoresStaleReleaseByAcquireIDAndWaiterSeq(t *testing.T) {
	var s testsuite.WorkflowTestSuite
	env := s.NewTestWorkflowEnvironment()

	var grants []string
	env.OnSignalExternalWorkflow(mock.Anything, mock.Anything, mock.Anything, SignalLeaseGranted, mock.Anything).
		Run(func(args mock.Arguments) {
			grants = append(grants, args.String(1))
		}).Return(nil)

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalAcquireLease, LeaseAcquireSignal{
			RequesterWorkflowID: "wf-a",
			Priority:            converge.PriorityP1Fleet,
			Purpose:             "MERGING",
			AcquireID:           "acq-2",
			WaiterSeq:           2,
		})
	}, 1*time.Second)
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalAcquireLease, LeaseAcquireSignal{
			RequesterWorkflowID: "wf-b",
			Priority:            converge.PriorityP1Fleet,
			Purpose:             "MERGING",
			AcquireID:           "acq-b1",
			WaiterSeq:           1,
		})
	}, 2*time.Second)
	// Stale release from older attempt acq-1/seq-1 must NOT drop wf-a's active lease.
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalReleaseLease, LeaseReleaseSignal{
			RequesterWorkflowID: "wf-a",
			Epoch:               1,
			AcquireID:           "acq-1",
			WaiterSeq:           1,
		})
	}, 3*time.Second)
	env.RegisterDelayedCallback(func() {
		if len(grants) != 1 || grants[0] != "wf-a" {
			t.Errorf("expected only wf-a granted before matching release, got %v", grants)
		}
	}, 3500*time.Millisecond)
	// Matching release from acq-2/seq-2 DOES drop wf-a and grants wf-b.
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalReleaseLease, LeaseReleaseSignal{
			RequesterWorkflowID: "wf-a",
			Epoch:               1,
			AcquireID:           "acq-2",
			WaiterSeq:           2,
		})
	}, 4*time.Second)

	env.ExecuteWorkflow(RepoWriteLeaseWorkflow, RepoWriteLeaseInput{
		RepoPath:           "org/repo",
		LeaseTTL:           5 * time.Minute,
		MaxEventsBeforeCAN: 4,
	})

	if !env.IsWorkflowCompleted() {
		t.Fatal("expected workflow to complete via ContinueAsNew")
	}
	if !workflow.IsContinueAsNewError(env.GetWorkflowError()) {
		t.Fatalf("expected ContinueAsNewError, got %v", env.GetWorkflowError())
	}
	if len(grants) != 2 || grants[0] != "wf-a" || grants[1] != "wf-b" {
		t.Fatalf("expected grants [wf-a wf-b], got %v", grants)
	}
}
