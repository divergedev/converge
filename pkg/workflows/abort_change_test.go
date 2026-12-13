package workflows

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"go.temporal.io/sdk/testsuite"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
)

func TestAbortChangeWorkflow_AcquiresLeaseClosesFactoryBranchAndAudits(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	spy := &spyLeaseEnsurer{}
	acts := &activities.Activities{LeaseEnsurer: spy}
	env.RegisterActivity(acts)

	var (
		acquiredPurpose string
		releasedEpoch   uint64
		closedReq       activities.CloseChangeRequest
		auditRec        activities.AuditRecord
	)

	env.OnSignalExternalWorkflow(
		mock.Anything, mock.Anything, mock.Anything, SignalAcquireLease, mock.Anything,
	).Return(func(_, wfID, _, _ string, arg interface{}) error {
		if wfID != LeaseWorkflowID("team-a/payments-api") {
			t.Fatalf("unexpected lease workflow ID: %q", wfID)
		}
		sig := arg.(LeaseAcquireSignal)
		acquiredPurpose = sig.Purpose
		env.RegisterDelayedCallback(func() {
			env.SignalWorkflow(SignalLeaseGranted, LeaseGrant{
				RepoPath: "team-a/payments-api",
				Epoch:    7,
				Purpose:  sig.Purpose,
			})
		}, 100*time.Millisecond)
		return nil
	})
	env.OnSignalExternalWorkflow(
		mock.Anything, mock.Anything, mock.Anything, SignalReleaseLease, mock.Anything,
	).Return(func(_, _, _, _ string, arg interface{}) error {
		sig := arg.(LeaseReleaseSignal)
		releasedEpoch = sig.Epoch
		return nil
	})
	env.OnActivity(acts.CloseChangeAndCleanup, mock.Anything, mock.Anything).Return(
		func(_ context.Context, req activities.CloseChangeRequest) error {
			closedReq = req
			return nil
		},
	)
	env.OnActivity(acts.RecordAudit, mock.Anything, mock.Anything).Return(
		func(_ context.Context, rec activities.AuditRecord) error {
			auditRec = rec
			return nil
		},
	)

	env.ExecuteWorkflow(AbortChangeWorkflow, AbortChangeInput{
		Order: converge.WorkOrder{
			RunID:    "abort-run-1",
			Priority: converge.PriorityP0Security,
		},
		RepoPath: "team-a/payments-api",
		ChangeID: "42",
		Branch:   "converge/run-42",
		Reason:   "superseded",
		Actor:    "alice",
	})

	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
	var res AbortChangeResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Outcome != "CANCELLED" || !res.BranchDeleted || res.Branch != "converge/run-42" || res.ChangeID != "42" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if len(spy.calls) != 1 || spy.calls[0].RepoPath != "team-a/payments-api" {
		t.Fatalf("expected 1 EnsureRepoLease call, got %+v", spy.calls)
	}
	if acquiredPurpose != "ABORTING" || releasedEpoch != 7 {
		t.Fatalf("expected ABORTING lease epoch 7 acquired & released, got purpose=%q released=%d", acquiredPurpose, releasedEpoch)
	}
	if closedReq.ChangeID != "42" || closedReq.Branch != "converge/run-42" || closedReq.Reason != "superseded" {
		t.Fatalf("unexpected CloseChangeRequest: %+v", closedReq)
	}
	if auditRec.Outcome != "CANCELLED" || auditRec.ChangeID != "42" || !strings.Contains(auditRec.Reason, "alice") {
		t.Fatalf("unexpected AuditRecord: %+v", auditRec)
	}
}

func TestAbortChangeWorkflow_RefusesDefaultAndNonFactoryBranches(t *testing.T) {
	for _, tc := range []struct {
		name   string
		branch string
	}{
		{name: "empty", branch: ""},
		{name: "main", branch: "main"},
		{name: "master", branch: "master"},
		{name: "non-factory", branch: "feature/human-work"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ts testsuite.WorkflowTestSuite
			env := ts.NewTestWorkflowEnvironment()
			acts := &activities.Activities{}
			env.RegisterActivity(acts)
			wireLeaseGrantCallbacks(env)

			var closedReq activities.CloseChangeRequest
			var auditOutcome string
			env.OnActivity(acts.CloseChangeAndCleanup, mock.Anything, mock.Anything).Return(
				func(_ context.Context, req activities.CloseChangeRequest) error {
					closedReq = req
					return nil
				},
			)
			env.OnActivity(acts.RecordAudit, mock.Anything, mock.Anything).Return(
				func(_ context.Context, rec activities.AuditRecord) error {
					auditOutcome = rec.Outcome
					return nil
				},
			)

			env.ExecuteWorkflow(AbortChangeWorkflow, AbortChangeInput{
				Order:    converge.WorkOrder{RunID: "abort-" + tc.name},
				RepoPath: "team-a/payments-api",
				ChangeID: "99",
				Branch:   tc.branch,
				Reason:   "operator_abort",
			})
			if err := env.GetWorkflowError(); err != nil {
				t.Fatal(err)
			}
			var res AbortChangeResult
			if err := env.GetWorkflowResult(&res); err != nil {
				t.Fatal(err)
			}
			if res.BranchDeleted || res.Branch != "" || closedReq.Branch != "" {
				t.Fatalf("must refuse deleting branch %q, got res=%+v closedReq=%+v", tc.branch, res, closedReq)
			}
			if closedReq.ChangeID != "99" || auditOutcome != "CANCELLED" {
				t.Fatalf("expected MR closed and CANCELLED audit, got closedReq=%+v audit=%q", closedReq, auditOutcome)
			}
		})
	}
}

func TestAbortChangeWorkflow_RejectsMissingInputs(t *testing.T) {
	for _, tc := range []AbortChangeInput{
		{ChangeID: "1"},
		{RepoPath: "team-a/payments-api"},
	} {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		env.ExecuteWorkflow(AbortChangeWorkflow, tc)
		if env.GetWorkflowError() == nil {
			t.Fatalf("expected error for invalid input %+v", tc)
		}
	}
}

func TestAbortChangeWorkflow_ReleasesQueuedLeaseOnTimeoutAndCancel(t *testing.T) {
	for _, mode := range []string{"timeout", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			var ts testsuite.WorkflowTestSuite
			env := ts.NewTestWorkflowEnvironment()
			acts := &activities.Activities{}
			env.RegisterActivity(acts)

			var releaseCount int
			var releasedEpoch uint64
			env.OnSignalExternalWorkflow(
				mock.Anything, mock.Anything, mock.Anything, SignalAcquireLease, mock.Anything,
			).Return(nil)
			env.OnSignalExternalWorkflow(
				mock.Anything, mock.Anything, mock.Anything, SignalReleaseLease, mock.Anything,
			).Return(func(_, _, _, _ string, arg interface{}) error {
				sig := arg.(LeaseReleaseSignal)
				releaseCount++
				releasedEpoch = sig.Epoch
				return nil
			})

			if mode == "cancel" {
				env.RegisterDelayedCallback(func() {
					env.CancelWorkflow()
				}, 50*time.Millisecond)
			}

			env.ExecuteWorkflow(AbortChangeWorkflow, AbortChangeInput{
				Order:            converge.WorkOrder{RunID: "abort-" + mode},
				RepoPath:         "team-a/payments-api",
				ChangeID:         "101",
				Branch:           "converge/101",
				LeaseWaitTimeout: 200 * time.Millisecond,
			})
			if env.GetWorkflowError() == nil {
				t.Fatalf("expected workflow error on %s", mode)
			}
			if releaseCount != 1 || releasedEpoch != 0 {
				t.Fatalf("expected 1 SignalReleaseLease with Epoch=0 on %s, got count=%d epoch=%d", mode, releaseCount, releasedEpoch)
			}
		})
	}
}
