package worker

import (
	"reflect"
	"runtime"
	"testing"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/workflows"
	sdkworker "go.temporal.io/sdk/worker"
)

type fakeRegistry struct {
	sdkworker.Registry
	workflowPtrs []uintptr
	activities   []interface{}
}

func (f *fakeRegistry) RegisterWorkflow(w interface{}) {
	f.workflowPtrs = append(f.workflowPtrs, reflect.ValueOf(w).Pointer())
}

func (f *fakeRegistry) RegisterActivity(a interface{}) {
	f.activities = append(f.activities, a)
}

func TestRegister_RegistersAllWorkflowsAndActivities(t *testing.T) {
	reg := &fakeRegistry{}
	acts := &activities.Activities{}
	Register(reg, acts)

	wantWorkflows := []interface{}{
		workflows.RepoWriteLeaseWorkflow,
		workflows.RepoTaskWorkflow,
		workflows.AbortChangeWorkflow,
		workflows.StagedTaskWorkflow,
		workflows.FleetRolloutWorkflow,
		workflows.FactoryRunWorkflow,
		workflows.JanitorWorkflow,
		workflows.MissionWorkflow,
		workflows.EscalationDigestWorkflow,
		workflows.EntropyGardenerWorkflow,
	}
	if len(reg.workflowPtrs) != len(wantWorkflows) {
		t.Fatalf("got %d registered workflows, want %d", len(reg.workflowPtrs), len(wantWorkflows))
	}

	got := make(map[uintptr]bool, len(reg.workflowPtrs))
	for _, ptr := range reg.workflowPtrs {
		got[ptr] = true
	}
	for _, wf := range wantWorkflows {
		ptr := reflect.ValueOf(wf).Pointer()
		if !got[ptr] {
			name := runtime.FuncForPC(ptr).Name()
			t.Fatalf("missing registered workflow %s", name)
		}
	}

	if len(reg.activities) != 1 || reg.activities[0] != acts {
		t.Fatalf("expected injected *activities.Activities to be registered once, got %+v", reg.activities)
	}
}

func TestRegister_NilSafety(t *testing.T) {
	Register(nil, &activities.Activities{})

	reg := &fakeRegistry{}
	Register(reg, nil)
	if len(reg.workflowPtrs) != 10 {
		t.Fatalf("expected 10 workflows even when acts is nil, got %d", len(reg.workflowPtrs))
	}
	if len(reg.activities) != 0 {
		t.Fatalf("expected 0 activity registrations when acts is nil, got %d", len(reg.activities))
	}
}

func TestRegisterSplitEdges_RegistersCheckpointActivities(t *testing.T) {
	acts := &activities.Activities{}

	sbReg := &fakeRegistry{}
	RegisterSandboxEdge(sbReg, acts)
	sbPtrs := make(map[uintptr]bool, len(sbReg.activities))
	for _, a := range sbReg.activities {
		sbPtrs[reflect.ValueOf(a).Pointer()] = true
	}
	for _, want := range []any{acts.ExecuteSandbox, acts.InterruptSandbox} {
		ptr := reflect.ValueOf(want).Pointer()
		if !sbPtrs[ptr] {
			t.Fatalf("RegisterSandboxEdge missing %s", runtime.FuncForPC(ptr).Name())
		}
	}

	vcsReg := &fakeRegistry{}
	RegisterVCSEdge(vcsReg, acts)
	vcsPtrs := make(map[uintptr]bool, len(vcsReg.activities))
	for _, a := range vcsReg.activities {
		vcsPtrs[reflect.ValueOf(a).Pointer()] = true
	}
	valPtr := reflect.ValueOf(acts.ValidateCheckpoint).Pointer()
	if !vcsPtrs[valPtr] {
		t.Fatalf("RegisterVCSEdge missing %s", runtime.FuncForPC(valPtr).Name())
	}
}

func TestRegisterControl_RegistersExtensionHookActivities(t *testing.T) {
	acts := &activities.Activities{}
	ctrlReg := &fakeRegistry{}
	RegisterControl(ctrlReg, acts)

	ctrlPtrs := make(map[uintptr]bool, len(ctrlReg.activities))
	for _, a := range ctrlReg.activities {
		ctrlPtrs[reflect.ValueOf(a).Pointer()] = true
	}
	for _, want := range []any{
		acts.SelectSandboxPool,
		acts.ResolveTeamWIPCap,
		acts.TrainBeforeStep,
		acts.TrainAfterStep,
		acts.TrainOnPause,
		acts.TrainOnComplete,
		acts.EvaluateDiffCritic,
		acts.EvaluateHoldout,
		acts.EnsurePreview,
		acts.DeletePreview,
	} {
		ptr := reflect.ValueOf(want).Pointer()
		if !ctrlPtrs[ptr] {
			t.Fatalf("RegisterControl missing %s", runtime.FuncForPC(ptr).Name())
		}
	}
}
