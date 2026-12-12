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
	if len(reg.workflowPtrs) != 7 {
		t.Fatalf("expected 7 workflows even when acts is nil, got %d", len(reg.workflowPtrs))
	}
	if len(reg.activities) != 0 {
		t.Fatalf("expected 0 activity registrations when acts is nil, got %d", len(reg.activities))
	}
}
