package worker

import (
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/divergedev/converge/pkg/activities"
	"go.temporal.io/sdk/activity"
	sdkclient "go.temporal.io/sdk/client"
	sdkworker "go.temporal.io/sdk/worker"
	"go.temporal.io/sdk/workflow"
)

func TestSplitRegistrationsCoverAllActivities(t *testing.T) {
	c, err := sdkclient.NewLazyClient(sdkclient.Options{})
	if err != nil {
		t.Fatalf("NewLazyClient: %v", err)
	}
	t.Cleanup(c.Close)

	acts := &activities.Activities{}
	registered := make(map[string]string)
	allowedShared := map[string]bool{
		"ValidateRepoRegion": true,
	}

	for _, role := range []struct {
		name string
		fn   func(sdkworker.Registry, *activities.Activities)
	}{
		{"control", RegisterControl},
		{"vcs", RegisterVCSEdge},
		{"sandbox", RegisterSandboxEdge},
	} {
		t.Run(role.name, func(t *testing.T) {
			rec := &recordingRegistry{}
			role.fn(rec, acts)
			for _, name := range rec.activities {
				if prev, exists := registered[name]; exists && prev != role.name && !allowedShared[name] {
					t.Errorf("activity %q unexpectedly registered on both %q and %q", name, prev, role.name)
				}
				registered[name] = role.name
			}
			// Real Temporal worker registry fails loudly on duplicate names.
			w := sdkworker.New(c, "test-split-"+role.name, sdkworker.Options{})
			role.fn(w, acts)
		})
	}

	t.Run("all", func(t *testing.T) {
		w := sdkworker.New(c, "test-split-all", sdkworker.Options{})
		Register(w, acts)
	})

	actsType := reflect.TypeOf(acts)
	for i := 0; i < actsType.NumMethod(); i++ {
		m := actsType.Method(i)
		if !m.IsExported() {
			continue
		}
		if registered[m.Name] == "" {
			t.Errorf("exported *activities.Activities method %q is missing from RegisterControl/RegisterVCSEdge/RegisterSandboxEdge", m.Name)
		}
	}
}

type recordingRegistry struct {
	sdkworker.Registry
	activities []string
}

func (r *recordingRegistry) RegisterWorkflow(interface{})                                          {}
func (r *recordingRegistry) RegisterWorkflowWithOptions(interface{}, workflow.RegisterOptions)     {}
func (r *recordingRegistry) RegisterActivity(fn interface{})                                       { r.record(fn) }
func (r *recordingRegistry) RegisterActivityWithOptions(fn interface{}, _ activity.RegisterOptions) { r.record(fn) }

func (r *recordingRegistry) record(fn interface{}) {
	v := reflect.ValueOf(fn)
	if v.Kind() != reflect.Func {
		return
	}
	f := runtime.FuncForPC(v.Pointer())
	if f == nil {
		return
	}
	name := f.Name()
	if idx := strings.LastIndex(name, "."); idx >= 0 {
		name = name[idx+1:]
	}
	// Strip Go method-value suffix ("-fm").
	name = strings.TrimSuffix(name, "-fm")
	r.activities = append(r.activities, name)
}
