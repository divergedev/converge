package worker

import (
	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/workflows"
	sdkworker "go.temporal.io/sdk/worker"
)

// Register registers all Converge control-plane workflows and injected activities
// with a Temporal worker.Registry.
func Register(r sdkworker.Registry, acts *activities.Activities) {
	if r == nil {
		return
	}
	r.RegisterWorkflow(workflows.RepoWriteLeaseWorkflow)
	r.RegisterWorkflow(workflows.RepoTaskWorkflow)
	r.RegisterWorkflow(workflows.AbortChangeWorkflow)
	r.RegisterWorkflow(workflows.StagedTaskWorkflow)
	r.RegisterWorkflow(workflows.FleetRolloutWorkflow)
	r.RegisterWorkflow(workflows.FactoryRunWorkflow)
	r.RegisterWorkflow(workflows.JanitorWorkflow)

	if acts != nil {
		r.RegisterActivity(acts)
	}
}
