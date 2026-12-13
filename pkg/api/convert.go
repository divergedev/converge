package api

import (
	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/workflows"
)

// RepoTaskInputFromProto converts a *convergev1.RepoTaskSpec into a workflows.RepoTaskInput.
func RepoTaskInputFromProto(p *convergev1.RepoTaskSpec) workflows.RepoTaskInput {
	return workflows.RepoTaskInputFromProto(p)
}

// FleetRolloutInputFromProto converts a *convergev1.FleetRolloutSpec into a workflows.FleetRolloutInput.
func FleetRolloutInputFromProto(p *convergev1.FleetRolloutSpec) workflows.FleetRolloutInput {
	return workflows.FleetRolloutInputFromProto(p)
}

// FactoryRunInputFromProto converts a *convergev1.FactoryRunSpec into a workflows.FactoryRunInput.
func FactoryRunInputFromProto(p *convergev1.FactoryRunSpec) workflows.FactoryRunInput {
	return workflows.FactoryRunInputFromProto(p)
}

// AbortChangeInputFromProto converts a *convergev1.AbortChangeSpec into a workflows.AbortChangeInput.
func AbortChangeInputFromProto(p *convergev1.AbortChangeSpec) workflows.AbortChangeInput {
	return workflows.AbortChangeInputFromProto(p)
}

// TaskStateSnapshotToProto converts a workflows.TaskStateSnapshot into its protobuf representation.
func TaskStateSnapshotToProto(s workflows.TaskStateSnapshot) *convergev1.TaskStateSnapshot {
	return workflows.TaskStateSnapshotToProto(s)
}

// RolloutStateSnapshotToProto converts a workflows.RolloutStateSnapshot into its protobuf representation.
func RolloutStateSnapshotToProto(s workflows.RolloutStateSnapshot) *convergev1.RolloutStateSnapshot {
	return workflows.RolloutStateSnapshotToProto(s)
}

// ControlFlagsToProto converts an activities.ControlFlags struct into its protobuf representation.
func ControlFlagsToProto(f activities.ControlFlags) *convergev1.ControlFlags {
	return &convergev1.ControlFlags{
		Paused:          f.Paused,
		AutoMergePaused: f.AutoMergePaused,
	}
}
