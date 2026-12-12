package api

import (
	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/workflows"
)

// RepoTaskInputFromProto converts a *convergev1.RepoTaskSpec into a workflows.RepoTaskInput.
func RepoTaskInputFromProto(p *convergev1.RepoTaskSpec) workflows.RepoTaskInput {
	if p == nil {
		return workflows.RepoTaskInput{}
	}
	var reviewerIDs []string
	if len(p.GetReviewerIds()) > 0 {
		reviewerIDs = make([]string, len(p.GetReviewerIds()))
		copy(reviewerIDs, p.GetReviewerIds())
	}
	in := workflows.RepoTaskInput{
		Order:           converge.WorkOrderFromProto(p.GetOrder()),
		RepoPath:        p.GetRepoPath(),
		EffectiveTier:   converge.AutonomyTierFromProto(p.GetEffectiveTier()),
		CodemodOnly:     p.GetCodemodOnly(),
		Command:         p.GetCommand(),
		Model:           p.GetModel(),
		ReviewerIDs:     reviewerIDs,
		LeaseWorkflowID: p.GetLeaseWorkflowId(),
	}
	if p.GetPollInterval() != nil {
		in.PollInterval = p.GetPollInterval().AsDuration()
	}
	if p.GetLeaseWaitTimeout() != nil {
		in.LeaseWaitTimeout = p.GetLeaseWaitTimeout().AsDuration()
	}
	if p.GetVerifyTimeout() != nil {
		in.VerifyTimeout = p.GetVerifyTimeout().AsDuration()
	}
	return in
}

// FleetRolloutInputFromProto converts a *convergev1.FleetRolloutSpec into a workflows.FleetRolloutInput.
func FleetRolloutInputFromProto(p *convergev1.FleetRolloutSpec) workflows.FleetRolloutInput {
	if p == nil {
		return workflows.FleetRolloutInput{}
	}
	return workflows.FleetRolloutInput{
		Order:               converge.WorkOrderFromProto(p.GetOrder()),
		CodemodOnly:         p.GetCodemodOnly(),
		Command:             p.GetCommand(),
		Model:               p.GetModel(),
		Concurrency:         int(p.GetConcurrency()),
		MaxWaveFailPercent:  int(p.GetMaxWaveFailPercent()),
		MaxOpenHumanReviews: int(p.GetMaxOpenHumanReviews()),
	}
}

// FactoryRunInputFromProto converts a *convergev1.FactoryRunSpec into a workflows.FactoryRunInput.
func FactoryRunInputFromProto(p *convergev1.FactoryRunSpec) workflows.FactoryRunInput {
	if p == nil {
		return workflows.FactoryRunInput{}
	}
	plan := p.GetPlan()
	steps := make([]converge.RepoStep, 0, len(plan.GetDag()))
	for _, s := range plan.GetDag() {
		steps = append(steps, converge.RepoStepFromProto(s))
	}
	return workflows.FactoryRunInput{
		Order:         converge.WorkOrderFromProto(p.GetOrder()),
		EffectiveTier: converge.AutonomyTierFromProto(plan.GetEffectiveTier()),
		Steps:         steps,
		CodemodOnly:   p.GetCodemodOnly(),
		Command:       p.GetCommand(),
		Model:         p.GetModel(),
	}
}

// TaskStateSnapshotToProto converts a workflows.TaskStateSnapshot into its protobuf representation.
func TaskStateSnapshotToProto(s workflows.TaskStateSnapshot) *convergev1.TaskStateSnapshot {
	return &convergev1.TaskStateSnapshot{
		RunId:    s.RunID,
		RepoPath: s.RepoPath,
		State:    s.State,
		Attempts: int32(s.Attempts),
		ChangeId: s.ChangeID,
		HeadSha:  s.HeadSHA,
	}
}

// RolloutStateSnapshotToProto converts a workflows.RolloutStateSnapshot into its protobuf representation.
func RolloutStateSnapshotToProto(s workflows.RolloutStateSnapshot) *convergev1.RolloutStateSnapshot {
	return &convergev1.RolloutStateSnapshot{
		RunId:        s.RunID,
		TotalRepos:   int32(s.TotalRepos),
		Completed:    int32(s.Completed),
		Merged:       int32(s.Merged),
		Escalated:    int32(s.Escalated),
		Failed:       int32(s.Failed),
		Cancelled:    int32(s.Cancelled),
		HaltedReason: s.HaltedReason,
	}
}

// ControlFlagsToProto converts an activities.ControlFlags struct into its protobuf representation.
func ControlFlagsToProto(f activities.ControlFlags) *convergev1.ControlFlags {
	return &convergev1.ControlFlags{
		Paused:          f.Paused,
		AutoMergePaused: f.AutoMergePaused,
	}
}
