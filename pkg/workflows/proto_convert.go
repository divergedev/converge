package workflows

import (
	"slices"
	"time"

	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/pkg/converge"
	"google.golang.org/protobuf/types/known/durationpb"
)

func toDurationPB(d time.Duration) *durationpb.Duration {
	if d == 0 {
		return nil
	}
	return durationpb.New(d)
}

func fromDurationPB(d *durationpb.Duration) time.Duration {
	if d == nil {
		return 0
	}
	return d.AsDuration()
}

// RepoTaskInputToProto converts a workflows.RepoTaskInput into a *convergev1.RepoTaskSpec.
func RepoTaskInputToProto(in RepoTaskInput) *convergev1.RepoTaskSpec {
	var holdoutRef *convergev1.PinnedHoldoutRef
	if in.HoldoutBundleRef != "" || in.HoldoutBundleSHA256 != "" {
		holdoutRef = &convergev1.PinnedHoldoutRef{
			BundleRef:    in.HoldoutBundleRef,
			BundleSha256: in.HoldoutBundleSHA256,
		}
	}
	return &convergev1.RepoTaskSpec{
		Order:            converge.WorkOrderToProto(in.Order),
		RepoPath:         in.RepoPath,
		EffectiveTier:    converge.AutonomyTierToProto(in.EffectiveTier),
		CodemodOnly:      in.CodemodOnly,
		Command:          in.Command,
		Model:            in.Model,
		ReviewerIds:      slices.Clone(in.ReviewerIDs),
		LeaseWorkflowId:  in.LeaseWorkflowID,
		PollInterval:     toDurationPB(in.PollInterval),
		LeaseWaitTimeout: toDurationPB(in.LeaseWaitTimeout),
		VerifyTimeout:    toDurationPB(in.VerifyTimeout),
		ExistingChangeId: in.ExistingChangeID,
		ExistingBranch:   in.ExistingBranch,
		ExpectedHeadSha:  in.ExpectedHeadSHA,
		SandboxPoolRef:   in.SandboxPoolRef,
		FixInstructions:  in.FixInstructions,
		FixActor:         in.FixActor,
		NotProvenNotes:   slices.Clone(in.NotProvenNotes),
		Holdout:          holdoutRef,
	}
}

// RepoTaskInputFromProto converts a *convergev1.RepoTaskSpec into a workflows.RepoTaskInput.
func RepoTaskInputFromProto(p *convergev1.RepoTaskSpec) RepoTaskInput {
	if p == nil {
		return RepoTaskInput{}
	}
	return RepoTaskInput{
		Order:               converge.WorkOrderFromProto(p.GetOrder()),
		RepoPath:            p.GetRepoPath(),
		EffectiveTier:       converge.AutonomyTierFromProto(p.GetEffectiveTier()),
		CodemodOnly:         p.GetCodemodOnly(),
		Command:             p.GetCommand(),
		Model:               p.GetModel(),
		ReviewerIDs:         slices.Clone(p.GetReviewerIds()),
		LeaseWorkflowID:     p.GetLeaseWorkflowId(),
		PollInterval:        fromDurationPB(p.GetPollInterval()),
		LeaseWaitTimeout:    fromDurationPB(p.GetLeaseWaitTimeout()),
		VerifyTimeout:       fromDurationPB(p.GetVerifyTimeout()),
		ExistingChangeID:    p.GetExistingChangeId(),
		ExistingBranch:      p.GetExistingBranch(),
		ExpectedHeadSHA:     p.GetExpectedHeadSha(),
		SandboxPoolRef:      p.GetSandboxPoolRef(),
		FixInstructions:     p.GetFixInstructions(),
		FixActor:            p.GetFixActor(),
		NotProvenNotes:      slices.Clone(p.GetNotProvenNotes()),
		HoldoutBundleRef:    p.GetHoldout().GetBundleRef(),
		HoldoutBundleSHA256: p.GetHoldout().GetBundleSha256(),
	}
}

// RepoTaskResultToProto converts a workflows.RepoTaskResult into a *convergev1.RepoTaskResult.
func RepoTaskResultToProto(r RepoTaskResult) *convergev1.RepoTaskResult {
	return &convergev1.RepoTaskResult{
		RunId:       r.RunID,
		RepoPath:    r.RepoPath,
		Outcome:     r.Outcome,
		MergedBy:    r.MergedBy,
		ChangeId:    r.ChangeID,
		HeadSha:     r.HeadSHA,
		Attempts:    int32(r.Attempts),
		Reason:      r.Reason,
		ProofBundle: converge.ProofBundleToProto(r.Proof),
	}
}

// RepoTaskResultFromProto converts a *convergev1.RepoTaskResult into a workflows.RepoTaskResult.
func RepoTaskResultFromProto(p *convergev1.RepoTaskResult) RepoTaskResult {
	if p == nil {
		return RepoTaskResult{}
	}
	return RepoTaskResult{
		RunID:    p.GetRunId(),
		RepoPath: p.GetRepoPath(),
		Outcome:  p.GetOutcome(),
		MergedBy: p.GetMergedBy(),
		ChangeID: p.GetChangeId(),
		HeadSHA:  p.GetHeadSha(),
		Attempts: int(p.GetAttempts()),
		Reason:   p.GetReason(),
		Proof:    converge.ProofBundleFromProto(p.GetProofBundle()),
	}
}

// FleetRolloutInputToProto converts a workflows.FleetRolloutInput into a *convergev1.FleetRolloutSpec.
func FleetRolloutInputToProto(in FleetRolloutInput) *convergev1.FleetRolloutSpec {
	return &convergev1.FleetRolloutSpec{
		Order:               converge.WorkOrderToProto(in.Order),
		CodemodOnly:         in.CodemodOnly,
		Command:             in.Command,
		Model:               in.Model,
		Concurrency:         int32(in.Concurrency),
		MaxWaveFailPercent:  int32(in.MaxWaveFailPercent),
		MaxOpenHumanReviews: int32(in.MaxOpenHumanReviews),
	}
}

// FleetRolloutInputFromProto converts a *convergev1.FleetRolloutSpec into a workflows.FleetRolloutInput.
func FleetRolloutInputFromProto(p *convergev1.FleetRolloutSpec) FleetRolloutInput {
	if p == nil {
		return FleetRolloutInput{}
	}
	return FleetRolloutInput{
		Order:               converge.WorkOrderFromProto(p.GetOrder()),
		CodemodOnly:         p.GetCodemodOnly(),
		Command:             p.GetCommand(),
		Model:               p.GetModel(),
		Concurrency:         int(p.GetConcurrency()),
		MaxWaveFailPercent:  int(p.GetMaxWaveFailPercent()),
		MaxOpenHumanReviews: int(p.GetMaxOpenHumanReviews()),
	}
}

// FactoryRunInputToProto converts a workflows.FactoryRunInput into a *convergev1.FactoryRunSpec.
func FactoryRunInputToProto(in FactoryRunInput) *convergev1.FactoryRunSpec {
	dag := make([]*convergev1.RepoStep, 0, len(in.Steps))
	for _, s := range in.Steps {
		dag = append(dag, converge.RepoStepToProto(s))
	}
	return &convergev1.FactoryRunSpec{
		Order: converge.WorkOrderToProto(in.Order),
		Plan: &convergev1.ExecutionPlan{
			EffectiveTier: converge.AutonomyTierToProto(in.EffectiveTier),
			Dag:           dag,
		},
		CodemodOnly: in.CodemodOnly,
		Command:     in.Command,
		Model:       in.Model,
		Concurrency: int32(in.Concurrency),
	}
}

// FactoryRunInputFromProto converts a *convergev1.FactoryRunSpec into a workflows.FactoryRunInput.
func FactoryRunInputFromProto(p *convergev1.FactoryRunSpec) FactoryRunInput {
	if p == nil {
		return FactoryRunInput{}
	}
	plan := p.GetPlan()
	steps := make([]converge.RepoStep, 0, len(plan.GetDag()))
	for _, s := range plan.GetDag() {
		steps = append(steps, converge.RepoStepFromProto(s))
	}
	return FactoryRunInput{
		Order:         converge.WorkOrderFromProto(p.GetOrder()),
		EffectiveTier: converge.AutonomyTierFromProto(plan.GetEffectiveTier()),
		Steps:         steps,
		CodemodOnly:   p.GetCodemodOnly(),
		Command:       p.GetCommand(),
		Model:         p.GetModel(),
		Concurrency:   int(p.GetConcurrency()),
	}
}

// AbortChangeInputToProto converts a workflows.AbortChangeInput into a *convergev1.AbortChangeSpec.
func AbortChangeInputToProto(in AbortChangeInput) *convergev1.AbortChangeSpec {
	return &convergev1.AbortChangeSpec{
		Order:            converge.WorkOrderToProto(in.Order),
		RepoPath:         in.RepoPath,
		ChangeId:         in.ChangeID,
		Branch:           in.Branch,
		Reason:           in.Reason,
		Actor:            in.Actor,
		LeaseWorkflowId:  in.LeaseWorkflowID,
		LeaseWaitTimeout: toDurationPB(in.LeaseWaitTimeout),
	}
}

// AbortChangeInputFromProto converts a *convergev1.AbortChangeSpec into a workflows.AbortChangeInput.
func AbortChangeInputFromProto(p *convergev1.AbortChangeSpec) AbortChangeInput {
	if p == nil {
		return AbortChangeInput{}
	}
	return AbortChangeInput{
		Order:            converge.WorkOrderFromProto(p.GetOrder()),
		RepoPath:         p.GetRepoPath(),
		ChangeID:         p.GetChangeId(),
		Branch:           p.GetBranch(),
		Reason:           p.GetReason(),
		Actor:            p.GetActor(),
		LeaseWorkflowID:  p.GetLeaseWorkflowId(),
		LeaseWaitTimeout: fromDurationPB(p.GetLeaseWaitTimeout()),
	}
}

// AbortChangeResultToProto converts a workflows.AbortChangeResult into a *convergev1.AbortChangeResult.
func AbortChangeResultToProto(r AbortChangeResult) *convergev1.AbortChangeResult {
	return &convergev1.AbortChangeResult{
		RunId:         r.RunID,
		RepoPath:      r.RepoPath,
		ChangeId:      r.ChangeID,
		Branch:        r.Branch,
		BranchDeleted: r.BranchDeleted,
		Outcome:       r.Outcome,
		Reason:        r.Reason,
	}
}

// AbortChangeResultFromProto converts a *convergev1.AbortChangeResult into a workflows.AbortChangeResult.
func AbortChangeResultFromProto(p *convergev1.AbortChangeResult) AbortChangeResult {
	if p == nil {
		return AbortChangeResult{}
	}
	return AbortChangeResult{
		RunID:         p.GetRunId(),
		RepoPath:      p.GetRepoPath(),
		ChangeID:      p.GetChangeId(),
		Branch:        p.GetBranch(),
		BranchDeleted: p.GetBranchDeleted(),
		Outcome:       p.GetOutcome(),
		Reason:        p.GetReason(),
	}
}

// LeaseAcquireSignalToProto converts a workflows.LeaseAcquireSignal into its protobuf message.
func LeaseAcquireSignalToProto(s LeaseAcquireSignal) *convergev1.LeaseAcquireSignal {
	return &convergev1.LeaseAcquireSignal{
		RequesterWorkflowId: s.RequesterWorkflowID,
		Priority:            converge.PriorityToProto(s.Priority),
		Purpose:             s.Purpose,
	}
}

// LeaseAcquireSignalFromProto converts a *convergev1.LeaseAcquireSignal into its domain struct.
func LeaseAcquireSignalFromProto(p *convergev1.LeaseAcquireSignal) LeaseAcquireSignal {
	if p == nil {
		return LeaseAcquireSignal{}
	}
	return LeaseAcquireSignal{
		RequesterWorkflowID: p.GetRequesterWorkflowId(),
		Priority:            converge.PriorityFromProto(p.GetPriority()),
		Purpose:             p.GetPurpose(),
	}
}

// LeaseReleaseSignalToProto converts a workflows.LeaseReleaseSignal into its protobuf message.
func LeaseReleaseSignalToProto(s LeaseReleaseSignal) *convergev1.LeaseReleaseSignal {
	return &convergev1.LeaseReleaseSignal{
		RequesterWorkflowId: s.RequesterWorkflowID,
		Epoch:               s.Epoch,
	}
}

// LeaseReleaseSignalFromProto converts a *convergev1.LeaseReleaseSignal into its domain struct.
func LeaseReleaseSignalFromProto(p *convergev1.LeaseReleaseSignal) LeaseReleaseSignal {
	if p == nil {
		return LeaseReleaseSignal{}
	}
	return LeaseReleaseSignal{
		RequesterWorkflowID: p.GetRequesterWorkflowId(),
		Epoch:               p.GetEpoch(),
	}
}

// LeaseGrantToProto converts a workflows.LeaseGrant into its protobuf message.
func LeaseGrantToProto(g LeaseGrant) *convergev1.LeaseGrant {
	return &convergev1.LeaseGrant{
		RepoPath: g.RepoPath,
		Epoch:    g.Epoch,
		Purpose:  g.Purpose,
	}
}

// LeaseGrantFromProto converts a *convergev1.LeaseGrant into its domain struct.
func LeaseGrantFromProto(p *convergev1.LeaseGrant) LeaseGrant {
	if p == nil {
		return LeaseGrant{}
	}
	return LeaseGrant{
		RepoPath: p.GetRepoPath(),
		Epoch:    p.GetEpoch(),
		Purpose:  p.GetPurpose(),
	}
}

// LeaseStateSnapshotToProto converts a workflows.LeaseStateSnapshot into its protobuf message.
func LeaseStateSnapshotToProto(s LeaseStateSnapshot) *convergev1.LeaseStateSnapshot {
	return &convergev1.LeaseStateSnapshot{
		RepoPath:        s.RepoPath,
		Holder:          s.Holder,
		Epoch:           s.Epoch,
		QueueDepth:      int32(s.QueueDepth),
		EventsProcessed: int32(s.EventsProcessed),
	}
}

// LeaseStateSnapshotFromProto converts a *convergev1.LeaseStateSnapshot into its domain struct.
func LeaseStateSnapshotFromProto(p *convergev1.LeaseStateSnapshot) LeaseStateSnapshot {
	if p == nil {
		return LeaseStateSnapshot{}
	}
	return LeaseStateSnapshot{
		RepoPath:        p.GetRepoPath(),
		Holder:          p.GetHolder(),
		Epoch:           p.GetEpoch(),
		QueueDepth:      int(p.GetQueueDepth()),
		EventsProcessed: int(p.GetEventsProcessed()),
	}
}

// CIResultSignalToProto converts a workflows.CIResultSignal into its protobuf message.
func CIResultSignalToProto(s CIResultSignal) *convergev1.CIResultSignal {
	return &convergev1.CIResultSignal{
		HeadSha:       s.HeadSHA,
		SourceSha:     s.SourceSHA,
		Passed:        s.Passed,
		Diagnostic:    s.Diagnostic,
		FailureDigest: s.FailureDigest,
	}
}

// CIResultSignalFromProto converts a *convergev1.CIResultSignal into its domain struct.
func CIResultSignalFromProto(p *convergev1.CIResultSignal) CIResultSignal {
	if p == nil {
		return CIResultSignal{}
	}
	return CIResultSignal{
		HeadSHA:       p.GetHeadSha(),
		SourceSHA:     p.GetSourceSha(),
		Passed:        p.GetPassed(),
		Diagnostic:    p.GetDiagnostic(),
		FailureDigest: p.GetFailureDigest(),
	}
}

// ReviewVerdictSignalToProto converts a workflows.ReviewVerdictSignal into its protobuf message.
func ReviewVerdictSignalToProto(s ReviewVerdictSignal) *convergev1.ReviewVerdictSignal {
	return &convergev1.ReviewVerdictSignal{
		Decision: converge.ReviewDecisionToProto(s.Decision),
	}
}

// ReviewVerdictSignalFromProto converts a *convergev1.ReviewVerdictSignal into its domain struct.
func ReviewVerdictSignalFromProto(p *convergev1.ReviewVerdictSignal) ReviewVerdictSignal {
	if p == nil {
		return ReviewVerdictSignal{}
	}
	return ReviewVerdictSignal{
		Decision: converge.ReviewDecisionFromProto(p.GetDecision()),
	}
}

// AbortSignalToProto converts a workflows.AbortSignal into its protobuf message.
func AbortSignalToProto(s AbortSignal) *convergev1.AbortSignal {
	return &convergev1.AbortSignal{
		Reason: s.Reason,
		Actor:  s.Actor,
	}
}

// AbortSignalFromProto converts a *convergev1.AbortSignal into its domain struct.
func AbortSignalFromProto(p *convergev1.AbortSignal) AbortSignal {
	if p == nil {
		return AbortSignal{}
	}
	return AbortSignal{
		Reason: p.GetReason(),
		Actor:  p.GetActor(),
	}
}

// TaskStateSnapshotToProto converts a workflows.TaskStateSnapshot into its protobuf message.
func TaskStateSnapshotToProto(s TaskStateSnapshot) *convergev1.TaskStateSnapshot {
	out := &convergev1.TaskStateSnapshot{
		RunId:       s.RunID,
		RepoPath:    s.RepoPath,
		State:       s.State,
		Attempts:    int32(s.Attempts),
		ChangeId:    s.ChangeID,
		HeadSha:     s.HeadSHA,
		ChangeUrl:   s.ChangeURL,
		PreviewUrl:  s.PreviewURL,
		WaitingOn:   s.WaitingOn,
		DataRegion:  s.DataRegion,
		Environment: s.Environment,
		TenantId:    s.TenantID,
		Visibility:  s.Visibility,
		PausedFrom:  s.PausedFrom,
		PauseReason: s.PauseReason,
	}
	if s.Checkpoint != nil {
		out.Checkpoint = &convergev1.CheckpointSummary{
			Uri:          s.Checkpoint.URI,
			Sha256:       s.Checkpoint.SHA256,
			BaseSha:      s.Checkpoint.BaseSHA,
			DiffBytes:    int32(s.Checkpoint.DiffBytes),
			FilesChanged: append([]string(nil), s.Checkpoint.FilesChanged...),
		}
	}
	return out
}

// TaskStateSnapshotFromProto converts a *convergev1.TaskStateSnapshot into its domain struct.
func TaskStateSnapshotFromProto(p *convergev1.TaskStateSnapshot) TaskStateSnapshot {
	if p == nil {
		return TaskStateSnapshot{}
	}
	out := TaskStateSnapshot{
		RunID:       p.GetRunId(),
		RepoPath:    p.GetRepoPath(),
		State:       p.GetState(),
		Attempts:    int(p.GetAttempts()),
		ChangeID:    p.GetChangeId(),
		HeadSHA:     p.GetHeadSha(),
		ChangeURL:   p.GetChangeUrl(),
		PreviewURL:  p.GetPreviewUrl(),
		WaitingOn:   p.GetWaitingOn(),
		DataRegion:  p.GetDataRegion(),
		Environment: p.GetEnvironment(),
		TenantID:    p.GetTenantId(),
		Visibility:  p.GetVisibility(),
		PausedFrom:  p.GetPausedFrom(),
		PauseReason: p.GetPauseReason(),
	}
	if c := p.GetCheckpoint(); c != nil {
		out.Checkpoint = &CheckpointSummary{
			URI:          c.GetUri(),
			SHA256:       c.GetSha256(),
			BaseSHA:      c.GetBaseSha(),
			DiffBytes:    int(c.GetDiffBytes()),
			FilesChanged: append([]string(nil), c.GetFilesChanged()...),
		}
	}
	return out
}

// RolloutStateSnapshotToProto converts a workflows.RolloutStateSnapshot into its protobuf message.
func RolloutStateSnapshotToProto(s RolloutStateSnapshot) *convergev1.RolloutStateSnapshot {
	return &convergev1.RolloutStateSnapshot{
		RunId:              s.RunID,
		TotalRepos:         int32(s.TotalRepos),
		Completed:          int32(s.Completed),
		Merged:             int32(s.Merged),
		Escalated:          int32(s.Escalated),
		Failed:             int32(s.Failed),
		Cancelled:          int32(s.Cancelled),
		HaltedReason:       s.HaltedReason,
		Paused:             s.Paused,
		StaleUpstreamRepos: slices.Clone(s.StaleUpstreamRepos),
	}
}

// RolloutStateSnapshotFromProto converts a *convergev1.RolloutStateSnapshot into its domain struct.
func RolloutStateSnapshotFromProto(p *convergev1.RolloutStateSnapshot) RolloutStateSnapshot {
	if p == nil {
		return RolloutStateSnapshot{}
	}
	return RolloutStateSnapshot{
		RunID:              p.GetRunId(),
		TotalRepos:         int(p.GetTotalRepos()),
		Completed:          int(p.GetCompleted()),
		Merged:             int(p.GetMerged()),
		Escalated:          int(p.GetEscalated()),
		Failed:             int(p.GetFailed()),
		Cancelled:          int(p.GetCancelled()),
		HaltedReason:       p.GetHaltedReason(),
		Paused:             p.GetPaused(),
		StaleUpstreamRepos: slices.Clone(p.GetStaleUpstreamRepos()),
	}
}
