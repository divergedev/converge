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
	r.RegisterWorkflow(workflows.MissionWorkflow)
	r.RegisterWorkflow(workflows.EscalationDigestWorkflow)
	r.RegisterWorkflow(workflows.EntropyGardenerWorkflow)

	if acts != nil {
		r.RegisterActivity(acts)
	}
}

// RegisterControl registers workflows and control-plane (non-edge) activities onto a control worker.
func RegisterControl(r sdkworker.Registry, acts *activities.Activities) {
	if r == nil {
		return
	}
	Register(r, nil)
	if acts == nil {
		return
	}
	for _, fn := range []any{
		acts.EnsureRepoLease,
		acts.CheckControlFlags,
		acts.ResolveRepoPolicy,
		acts.ResolveTeamRepos,
		acts.CreateTaskBudget,
		acts.RefreshTaskBudget,
		acts.DeleteTaskBudget,
		acts.PublishWaveDigest,
		acts.RecordAudit,
		acts.RecordTraceEvent,
		acts.UpsertRunSnapshot,
		acts.AppendRunEvent,
		acts.UpsertMissionSnapshot,
		acts.AppendMissionEvent,
		acts.NotifyMilestone,
		acts.CountOpenHumanReviews,
		acts.LookupExternalDedupState,
		acts.ReconcileShadowDecisions,
		acts.RecordShadowDecision,
		acts.SweepOrphanDrafts,
		acts.SweepOrphanSandboxes,
		acts.SweepAbandonedChanges,
		acts.SweepResolvedDigests,
		acts.SweepHealthAudit,
		acts.SweepStalePreviews,
		acts.SweepExpiredContent,
		acts.SweepDailyAuditManifest,
		acts.ValidateRepoRegion,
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
		acts.RunEscalationDigest,
		acts.SendImmediateEscalation,
		acts.ResolveChangeAlerts,
		acts.ReconcileClosedExternalAlerts,
		acts.ListUnseenExternalAlertChanges,
		acts.RecordExternalOutcomeMetric,
		acts.RecordExternalTriageMetrics,
		acts.LookupFailureHints,
		acts.RecordFailureMemoryOutcome,
		acts.DetectFlakes,
		acts.CountOpenGardenerMRs,
		acts.GetGardenerAcceptanceStats,
	} {
		r.RegisterActivity(fn)
	}
}

// RegisterVCSEdge registers VCS, staging, inspection, polling, and merge activities onto an edge VCS worker.
func RegisterVCSEdge(r sdkworker.Registry, acts *activities.Activities) {
	if r == nil || acts == nil {
		return
	}
	for _, fn := range []any{
		acts.PrepareWorkspace,
		acts.ValidateCheckpoint,
		acts.InspectDiffAndPush,
		acts.OpenDraftChange,
		acts.MarkChangeReady,
		acts.GetLiveMergeState,
		acts.PollChangeStatus,
		acts.TryRetryTransientCI,
		acts.TryCleanRebase,
		acts.CloseChangeAndCleanup,
		acts.CollectCIProofs,
		acts.UpdateChangeBody,
		acts.AtomicMerge,
		acts.ReplaceBranchWithLease,
		acts.ValidateRepoRegion,
		acts.SyncChangeReasonLabels,
		acts.AddChangeLabels,
		acts.ApproveExternalChange,
		acts.HydrateExternalChange,
		acts.ListOpenExternalChanges,
		acts.CheckExternalChangesState,
		acts.RebaseExternalChange,
		acts.RunExternalVerifiers,
		acts.UpsertStickyReceipt,
		acts.WaitChangeMergeable,
	} {
		r.RegisterActivity(fn)
	}
}

// RegisterSandboxEdge registers sandbox execution and interrupt control onto a dedicated sandbox edge worker.
func RegisterSandboxEdge(r sdkworker.Registry, acts *activities.Activities) {
	if r == nil || acts == nil {
		return
	}
	r.RegisterActivity(acts.ExecuteSandbox)
	r.RegisterActivity(acts.InterruptSandbox)
}
