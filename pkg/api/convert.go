package api

import (
	"maps"
	"slices"

	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/repair"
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

// PrincipalKindToProto converts an auth.PrincipalKind into its protobuf enum.
func PrincipalKindToProto(k auth.PrincipalKind) convergev1.PrincipalKind {
	switch k {
	case auth.PrincipalHuman:
		return convergev1.PrincipalKind_PRINCIPAL_KIND_HUMAN
	case auth.PrincipalService:
		return convergev1.PrincipalKind_PRINCIPAL_KIND_SERVICE
	default:
		return convergev1.PrincipalKind_PRINCIPAL_KIND_UNSPECIFIED
	}
}

// CallerChannelToProto converts an auth.CallerChannel into its protobuf enum.
func CallerChannelToProto(c auth.CallerChannel) convergev1.CallerChannel {
	switch c {
	case auth.ChannelWebInteractive:
		return convergev1.CallerChannel_CALLER_CHANNEL_WEB_INTERACTIVE
	case auth.ChannelMobileInteractive:
		return convergev1.CallerChannel_CALLER_CHANNEL_MOBILE_INTERACTIVE
	case auth.ChannelCLIJWT:
		return convergev1.CallerChannel_CALLER_CHANNEL_CLI_JWT
	case auth.ChannelAgentOBO:
		return convergev1.CallerChannel_CALLER_CHANNEL_AGENT_OBO
	case auth.ChannelService:
		return convergev1.CallerChannel_CALLER_CHANNEL_SERVICE
	default:
		return convergev1.CallerChannel_CALLER_CHANNEL_UNSPECIFIED
	}
}

// CapabilitiesToProto converts auth.Capabilities into *convergev1.Capabilities.
func CapabilitiesToProto(c auth.Capabilities) *convergev1.Capabilities {
	return &convergev1.Capabilities{
		CanCreateMission:      c.CanCreateMission,
		CanChat:               c.CanChat,
		CanSubmitTask:         c.CanSubmitTask,
		CanSteerTask:          c.CanSteerTask,
		CanPromoteCell:        c.CanPromoteCell,
		CanPauseTask:          c.CanPauseTask,
		CanAbortTask:          c.CanAbortTask,
		CanAbortChange:        c.CanAbortChange,
		CanApprovePlan:        c.CanApprovePlan,
		CanMergeChange:        c.CanMergeChange,
		CanFleetRollout:       c.CanFleetRollout,
		CanWriteFlags:         c.CanWriteFlags,
		CanResetCanary:        c.CanResetCanary,
		CanVerifyAudit:        c.CanVerifyAudit,
		CanExplainAuthz:       c.CanExplainAuthz,
		CanRedactContent:      c.CanRedactContent,
		CanHandoffWorkspace:   c.CanHandoffWorkspace,
		CanProposeRule:           c.CanProposeRule,
		InteractiveWebSession:    c.InteractiveWebSession,
		InteractiveMobileSession: c.InteractiveMobileSession,
		MaxTier:               int32(c.MaxTier),
		MaxBudgetCentsUsd:     int32(c.MaxBudgetCentsUSD),
		ReadableTeams:         slices.Clone(c.ReadableTeams),
		WritableTeams:         slices.Clone(c.WritableTeams),
		ReadableTenants:       slices.Clone(c.ReadableTenants),
		WritableTenants:       slices.Clone(c.WritableTenants),
		ElevationHints:        maps.Clone(c.ElevationHints),
	}
}

// AttemptCellsToProto converts workflow AttemptCell records into proto AttemptCellSummary slices.
func AttemptCellsToProto(cells []repair.AttemptCell) []*convergev1.AttemptCellSummary {
	if len(cells) == 0 {
		return nil
	}
	out := make([]*convergev1.AttemptCellSummary, 0, len(cells))
	for _, c := range cells {
		pb := &convergev1.AttemptCellSummary{
			CellId:           c.CellID,
			BaseSha:          c.Key.BaseSHA,
			ParentCellId:     c.Key.ParentCellID,
			Strategy:         string(c.Key.Strategy),
			ModelRung:        c.Key.ModelRung,
			FailureFp:        c.Key.FailureFP,
			SteerSha256:      c.Key.SteerSHA256,
			Status:           string(c.Status),
			PatchSha256:      c.PatchSHA256,
			AliasOf:          c.AliasOf,
			DiffLines:        int32(c.DiffLines),
			ChangedFiles:     int32(c.ChangedFiles),
			InspectorOk:      c.InspectorOK,
			PreverifyOk:      c.PreverifyOK,
			DiffJudgeVerdict: c.DiffJudgeVerdict,
			DiffJudgeConf:    int32(c.DiffJudgeConf),
			PostCiStatus:     c.PostCIStatus,
			Criteria:         maps.Clone(c.Criteria),
			SpendCents:       int32(c.SpendCents),
			DispatchSeq:      int32(c.DispatchSeq),
			InfraRetryCount:  int32(c.InfraRetryCount),
		}
		if c.HoldoutOK != nil {
			v := *c.HoldoutOK
			pb.HoldoutOk = &v
		}
		out = append(out, pb)
	}
	return out
}

// CallerIdentityToProto converts an authenticated auth.Principal, Capabilities, and cell region
// into *convergev1.CallerIdentity.
func CallerIdentityToProto(p auth.Principal, caps auth.Capabilities, cellRegion string) *convergev1.CallerIdentity {
	return &convergev1.CallerIdentity{
		Id:                p.ID,
		Email:             p.Email,
		Name:              p.Name,
		Kind:              PrincipalKindToProto(p.Kind),
		Channel:           CallerChannelToProto(p.Channel),
		DelegatedByAgent:  p.DelegatedByAgent,
		AuthMode:          p.AuthMode,
		GlobalRoles:       slices.Clone(p.GlobalRoles),
		ScopedRoles:       maps.Clone(p.ScopedRoles),
		AllowedRegions:    slices.Clone(p.AllowedRegions),
		CellRegion:        cellRegion,
		SessionRefreshUrl: p.SessionRefreshURL,
		Capabilities:      CapabilitiesToProto(caps),
	}
}

// ExplainAuthzResponseFromResult converts an auth.ExplainResult into *convergev1.ExplainAuthzResponse.
func ExplainAuthzResponseFromResult(res auth.ExplainResult) *convergev1.ExplainAuthzResponse {
	return &convergev1.ExplainAuthzResponse{
		Allowed:         res.Decision.Allowed,
		Code:            res.Decision.Code,
		Reason:          res.Decision.Reason,
		RuleMatched:     res.Decision.RuleMatched,
		RequiredRole:    res.Decision.RequiredRole,
		ElevationHint:   res.Decision.ElevationHint,
		ConfirmationUrl: res.Decision.ConfirmationURL,
		EvaluationTrace: slices.Clone(res.EvaluationTrace),
	}
}
