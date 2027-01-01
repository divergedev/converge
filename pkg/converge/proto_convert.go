package converge

import (
	"fmt"

	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// AutonomyTierToProto converts a domain AutonomyTier into its protobuf enum representation.
func AutonomyTierToProto(t AutonomyTier) convergev1.AutonomyTier {
	switch t {
	case AutonomyTier0Automated:
		return convergev1.AutonomyTier_AUTONOMY_TIER_0_AUTOMATED
	case AutonomyTier1Scoped:
		return convergev1.AutonomyTier_AUTONOMY_TIER_1_SCOPED
	case AutonomyTier2MultiRepo:
		return convergev1.AutonomyTier_AUTONOMY_TIER_2_MULTI_REPO
	case AutonomyTier3HighAssurance:
		return convergev1.AutonomyTier_AUTONOMY_TIER_3_HIGH_ASSURANCE
	default:
		return convergev1.AutonomyTier_AUTONOMY_TIER_UNSPECIFIED
	}
}

// AutonomyTierFromProto converts a protobuf AutonomyTier into the domain AutonomyTier.
func AutonomyTierFromProto(t convergev1.AutonomyTier) AutonomyTier {
	switch t {
	case convergev1.AutonomyTier_AUTONOMY_TIER_0_AUTOMATED:
		return AutonomyTier0Automated
	case convergev1.AutonomyTier_AUTONOMY_TIER_1_SCOPED:
		return AutonomyTier1Scoped
	case convergev1.AutonomyTier_AUTONOMY_TIER_2_MULTI_REPO:
		return AutonomyTier2MultiRepo
	case convergev1.AutonomyTier_AUTONOMY_TIER_3_HIGH_ASSURANCE:
		return AutonomyTier3HighAssurance
	default:
		return AutonomyTierUnspecified
	}
}

// PriorityToProto converts a domain Priority into its protobuf enum representation.
func PriorityToProto(p Priority) convergev1.Priority {
	switch p {
	case PriorityP0Security:
		return convergev1.Priority_PRIORITY_P0_SECURITY
	case PriorityP1Fleet:
		return convergev1.Priority_PRIORITY_P1_FLEET
	case PriorityP2Product:
		return convergev1.Priority_PRIORITY_P2_PRODUCT
	case PriorityP3Backlog:
		return convergev1.Priority_PRIORITY_P3_BACKLOG
	default:
		return convergev1.Priority_PRIORITY_UNSPECIFIED
	}
}

// PriorityFromProto converts a protobuf Priority into the domain Priority.
func PriorityFromProto(p convergev1.Priority) Priority {
	switch p {
	case convergev1.Priority_PRIORITY_P0_SECURITY:
		return PriorityP0Security
	case convergev1.Priority_PRIORITY_P1_FLEET:
		return PriorityP1Fleet
	case convergev1.Priority_PRIORITY_P2_PRODUCT:
		return PriorityP2Product
	case convergev1.Priority_PRIORITY_P3_BACKLOG:
		return PriorityP3Backlog
	default:
		return PriorityUnspecified
	}
}

// WorkOrderKindToProto converts a domain WorkOrderKind into its protobuf enum representation.
func WorkOrderKindToProto(k WorkOrderKind) convergev1.WorkOrderKind {
	switch k {
	case WorkOrderKindCVEFix:
		return convergev1.WorkOrderKind_WORK_ORDER_KIND_CVE_FIX
	case WorkOrderKindDependencyFix:
		return convergev1.WorkOrderKind_WORK_ORDER_KIND_DEPENDENCY_FIX
	case WorkOrderKindFleetBump:
		return convergev1.WorkOrderKind_WORK_ORDER_KIND_FLEET_BUMP
	case WorkOrderKindTicket:
		return convergev1.WorkOrderKind_WORK_ORDER_KIND_TICKET
	case WorkOrderKindContractPropagation:
		return convergev1.WorkOrderKind_WORK_ORDER_KIND_CONTRACT_PROPAGATION
	case WorkOrderKindAlertRepro:
		return convergev1.WorkOrderKind_WORK_ORDER_KIND_ALERT_REPRO
	case WorkOrderKindReviewFixup:
		return convergev1.WorkOrderKind_WORK_ORDER_KIND_REVIEW_FIXUP
	case WorkOrderKindFlakeQuarantine:
		return convergev1.WorkOrderKind_WORK_ORDER_KIND_FLAKE_QUARANTINE
	default:
		return convergev1.WorkOrderKind_WORK_ORDER_KIND_UNSPECIFIED
	}
}

// WorkOrderKindFromProto converts a protobuf WorkOrderKind into the domain WorkOrderKind.
func WorkOrderKindFromProto(k convergev1.WorkOrderKind) WorkOrderKind {
	switch k {
	case convergev1.WorkOrderKind_WORK_ORDER_KIND_UNSPECIFIED:
		return WorkOrderKindUnspecified
	case convergev1.WorkOrderKind_WORK_ORDER_KIND_CVE_FIX:
		return WorkOrderKindCVEFix
	case convergev1.WorkOrderKind_WORK_ORDER_KIND_DEPENDENCY_FIX:
		return WorkOrderKindDependencyFix
	case convergev1.WorkOrderKind_WORK_ORDER_KIND_FLEET_BUMP:
		return WorkOrderKindFleetBump
	case convergev1.WorkOrderKind_WORK_ORDER_KIND_TICKET:
		return WorkOrderKindTicket
	case convergev1.WorkOrderKind_WORK_ORDER_KIND_CONTRACT_PROPAGATION:
		return WorkOrderKindContractPropagation
	case convergev1.WorkOrderKind_WORK_ORDER_KIND_ALERT_REPRO:
		return WorkOrderKindAlertRepro
	case convergev1.WorkOrderKind_WORK_ORDER_KIND_REVIEW_FIXUP:
		return WorkOrderKindReviewFixup
	case convergev1.WorkOrderKind_WORK_ORDER_KIND_FLAKE_QUARANTINE:
		return WorkOrderKindFlakeQuarantine
	default:
		return WorkOrderKind("unknown")
	}
}

// WorkOrderToProto converts a domain WorkOrder into a *convergev1.WorkOrder message.
func WorkOrderToProto(o WorkOrder) *convergev1.WorkOrder {
	repos := make([]string, len(o.TargetRepos))
	copy(repos, o.TargetRepos)
	return &convergev1.WorkOrder{
		RunId:             o.RunID,
		Kind:              WorkOrderKindToProto(o.Kind),
		Tier:              AutonomyTierToProto(o.Tier),
		Priority:          PriorityToProto(o.Priority),
		Team:              o.Team,
		Driver:            o.Driver,
		SourceRef:         o.SourceRef,
		TargetRepos:       repos,
		IntentSummary:     o.IntentSummary,
		BudgetCentsUsd:    int32(o.BudgetCentsUSD),
		MaxRepairAttempts: int32(o.MaxRepairAttempts),
		AllowAutoMerge:    o.AllowAutoMerge,
		DataRegion:        o.DataRegion,
		Environment:       o.Environment,
		TenantId:          o.TenantID,
		MissionId:         o.MissionID,
	}
}

// WorkOrderFromProto converts a *convergev1.WorkOrder into a domain WorkOrder safely when nil.
func WorkOrderFromProto(p *convergev1.WorkOrder) WorkOrder {
	if p == nil {
		return WorkOrder{}
	}
	repos := make([]string, len(p.GetTargetRepos()))
	copy(repos, p.GetTargetRepos())
	return WorkOrder{
		RunID:             p.GetRunId(),
		Kind:              WorkOrderKindFromProto(p.GetKind()),
		Tier:              AutonomyTierFromProto(p.GetTier()),
		Priority:          PriorityFromProto(p.GetPriority()),
		Team:              p.GetTeam(),
		Driver:            p.GetDriver(),
		SourceRef:         p.GetSourceRef(),
		TargetRepos:       repos,
		IntentSummary:     p.GetIntentSummary(),
		BudgetCentsUSD:    int(p.GetBudgetCentsUsd()),
		MaxRepairAttempts: int(p.GetMaxRepairAttempts()),
		AllowAutoMerge:    p.GetAllowAutoMerge(),
		DataRegion:        p.GetDataRegion(),
		Environment:       p.GetEnvironment(),
		TenantID:          p.GetTenantId(),
		MissionID:         p.GetMissionId(),
	}
}

// RepoStepToProto converts a domain RepoStep into a *convergev1.RepoStep message.
func RepoStepToProto(s RepoStep) *convergev1.RepoStep {
	deps := make([]string, len(s.DependsOn))
	copy(deps, s.DependsOn)
	kinds := make([]string, len(s.RequiredProofKinds))
	copy(kinds, s.RequiredProofKinds)
	return &convergev1.RepoStep{
		RepoPath:           s.RepoPath,
		DependsOn:          deps,
		RequiredProofKinds: kinds,
	}
}

// RepoStepFromProto converts a *convergev1.RepoStep into a domain RepoStep safely when nil.
func RepoStepFromProto(p *convergev1.RepoStep) RepoStep {
	if p == nil {
		return RepoStep{}
	}
	deps := make([]string, len(p.GetDependsOn()))
	copy(deps, p.GetDependsOn())
	kinds := make([]string, len(p.GetRequiredProofKinds()))
	copy(kinds, p.GetRequiredProofKinds())
	return RepoStep{
		RepoPath:           p.GetRepoPath(),
		DependsOn:          deps,
		RequiredProofKinds: kinds,
	}
}

// ProofBundleToProto converts a domain ProofBundle into a *convergev1.ProofBundle message.
func ProofBundleToProto(b ProofBundle) *convergev1.ProofBundle {
	results := make([]*convergev1.CriterionProof, 0, len(b.Results))
	for _, r := range b.Results {
		results = append(results, &convergev1.CriterionProof{
			CriterionId: r.CriterionID,
			ProofKind:   r.ProofKind,
			Status:      string(r.Status),
			Summary:     r.Summary,
			Command:     r.Command,
			ArtifactUri: r.ArtifactURI,
			Sha256:      r.SHA256,
		})
	}
	return &convergev1.ProofBundle{
		RepoPath:              b.RepoPath,
		BaseSha:               b.BaseSHA,
		MainBaseSha:           b.MainBaseSHA,
		HeadSha:               b.HeadSHA,
		CiSourceSha:           b.CISourceSHA,
		CodemodOnly:           b.CodemodOnly,
		TouchedProtectedPaths: b.TouchedProtectedPaths,
		Results:               results,
		SpendCentsUsd:         int32(b.SpendCentsUSD),
		DataRegion:            b.DataRegion,
	}
}

// ProofBundleFromProto converts a *convergev1.ProofBundle into a domain ProofBundle safely when nil.
func ProofBundleFromProto(p *convergev1.ProofBundle) ProofBundle {
	if p == nil {
		return ProofBundle{}
	}
	results := make([]CriterionProof, 0, len(p.GetResults()))
	for _, r := range p.GetResults() {
		if r == nil {
			continue
		}
		results = append(results, CriterionProof{
			CriterionID: r.GetCriterionId(),
			ProofKind:   r.GetProofKind(),
			Status:      ProofStatus(r.GetStatus()),
			Summary:     r.GetSummary(),
			Command:     r.GetCommand(),
			ArtifactURI: r.GetArtifactUri(),
			SHA256:      r.GetSha256(),
		})
	}
	return ProofBundle{
		RepoPath:              p.GetRepoPath(),
		BaseSHA:               p.GetBaseSha(),
		MainBaseSHA:           p.GetMainBaseSha(),
		HeadSHA:               p.GetHeadSha(),
		CISourceSHA:           p.GetCiSourceSha(),
		CodemodOnly:           p.GetCodemodOnly(),
		TouchedProtectedPaths: p.GetTouchedProtectedPaths(),
		Results:               results,
		SpendCentsUSD:         int(p.GetSpendCentsUsd()),
		DataRegion:            p.GetDataRegion(),
	}
}

// ReviewVerdictToProto converts a domain ReviewVerdict into its protobuf enum representation.
func ReviewVerdictToProto(v ReviewVerdict) convergev1.ReviewVerdict {
	switch v {
	case VerdictNone:
		return convergev1.ReviewVerdict_REVIEW_VERDICT_NONE
	case VerdictApproved:
		return convergev1.ReviewVerdict_REVIEW_VERDICT_APPROVED
	case VerdictChangesRequested:
		return convergev1.ReviewVerdict_REVIEW_VERDICT_CHANGES_REQUESTED
	default:
		return convergev1.ReviewVerdict_REVIEW_VERDICT_UNSPECIFIED
	}
}

// ReviewVerdictFromProto converts a protobuf ReviewVerdict into the domain ReviewVerdict.
func ReviewVerdictFromProto(v convergev1.ReviewVerdict) ReviewVerdict {
	switch v {
	case convergev1.ReviewVerdict_REVIEW_VERDICT_NONE:
		return VerdictNone
	case convergev1.ReviewVerdict_REVIEW_VERDICT_APPROVED:
		return VerdictApproved
	case convergev1.ReviewVerdict_REVIEW_VERDICT_CHANGES_REQUESTED:
		return VerdictChangesRequested
	default:
		return ""
	}
}

// ReviewDecisionToProto converts a domain ReviewDecision into a *convergev1.ReviewDecision message.
func ReviewDecisionToProto(d ReviewDecision) *convergev1.ReviewDecision {
	return &convergev1.ReviewDecision{
		Verdict:         ReviewVerdictToProto(d.Verdict),
		ApprovedSha:     d.ApprovedSHA,
		AuthorActor:     d.AuthorActor,
		ApproverActor:   d.ApproverActor,
		MergeConfidence: int32(d.MergeConfidence),
		TruncatedDiff:   d.TruncatedDiff,
	}
}

// ReviewDecisionFromProto converts a *convergev1.ReviewDecision into a domain ReviewDecision safely when nil.
func ReviewDecisionFromProto(p *convergev1.ReviewDecision) ReviewDecision {
	if p == nil {
		return ReviewDecision{}
	}
	return ReviewDecision{
		Verdict:         ReviewVerdictFromProto(p.GetVerdict()),
		ApprovedSHA:     p.GetApprovedSha(),
		AuthorActor:     p.GetAuthorActor(),
		ApproverActor:   p.GetApproverActor(),
		MergeConfidence: int(p.GetMergeConfidence()),
		TruncatedDiff:   p.GetTruncatedDiff(),
	}
}

// TraceEventToProto converts a domain TraceEvent into a *convergev1.TraceEvent message.
func TraceEventToProto(ev TraceEvent) *convergev1.TraceEvent {
	var meta map[string]string
	if len(ev.Metadata) > 0 {
		meta = make(map[string]string, len(ev.Metadata))
		for k, v := range ev.Metadata {
			meta[k] = v
		}
	}
	var ts *timestamppb.Timestamp
	if !ev.Timestamp.IsZero() {
		ts = timestamppb.New(ev.Timestamp.UTC())
	}
	return &convergev1.TraceEvent{
		Timestamp: ts,
		RunId:     ev.RunID,
		Action:    ev.Action,
		State:     ev.State,
		Repo:      ev.Repo,
		Attempt:   int32(ev.Attempt),
		Epoch:     ev.Epoch,
		Metadata:  meta,
	}
}

// TraceEventFromProto converts a *convergev1.TraceEvent into a domain TraceEvent safely when nil.
func TraceEventFromProto(p *convergev1.TraceEvent) TraceEvent {
	if p == nil {
		return TraceEvent{}
	}
	var meta map[string]string
	if len(p.GetMetadata()) > 0 {
		meta = make(map[string]string, len(p.GetMetadata()))
		for k, v := range p.GetMetadata() {
			meta[k] = v
		}
	}
	ev := TraceEvent{
		RunID:    p.GetRunId(),
		Action:   p.GetAction(),
		State:    p.GetState(),
		Repo:     p.GetRepo(),
		Attempt:  int(p.GetAttempt()),
		Epoch:    p.GetEpoch(),
		Metadata: meta,
	}
	if p.GetTimestamp() != nil {
		ev.Timestamp = p.GetTimestamp().AsTime().UTC()
	}
	return ev
}

var protoJSONUnmarshalDiscard = protojson.UnmarshalOptions{DiscardUnknown: true}

// UnmarshalBuilderMetaProtoJSON decodes a protojson-formatted BuilderMeta payload.
func UnmarshalBuilderMetaProtoJSON(data []byte) (*convergev1.BuilderMeta, error) {
	msg := &convergev1.BuilderMeta{}
	if err := protoJSONUnmarshalDiscard.Unmarshal(data, msg); err != nil {
		return nil, fmt.Errorf("unmarshal BuilderMeta protojson: %w", err)
	}
	return msg, nil
}

// UnmarshalTerminationRecordProtoJSON decodes a protojson-formatted TerminationRecord payload.
func UnmarshalTerminationRecordProtoJSON(data []byte) (*convergev1.TerminationRecord, error) {
	msg := &convergev1.TerminationRecord{}
	if err := protoJSONUnmarshalDiscard.Unmarshal(data, msg); err != nil {
		return nil, fmt.Errorf("unmarshal TerminationRecord protojson: %w", err)
	}
	return msg, nil
}
