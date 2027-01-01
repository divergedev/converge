package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect"
	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/eval"
	"github.com/divergedev/converge/pkg/index"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// ReadinessProvider supplies scoped repository autonomy readiness reports,
// run-level ExplainAutoMerge breakdowns, and governed autonomy stage transitions.
type ReadinessProvider interface {
	ListRepoReadiness(ctx context.Context, scope auth.ReadScope, req *convergev1.ListRepoReadinessRequest) (*convergev1.ListRepoReadinessResponse, error)
	GetRunAutoMergeExplanation(ctx context.Context, scope auth.ReadScope, workflowID string) (*convergev1.GetRunAutoMergeExplanationResponse, error)
	ApplyRepoAutonomyAction(ctx context.Context, scope auth.ReadScope, actor string, req *convergev1.ApplyRepoAutonomyActionRequest) (*convergev1.ApplyRepoAutonomyActionResponse, error)
}

// DefaultReadinessConfig configures DefaultReadinessProvider.
type DefaultReadinessConfig struct {
	CatalogLister        CatalogLister
	RunIndex             index.RunIndex
	PolicyLoader         converge.PolicyLoader
	ControlFlags         activities.ControlFlagsProvider
	StateStore           eval.AutonomyStateStore
	Thresholds           eval.ReadinessThresholds
	CodeownersChecker    func(ctx context.Context, repoPath string) (bool, error)
	CanaryTripped        func(ctx context.Context, repoPath string) (bool, error)
	HighAssuranceBlocked func(repoPath string) bool
	EnablePromotionAPI   bool
	Now                  func() time.Time
}

// DefaultReadinessProvider implements ReadinessProvider over Converge's pure
// eval.EvaluateRepoReadiness, eval.AggregateRunRecords, and eval.AutonomyStateStore.
type DefaultReadinessProvider struct {
	cfg DefaultReadinessConfig
}

var _ ReadinessProvider = (*DefaultReadinessProvider)(nil)

// NewDefaultReadinessProvider constructs a fail-closed DefaultReadinessProvider.
func NewDefaultReadinessProvider(cfg DefaultReadinessConfig) *DefaultReadinessProvider {
	if cfg.StateStore == nil {
		cfg.StateStore = eval.NewMemoryAutonomyStateStore()
	}
	if cfg.Thresholds == (eval.ReadinessThresholds{}) {
		cfg.Thresholds = eval.DefaultReadinessThresholds()
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	return &DefaultReadinessProvider{cfg: cfg}
}

// ListRepoReadiness aggregates scoped runs, evaluates readiness, and immediately
// enforces fail-closed demotion ratchets whenever a tripwire fires.
func (p *DefaultReadinessProvider) ListRepoReadiness(
	ctx context.Context,
	scope auth.ReadScope,
	req *convergev1.ListRepoReadinessRequest,
) (*convergev1.ListRepoReadinessResponse, error) {
	now := p.cfg.Now().UTC()
	windowDays := int(req.GetWindowDays())
	if windowDays <= 0 {
		windowDays = eval.DefaultReadinessWindowDays
	}
	if windowDays > eval.MaxReadinessWindowDays {
		windowDays = eval.MaxReadinessWindowDays
	}

	var repos []CatalogRepo
	if p.cfg.CatalogLister != nil {
		var err error
		repos, err = p.cfg.CatalogLister.ListCatalogRepos(ctx, scope, req.GetTeam(), req.GetTenantId(), req.GetDataRegion(), req.GetQuery())
		if err != nil {
			return nil, err
		}
	}

	q := strings.ToLower(strings.TrimSpace(req.GetQuery()))
	items := make([]*convergev1.RepoReadinessItem, 0, len(repos))
	for _, repo := range repos {
		if !index.ScopeAllows(scope, index.RunRecord{
			Team:       repo.Team,
			TenantID:   repo.TenantID,
			DataRegion: repo.DataRegion,
			Visibility: repo.Visibility,
		}) {
			continue
		}
		if req.GetTeam() != "" && !strings.EqualFold(repo.Team, req.GetTeam()) {
			continue
		}
		if req.GetTenantId() != "" && !strings.EqualFold(repo.TenantID, req.GetTenantId()) {
			continue
		}
		if req.GetDataRegion() != "" && !strings.EqualFold(repo.DataRegion, req.GetDataRegion()) {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(repo.RepoPath), q) && !strings.Contains(strings.ToLower(repo.Team), q) {
			continue
		}

		item, err := p.evaluateSingleRepo(ctx, scope, repo, now, windowDays)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}

	return &convergev1.ListRepoReadinessResponse{
		Items:       items,
		EvaluatedAt: timestamppb.New(now),
	}, nil
}

// GetRunAutoMergeExplanation builds a zero-snippet ExplainAutoMerge card from
// persisted Class B RunRecord metadata and RepoPolicy.
func (p *DefaultReadinessProvider) GetRunAutoMergeExplanation(
	ctx context.Context,
	scope auth.ReadScope,
	workflowID string,
) (*convergev1.GetRunAutoMergeExplanationResponse, error) {
	if p.cfg.RunIndex == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("run index not configured"))
	}
	rec, err := p.cfg.RunIndex.GetRun(ctx, scope, workflowID)
	if err != nil {
		if errors.Is(err, index.ErrNotFound) {
			return nil, connect.NewError(connect.CodeNotFound, err)
		}
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	var pol converge.RepoPolicy
	if p.cfg.PolicyLoader != nil && rec.RepoPath != "" {
		if resolved, pErr := p.cfg.PolicyLoader.ResolveRepoPolicy(ctx, rec.RepoPath); pErr == nil {
			pol = resolved
		}
	}
	exp := converge.ExplainAutoMerge(converge.AutoMergeInput{
		EffectiveTier: parseAutonomyTierLabel(rec.Tier),
		Policy:        pol,
		Order: converge.WorkOrder{
			RunID:          rec.RunID,
			Kind:           converge.WorkOrderKind(rec.WorkOrderKind),
			Team:           rec.Team,
			DataRegion:     rec.DataRegion,
			AllowAutoMerge: pol.AllowAutoMerge,
		},
		Proof: converge.ProofBundle{
			RepoPath:              rec.RepoPath,
			Origin:                converge.ChangeOrigin(rec.Origin),
			HeadSHA:               rec.HeadSHA,
			CISourceSHA:           rec.CISourceSHA,
			CodemodOnly:           rec.CodemodOnly,
			TouchedProtectedPaths: rec.TouchedProtectedPaths,
			SpendCentsUSD:         rec.SpendCentsUSD,
			DataRegion:            rec.DataRegion,
		},
		LiveChange: converge.MergeState{
			ChangeHeadSHA: rec.HeadSHA,
			CISourceSHA:   rec.CISourceSHA,
		},
	})

	checks := make([]*convergev1.AutoMergeCheckDetail, 0, len(exp.Checks))
	for _, ch := range exp.Checks {
		checks = append(checks, &convergev1.AutoMergeCheckDetail{
			Name:        ch.Name,
			Passed:      ch.Passed,
			ReasonCode:  ch.ReasonCode,
			Remediation: ch.Remediation,
			Detail:      ch.Detail,
		})
	}
	return &convergev1.GetRunAutoMergeExplanationResponse{
		WorkflowId:    rec.WorkflowID,
		RepoPath:      rec.RepoPath,
		Allowed:       exp.Allowed,
		PrimaryReason: exp.PrimaryReason,
		Checks:        checks,
	}, nil
}

// ApplyRepoAutonomyAction enforces high-assurance ceilings, promotion feature flags,
// and fail-closed readiness gates before persisting stage transitions.
func (p *DefaultReadinessProvider) ApplyRepoAutonomyAction(
	ctx context.Context,
	scope auth.ReadScope,
	actor string,
	req *convergev1.ApplyRepoAutonomyActionRequest,
) (*convergev1.ApplyRepoAutonomyActionResponse, error) {
	repoPath := strings.TrimSpace(req.GetRepoPath())
	if repoPath == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("repo_path is required"))
	}

	actionStr, err := autonomyActionString(req.GetAction())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if p.cfg.HighAssuranceBlocked != nil && p.cfg.HighAssuranceBlocked(repoPath) && actionStr != "demote" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("high-assurance excluded repository cannot be promoted above shadow"))
	}

	var targetStage eval.AutonomyStage
	if rawTarget := strings.TrimSpace(req.GetTargetStage()); rawTarget != "" {
		parsed, ok := eval.ParseAutonomyStage(rawTarget)
		if !ok {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid target_stage"))
		}
		targetStage = parsed
	}

	now := p.cfg.Now().UTC()
	repo := p.lookupScopedRepo(ctx, scope, repoPath)
	if repo == nil {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("repository not found in caller scope"))
	}

	item, err := p.evaluateSingleRepo(ctx, scope, *repo, now, eval.DefaultReadinessWindowDays)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	prevStage := item.CurrentStage
	currStage, ok := eval.ParseAutonomyStage(item.CurrentStage)
	if !ok {
		currStage = eval.StageShadow
	}
	recStage, ok := eval.ParseAutonomyStage(item.RecommendedStage)
	if !ok {
		recStage = eval.StageShadow
	}
	report := eval.RepoReadinessReport{
		RepoPath:         repoPath,
		CurrentStage:     currStage,
		RecommendedStage: recStage,
		Action:           eval.ReadinessAction(item.Action),
		Score:            int(item.Score),
		FailingGates:     item.FailingGates,
	}
	for _, r := range item.Reasons {
		report.Reasons = append(report.Reasons, eval.ReadinessReason{Code: r.Code, Gate: r.Gate, Message: r.Message})
	}

	nextState, err := eval.ApplyAutonomyAction(
		ctx,
		p.cfg.StateStore,
		report,
		actionStr,
		targetStage,
		actor,
		p.cfg.EnablePromotionAPI,
		now,
	)
	if err != nil {
		switch {
		case errors.Is(err, eval.ErrAutonomyPromotionDisabled):
			return nil, connect.NewError(connect.CodeFailedPrecondition, err)
		case errors.Is(err, eval.ErrAutonomyActionDenied):
			return nil, connect.NewError(connect.CodeFailedPrecondition, err)
		default:
			return nil, connect.NewError(connect.CodeInternal, err)
		}
	}

	return &convergev1.ApplyRepoAutonomyActionResponse{
		RepoPath:       repoPath,
		PreviousStage:  prevStage,
		EffectiveStage: string(nextState.EffectiveStage),
		DemotionActive: nextState.DemotionActive,
		Applied:        true,
		Message:        "autonomy stage updated",
		UpdatedAt:      timestamppb.New(now),
	}, nil
}

func (p *DefaultReadinessProvider) lookupScopedRepo(ctx context.Context, scope auth.ReadScope, repoPath string) *CatalogRepo {
	if p.cfg.CatalogLister == nil {
		return nil
	}
	repos, err := p.cfg.CatalogLister.ListCatalogRepos(ctx, scope, "", "", "", repoPath)
	if err != nil {
		return nil
	}
	for i := range repos {
		if strings.EqualFold(strings.TrimSpace(repos[i].RepoPath), repoPath) &&
			index.ScopeAllows(scope, index.RunRecord{
				Team:       repos[i].Team,
				TenantID:   repos[i].TenantID,
				DataRegion: repos[i].DataRegion,
				Visibility: repos[i].Visibility,
			}) {
			return &repos[i]
		}
	}
	return nil
}

func (p *DefaultReadinessProvider) evaluateSingleRepo(
	ctx context.Context,
	scope auth.ReadScope,
	repo CatalogRepo,
	now time.Time,
	windowDays int,
) (*convergev1.RepoReadinessItem, error) {
	state, found, err := p.cfg.StateStore.GetAutonomyState(ctx, repo.RepoPath)
	if err != nil {
		return nil, err
	}
	currentStage := stageFromCatalogRepo(repo)
	if found && state.EffectiveStage.IsValid() {
		currentStage = state.EffectiveStage
	}
	if p.cfg.HighAssuranceBlocked != nil && p.cfg.HighAssuranceBlocked(repo.RepoPath) {
		currentStage = eval.StageShadow
	}

	codeownersOK := true
	if p.cfg.CodeownersChecker != nil {
		ok, cErr := p.cfg.CodeownersChecker(ctx, repo.RepoPath)
		if cErr != nil {
			codeownersOK = false
		} else {
			codeownersOK = ok
		}
	}
	canaryTripped := false
	if p.cfg.CanaryTripped != nil {
		tripped, tErr := p.cfg.CanaryTripped(ctx, repo.RepoPath)
		if tErr != nil {
			canaryTripped = true
		} else {
			canaryTripped = tripped
		}
	}

	var runs []index.RunRecord
	if p.cfg.RunIndex != nil {
		page, rErr := p.cfg.RunIndex.ListRuns(ctx, scope, index.ListRunsFilter{
			RepoPath: repo.RepoPath,
			PageSize: 200,
		})
		if rErr != nil {
			return nil, rErr
		}
		runs = page.Runs
	}

	signals, stats := eval.AggregateRunRecords(repo.RepoPath, currentStage, codeownersOK, canaryTripped, runs, now, windowDays)
	report := eval.EvaluateRepoReadiness(signals, p.cfg.Thresholds)

	if canaryTripped && report.CurrentStage != eval.StageShadow {
		report.Action = eval.ActionDemote
		report.RecommendedStage = eval.StageShadow
		report.FailingGates = append(report.FailingGates, "canary_tripped")
		report.Reasons = append(report.Reasons, eval.ReadinessReason{
			Code:    "canary_tripped",
			Gate:    "canary_tripped",
			Message: "canary circuit breaker tripped; fail-closed demotion to shadow",
		})
	}

	if p.cfg.HighAssuranceBlocked != nil && p.cfg.HighAssuranceBlocked(repo.RepoPath) {
		report.RecommendedStage = eval.StageShadow
		if report.Action == eval.ActionPromote {
			report.Action = eval.ActionHold
		}
		report.FailingGates = append(report.FailingGates, "high_assurance_excluded")
		report.Reasons = append(report.Reasons, eval.ReadinessReason{
			Code:    "high_assurance_excluded",
			Gate:    "high_assurance_excluded",
			Message: "repository is excluded from autonomous promotion",
		})
	}

	if updated, _, dErr := eval.EnforceReadinessDemotion(ctx, p.cfg.StateStore, report, now); dErr == nil {
		state = updated
	}

	reasons := make([]*convergev1.RepoReadinessReason, 0, len(report.Reasons))
	for _, r := range report.Reasons {
		reasons = append(reasons, &convergev1.RepoReadinessReason{
			Code:    r.Code,
			Gate:    r.Gate,
			Message: r.Message,
		})
	}

	item := &convergev1.RepoReadinessItem{
		RepoPath:         repo.RepoPath,
		Team:             repo.Team,
		TenantId:         repo.TenantID,
		DataRegion:       repo.DataRegion,
		CurrentStage:     string(report.CurrentStage),
		RecommendedStage: string(report.RecommendedStage),
		Action:           string(report.Action),
		Score:            int32(report.Score),
		Reasons:          reasons,
		FailingGates:     report.FailingGates,
		Calibration: &convergev1.RepoReadinessCalibration{
			WindowDays:                 int32(stats.WindowDays),
			ConsecutiveDays:            int32(stats.ConsecutiveDays),
			SampleCount:                int32(stats.SampleCount),
			PassRate:                   stats.PassRate,
			FlakeRate:                  stats.FlakeRate,
			RevertRate:                 stats.RevertRate,
			PolicyViolationCount:       int32(stats.PolicyViolationCount),
			ShadowWouldHaveMergedCount: int32(stats.ShadowWouldHaveMergedCount),
			CodeownersCompliant:        stats.CodeownersCompliant,
			CanaryTripped:              stats.CanaryTripped,
		},
		DemotionActive:      state.DemotionActive,
		PromotionEnabled:    p.cfg.EnablePromotionAPI && (p.cfg.HighAssuranceBlocked == nil || !p.cfg.HighAssuranceBlocked(repo.RepoPath)),
		DemotionReasonCodes: state.DemotionReasonCodes,
	}
	if !state.DemotedAt.IsZero() {
		item.DemotedAt = timestamppb.New(state.DemotedAt)
	}
	return item, nil
}

// ListRepoReadiness returns scoped repository autonomy readiness reports.
func (s *Server) ListRepoReadiness(
	ctx context.Context,
	req *connect.Request[convergev1.ListRepoReadinessRequest],
) (*connect.Response[convergev1.ListRepoReadinessResponse], error) {
	var hdr http.Header
	if req != nil {
		hdr = req.Header()
	}
	p, err := s.authenticateConnect(ctx, hdr)
	if err != nil {
		return nil, err
	}
	scope, err := s.scopedReadScope(ctx, p)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if s.cfg.ReadinessProvider == nil {
		return connect.NewResponse(&convergev1.ListRepoReadinessResponse{
			EvaluatedAt: timestamppb.Now(),
		}), nil
	}
	resp, err := s.cfg.ReadinessProvider.ListRepoReadiness(ctx, scope, req.Msg)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// GetRunAutoMergeExplanation returns the structured non-short-circuiting auto-merge gate card for a run.
func (s *Server) GetRunAutoMergeExplanation(
	ctx context.Context,
	req *connect.Request[convergev1.GetRunAutoMergeExplanationRequest],
) (*connect.Response[convergev1.GetRunAutoMergeExplanationResponse], error) {
	var hdr http.Header
	if req != nil {
		hdr = req.Header()
	}
	p, err := s.authenticateConnect(ctx, hdr)
	if err != nil {
		return nil, err
	}
	scope, err := s.scopedReadScope(ctx, p)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	wfID := strings.TrimSpace(req.Msg.GetWorkflowId())
	if wfID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("workflow_id is required"))
	}
	if s.cfg.ReadinessProvider == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("readiness provider not configured"))
	}
	resp, err := s.cfg.ReadinessProvider.GetRunAutoMergeExplanation(ctx, scope, wfID)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// ApplyRepoAutonomyAction executes a governed demote, requalify, or promote transition.
// Non-interactive channels (webhooks/service tokens) are always denied fail-closed.
func (s *Server) ApplyRepoAutonomyAction(
	ctx context.Context,
	req *connect.Request[convergev1.ApplyRepoAutonomyActionRequest],
) (*connect.Response[convergev1.ApplyRepoAutonomyActionResponse], error) {
	var hdr http.Header
	if req != nil {
		hdr = req.Header()
	}
	p, err := s.authenticateConnect(ctx, hdr)
	if err != nil {
		return nil, err
	}
	if p.Channel != auth.ChannelWebInteractive && p.Channel != auth.ChannelMobileInteractive {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("interactive human authentication required for autonomy stage changes"))
	}
	repoPath := strings.TrimSpace(req.Msg.GetRepoPath())
	if af := s.authorizeStrict(ctx, p, auth.AuthzRequest{
		Action:     auth.ActionFlagsWrite,
		ResourceID: repoPath,
		RepoPath:   repoPath,
	}); af != nil {
		return nil, connect.NewError(af.connectCode, af.err)
	}
	scope, err := s.scopedReadScope(ctx, p)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if s.cfg.ReadinessProvider == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("readiness provider not configured"))
	}
	actor := strings.TrimSpace(p.Email)
	if actor == "" {
		actor = strings.TrimSpace(p.ID)
	}
	resp, err := s.cfg.ReadinessProvider.ApplyRepoAutonomyAction(ctx, scope, actor, req.Msg)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

func autonomyActionString(a convergev1.AutonomyAction) (string, error) {
	switch a {
	case convergev1.AutonomyAction_AUTONOMY_ACTION_DEMOTE:
		return "demote", nil
	case convergev1.AutonomyAction_AUTONOMY_ACTION_PROMOTE:
		return "promote", nil
	case convergev1.AutonomyAction_AUTONOMY_ACTION_REQUALIFY:
		return "requalify", nil
	default:
		return "", errors.New("action must be DEMOTE, PROMOTE, or REQUALIFY")
	}
}

func stageFromCatalogRepo(repo CatalogRepo) eval.AutonomyStage {
	if !repo.AutoMergeAllowed {
		return eval.StageShadow
	}
	if repo.MaxTier >= 1 {
		return eval.StageTier1
	}
	return eval.StageTier0A
}

func parseAutonomyTierLabel(raw string) converge.AutonomyTier {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "tier0", "tier_0", "autonomy_tier_0":
		return converge.AutonomyTier(1)
	case "tier1", "tier_1", "autonomy_tier_1":
		return converge.AutonomyTier(2)
	case "tier2", "tier_2", "autonomy_tier_2":
		return converge.AutonomyTier(3)
	case "tier3", "tier_3", "autonomy_tier_3":
		return converge.AutonomyTier(4)
	default:
		return converge.AutonomyTierUnspecified
	}
}
