package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"connectrpc.com/connect"
	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/driver"
	"github.com/divergedev/converge/pkg/index"
	"github.com/divergedev/converge/pkg/workflows"
)

// RuleProposalRequest supplies validated parameters to propose a durable factory governance rule MR/PR.
type RuleProposalRequest struct {
	MissionID    string
	WorkflowID   string
	Title        string
	Category     string
	RuleMarkdown string
	TargetRepo   string
	Rationale    string
	AuthorActor  string
	DataRegion   string
	Team         string
	TenantID     string
}

// RuleProposalResult identifies the opened change request containing the proposed rule file.
type RuleProposalResult struct {
	ChangeID  string
	ChangeURL string
	Branch    string
	RulePath  string
}

// RuleProposer proposes new factory governance rules via a version-controlled pull/merge request.
type RuleProposer interface {
	ProposeRule(ctx context.Context, req RuleProposalRequest) (RuleProposalResult, error)
}

// RunEscalator optionally overrides EscalateRun execution with a higher model/driver rung.
type RunEscalator interface {
	EscalateRun(ctx context.Context, rec index.RunRecord, rung driver.EscalationRung, budgetCents int32, reason, actor string) (workflowID, runID string, err error)
}

func (s *Server) effectiveLadder() *driver.EscalationLadder {
	if s.cfg.EscalationLadder != nil {
		return s.cfg.EscalationLadder
	}
	return driver.DefaultLadder()
}

// ProposeFactoryRule validates DLP/scope/RBAC and delegates rule change proposal creation to RuleProposer.
func (s *Server) ProposeFactoryRule(ctx context.Context, req *connect.Request[convergev1.ProposeFactoryRuleRequest]) (*connect.Response[convergev1.ProposeFactoryRuleResponse], error) {
	p, err := s.authenticateConnect(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if req == nil || req.Msg == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("request body is required"))
	}
	msg := req.Msg
	title := strings.TrimSpace(msg.GetTitle())
	ruleMD := strings.TrimSpace(msg.GetRuleMarkdown())
	rationale := strings.TrimSpace(msg.GetRationale())
	rawCategory := strings.TrimSpace(msg.GetCategory())
	category := rawCategory
	if category == "" {
		category = "convention"
	}
	if title == "" || ruleMD == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("title and rule_markdown are required"))
	}
	for field, val := range map[string]string{
		"title":         title,
		"category":      rawCategory,
		"rule_markdown": ruleMD,
		"rationale":     rationale,
	} {
		if val == "" {
			continue
		}
		if hits, dlpErr := s.checkDLPText(ctx, val); dlpErr != nil || len(hits) > 0 {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("%s rejected by DLP policy (%s)", field, strings.Join(hits, ",")))
		}
	}

	scope, err := s.scopedReadScope(ctx, p)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	var team, tenantID, env, dataRegion, vis, sourceTenant string
	targetRepo := strings.TrimSpace(msg.GetTargetRepo())
	var authChecks []auth.AuthzRequest

	mID := strings.TrimSpace(msg.GetMissionId())
	if mID != "" {
		if s.cfg.MissionIndex == nil {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("mission index is not configured"))
		}
		m, mErr := s.cfg.MissionIndex.GetMission(ctx, scope, mID)
		if mErr != nil {
			if errors.Is(mErr, index.ErrNotFound) {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("mission not found"))
			}
			return nil, connect.NewError(connect.CodeInternal, mErr)
		}
		if strings.EqualFold(strings.TrimSpace(m.Visibility), auth.VisibilityRestricted) {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("restricted missions cannot propose factory rules"))
		}
		team = m.Team
		tenantID = m.TenantID
		sourceTenant = strings.TrimSpace(m.TenantID)
		env = m.Environment
		dataRegion = m.DataRegion
		vis = m.Visibility
		if targetRepo == "" && len(m.TargetRepos) > 0 {
			targetRepo = m.TargetRepos[0]
		}
		authChecks = append(authChecks, auth.AuthzRequest{
			Action:      auth.ActionRulePropose,
			ResourceID:  m.MissionID,
			Team:        m.Team,
			TenantID:    m.TenantID,
			Environment: m.Environment,
			DataRegion:  m.DataRegion,
			Visibility:  m.Visibility,
		})
	}

	wfID := strings.TrimSpace(msg.GetWorkflowId())
	if wfID != "" {
		if s.cfg.RunIndex == nil {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("run index is not configured"))
		}
		r, rErr := s.cfg.RunIndex.GetRun(ctx, scope, wfID)
		if rErr != nil {
			if errors.Is(rErr, index.ErrNotFound) {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("task not found"))
			}
			return nil, connect.NewError(connect.CodeInternal, rErr)
		}
		if mID != "" && r.MissionID != "" && r.MissionID != mID {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("task not found"))
		}
		if strings.EqualFold(strings.TrimSpace(r.Visibility), auth.VisibilityRestricted) {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("restricted tasks cannot propose factory rules"))
		}
		if rTenant := strings.TrimSpace(r.TenantID); rTenant != "" {
			if sourceTenant != "" && !strings.EqualFold(sourceTenant, rTenant) {
				return nil, connect.NewError(connect.CodePermissionDenied, errors.New("mission and task belong to different tenants"))
			}
			if sourceTenant == "" {
				sourceTenant = rTenant
			}
		}
		if team == "" {
			team = r.Team
		}
		if tenantID == "" {
			tenantID = r.TenantID
		}
		if env == "" {
			env = r.Environment
		}
		if dataRegion == "" {
			dataRegion = r.DataRegion
		}
		if vis == "" {
			vis = r.Visibility
		}
		if targetRepo == "" {
			targetRepo = r.RepoPath
		}
		authChecks = append(authChecks, auth.AuthzRequest{
			Action:      auth.ActionRulePropose,
			ResourceID:  wfID,
			Team:        r.Team,
			TenantID:    r.TenantID,
			Environment: r.Environment,
			DataRegion:  r.DataRegion,
			Visibility:  r.Visibility,
			RepoPath:    r.RepoPath,
		})
	}

	if targetRepo != "" {
		repoTeam, repoTenant, repoEnv, repoRegion := "", "", "", ""
		var repoTier converge.AutonomyTier
		if s.cfg.Directory != nil {
			rs, rsErr := s.cfg.Directory.ResolveRepoScope(ctx, targetRepo)
			if rsErr != nil {
				return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("resolve repo scope: %w", rsErr))
			}
			repoTeam = rs.Team
			repoTenant = rs.TenantID
			repoEnv = rs.Environment
			repoRegion = rs.DataRegion
			repoTier = rs.TierFloor
		}
		if sourceTenant != "" && strings.TrimSpace(repoTenant) != "" && !strings.EqualFold(sourceTenant, strings.TrimSpace(repoTenant)) {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("cannot propose factory rule across tenant boundary"))
		}
		if team == "" {
			team = repoTeam
		}
		if tenantID == "" {
			tenantID = repoTenant
		}
		if env == "" {
			env = repoEnv
		}
		if dataRegion == "" {
			dataRegion = repoRegion
		}
		if repoRegion == "" {
			repoRegion = dataRegion
		}
		if repoRegion == "" {
			repoRegion = s.resolveMissionRegion("")
		}
		authChecks = append(authChecks, auth.AuthzRequest{
			Action:      auth.ActionRulePropose,
			ResourceID:  targetRepo,
			Team:        repoTeam,
			TenantID:    repoTenant,
			Environment: repoEnv,
			DataRegion:  repoRegion,
			RepoPath:    targetRepo,
			Tier:        repoTier,
		})
	}
	if dataRegion == "" {
		dataRegion = s.resolveMissionRegion("")
	}
	if len(authChecks) == 0 {
		authChecks = append(authChecks, auth.AuthzRequest{
			Action:      auth.ActionRulePropose,
			ResourceID:  mID,
			Team:        team,
			TenantID:    tenantID,
			Environment: env,
			DataRegion:  dataRegion,
			Visibility:  vis,
			RepoPath:    targetRepo,
		})
	}

	for _, checkReq := range authChecks {
		if fail := s.authorizeStrict(ctx, p, checkReq); fail != nil {
			s.recordAuthzAudit(ctx, p, auth.ActionRulePropose, "rule:"+title, fail)
			return nil, connect.NewError(fail.connectCode, fail.err)
		}
	}
	s.recordAuthzAudit(ctx, p, auth.ActionRulePropose, "rule:"+title, nil)

	if s.cfg.RuleProposer == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("rule proposer is not configured"))
	}
	res, err := s.cfg.RuleProposer.ProposeRule(ctx, RuleProposalRequest{
		MissionID:    strings.TrimSpace(msg.GetMissionId()),
		WorkflowID:   strings.TrimSpace(msg.GetWorkflowId()),
		Title:        title,
		Category:     category,
		RuleMarkdown: ruleMD,
		TargetRepo:   targetRepo,
		Rationale:    rationale,
		AuthorActor:  p.ID,
		DataRegion:   dataRegion,
		Team:         team,
		TenantID:     tenantID,
	})
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&convergev1.ProposeFactoryRuleResponse{
		ChangeId:  res.ChangeID,
		ChangeUrl: res.ChangeURL,
		Branch:    res.Branch,
		RulePath:  res.RulePath,
	}), nil
}

// EscalateRun advances an existing run monotonically up the single-track EscalationLadder and launches a follow-up run.
func (s *Server) EscalateRun(ctx context.Context, req *connect.Request[convergev1.EscalateRunRequest]) (*connect.Response[convergev1.EscalateRunResponse], error) {
	p, err := s.authenticateConnect(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if req == nil || req.Msg == nil || strings.TrimSpace(req.Msg.GetWorkflowId()) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("workflow_id is required"))
	}
	if s.cfg.RunIndex == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("run index is not configured"))
	}

	wfID := strings.TrimSpace(req.Msg.GetWorkflowId())
	scope, err := s.scopedReadScope(ctx, p)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	rec, err := s.cfg.RunIndex.GetRun(ctx, scope, wfID)
	if err != nil {
		if errors.Is(err, index.ErrNotFound) {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("task not found"))
		}
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	ladder := s.effectiveLadder()
	curRungID, curDriver, curModel, curBranch := extractRunDriverMeta(rec)
	var rung driver.EscalationRung
	if targetID := strings.TrimSpace(req.Msg.GetTargetRungId()); targetID != "" {
		rung, err = ladder.ValidateTarget(curRungID, curDriver, curModel, targetID)
		if err != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		}
	} else {
		var ok bool
		rung, ok = ladder.NextRung(curRungID, curDriver, curModel)
		if !ok {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("run is already at the highest escalation rung"))
		}
	}

	topUp := req.Msg.GetBudgetTopUpCentsUsd()
	if topUp < 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("budget_top_up_cents_usd cannot be negative"))
	}
	effectiveBudget := int32(rec.BudgetLimitCentsUSD)
	if rung.DefaultBudgetCentsUSD > effectiveBudget {
		effectiveBudget = rung.DefaultBudgetCentsUSD
	}
	sumBudget := int64(effectiveBudget) + int64(topUp)
	if sumBudget > math.MaxInt32 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("budget_top_up_cents_usd overflows int32"))
	}
	if rung.MaxBudgetCentsUSD > 0 && sumBudget > int64(rung.MaxBudgetCentsUSD) {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("effective budget %d exceeds rung max %d cents", sumBudget, rung.MaxBudgetCentsUSD))
	}
	effectiveBudget = int32(sumBudget)

	tier := parseMissionTierString(rec.Tier)
	if tier == converge.AutonomyTierUnspecified {
		tier = converge.AutonomyTier1Scoped
	}
	team, tenantID, env, region := rec.Team, rec.TenantID, rec.Environment, rec.DataRegion
	if s.cfg.Directory != nil && rec.RepoPath != "" {
		rs, rsErr := s.cfg.Directory.ResolveRepoScope(ctx, rec.RepoPath)
		if rsErr != nil {
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("resolve repo scope: %w", rsErr))
		}
		if rs.Team != "" {
			team = rs.Team
		}
		if rs.TenantID != "" {
			tenantID = rs.TenantID
		}
		if rs.Environment != "" {
			env = rs.Environment
		}
		if rs.DataRegion != "" {
			region = rs.DataRegion
		}
		if rs.TierFloor > tier {
			tier = rs.TierFloor
		}
	}

	if fail := s.authorizeStrict(ctx, p, auth.AuthzRequest{
		Action:         auth.ActionTaskSteer,
		ResourceID:     wfID,
		Team:           team,
		TenantID:       tenantID,
		Environment:    env,
		DataRegion:     region,
		RepoPath:       rec.RepoPath,
		Tier:           tier,
		BudgetCentsUSD: int(effectiveBudget),
		Visibility:     rec.Visibility,
	}); fail != nil {
		s.recordAuthzAudit(ctx, p, auth.ActionTaskSteer, "run:"+wfID, fail)
		return nil, connect.NewError(fail.connectCode, fail.err)
	}
	s.recordAuthzAudit(ctx, p, auth.ActionTaskSteer, "run:"+wfID, nil)

	reason := strings.TrimSpace(req.Msg.GetReason())
	if reason != "" {
		if hits, dlpErr := s.checkDLPText(ctx, reason); dlpErr != nil || len(hits) > 0 {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("reason rejected by DLP policy (%s)", strings.Join(hits, ",")))
		}
	}

	var newWFID, newRunID string
	if s.cfg.RunEscalator != nil {
		newWFID, newRunID, err = s.cfg.RunEscalator.EscalateRun(ctx, rec, rung, effectiveBudget, reason, p.ID)
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
	} else {
		if s.cfg.Controller == nil {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("workflow controller is not configured"))
		}
		escalatedRunID := fmt.Sprintf("%s-esc-%s-%d", rec.RunID, rung.ID, time.Now().UTC().Unix())
		existingBranch := ""
		if strings.TrimSpace(rec.ChangeID) != "" {
			existingBranch = curBranch
			if existingBranch == "" {
				existingBranch = "converge/" + rec.RunID
			}
		}
		run, startErr := s.cfg.Controller.StartRepoTask(ctx, workflows.RepoTaskInput{
			Order: converge.WorkOrder{
				RunID:          escalatedRunID,
				Tier:           tier,
				Priority:       parseMissionPriorityString(rec.Priority),
				Team:           team,
				Driver:         rung.Driver,
				TargetRepos:    []string{rec.RepoPath},
				BudgetCentsUSD: int(effectiveBudget),
				DataRegion:     region,
				Environment:    env,
				TenantID:       tenantID,
				MissionID:      rec.MissionID,
			},
			RepoPath:         rec.RepoPath,
			EffectiveTier:    tier,
			CodemodOnly:      rung.CodemodOnly,
			Model:            rung.Model,
			ExistingChangeID: rec.ChangeID,
			ExistingBranch:   existingBranch,
			ExpectedHeadSHA:  rec.HeadSHA,
			FixInstructions:  reason,
			FixActor:         p.ID,
		})
		if startErr != nil {
			return nil, connect.NewError(connect.CodeInternal, startErr)
		}
		newWFID, newRunID = workflowRunIDs(run)
		if newRunID == "" {
			newRunID = escalatedRunID
		}
		if newWFID == "" {
			newWFID = "converge-task-" + escalatedRunID
		}
	}

	return connect.NewResponse(&convergev1.EscalateRunResponse{
		NewWorkflowId: newWFID,
		NewRunId:      newRunID,
		AppliedRung: &convergev1.EscalationRungInfo{
			Id:                    rung.ID,
			Label:                 rung.Label,
			Driver:                rung.Driver,
			Model:                 rung.Model,
			CodemodOnly:           rung.CodemodOnly,
			DefaultBudgetCentsUsd: rung.DefaultBudgetCentsUSD,
			MaxBudgetCentsUsd:     rung.MaxBudgetCentsUSD,
		},
		EffectiveBudgetCentsUsd: effectiveBudget,
	}), nil
}

func extractRunDriverMeta(rec index.RunRecord) (rungID, drv, model, branch string) {
	if len(rec.SnapshotJSON) > 0 {
		var meta struct {
			RungID string `json:"rungId"`
			Driver string `json:"driver"`
			Model  string `json:"model"`
			Branch string `json:"branch"`
		}
		if json.Unmarshal(rec.SnapshotJSON, &meta) == nil {
			rungID = strings.TrimSpace(meta.RungID)
			drv = strings.TrimSpace(meta.Driver)
			model = strings.TrimSpace(meta.Model)
			branch = strings.TrimSpace(meta.Branch)
		}
	}
	if rungID == "" && drv == "" && model == "" && rec.CodemodOnly {
		rungID = "codemod"
	}
	return rungID, drv, model, branch
}
