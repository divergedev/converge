package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect"
	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/dlp"
	"github.com/divergedev/converge/pkg/index"
	"github.com/divergedev/converge/pkg/metrics"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (s *Server) effectiveDataRegion(scope auth.ReadScope) string {
	if s.cfg.Residency != nil {
		if r := strings.ToLower(strings.TrimSpace(s.cfg.Residency.CellRegion)); r != "" {
			return r
		}
	}
	if len(scope.AllowedRegions) > 0 {
		if r := strings.ToLower(strings.TrimSpace(scope.AllowedRegions[0])); r != "" {
			return r
		}
	}
	return "default"
}

func economicsSummaryToProto(sum metrics.EconomicsSummary) *convergev1.EconomicsSummary {
	out := &convergev1.EconomicsSummary{
		RunCount:                int32(sum.RunCount),
		MergedCount:             int32(sum.MergedCount),
		TotalLlmCostUsd:         sum.TotalLLMCostUSD,
		TotalSandboxComputeUsd:  sum.TotalSandboxComputeUSD,
		TotalPreviewComputeUsd:  sum.TotalPreviewComputeUSD,
		TotalCombinedCostUsd:    sum.TotalCombinedCostUSD,
		TotalCiRunnerMinutes:    sum.TotalCIRunnerMinutes,
		TotalWallClockSec:       sum.TotalWallClockSec,
		CacheMeasuredCount:      int32(sum.CacheMeasuredCount),
		RevertedCount:           int32(sum.RevertedCount),
		RevertRate:              sum.RevertRate,
		HumanTouchedCount:       int32(sum.HumanTouchedCount),
		HumanTouchRate:          sum.HumanTouchRate,
		TotalHumanReviewTouches: int32(sum.TotalHumanReviewTouches),
	}
	if sum.CostPerMergedRunUSD != nil {
		v := *sum.CostPerMergedRunUSD
		out.CostPerMergedRunUsd = &v
	}
	if sum.AvgPromptCacheHitRatio != nil {
		v := *sum.AvgPromptCacheHitRatio
		out.AvgPromptCacheHitRatio = &v
	}
	return out
}

func (s *Server) resolveVisibleRepoTeamMap(ctx context.Context, scope auth.ReadScope) map[string]string {
	if s.cfg.CatalogLister == nil {
		return nil
	}
	repos, err := s.cfg.CatalogLister.ListCatalogRepos(ctx, scope, "", "", "", "")
	if err != nil {
		return nil
	}
	out := make(map[string]string, len(repos))
	for _, r := range repos {
		rp := strings.ToLower(strings.TrimSpace(r.RepoPath))
		if rp != "" {
			out[rp] = strings.TrimSpace(r.Team)
		}
	}
	return out
}

func parseOptionalISODate(raw, field string) (time.Time, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse("2006-01-02", trimmed)
	if err != nil {
		return time.Time{}, fmt.Errorf("%s must be formatted as YYYY-MM-DD", field)
	}
	return t.UTC(), nil
}

// GetEconomicsRollup returns unit-economics P&L metrics scoped to caller RBAC and cell residency.
func (s *Server) GetEconomicsRollup(ctx context.Context, req *connect.Request[convergev1.GetEconomicsRollupRequest]) (*connect.Response[convergev1.GetEconomicsRollupResponse], error) {
	var hdr http.Header
	if req != nil {
		hdr = req.Header()
	}
	p, err := s.authenticateConnect(ctx, hdr)
	if err != nil {
		return nil, err
	}
	scope, err := s.scopedReadScopeForAction(ctx, p, auth.ActionRunRead)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if !scope.GlobalRead && len(scope.ReadableTeams) == 0 && len(scope.ReadableTenants) == 0 && len(scope.NonRestrictedTenants) == 0 {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("FORBIDDEN: principal lacks run:read scope"))
	}
	if s.cfg.EconomicsProvider == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("economics provider not configured"))
	}

	msg := req.Msg
	if msg == nil {
		msg = &convergev1.GetEconomicsRollupRequest{}
	}
	startRaw, err := parseOptionalISODate(msg.GetStartDate(), "start_date")
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	endRaw, err := parseOptionalISODate(msg.GetEndDate(), "end_date")
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	startDate, endDate, err := metrics.NormalizeEconomicsDateRange(startRaw, endRaw, time.Now().UTC())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	origin := strings.ToLower(strings.TrimSpace(msg.GetOrigin()))
	if origin != "" && origin != "factory" && origin != "external" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("origin must be factory or external"))
	}

	dataRegion := s.effectiveDataRegion(scope)
	reqTeam := strings.TrimSpace(msg.GetTeam())
	if reqTeam != "" && !scope.GlobalRead && !index.ScopeAllows(scope, index.RunRecord{Team: reqTeam, DataRegion: dataRegion, Visibility: auth.VisibilityTeamScoped}) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("FORBIDDEN: requested team outside caller read scope"))
	}

	records, skipped, err := s.cfg.EconomicsProvider.ListRunEconomics(ctx, metrics.EconomicsQuery{
		StartDate:  startDate,
		EndDate:    endDate,
		RepoPath:   strings.TrimSpace(msg.GetRepoPath()),
		Origin:     origin,
		Team:       reqTeam,
		DataRegion: dataRegion,
	})
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	visibleRepoTeams := map[string]string(nil)
	if !scope.GlobalRead {
		visibleRepoTeams = s.resolveVisibleRepoTeamMap(ctx, scope)
	}

	visible := make([]metrics.RunEconomicsRecord, 0, len(records))
	for _, rec := range records {
		if valErr := metrics.ValidateRunEconomicsRecord(rec); valErr != nil {
			skipped++
			continue
		}
		if !scope.GlobalRead {
			team := strings.TrimSpace(rec.Team)
			if team == "" && visibleRepoTeams != nil {
				team = visibleRepoTeams[strings.ToLower(strings.TrimSpace(rec.Repo))]
			}
			if team == "" || !index.ScopeAllows(scope, index.RunRecord{
				Team:       team,
				DataRegion: dataRegion,
				Visibility: auth.VisibilityTeamScoped,
			}) {
				continue
			}
		}
		visible = append(visible, rec)
	}

	rollup := metrics.AggregateRunEconomics(visible)
	byOrigin := make(map[string]*convergev1.EconomicsSummary, len(rollup.ByOrigin))
	for k, v := range rollup.ByOrigin {
		byOrigin[k] = economicsSummaryToProto(v)
	}
	byRepo := make(map[string]*convergev1.EconomicsSummary, len(rollup.ByRepo))
	for k, v := range rollup.ByRepo {
		byRepo[k] = economicsSummaryToProto(v)
	}

	return connect.NewResponse(&convergev1.GetEconomicsRollupResponse{
		Total:          economicsSummaryToProto(rollup.EconomicsSummary),
		ByOrigin:       byOrigin,
		ByRepo:         byRepo,
		StartDate:      startDate.Format("2006-01-02"),
		EndDate:        endDate.Format("2006-01-02"),
		DataRegion:     dataRegion,
		RecordsSkipped: int32(skipped),
	}), nil
}

// ListFailureMemories returns residency-pinned, DLP-clean L2 failure memories and graduation candidates.
func (s *Server) ListFailureMemories(ctx context.Context, req *connect.Request[convergev1.ListFailureMemoriesRequest]) (*connect.Response[convergev1.ListFailureMemoriesResponse], error) {
	var hdr http.Header
	if req != nil {
		hdr = req.Header()
	}
	p, err := s.authenticateConnect(ctx, hdr)
	if err != nil {
		return nil, err
	}
	scope, err := s.scopedReadScopeForAction(ctx, p, auth.ActionRunRead)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if !scope.GlobalRead && len(scope.ReadableTeams) == 0 && len(scope.ReadableTenants) == 0 && len(scope.NonRestrictedTenants) == 0 {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("FORBIDDEN: principal lacks run:read scope"))
	}
	if s.cfg.FailureMemory == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("failure memory store not configured"))
	}

	msg := req.Msg
	if msg == nil {
		msg = &convergev1.ListFailureMemoriesRequest{}
	}
	dataRegion := s.effectiveDataRegion(scope)
	repoScope := strings.TrimSpace(msg.GetRepoScope())
	limit := int(msg.GetLimit())
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}

	var raw []index.FailureMemory
	if msg.GetGraduationCandidatesOnly() {
		minPrev := int(msg.GetMinPreventedRetries())
		if minPrev <= 0 {
			minPrev = index.DefaultGraduationThreshold
		}
		raw, err = s.cfg.FailureMemory.ListGraduationCandidates(ctx, dataRegion, minPrev)
	} else if lister, ok := s.cfg.FailureMemory.(index.FailureMemoryLister); ok {
		raw, err = lister.ListFailureMemories(ctx, dataRegion, repoScope, limit)
	} else {
		raw, err = s.cfg.FailureMemory.ListGraduationCandidates(ctx, dataRegion, int(msg.GetMinPreventedRetries()))
	}
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	visibleRepoTeams := map[string]string(nil)
	if !scope.GlobalRead {
		visibleRepoTeams = s.resolveVisibleRepoTeamMap(ctx, scope)
	}

	items := make([]*convergev1.FailureMemoryItem, 0, len(raw))
	var totalPrevented int32
	var gradCandidates int32
	for _, m := range raw {
		if !strings.EqualFold(strings.TrimSpace(m.DataRegion), dataRegion) {
			continue
		}
		if repoScope != "" && !strings.EqualFold(strings.TrimSpace(m.RepoScope), repoScope) {
			continue
		}
		if !scope.GlobalRead {
			team := ""
			if visibleRepoTeams != nil {
				team = visibleRepoTeams[strings.ToLower(strings.TrimSpace(m.RepoScope))]
			}
			if team == "" || !index.ScopeAllows(scope, index.RunRecord{
				Team:       team,
				DataRegion: dataRegion,
				Visibility: auth.VisibilityTeamScoped,
			}) {
				continue
			}
		}
		// Belt-and-suspenders DLP scrubbing before serializing to Studio clients.
		if len(dlp.CheckText(m.ErrorSignature)) > 0 ||
			len(dlp.CheckText(m.VerifiedFixHint)) > 0 ||
			len(dlp.CheckText(m.RepoScope)) > 0 ||
			len(dlp.CheckText(m.ToolName)) > 0 {
			continue
		}
		item := &convergev1.FailureMemoryItem{
			MemoryId:          m.MemoryID,
			DataRegion:        m.DataRegion,
			RepoScope:         m.RepoScope,
			ToolName:          m.ToolName,
			NormalizedErrHash: m.NormalizedErrHash,
			LockfileMajorHash: m.LockfileMajorHash,
			ErrorSignature:    m.ErrorSignature,
			VerifiedFixHint:   m.VerifiedFixHint,
			ProvenanceRunIds:  m.ProvenanceRunIDs,
			TimesRetrieved:    int32(m.TimesRetrieved),
			PreventedRetries:  int32(m.PreventedRetries),
			GraduatedToSkill:  m.GraduatedToSkill,
		}
		if !m.LastMatchedAt.IsZero() {
			item.LastMatchedAt = timestamppb.New(m.LastMatchedAt.UTC())
		}
		if !m.ExpiresAt.IsZero() {
			item.ExpiresAt = timestamppb.New(m.ExpiresAt.UTC())
		}
		totalPrevented += int32(m.PreventedRetries)
		if !m.GraduatedToSkill && m.PreventedRetries >= index.DefaultGraduationThreshold {
			gradCandidates++
		}
		items = append(items, item)
		if len(items) >= limit {
			break
		}
	}

	return connect.NewResponse(&convergev1.ListFailureMemoriesResponse{
		Memories:                 items,
		DataRegion:               dataRegion,
		TotalPreventedRetries:    totalPrevented,
		GraduationCandidateCount: gradCandidates,
	}), nil
}
