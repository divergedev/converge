package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/index"
	"github.com/divergedev/converge/pkg/ingest"
	"github.com/divergedev/converge/pkg/planner"
	"github.com/divergedev/converge/pkg/residency"
	"github.com/divergedev/converge/pkg/workflows"
	sdkclient "go.temporal.io/sdk/client"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// MissionController starts, signals, and queries durable MissionWorkflow instances.
type MissionController interface {
	StartMission(ctx context.Context, in workflows.MissionInput) (sdkclient.WorkflowRun, error)
	SignalMission(ctx context.Context, workflowID, signalName string, arg any) error
	QueryMissionState(ctx context.Context, workflowID string) (workflows.MissionStateSnapshot, error)
}

// MergeRequest supplies verified live metadata for human ApproveAndMerge execution.
type MergeRequest struct {
	MissionID       string
	WorkflowID      string
	RepoPath        string
	ChangeID        string
	ExpectedHeadSHA string
	AuthorActor     string
	ApproverActor   string
	Comment         string
}

// MergeResult reports either atomic merge completion or manual-forge-merge requirement.
type MergeResult struct {
	Merged                   bool
	RequiresManualForgeMerge bool
	ChangeURL                string
	Message                  string
	HeadSHA                  string
}

// MergeExecutor checks non-CODEOWNERS opted-in repo policy and executes live SHA-pinned AtomicMerge.
type MergeExecutor interface {
	ApproveAndMerge(ctx context.Context, req MergeRequest) (MergeResult, error)
}

// DAGPlanner converts a mission spec + plan into a previewable FactoryRunSpec.
type DAGPlanner interface {
	BuildFactorySpec(ctx context.Context, mission index.MissionRecord, spec planner.SpecDraft, plan planner.ExecutionPlan) (*convergev1.FactoryRunSpec, error)
}

type storedSpecPayload struct {
	Draft planner.SpecDraft     `json:"draft"`
	Plan  planner.ExecutionPlan `json:"plan"`
}

func (s *Server) effectiveSpecPlanner() planner.SpecPlanner {
	if s.cfg.SpecPlanner != nil {
		return s.cfg.SpecPlanner
	}
	return planner.NewHeuristicPlanner()
}

func (s *Server) resolveMissionRegion(raw string) string {
	r := strings.TrimSpace(raw)
	if r == "" && s.cfg.Residency != nil {
		r = strings.TrimSpace(s.cfg.Residency.CellRegion)
	}
	return r
}

func (s *Server) loadScopedMission(ctx context.Context, p auth.Principal, action auth.Action, missionID string) (index.MissionRecord, auth.ReadScope, *connect.Error) {
	if s.cfg.MissionIndex == nil {
		return index.MissionRecord{}, auth.ReadScope{}, connect.NewError(connect.CodeFailedPrecondition, errors.New("mission index is not configured"))
	}
	missionID = strings.TrimSpace(missionID)
	if missionID == "" {
		return index.MissionRecord{}, auth.ReadScope{}, connect.NewError(connect.CodeInvalidArgument, errors.New("mission_id is required"))
	}
	scope, err := s.scopedReadScope(ctx, p)
	if err != nil {
		return index.MissionRecord{}, auth.ReadScope{}, connect.NewError(connect.CodeInternal, err)
	}
	m, err := s.cfg.MissionIndex.GetMission(ctx, scope, missionID)
	if err != nil {
		if errors.Is(err, index.ErrNotFound) {
			return index.MissionRecord{}, scope, connect.NewError(connect.CodeNotFound, errors.New("mission not found"))
		}
		return index.MissionRecord{}, scope, connect.NewError(connect.CodeInternal, err)
	}
	if fail := s.authorizeStrict(ctx, p, auth.AuthzRequest{
		Action:      action,
		ResourceID:  m.MissionID,
		Team:        m.Team,
		TenantID:    m.TenantID,
		Environment: m.Environment,
		DataRegion:  m.DataRegion,
		Visibility:  m.Visibility,
	}); fail != nil {
		s.recordAuthzAudit(ctx, p, action, "mission:"+m.MissionID, fail)
		mf := mapReadAuthzFailure(action, fail)
		return index.MissionRecord{}, scope, connect.NewError(mf.connectCode, mf.err)
	}
	return m, scope, nil
}

func (s *Server) checkMissionMutation(ctx context.Context, p auth.Principal, action auth.Action, m index.MissionRecord, tier converge.AutonomyTier, authorActor string) *connect.Error {
	if fail := s.authorizeStrict(ctx, p, auth.AuthzRequest{
		Action:                 action,
		ResourceID:             m.MissionID,
		Team:                   m.Team,
		TenantID:               m.TenantID,
		Environment:            m.Environment,
		DataRegion:             m.DataRegion,
		Tier:                   tier,
		Visibility:             m.Visibility,
		ProposerActor:          authorActor,
		AuthorActor:            authorActor,
		PlanningBudgetCentsUSD: int(m.PlanningBudgetCents),
	}); fail != nil {
		s.recordAuthzAudit(ctx, p, action, "mission:"+m.MissionID, fail)
		return connect.NewError(fail.connectCode, fail.err)
	}
	s.recordAuthzAudit(ctx, p, action, "mission:"+m.MissionID, nil)
	return nil
}

// CreateMission initializes a scoped mission, runs an optional initial planner turn, and optionally starts MissionWorkflow.
func (s *Server) CreateMission(ctx context.Context, req *connect.Request[convergev1.CreateMissionRequest]) (*connect.Response[convergev1.CreateMissionResponse], error) {
	if s.cfg.MissionIndex == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("mission index is not configured"))
	}
	p, err := s.authenticateConnect(ctx, req.Header())
	if err != nil {
		return nil, err
	}

	msg := req.Msg
	title := strings.TrimSpace(msg.GetTitle())
	lane := protoToMissionLane(msg.GetLane())
	tier := converge.AutonomyTierFromProto(msg.GetTier())
	prio := converge.PriorityFromProto(msg.GetPriority())
	targetRepos := slices.Clone(msg.GetTargetRepos())
	initialPrompt := strings.TrimSpace(msg.GetInitialPrompt())

	var foundTemplate *index.MissionTemplateRecord
	if tplID := strings.TrimSpace(msg.GetTemplateId()); tplID != "" {
		tpls, err := s.cfg.MissionIndex.ListTemplates(ctx)
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
		for i := range tpls {
			if tpls[i].ID == tplID {
				foundTemplate = &tpls[i]
				break
			}
		}
		if foundTemplate == nil {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("template not found"))
		}
		if msg.GetLane() == convergev1.MissionLane_MISSION_LANE_UNSPECIFIED && foundTemplate.Lane != "" {
			lane = foundTemplate.Lane
		}
		if tier == converge.AutonomyTierUnspecified && foundTemplate.DefaultTier != "" {
			tier = parseMissionTierString(foundTemplate.DefaultTier)
		}
		if len(targetRepos) == 0 {
			targetRepos = slices.Clone(foundTemplate.TargetRepos)
		}
		if initialPrompt == "" {
			initialPrompt = foundTemplate.PromptTemplate
		}
	}

	if title == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("title is required"))
	}
	if dlpHits, dlpErr := s.checkDLPText(ctx, title); dlpErr != nil || len(dlpHits) > 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("title rejected by DLP policy (%s)", strings.Join(dlpHits, ",")))
	}
	if initialPrompt != "" {
		if dlpHits, dlpErr := s.checkDLPText(ctx, initialPrompt); dlpErr != nil || len(dlpHits) > 0 {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("initial_prompt rejected by DLP policy (%s)", strings.Join(dlpHits, ",")))
		}
	}
	if tier == converge.AutonomyTierUnspecified {
		tier = converge.AutonomyTier1Scoped
	}
	if lane == "HIGH_ASSURANCE" && tier < converge.AutonomyTier3HighAssurance {
		tier = converge.AutonomyTier3HighAssurance
	}
	if prio == converge.PriorityUnspecified {
		prio = converge.PriorityP2Product
	}

	dataRegion := s.resolveMissionRegion(msg.GetDataRegion())
	if s.cfg.Residency != nil {
		if err := residency.CheckRepoRegion(s.cfg.Residency, dataRegion); err != nil {
			return nil, connect.NewError(connect.CodePermissionDenied, err)
		}
	}
	team := strings.TrimSpace(msg.GetTeam())
	tenantID := strings.TrimSpace(msg.GetTenantId())
	env := strings.TrimSpace(msg.GetEnvironment())
	if env == "" {
		env = "dev"
	}
	vis := strings.ToLower(strings.TrimSpace(msg.GetVisibility()))
	if vis == "" {
		vis = auth.VisibilityTeamScoped
	}

	if foundTemplate != nil && len(foundTemplate.TargetRepos) > 0 {
		tplTier := tier
		if foundTemplate.DefaultTier != "" {
			if parsed := parseMissionTierString(foundTemplate.DefaultTier); parsed > tplTier {
				tplTier = parsed
			}
		}
		if _, cerr := s.authorizeCreateMissionRepos(ctx, p, team, tenantID, env, dataRegion, vis, tplTier, msg.GetPlanningBudgetCents(), foundTemplate.TargetRepos); cerr != nil {
			return nil, cerr
		}
	}

	// Verify caller authorization across the mission and every target repo, enforcing RepoScope TierFloor.
	effectiveTier, cerr := s.authorizeCreateMissionRepos(ctx, p, team, tenantID, env, dataRegion, vis, tier, msg.GetPlanningBudgetCents(), targetRepos)
	if cerr != nil {
		return nil, cerr
	}
	tier = effectiveTier
	vis = s.effectiveMissionVisibility(auth.AuthzRequest{
		Team:        team,
		TenantID:    tenantID,
		Environment: env,
		DataRegion:  dataRegion,
		Visibility:  vis,
		Tier:        tier,
		Priority:    prio,
	})

	now := time.Now().UTC()
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d", p.ID, title, now.UnixNano())))
	missionID := "mission-" + hex.EncodeToString(sum[:8])
	wfID := "wf-" + missionID

	rec := index.MissionRecord{
		MissionID:           missionID,
		DataRegion:          dataRegion,
		Team:                team,
		Environment:         env,
		TenantID:            tenantID,
		Visibility:          vis,
		Lane:                lane,
		State:               workflows.MissionStateDraft,
		Tier:                missionTierToString(tier),
		Priority:            missionPriorityToString(prio),
		Title:               title,
		TargetRepos:         targetRepos,
		WaitingOn:           "clarification",
		WorkflowID:          wfID,
		CreatedBy:           p.ID,
		PlanningBudgetCents: msg.GetPlanningBudgetCents(),
		CreatedAt:           now,
		UpdatedAt:           now,
	}
	if err := s.cfg.MissionIndex.UpsertMission(ctx, rec); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	if initialPrompt != "" {
		if _, err := s.applyPlannerTurn(ctx, &rec, p.ID, initialPrompt, ""); err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
	}

	if s.cfg.MissionController != nil {
		run, err := s.cfg.MissionController.StartMission(ctx, workflows.MissionInput{
			MissionID:           rec.MissionID,
			Title:               rec.Title,
			Lane:                rec.Lane,
			RequestedTier:       tier,
			Priority:            prio,
			DataRegion:          rec.DataRegion,
			Team:                rec.Team,
			Environment:         rec.Environment,
			TenantID:            rec.TenantID,
			Visibility:          rec.Visibility,
			TargetRepos:            rec.TargetRepos,
			CreatedBy:              p.ID,
			PlanningBudgetCents:    rec.PlanningBudgetCents,
			RepoTaskWorkflowName:   s.cfg.MissionRepoTaskWorkflowName,
			FactoryRunWorkflowName: s.cfg.MissionFactoryRunWorkflowName,
			FactoryChildRouter:     s.cfg.MissionFactoryChildRouter,
			TaskQueues:             s.cfg.MissionTaskQueues,
		})
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
		if run != nil && strings.TrimSpace(run.GetID()) != "" {
			rec.WorkflowID = run.GetID()
			_ = s.cfg.MissionIndex.UpsertMission(ctx, rec)
		}
	}

	detail, cerr := s.buildMissionDetail(ctx, auth.ReadScope{GlobalRead: true}, rec.MissionID)
	if cerr != nil {
		return nil, cerr
	}
	return connect.NewResponse(&convergev1.CreateMissionResponse{Detail: detail}), nil
}

func (s *Server) effectiveMissionVisibility(req auth.AuthzRequest) string {
	type visibilityEvaluator interface {
		EffectiveVisibility(auth.AuthzRequest) string
	}
	if ev, ok := s.effectiveAuthorizer().(visibilityEvaluator); ok {
		return ev.EffectiveVisibility(req)
	}
	if engine, err := auth.NewPolicyEngine(auth.DefaultPolicy()); err == nil {
		return engine.EffectiveVisibility(req)
	}
	return req.Visibility
}

func (s *Server) authorizeCreateMissionRepos(
	ctx context.Context,
	p auth.Principal,
	team, tenantID, env, dataRegion, vis string,
	tier converge.AutonomyTier,
	planningBudget int32,
	repos []string,
) (converge.AutonomyTier, *connect.Error) {
	effectiveTier := tier
	topReq := auth.AuthzRequest{
		Action:                 auth.ActionMissionCreate,
		Team:                   team,
		TenantID:               tenantID,
		Environment:            env,
		DataRegion:             dataRegion,
		Tier:                   tier,
		Visibility:             vis,
		PlanningBudgetCentsUSD: int(planningBudget),
	}
	// Only check the unscoped top-level request directly when no repos are supplied
	// or when an explicit team/tenant scope was specified on the request; otherwise
	// each target repo must pass ResolveRepoScope + authorizeStrict individually.
	if len(repos) == 0 || team != "" || tenantID != "" {
		if fail := s.authorizeStrict(ctx, p, topReq); fail != nil {
			s.recordAuthzAudit(ctx, p, auth.ActionMissionCreate, "mission:create", fail)
			return 0, connect.NewError(fail.connectCode, fail.err)
		}
	}
	for _, repo := range repos {
		req := topReq
		req.RepoPath = repo
		if s.cfg.Directory != nil {
			rs, err := s.cfg.Directory.ResolveRepoScope(ctx, repo)
			if err != nil {
				return 0, connect.NewError(connect.CodeInternal, fmt.Errorf("resolve repo scope: %w", err))
			}
			if rs.Team != "" {
				req.Team = rs.Team
			}
			if rs.TenantID != "" {
				req.TenantID = rs.TenantID
			}
			if rs.Environment != "" {
				req.Environment = rs.Environment
			}
			if rs.DataRegion != "" {
				req.DataRegion = rs.DataRegion
			}
			if rs.TierFloor > req.Tier {
				req.Tier = rs.TierFloor
			}
			if rs.TierFloor > effectiveTier {
				effectiveTier = rs.TierFloor
			}
		}
		if fail := s.authorizeStrict(ctx, p, req); fail != nil {
			s.recordAuthzAudit(ctx, p, auth.ActionMissionCreate, "repo:"+repo, fail)
			return 0, connect.NewError(fail.connectCode, fail.err)
		}
	}
	s.recordAuthzAudit(ctx, p, auth.ActionMissionCreate, "mission:create", nil)
	return effectiveTier, nil
}

// ListMissions lists missions scoped by caller ReadScope.
func (s *Server) ListMissions(ctx context.Context, req *connect.Request[convergev1.ListMissionsRequest]) (*connect.Response[convergev1.ListMissionsResponse], error) {
	if s.cfg.MissionIndex == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("mission index is not configured"))
	}
	p, err := s.authenticateConnect(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	scope, err := s.scopedReadScopeForAction(ctx, p, auth.ActionMissionRead)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	states := make([]string, 0, len(req.Msg.GetStates()))
	for _, st := range req.Msg.GetStates() {
		if str := protoToMissionState(st); str != "" {
			states = append(states, str)
		}
	}
	page, err := s.cfg.MissionIndex.ListMissions(ctx, scope, index.ListMissionsFilter{
		States:     states,
		Team:       req.Msg.GetTeam(),
		TenantID:   req.Msg.GetTenantId(),
		DataRegion: req.Msg.GetDataRegion(),
		PageSize:   int(req.Msg.GetPageSize()),
		PageToken:  req.Msg.GetPageToken(),
	})
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	out := make([]*convergev1.MissionSummary, 0, len(page.Missions))
	for _, m := range page.Missions {
		out = append(out, missionRecordToProto(m))
	}
	return connect.NewResponse(&convergev1.ListMissionsResponse{
		Missions:      out,
		NextPageToken: page.NextPageToken,
		TotalCount:    int32(page.TotalCount),
	}), nil
}

// GetMissionDetail returns full mission history, sources, spec versions, review threads, and linked runs.
func (s *Server) GetMissionDetail(ctx context.Context, req *connect.Request[convergev1.GetMissionDetailRequest]) (*connect.Response[convergev1.GetMissionDetailResponse], error) {
	p, err := s.authenticateConnect(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	m, scope, cerr := s.loadScopedMission(ctx, p, auth.ActionMissionRead, req.Msg.GetMissionId())
	if cerr != nil {
		return nil, cerr
	}
	detail, cerr := s.buildMissionDetail(ctx, scope, m.MissionID)
	if cerr != nil {
		return nil, cerr
	}
	return connect.NewResponse(&convergev1.GetMissionDetailResponse{Detail: detail}), nil
}

// AttachMissionSource ingests, DLP-scans, pins SHA256, and attaches external context to a mission.
func (s *Server) AttachMissionSource(ctx context.Context, req *connect.Request[convergev1.AttachMissionSourceRequest]) (*connect.Response[convergev1.AttachMissionSourceResponse], error) {
	p, err := s.authenticateConnect(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	m, scope, cerr := s.loadScopedMission(ctx, p, auth.ActionMissionRead, req.Msg.GetMissionId())
	if cerr != nil {
		return nil, cerr
	}
	if cerr := s.checkMissionMutation(ctx, p, auth.ActionMissionAttachSource, m, parseMissionTierString(m.Tier), m.CreatedBy); cerr != nil {
		return nil, cerr
	}
	if s.cfg.ReadBroker == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("ingest read broker is not configured"))
	}
	var classification ingest.DataClassification
	if hdrClass := strings.ToLower(strings.TrimSpace(req.Header().Get("X-Converge-Data-Classification"))); hdrClass != "" {
		classification = ingest.DataClassification(hdrClass)
		if classification == ingest.Tier3RawPHI {
			return nil, connect.NewError(connect.CodeInvalidArgument, ingest.ErrRawPHIDisallowed)
		}
	}
	if strings.Contains(strings.ToLower(req.Msg.GetKind()+" "+req.Msg.GetContentType()), string(ingest.Tier3RawPHI)) {
		return nil, connect.NewError(connect.CodeInvalidArgument, ingest.ErrRawPHIDisallowed)
	}
	snap, err := s.cfg.ReadBroker.Fetch(ctx, ingest.FetchRequest{
		MissionID:      m.MissionID,
		Team:           m.Team,
		TenantID:       m.TenantID,
		DataRegion:     m.DataRegion,
		Classification: classification,
		Kind:           ingest.SourceKind(strings.TrimSpace(req.Msg.GetKind())),
		URL:         req.Msg.GetUrl(),
		Revision:    req.Msg.GetRevision(),
		Title:       req.Msg.GetTitle(),
		Content:     req.Msg.GetContent(),
		ContentType: req.Msg.GetContentType(),
		Data:        req.Msg.GetData(),
		Principal:   p,
		ReadScope:   scope,
	})
	if err != nil {
		switch {
		case errors.Is(err, ingest.ErrAllowlistDenied):
			return nil, connect.NewError(connect.CodePermissionDenied, err)
		case errors.Is(err, ingest.ErrDLPViolation), errors.Is(err, ingest.ErrRawPHIDisallowed):
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		default:
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		}
	}

	srcRec := index.MissionSourceRecord{
		ID:               snap.ID,
		MissionID:        m.MissionID,
		Kind:             string(snap.Kind),
		CanonicalURI:     snap.CanonicalURI,
		ExternalRevision: snap.ExternalRevision,
		ContentSHA256:    snap.ContentSHA256,
		Title:            snap.Title,
		SanitizedSummary: snap.SanitizedSummary,
		ArtifactID:       "",
		FetchedBy:        p.ID,
		FetchedAt:        snap.FetchedAt,
	}
	if err := s.cfg.MissionIndex.UpsertMissionSource(ctx, srcRec); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if m.State == workflows.MissionStateDraft {
		m.State = workflows.MissionStateClarifying
		m.UpdatedAt = time.Now().UTC()
		_ = s.cfg.MissionIndex.UpsertMission(ctx, m)
	}
	if msg, err := s.cfg.MissionIndex.AppendMissionMessage(ctx, index.MissionMessageRecord{
		MissionID:    m.MissionID,
		Role:         "system",
		Actor:        p.ID,
		BodyMarkdown: fmt.Sprintf("Attached source `%s` (%s sha256:%s)", srcRec.Kind, srcRec.Title, srcRec.ContentSHA256[:min(12, len(srcRec.ContentSHA256))]),
	}); err == nil && s.cfg.MissionStream != nil {
		_ = s.cfg.MissionStream.PublishMission(ctx, m.MissionID, msg)
	}
	if s.cfg.MissionController != nil && m.WorkflowID != "" {
		_ = s.cfg.MissionController.SignalMission(ctx, m.WorkflowID, workflows.SignalMissionAttachSource, workflows.MissionAttachSourceSignal{
			SourceID:      srcRec.ID,
			Kind:          srcRec.Kind,
			CanonicalURI:  srcRec.CanonicalURI,
			ContentSHA256: srcRec.ContentSHA256,
			Actor:         p.ID,
		})
	}
	return connect.NewResponse(&convergev1.AttachMissionSourceResponse{
		Source: missionSourceToProto(srcRec),
	}), nil
}

// SendMissionChat records a human chat message, runs SpecPlanner, and saves the next SpecVersion.
func (s *Server) SendMissionChat(ctx context.Context, req *connect.Request[convergev1.SendMissionChatRequest]) (*connect.Response[convergev1.SendMissionChatResponse], error) {
	p, err := s.authenticateConnect(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	m, _, cerr := s.loadScopedMission(ctx, p, auth.ActionMissionRead, req.Msg.GetMissionId())
	if cerr != nil {
		return nil, cerr
	}
	if cerr := s.checkMissionMutation(ctx, p, auth.ActionMissionChat, m, parseMissionTierString(m.Tier), m.CreatedBy); cerr != nil {
		return nil, cerr
	}
	body := strings.TrimSpace(req.Msg.GetBodyMarkdown())
	if body == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("body_markdown is required"))
	}
	if dlpHits, dlpErr := s.checkDLPText(ctx, body); dlpErr != nil || len(dlpHits) > 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("chat rejected by DLP policy (%s)", strings.Join(dlpHits, ",")))
	}
	turnOut, err := s.applyPlannerTurn(ctx, &m, p.ID, body, "")
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&convergev1.SendMissionChatResponse{
		Message:      missionMessageToProto(turnOut.humanMsg),
		PlannerReply: missionMessageToProto(turnOut.plannerMsg),
		SpecVersion:  specVersionToProto(turnOut.specRec, turnOut.payload),
		Summary:      missionRecordToProto(m),
	}), nil
}

// WatchMission streams mission messages > after_seq until context cancellation.
func (s *Server) WatchMission(ctx context.Context, req *connect.Request[convergev1.WatchMissionRequest], stream *connect.ServerStream[convergev1.WatchMissionResponse]) error {
	p, err := s.authenticateConnect(ctx, req.Header())
	if err != nil {
		return err
	}
	m, scope, cerr := s.loadScopedMission(ctx, p, auth.ActionMissionRead, req.Msg.GetMissionId())
	if cerr != nil {
		return cerr
	}
	if s.cfg.MissionStream == nil {
		if err := stream.Send(&convergev1.WatchMissionResponse{Summary: missionRecordToProto(m), Heartbeat: true}); err != nil {
			return err
		}
		return nil
	}
	ch, unsub, err := s.cfg.MissionStream.SubscribeMission(ctx, m.MissionID, req.Msg.GetAfterSeq())
	if err != nil {
		return connect.NewError(connect.CodeInternal, err)
	}
	defer unsub()

	interval := s.keepaliveInterval()
	keepalive := time.NewTicker(interval)
	defer keepalive.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-keepalive.C:
			if err := stream.Send(&convergev1.WatchMissionResponse{Heartbeat: true}); err != nil {
				return err
			}
		case msg, ok := <-ch:
			if !ok {
				return nil
			}
			latest, latestErr := s.cfg.MissionIndex.GetMission(ctx, scope, m.MissionID)
			if latestErr != nil {
				if errors.Is(latestErr, index.ErrNotFound) {
					return connect.NewError(connect.CodeNotFound, errors.New("mission not found"))
				}
				return connect.NewError(connect.CodeInternal, latestErr)
			}
			if err := stream.Send(&convergev1.WatchMissionResponse{
				Message: missionMessageToProto(msg),
				Summary: missionRecordToProto(latest),
			}); err != nil {
				return err
			}
			keepalive.Reset(interval)
		}
	}
}

// AnswerClarification records an answer to a structured ClarificationQuestion and updates the mission spec.
func (s *Server) AnswerClarification(ctx context.Context, req *connect.Request[convergev1.AnswerClarificationRequest]) (*connect.Response[convergev1.AnswerClarificationResponse], error) {
	p, err := s.authenticateConnect(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	m, scope, cerr := s.loadScopedMission(ctx, p, auth.ActionMissionRead, req.Msg.GetMissionId())
	if cerr != nil {
		return nil, cerr
	}
	if cerr := s.checkMissionMutation(ctx, p, auth.ActionMissionAnswerClarification, m, parseMissionTierString(m.Tier), m.CreatedBy); cerr != nil {
		return nil, cerr
	}
	qID := strings.TrimSpace(req.Msg.GetQuestionId())
	if qID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("question_id is required"))
	}
	freeText := strings.TrimSpace(req.Msg.GetFreeTextAnswer())
	if freeText != "" {
		if dlpHits, dlpErr := s.checkDLPText(ctx, freeText); dlpErr != nil || len(dlpHits) > 0 {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("answer rejected by DLP policy (%s)", strings.Join(dlpHits, ",")))
		}
	}

	answered := planner.ClarificationQuestion{
		ID:               qID,
		SelectedOptionID: strings.TrimSpace(req.Msg.GetSelectedOptionId()),
		FreeTextAnswer:   freeText,
		Answered:         true,
	}
	answerText := fmt.Sprintf("Clarification %s answered: option=%q %s", qID, answered.SelectedOptionID, freeText)
	if _, err := s.applyPlannerTurn(ctx, &m, p.ID, strings.TrimSpace(answerText), ""); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if s.cfg.MissionController != nil && m.WorkflowID != "" {
		_ = s.cfg.MissionController.SignalMission(ctx, m.WorkflowID, workflows.SignalMissionAnswerClarification, workflows.MissionAnswerClarificationSignal{
			QuestionID:       answered.ID,
			SelectedOptionID: answered.SelectedOptionID,
			FreeText:         answered.FreeTextAnswer,
			Actor:            p.ID,
		})
	}
	detail, cerr := s.buildMissionDetail(ctx, scope, m.MissionID)
	if cerr != nil {
		return nil, cerr
	}
	return connect.NewResponse(&convergev1.AnswerClarificationResponse{
		Question: clarificationToProto(answered),
		Detail:   detail,
	}), nil
}

// MarkMissionReady freezes the active SpecVersion, pins its SHA256, and moves the mission to PLAN_REVIEW.
func (s *Server) MarkMissionReady(ctx context.Context, req *connect.Request[convergev1.MarkMissionReadyRequest]) (*connect.Response[convergev1.MarkMissionReadyResponse], error) {
	p, err := s.authenticateConnect(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	m, scope, cerr := s.loadScopedMission(ctx, p, auth.ActionMissionRead, req.Msg.GetMissionId())
	if cerr != nil {
		return nil, cerr
	}
	if cerr := s.checkMissionMutation(ctx, p, auth.ActionMissionMarkReady, m, parseMissionTierString(m.Tier), m.CreatedBy); cerr != nil {
		return nil, cerr
	}

	specs, err := s.cfg.MissionIndex.ListSpecVersions(ctx, scope, m.MissionID)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	var latest index.MissionSpecVersionRecord
	var payload storedSpecPayload
	if len(specs) == 0 {
		turn, err := s.applyPlannerTurn(ctx, &m, p.ID, m.Title, "")
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
		latest = turn.specRec
		payload = turn.payload
	} else {
		latest = specs[len(specs)-1]
		_ = json.Unmarshal(latest.SpecJSON, &payload)
	}

	payload.Draft.Frozen = true
	specSHA := planner.ComputeSpecSHA256(payload.Draft, payload.Plan)
	payload.Draft.SpecSHA256 = specSHA
	latest.SpecSHA256 = specSHA
	latest.SpecJSON, _ = json.Marshal(payload)
	if err := s.cfg.MissionIndex.SaveSpecVersion(ctx, latest); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	m.State = workflows.MissionStatePlanReview
	m.WaitingOn = "plan_approval"
	m.ActiveSpecVersion = latest.Version
	m.ActiveSpecSHA256 = specSHA
	m.UpdatedAt = time.Now().UTC()
	if err := s.cfg.MissionIndex.UpsertMission(ctx, m); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	if s.cfg.MissionController != nil && m.WorkflowID != "" {
		_ = s.cfg.MissionController.SignalMission(ctx, m.WorkflowID, workflows.SignalMissionMarkReady, workflows.MissionMarkReadySignal{
			SpecVersion:   latest.Version,
			SpecSHA256:    specSHA,
			SpecFrozen:    true,
			ProposerActor: latest.AuthorActor,
			Order: converge.WorkOrder{
				RunID:       "run-" + m.MissionID,
				Tier:        parseMissionTierString(m.Tier),
				Priority:    parseMissionPriorityString(m.Priority),
				Team:        m.Team,
				TargetRepos: m.TargetRepos,
				DataRegion:  m.DataRegion,
				Environment: m.Environment,
				TenantID:    m.TenantID,
				MissionID:   m.MissionID,
			},
			Plan: payload.Plan,
		})
	}
	return connect.NewResponse(&convergev1.MarkMissionReadyResponse{
		Summary:    missionRecordToProto(m),
		FrozenSpec: specVersionToProto(latest, payload),
	}), nil
}

// ApprovePlan enforces interactive web session + no-self-approval on HIGH_ASSURANCE, then triggers execution.
func (s *Server) ApprovePlan(ctx context.Context, req *connect.Request[convergev1.ApprovePlanRequest]) (*connect.Response[convergev1.ApprovePlanResponse], error) {
	p, err := s.authenticateConnect(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	m, scope, cerr := s.loadScopedMission(ctx, p, auth.ActionMissionRead, req.Msg.GetMissionId())
	if cerr != nil {
		return nil, cerr
	}
	specs, err := s.cfg.MissionIndex.ListSpecVersions(ctx, scope, m.MissionID)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if len(specs) == 0 {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("no spec version to approve"))
	}
	latest := specs[len(specs)-1]
	var payload storedSpecPayload
	_ = json.Unmarshal(latest.SpecJSON, &payload)
	if !payload.Draft.Frozen || latest.SpecSHA256 == "" {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("spec must be frozen via MarkMissionReady before ApprovePlan"))
	}
	exp := strings.TrimSpace(req.Msg.GetExpectedSpecSha256())
	if exp == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("expected_spec_sha256 is required"))
	}
	if exp != latest.SpecSHA256 {
		return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("spec_sha256 mismatch: expected %q, current %q", exp, latest.SpecSHA256))
	}

	effectiveTier := payload.Plan.EffectiveTier
	if t := parseMissionTierString(m.Tier); t > effectiveTier {
		effectiveTier = t
	}
	authorActor := latest.AuthorActor
	if authorActor == "" {
		authorActor = m.CreatedBy
	}
	if cerr := s.checkMissionMutation(ctx, p, auth.ActionPlanApprove, m, effectiveTier, authorActor); cerr != nil {
		return nil, cerr
	}
	if (m.Lane == "HIGH_ASSURANCE" || effectiveTier >= converge.AutonomyTier3HighAssurance) && isAnyMissionAuthor(m, specs, p) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("SELF_APPROVAL_FORBIDDEN: proposer cannot self-approve HIGH_ASSURANCE plan"))
	}

	now := time.Now().UTC()
	latest.ApprovedBy = p.ID
	latest.ApprovedAt = &now
	if err := s.cfg.MissionIndex.SaveSpecVersion(ctx, latest); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	m.State = workflows.MissionStateExecuting
	m.WaitingOn = "execution"
	m.UpdatedAt = now
	if err := s.cfg.MissionIndex.UpsertMission(ctx, m); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if s.cfg.MissionController != nil && m.WorkflowID != "" {
		if s.cfg.UseTemporalUpdates {
			if mu, ok := s.cfg.MissionController.(MissionUpdateController); ok && mu != nil {
				if _, err := mu.UpdateMissionControl(ctx, m.WorkflowID, workflows.MissionControlUpdateRequest{
					Action:        "approve_plan",
					SpecVersion:   latest.Version,
					SpecSHA256:    latest.SpecSHA256,
					Actor:         p.ID,
					CallerKind:    string(p.Kind),
					CallerChannel: string(p.Channel),
				}); err != nil {
					return nil, mapUpdateError(err)
				}
				return connect.NewResponse(&convergev1.ApprovePlanResponse{
					Summary:    missionRecordToProto(m),
					WorkflowId: m.WorkflowID,
				}), nil
			}
		}
		if err := s.cfg.MissionController.SignalMission(ctx, m.WorkflowID, workflows.SignalMissionApprovePlan, workflows.MissionApprovePlanSignal{
			SpecVersion:   latest.Version,
			SpecSHA256:    latest.SpecSHA256,
			ApproverActor: p.ID,
			CallerKind:    string(p.Kind),
			CallerChannel: string(p.Channel),
		}); err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
	}
	return connect.NewResponse(&convergev1.ApprovePlanResponse{
		Summary:    missionRecordToProto(m),
		WorkflowId: m.WorkflowID,
	}), nil
}

// RevisePlan unfreezes the spec, applies planner feedback, and returns the mission to CLARIFYING.
func (s *Server) RevisePlan(ctx context.Context, req *connect.Request[convergev1.RevisePlanRequest]) (*connect.Response[convergev1.RevisePlanResponse], error) {
	p, err := s.authenticateConnect(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	m, _, cerr := s.loadScopedMission(ctx, p, auth.ActionMissionRead, req.Msg.GetMissionId())
	if cerr != nil {
		return nil, cerr
	}
	if cerr := s.checkMissionMutation(ctx, p, auth.ActionMissionChat, m, parseMissionTierString(m.Tier), m.CreatedBy); cerr != nil {
		return nil, cerr
	}
	feedback := strings.TrimSpace(req.Msg.GetFeedback())
	if feedback == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("feedback is required"))
	}
	if dlpHits, dlpErr := s.checkDLPText(ctx, feedback); dlpErr != nil || len(dlpHits) > 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("feedback rejected by DLP policy (%s)", strings.Join(dlpHits, ",")))
	}
	turnOut, err := s.applyPlannerTurn(ctx, &m, p.ID, "", feedback)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if s.cfg.MissionController != nil && m.WorkflowID != "" {
		_ = s.cfg.MissionController.SignalMission(ctx, m.WorkflowID, workflows.SignalMissionRevisePlan, workflows.MissionRevisePlanSignal{
			Feedback:    feedback,
			Actor:       p.ID,
			SpecVersion: turnOut.specRec.Version,
			SpecSHA256:  turnOut.specRec.SpecSHA256,
			Plan:        &turnOut.payload.Plan,
		})
	}
	return connect.NewResponse(&convergev1.RevisePlanResponse{
		Summary:     missionRecordToProto(m),
		SpecVersion: specVersionToProto(turnOut.specRec, turnOut.payload),
	}), nil
}

// PreviewWorkOrder compiles a read-only preview of the FactoryRunSpec for the active spec version.
func (s *Server) PreviewWorkOrder(ctx context.Context, req *connect.Request[convergev1.PreviewWorkOrderRequest]) (*connect.Response[convergev1.PreviewWorkOrderResponse], error) {
	p, err := s.authenticateConnect(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	m, scope, cerr := s.loadScopedMission(ctx, p, auth.ActionMissionRead, req.Msg.GetMissionId())
	if cerr != nil {
		return nil, cerr
	}
	specs, err := s.cfg.MissionIndex.ListSpecVersions(ctx, scope, m.MissionID)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if len(specs) == 0 {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("no spec version available to preview"))
	}
	latest := specs[len(specs)-1]
	var payload storedSpecPayload
	_ = json.Unmarshal(latest.SpecJSON, &payload)

	var spec *convergev1.FactoryRunSpec
	if s.cfg.DAGPlanner != nil {
		spec, err = s.cfg.DAGPlanner.BuildFactorySpec(ctx, m, payload.Draft, payload.Plan)
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
	} else {
		spec = defaultFactorySpecPreview(m, payload)
	}
	return connect.NewResponse(&convergev1.PreviewWorkOrderResponse{
		FactorySpec: spec,
		SpecSha256:  latest.SpecSHA256,
	}), nil
}

// CreateReviewThread anchors a collaborative review discussion thread to a spec/diff/screenshot/criterion.
func (s *Server) CreateReviewThread(ctx context.Context, req *connect.Request[convergev1.CreateReviewThreadRequest]) (*connect.Response[convergev1.CreateReviewThreadResponse], error) {
	p, err := s.authenticateConnect(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	m, scope, cerr := s.loadScopedMission(ctx, p, auth.ActionMissionRead, req.Msg.GetMissionId())
	if cerr != nil {
		return nil, cerr
	}
	if cerr := s.checkMissionMutation(ctx, p, auth.ActionMissionChat, m, parseMissionTierString(m.Tier), m.CreatedBy); cerr != nil {
		return nil, cerr
	}
	kind := strings.ToLower(strings.TrimSpace(req.Msg.GetAnchorKind()))
	switch kind {
	case "spec", "diff", "screenshot", "criterion":
	default:
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("anchor_kind must be spec, diff, screenshot, or criterion"))
	}
	anchorRef := strings.TrimSpace(req.Msg.GetAnchorRef())
	if anchorRef != "" {
		if dlpHits, dlpErr := s.checkDLPText(ctx, anchorRef); dlpErr != nil || len(dlpHits) > 0 {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("anchor_ref rejected by DLP policy (%s)", strings.Join(dlpHits, ",")))
		}
	}
	body := strings.TrimSpace(req.Msg.GetBody())
	if body == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("body is required"))
	}
	if dlpHits, dlpErr := s.checkDLPText(ctx, body); dlpErr != nil || len(dlpHits) > 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("review thread rejected by DLP policy (%s)", strings.Join(dlpHits, ",")))
	}
	threadWFID := strings.TrimSpace(req.Msg.GetWorkflowId())
	if threadWFID != "" && threadWFID != m.WorkflowID {
		if s.cfg.RunIndex == nil {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("run index is not configured"))
		}
		runRec, runErr := s.cfg.RunIndex.GetRun(ctx, scope, threadWFID)
		if runErr != nil {
			if errors.Is(runErr, index.ErrNotFound) {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("task not found"))
			}
			return nil, connect.NewError(connect.CodeInternal, runErr)
		}
		if runRec.MissionID != m.MissionID {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("task not found"))
		}
	}
	now := time.Now().UTC()
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d", m.MissionID, p.ID, now.UnixNano())))
	th := index.ReviewThreadRecord{
		ID:          "th-" + hex.EncodeToString(sum[:8]),
		MissionID:   m.MissionID,
		WorkflowID:  threadWFID,
		AnchorKind:  kind,
		AnchorRef:   anchorRef,
		AuthorActor: p.ID,
		Body:        body,
		Status:      "open",
		CreatedAt:   now,
	}
	if err := s.cfg.MissionIndex.UpsertReviewThread(ctx, th); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&convergev1.CreateReviewThreadResponse{
		Thread: reviewThreadToProto(th),
	}), nil
}

// SteerTask sends head-SHA-pinned follow-up fix instructions to an executing or reviewing task.
// When mission_id is omitted and workflow_id is provided, it operates on a standalone indexed run.
func (s *Server) SteerTask(ctx context.Context, req *connect.Request[convergev1.SteerTaskRequest]) (*connect.Response[convergev1.SteerTaskResponse], error) {
	p, err := s.authenticateConnect(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	instr := strings.TrimSpace(req.Msg.GetInstructions())
	if instr == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("instructions are required"))
	}
	if dlpHits, dlpErr := s.checkDLPText(ctx, instr); dlpErr != nil || len(dlpHits) > 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("instructions rejected by DLP policy (%s)", strings.Join(dlpHits, ",")))
	}
	preemptCurrent := req.Msg.GetPreemptCurrent()
	preserveCheckpoint := req.Msg.GetPreserveCheckpoint()
	forkFromCell := strings.TrimSpace(req.Msg.GetForkFromCell())
	if p.Channel == auth.ChannelAgentOBO && (preemptCurrent || (forkFromCell != "" && !strings.EqualFold(forkFromCell, "root"))) {
		fail := &authFailure{
			httpStatus:  http.StatusForbidden,
			connectCode: connect.CodePermissionDenied,
			code:        "AGENT_OBO_DENIED",
			err:         errors.New("AGENT_OBO_DENIED: preemptive or cell-fork steer is forbidden for AGENT_OBO callers"),
		}
		s.recordAuthzAudit(ctx, p, auth.ActionTaskSteer, "run:"+strings.TrimSpace(req.Msg.GetWorkflowId()), fail)
		return nil, connect.NewError(fail.connectCode, fail.err)
	}

	if strings.TrimSpace(req.Msg.GetMissionId()) == "" && strings.TrimSpace(req.Msg.GetWorkflowId()) != "" {
		return s.steerStandaloneTask(ctx, p, req.Msg, instr, preemptCurrent, preserveCheckpoint)
	}

	m, scope, cerr := s.loadScopedMission(ctx, p, auth.ActionMissionRead, req.Msg.GetMissionId())
	if cerr != nil {
		return nil, cerr
	}
	tier := parseMissionTierString(m.Tier)
	if p.Channel == auth.ChannelAgentOBO && tier > converge.AutonomyTier1Scoped {
		fail := &authFailure{
			httpStatus:  http.StatusForbidden,
			connectCode: connect.CodePermissionDenied,
			code:        "AGENT_OBO_DENIED",
			err:         errors.New("AGENT_OBO_DENIED: AGENT_OBO steering is limited to Tier <= 1 draft runs"),
		}
		s.recordAuthzAudit(ctx, p, auth.ActionTaskSteer, "mission:"+m.MissionID, fail)
		return nil, connect.NewError(fail.connectCode, fail.err)
	}
	if cerr := s.checkMissionMutation(ctx, p, auth.ActionTaskSteer, m, tier, m.CreatedBy); cerr != nil {
		return nil, cerr
	}
	wfID := strings.TrimSpace(req.Msg.GetWorkflowId())
	var repoPath string
	if wfID != "" && wfID != m.WorkflowID && s.cfg.RunIndex != nil {
		runRec, runErr := s.cfg.RunIndex.GetRun(ctx, scope, wfID)
		if runErr != nil {
			if errors.Is(runErr, index.ErrNotFound) {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("task not found"))
			}
			return nil, connect.NewError(connect.CodeInternal, runErr)
		}
		if runRec.MissionID != m.MissionID {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("task not found"))
		}
		repoPath = runRec.RepoPath
	}
	if repoPath == "" && len(m.TargetRepos) == 1 {
		repoPath = m.TargetRepos[0]
	}
	if wfID == "" {
		wfID = m.WorkflowID
	}
	if s.cfg.MissionController != nil && m.WorkflowID != "" {
		if s.cfg.UseTemporalUpdates {
			if mu, ok := s.cfg.MissionController.(MissionUpdateController); ok && mu != nil {
				if _, err := mu.UpdateMissionControl(ctx, m.WorkflowID, workflows.MissionControlUpdateRequest{
					Action:             "steer",
					RepoPath:           repoPath,
					TargetWorkflowID:   wfID,
					Instructions:       instr,
					ExpectedHeadSHA:    strings.TrimSpace(req.Msg.GetExpectedHeadSha()),
					Actor:              p.ID,
					CallerKind:         string(p.Kind),
					CallerChannel:      string(p.Channel),
					PreemptCurrent:     preemptCurrent,
					PreserveCheckpoint: preserveCheckpoint,
				}); err != nil {
					return nil, mapUpdateError(err)
				}
				s.recordAuthzAudit(ctx, p, auth.ActionTaskSteer, "mission:"+m.MissionID, nil)
				return connect.NewResponse(&convergev1.SteerTaskResponse{
					WorkflowId: wfID,
					RunId:      m.MissionID + "-steer",
				}), nil
			}
		}
		if err := s.cfg.MissionController.SignalMission(ctx, m.WorkflowID, workflows.SignalMissionSteerTask, workflows.MissionSteerTaskSignal{
			RepoPath:           repoPath,
			TargetWorkflowID:   wfID,
			Instructions:       instr,
			ExpectedHeadSHA:    strings.TrimSpace(req.Msg.GetExpectedHeadSha()),
			Actor:              p.ID,
			PreemptCurrent:     preemptCurrent,
			PreserveCheckpoint: preserveCheckpoint,
		}); err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
	}
	s.recordAuthzAudit(ctx, p, auth.ActionTaskSteer, "mission:"+m.MissionID, nil)
	return connect.NewResponse(&convergev1.SteerTaskResponse{
		WorkflowId: wfID,
		RunId:      m.MissionID + "-steer",
	}), nil
}

func (s *Server) steerStandaloneTask(ctx context.Context, p auth.Principal, msg *convergev1.SteerTaskRequest, instr string, preemptCurrent, preserveCheckpoint bool) (*connect.Response[convergev1.SteerTaskResponse], error) {
	wfID := strings.TrimSpace(msg.GetWorkflowId())
	if s.cfg.RunIndex == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("run index is not configured"))
	}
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
	tier := parseMissionTierString(rec.Tier)
	if p.Channel == auth.ChannelAgentOBO && tier > converge.AutonomyTier1Scoped {
		fail := &authFailure{
			httpStatus:  http.StatusForbidden,
			connectCode: connect.CodePermissionDenied,
			code:        "AGENT_OBO_DENIED",
			err:         errors.New("AGENT_OBO_DENIED: AGENT_OBO steering is limited to Tier <= 1 draft runs"),
		}
		s.recordAuthzAudit(ctx, p, auth.ActionTaskSteer, "run:"+wfID, fail)
		return nil, connect.NewError(fail.connectCode, fail.err)
	}
	if fail := s.authorizeStrict(ctx, p, auth.AuthzRequest{
		Action:      auth.ActionTaskSteer,
		ResourceID:  wfID,
		Team:        rec.Team,
		TenantID:    rec.TenantID,
		Environment: rec.Environment,
		DataRegion:  rec.DataRegion,
		RepoPath:    rec.RepoPath,
		Tier:        tier,
		Visibility:  rec.Visibility,
	}); fail != nil {
		s.recordAuthzAudit(ctx, p, auth.ActionTaskSteer, "run:"+wfID, fail)
		return nil, connect.NewError(fail.connectCode, fail.err)
	}
	if s.cfg.UseTemporalUpdates {
		if tu, ok := s.cfg.Controller.(TaskUpdateController); ok && tu != nil {
			if _, err := tu.UpdateTaskControl(ctx, wfID, workflows.TaskControlUpdateRequest{
				Action:             "steer",
				Instructions:       instr,
				ExpectedHeadSHA:    strings.TrimSpace(msg.GetExpectedHeadSha()),
				Actor:              p.ID,
				PreemptCurrent:     preemptCurrent,
				PreserveCheckpoint: preserveCheckpoint,
				ForkFromCell:       strings.TrimSpace(msg.GetForkFromCell()),
			}); err != nil {
				return nil, mapUpdateError(err)
			}
			s.recordAuthzAudit(ctx, p, auth.ActionTaskSteer, "run:"+wfID, nil)
			return connect.NewResponse(&convergev1.SteerTaskResponse{
				WorkflowId: wfID,
				RunId:      rec.RunID,
			}), nil
		}
	}
	tc, ok := s.cfg.Controller.(TaskController)
	if !ok || tc == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("task controller does not support live steering"))
	}
	if err := tc.SteerTask(ctx, wfID, workflows.TaskSteerSignal{
		Instructions:       instr,
		ExpectedHeadSHA:    strings.TrimSpace(msg.GetExpectedHeadSha()),
		Actor:              p.ID,
		PreemptCurrent:     preemptCurrent,
		PreserveCheckpoint: preserveCheckpoint,
		ForkFromCell:       strings.TrimSpace(msg.GetForkFromCell()),
	}); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	s.recordAuthzAudit(ctx, p, auth.ActionTaskSteer, "run:"+wfID, nil)
	return connect.NewResponse(&convergev1.SteerTaskResponse{
		WorkflowId: wfID,
		RunId:      rec.RunID,
	}), nil
}

// PromoteCell promotes a non-winning archived candidate cell under the exclusive PUBLISHING lease.
// AGENT_OBO callers are always denied; Tier 3 / HIGH_ASSURANCE requires an interactive session.
func (s *Server) PromoteCell(ctx context.Context, req *connect.Request[convergev1.PromoteCellRequest]) (*connect.Response[convergev1.PromoteCellResponse], error) {
	p, err := s.authenticateConnect(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	wfID := strings.TrimSpace(req.Msg.GetWorkflowId())
	cellID := strings.TrimSpace(req.Msg.GetCellId())
	if wfID == "" || cellID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("workflow_id and cell_id are required"))
	}
	if p.Channel == auth.ChannelAgentOBO {
		fail := &authFailure{
			httpStatus:  http.StatusForbidden,
			connectCode: connect.CodePermissionDenied,
			code:        "AGENT_OBO_DENIED",
			err:         errors.New("AGENT_OBO_DENIED: PromoteCell is forbidden for AGENT_OBO callers"),
		}
		s.recordAuthzAudit(ctx, p, auth.ActionTaskPromoteCell, "run:"+wfID, fail)
		return nil, connect.NewError(fail.connectCode, fail.err)
	}
	if s.cfg.RunIndex == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("run index is not configured"))
	}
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
	tier := parseMissionTierString(rec.Tier)
	if fail := s.authorizeStrict(ctx, p, auth.AuthzRequest{
		Action:      auth.ActionTaskPromoteCell,
		ResourceID:  wfID,
		Team:        rec.Team,
		TenantID:    rec.TenantID,
		Environment: rec.Environment,
		DataRegion:  rec.DataRegion,
		RepoPath:    rec.RepoPath,
		Tier:        tier,
		Visibility:  rec.Visibility,
	}); fail != nil {
		s.recordAuthzAudit(ctx, p, auth.ActionTaskPromoteCell, "run:"+wfID, fail)
		return nil, connect.NewError(fail.connectCode, fail.err)
	}
	expectedSHA := strings.TrimSpace(req.Msg.GetExpectedHeadSha())
	if s.cfg.UseTemporalUpdates {
		if tu, ok := s.cfg.Controller.(TaskUpdateController); ok && tu != nil {
			resp, updErr := tu.UpdateTaskControl(ctx, wfID, workflows.TaskControlUpdateRequest{
				Action:          "promote_cell",
				CellID:          cellID,
				ExpectedHeadSHA: expectedSHA,
				Actor:           p.ID,
				Reason:          "operator_promote_cell",
			})
			if updErr != nil {
				return nil, mapUpdateError(updErr)
			}
			s.recordAuthzAudit(ctx, p, auth.ActionTaskPromoteCell, "run:"+wfID, nil)
			return connect.NewResponse(&convergev1.PromoteCellResponse{
				Applied: resp.Accepted,
				Snapshot: &convergev1.TaskStateSnapshot{
					RunId:    rec.RunID,
					RepoPath: rec.RepoPath,
					State:    resp.State,
					HeadSha:  resp.HeadSHA,
					Attempts: int32(resp.Attempt),
				},
			}), nil
		}
	}
	if promoter, ok := s.cfg.Controller.(TaskCellPromoter); ok && promoter != nil {
		if sigErr := promoter.PromoteCell(ctx, wfID, workflows.PromoteCellSignal{
			CellID:          cellID,
			ExpectedHeadSHA: expectedSHA,
			Actor:           p.ID,
		}); sigErr != nil {
			return nil, connect.NewError(connect.CodeInternal, sigErr)
		}
		s.recordAuthzAudit(ctx, p, auth.ActionTaskPromoteCell, "run:"+wfID, nil)
		return connect.NewResponse(&convergev1.PromoteCellResponse{
			Applied: true,
			Snapshot: &convergev1.TaskStateSnapshot{
				RunId:    rec.RunID,
				RepoPath: rec.RepoPath,
				State:    rec.State,
				HeadSha:  rec.HeadSHA,
				Attempts: int32(rec.Attempts),
			},
		}), nil
	}
	return nil, connect.NewError(connect.CodeUnimplemented, errors.New("task controller does not support cell promotion"))
}

// ControlTask pauses or resumes a mission-scoped or standalone RepoTaskWorkflow.
func (s *Server) ControlTask(ctx context.Context, req *connect.Request[convergev1.ControlTaskRequest]) (*connect.Response[convergev1.ControlTaskResponse], error) {
	p, err := s.authenticateConnect(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	act := strings.ToLower(strings.TrimSpace(req.Msg.GetAction()))
	var authAction auth.Action
	switch act {
	case "pause":
		authAction = auth.ActionTaskPause
	case "resume":
		authAction = auth.ActionTaskSteer
	default:
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("action must be pause or resume"))
	}
	reason := strings.TrimSpace(req.Msg.GetReason())
	if reason != "" {
		if dlpHits, dlpErr := s.checkDLPText(ctx, reason); dlpErr != nil || len(dlpHits) > 0 {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("reason rejected by DLP policy (%s)", strings.Join(dlpHits, ",")))
		}
	}
	instr := strings.TrimSpace(req.Msg.GetInstructions())
	if instr != "" {
		if dlpHits, dlpErr := s.checkDLPText(ctx, instr); dlpErr != nil || len(dlpHits) > 0 {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("instructions rejected by DLP policy (%s)", strings.Join(dlpHits, ",")))
		}
	}

	wfID := strings.TrimSpace(req.Msg.GetWorkflowId())
	missionID := strings.TrimSpace(req.Msg.GetMissionId())
	if missionID == "" && wfID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("mission_id or workflow_id is required"))
	}

	if missionID != "" {
		m, scope, cerr := s.loadScopedMission(ctx, p, auth.ActionMissionRead, missionID)
		if cerr != nil {
			return nil, cerr
		}
		if cerr := s.checkMissionMutation(ctx, p, authAction, m, parseMissionTierString(m.Tier), m.CreatedBy); cerr != nil {
			return nil, cerr
		}
		if wfID != "" && wfID != m.WorkflowID && s.cfg.RunIndex != nil {
			runRec, runErr := s.cfg.RunIndex.GetRun(ctx, scope, wfID)
			if runErr != nil {
				if errors.Is(runErr, index.ErrNotFound) {
					return nil, connect.NewError(connect.CodeNotFound, errors.New("task not found"))
				}
				return nil, connect.NewError(connect.CodeInternal, runErr)
			}
			if runRec.MissionID != m.MissionID {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("task not found"))
			}
	preserveCheckpoint := req.Msg.GetPreserveCheckpoint()
	keepWIP := req.Msg.GetKeepWip()
	if s.cfg.UseTemporalUpdates {
				if tu, ok := s.cfg.Controller.(TaskUpdateController); ok && tu != nil {
					if _, err := tu.UpdateTaskControl(ctx, wfID, workflows.TaskControlUpdateRequest{
						Action:             act,
						Reason:             reason,
						Actor:              p.ID,
						Instructions:       instr,
						ExpectedHeadSHA:    strings.TrimSpace(req.Msg.GetExpectedHeadSha()),
						PreserveCheckpoint: preserveCheckpoint,
						KeepWIP:            keepWIP,
					}); err != nil {
						return nil, mapUpdateError(err)
					}
					s.setPauseBrakeBestEffort(ctx, runRec.RunID, wfID, act == "pause")
					s.recordAuthzAudit(ctx, p, authAction, "run:"+wfID, nil)
					var pbSnap *convergev1.TaskStateSnapshot
					if snap, qErr := s.cfg.Controller.QueryTaskState(ctx, wfID); qErr == nil {
						pbSnap = TaskStateSnapshotToProto(snap)
					}
					return connect.NewResponse(&convergev1.ControlTaskResponse{Applied: true, Snapshot: pbSnap}), nil
				}
			}
			if tc, ok := s.cfg.Controller.(TaskController); ok && tc != nil {
				if act == "pause" {
					if pwc, ok := s.cfg.Controller.(interface {
						PauseTaskWithCheckpoint(ctx context.Context, workflowID, reason, actor string, preserveCheckpoint bool) error
					}); ok && pwc != nil {
						err = pwc.PauseTaskWithCheckpoint(ctx, wfID, reason, p.ID, preserveCheckpoint)
					} else {
						err = tc.PauseTask(ctx, wfID, reason, p.ID)
					}
				} else {
					err = tc.ResumeTask(ctx, wfID, workflows.ResumeSignal{
						Reason:          reason,
						Actor:           p.ID,
						Instructions:    instr,
						ExpectedHeadSHA: strings.TrimSpace(req.Msg.GetExpectedHeadSha()),
						KeepWIP:         keepWIP,
					})
				}
				if err != nil {
					return nil, connect.NewError(connect.CodeInternal, err)
				}
				s.setPauseBrakeBestEffort(ctx, runRec.RunID, wfID, act == "pause")
				s.recordAuthzAudit(ctx, p, authAction, "run:"+wfID, nil)
				var pbSnap *convergev1.TaskStateSnapshot
				if snap, qErr := s.cfg.Controller.QueryTaskState(ctx, wfID); qErr == nil {
					pbSnap = TaskStateSnapshotToProto(snap)
				}
				return connect.NewResponse(&convergev1.ControlTaskResponse{Applied: true, Snapshot: pbSnap}), nil
			}
		}
		if s.cfg.MissionController != nil && m.WorkflowID != "" {
			if s.cfg.UseTemporalUpdates {
				if mu, ok := s.cfg.MissionController.(MissionUpdateController); ok && mu != nil {
					if _, err := mu.UpdateMissionControl(ctx, m.WorkflowID, workflows.MissionControlUpdateRequest{
						Action:          act,
						Reason:          reason,
						Actor:           p.ID,
						CallerKind:      string(p.Kind),
						CallerChannel:   string(p.Channel),
						Instructions:    instr,
						ExpectedHeadSHA: strings.TrimSpace(req.Msg.GetExpectedHeadSha()),
					}); err != nil {
						return nil, mapUpdateError(err)
					}
					s.setPauseBrakeBestEffort(ctx, "", wfID, act == "pause")
					s.recordAuthzAudit(ctx, p, authAction, "mission:"+m.MissionID, nil)
					return connect.NewResponse(&convergev1.ControlTaskResponse{Applied: true}), nil
				}
			}
			sigName := workflows.SignalMissionPause
			if act == "resume" {
				sigName = workflows.SignalMissionResume
			}
			if err := s.cfg.MissionController.SignalMission(ctx, m.WorkflowID, sigName, workflows.MissionControlSignal{
				Reason:        reason,
				Actor:         p.ID,
				CallerKind:    string(p.Kind),
				CallerChannel: string(p.Channel),
			}); err != nil {
				return nil, connect.NewError(connect.CodeInternal, err)
			}
		}
		s.setPauseBrakeBestEffort(ctx, "", wfID, act == "pause")
		s.recordAuthzAudit(ctx, p, authAction, "mission:"+m.MissionID, nil)
		return connect.NewResponse(&convergev1.ControlTaskResponse{Applied: true}), nil
	}

	// Standalone workflow_id path.
	if s.cfg.RunIndex == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("run index is not configured"))
	}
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
	if fail := s.authorizeStrict(ctx, p, auth.AuthzRequest{
		Action:      authAction,
		ResourceID:  wfID,
		Team:        rec.Team,
		TenantID:    rec.TenantID,
		Environment: rec.Environment,
		DataRegion:  rec.DataRegion,
		RepoPath:    rec.RepoPath,
		Tier:        parseMissionTierString(rec.Tier),
		Visibility:  rec.Visibility,
	}); fail != nil {
		s.recordAuthzAudit(ctx, p, authAction, "run:"+wfID, fail)
		return nil, connect.NewError(fail.connectCode, fail.err)
	}
	preserveCheckpoint := req.Msg.GetPreserveCheckpoint()
	keepWIP := req.Msg.GetKeepWip()
	if s.cfg.UseTemporalUpdates {
		if tu, ok := s.cfg.Controller.(TaskUpdateController); ok && tu != nil {
			if _, err := tu.UpdateTaskControl(ctx, wfID, workflows.TaskControlUpdateRequest{
				Action:             act,
				Reason:             reason,
				Actor:              p.ID,
				Instructions:       instr,
				ExpectedHeadSHA:    strings.TrimSpace(req.Msg.GetExpectedHeadSha()),
				PreserveCheckpoint: preserveCheckpoint,
				KeepWIP:            keepWIP,
			}); err != nil {
				return nil, mapUpdateError(err)
			}
			s.setPauseBrakeBestEffort(ctx, rec.RunID, wfID, act == "pause")
			s.recordAuthzAudit(ctx, p, authAction, "run:"+wfID, nil)
			var pbSnap *convergev1.TaskStateSnapshot
			if snap, qErr := s.cfg.Controller.QueryTaskState(ctx, wfID); qErr == nil {
				pbSnap = TaskStateSnapshotToProto(snap)
			}
			return connect.NewResponse(&convergev1.ControlTaskResponse{Applied: true, Snapshot: pbSnap}), nil
		}
	}
	tc, ok := s.cfg.Controller.(TaskController)
	if !ok || tc == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("task controller does not support pause/resume"))
	}
	if act == "pause" {
		if pwc, ok := s.cfg.Controller.(interface {
			PauseTaskWithCheckpoint(ctx context.Context, workflowID, reason, actor string, preserveCheckpoint bool) error
		}); ok && pwc != nil {
			err = pwc.PauseTaskWithCheckpoint(ctx, wfID, reason, p.ID, preserveCheckpoint)
		} else {
			err = tc.PauseTask(ctx, wfID, reason, p.ID)
		}
	} else {
		err = tc.ResumeTask(ctx, wfID, workflows.ResumeSignal{
			Reason:          reason,
			Actor:           p.ID,
			Instructions:    instr,
			ExpectedHeadSHA: strings.TrimSpace(req.Msg.GetExpectedHeadSha()),
			KeepWIP:         keepWIP,
		})
	}
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	s.setPauseBrakeBestEffort(ctx, rec.RunID, wfID, act == "pause")
	s.recordAuthzAudit(ctx, p, authAction, "run:"+wfID, nil)
	var pbSnap *convergev1.TaskStateSnapshot
	if snap, qErr := s.cfg.Controller.QueryTaskState(ctx, wfID); qErr == nil {
		pbSnap = TaskStateSnapshotToProto(snap)
	}
	return connect.NewResponse(&convergev1.ControlTaskResponse{Applied: true, Snapshot: pbSnap}), nil
}

func (s *Server) setPauseBrakeBestEffort(ctx context.Context, runID, fallbackWFID string, paused bool) {
	if s.cfg.RunPauseBrake == nil {
		return
	}
	brakeRunID := strings.TrimSpace(runID)
	if brakeRunID == "" {
		brakeRunID = strings.TrimSpace(fallbackWFID)
	}
	if brakeRunID == "" {
		return
	}
	_ = s.cfg.RunPauseBrake.SetRunPaused(ctx, brakeRunID, paused)
}

// ControlRollout enforces WEB_INTERACTIVE + fresh-auth + CSRF to pause, resume, or abort a mission or standalone rollout.
func (s *Server) ControlRollout(ctx context.Context, req *connect.Request[convergev1.ControlRolloutRequest]) (*connect.Response[convergev1.ControlRolloutResponse], error) {
	p, err := s.authenticateConnect(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	act := strings.ToLower(strings.TrimSpace(req.Msg.GetAction()))
	switch act {
	case "pause", "resume", "abort":
	default:
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("action must be pause, resume, or abort"))
	}
	mode := strings.ToLower(strings.TrimSpace(req.Msg.GetMode()))
	switch mode {
	case "", "drain_and_hold", "freeze_all":
	default:
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("mode must be drain_and_hold or freeze_all"))
	}
	reason := strings.TrimSpace(req.Msg.GetReason())
	if reason != "" {
		if dlpHits, dlpErr := s.checkDLPText(ctx, reason); dlpErr != nil || len(dlpHits) > 0 {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("reason rejected by DLP policy (%s)", strings.Join(dlpHits, ",")))
		}
	}

	if strings.TrimSpace(req.Msg.GetMissionId()) == "" && strings.TrimSpace(req.Msg.GetWorkflowId()) != "" {
		wfID := strings.TrimSpace(req.Msg.GetWorkflowId())
		if fail := s.authorizeStrict(ctx, p, auth.AuthzRequest{
			Action:     auth.ActionFleetControlWave,
			ResourceID: wfID,
		}); fail != nil {
			s.recordAuthzAudit(ctx, p, auth.ActionFleetControlWave, "rollout:"+wfID, fail)
			return nil, connect.NewError(fail.connectCode, fail.err)
		}
		rc, ok := s.cfg.Controller.(RolloutController)
		if !ok || rc == nil {
			return nil, connect.NewError(connect.CodeUnimplemented, errors.New("rollout controller does not support live control"))
		}
		if err := rc.ControlRollout(ctx, wfID, act, workflows.RolloutControlSignal{
			Mode:   mode,
			Reason: reason,
			Actor:  p.ID,
		}); err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
		s.recordAuthzAudit(ctx, p, auth.ActionFleetControlWave, "rollout:"+wfID, nil)
		return connect.NewResponse(&convergev1.ControlRolloutResponse{Applied: true}), nil
	}

	m, _, cerr := s.loadScopedMission(ctx, p, auth.ActionMissionRead, req.Msg.GetMissionId())
	if cerr != nil {
		return nil, cerr
	}
	if cerr := s.checkMissionMutation(ctx, p, auth.ActionFleetControlWave, m, parseMissionTierString(m.Tier), m.CreatedBy); cerr != nil {
		return nil, cerr
	}

	if s.cfg.MissionController != nil && m.WorkflowID != "" {
		if s.cfg.UseTemporalUpdates {
			if mu, ok := s.cfg.MissionController.(MissionUpdateController); ok && mu != nil {
				if _, err := mu.UpdateMissionControl(ctx, m.WorkflowID, workflows.MissionControlUpdateRequest{
					Action:        act,
					Mode:          mode,
					Reason:        reason,
					Actor:         p.ID,
					CallerKind:    string(p.Kind),
					CallerChannel: string(p.Channel),
				}); err != nil {
					return nil, mapUpdateError(err)
				}
				s.recordAuthzAudit(ctx, p, auth.ActionFleetControlWave, "mission:"+m.MissionID, nil)
				return connect.NewResponse(&convergev1.ControlRolloutResponse{
					Applied: true,
					Summary: missionRecordToProto(m),
				}), nil
			}
		}
		switch act {
		case "pause":
			err = s.cfg.MissionController.SignalMission(ctx, m.WorkflowID, workflows.SignalMissionPause, workflows.MissionControlSignal{
				Mode:          mode,
				Reason:        reason,
				Actor:         p.ID,
				CallerKind:    string(p.Kind),
				CallerChannel: string(p.Channel),
			})
		case "resume":
			err = s.cfg.MissionController.SignalMission(ctx, m.WorkflowID, workflows.SignalMissionResume, workflows.MissionControlSignal{
				Reason:        reason,
				Actor:         p.ID,
				CallerKind:    string(p.Kind),
				CallerChannel: string(p.Channel),
			})
		case "abort":
			err = s.cfg.MissionController.SignalMission(ctx, m.WorkflowID, workflows.SignalMissionAbort, workflows.MissionAbortSignal{
				Reason:        reason,
				Actor:         p.ID,
				CallerKind:    string(p.Kind),
				CallerChannel: string(p.Channel),
			})
		}
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
		s.recordAuthzAudit(ctx, p, auth.ActionFleetControlWave, "mission:"+m.MissionID, nil)
		return connect.NewResponse(&convergev1.ControlRolloutResponse{
			Applied: true,
			Summary: missionRecordToProto(m),
		}), nil
	}

	// Fallback for non-Temporal/unstarted missions without a MissionController workflow.
	switch act {
	case "pause":
		m.WaitingOn = "rollout_paused"
	case "resume":
		m.WaitingOn = "execution"
		m.State = workflows.MissionStateExecuting
	case "abort":
		m.WaitingOn = ""
		m.State = workflows.MissionStateAborted
	}
	m.UpdatedAt = time.Now().UTC()
	if err := s.cfg.MissionIndex.UpsertMission(ctx, m); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	s.recordAuthzAudit(ctx, p, auth.ActionFleetControlWave, "mission:"+m.MissionID, nil)
	return connect.NewResponse(&convergev1.ControlRolloutResponse{
		Applied: true,
		Summary: missionRecordToProto(m),
	}), nil
}

// ApproveAndMerge enforces interactive web session, fresh auth, CSRF, non-self-merge, and non-CODEOWNERS opted-in checks.
// When mission_id is omitted and workflow_id is provided, it operates on a standalone indexed run.
func (s *Server) ApproveAndMerge(ctx context.Context, req *connect.Request[convergev1.ApproveAndMergeRequest]) (*connect.Response[convergev1.ApproveAndMergeResponse], error) {
	p, err := s.authenticateConnect(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Msg.GetMissionId()) == "" && strings.TrimSpace(req.Msg.GetWorkflowId()) != "" {
		return s.approveAndMergeStandaloneRun(ctx, p, req.Msg)
	}
	m, scope, cerr := s.loadScopedMission(ctx, p, auth.ActionMissionRead, req.Msg.GetMissionId())
	if cerr != nil {
		return nil, cerr
	}
	comment := strings.TrimSpace(req.Msg.GetComment())
	if comment != "" {
		if dlpHits, dlpErr := s.checkDLPText(ctx, comment); dlpErr != nil || len(dlpHits) > 0 {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("comment rejected by DLP policy (%s)", strings.Join(dlpHits, ",")))
		}
	}
	specs, specErr := s.cfg.MissionIndex.ListSpecVersions(ctx, scope, m.MissionID)
	if specErr != nil {
		return nil, connect.NewError(connect.CodeInternal, specErr)
	}
	authorActor := m.CreatedBy
	if len(specs) > 0 && specs[len(specs)-1].AuthorActor != "" {
		authorActor = specs[len(specs)-1].AuthorActor
	}
	effectiveTier := parseMissionTierString(m.Tier)

	wfID := strings.TrimSpace(req.Msg.GetWorkflowId())
	repoPath := strings.TrimSpace(req.Msg.GetRepoPath())
	if wfID != "" && s.cfg.RunIndex != nil {
		runRec, runErr := s.cfg.RunIndex.GetRun(ctx, scope, wfID)
		if runErr != nil {
			if errors.Is(runErr, index.ErrNotFound) {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("task not found"))
			}
			return nil, connect.NewError(connect.CodeInternal, runErr)
		}
		if runRec.MissionID != m.MissionID {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("task not found"))
		}
		if repoPath == "" {
			repoPath = runRec.RepoPath
		}
	}

	if repoPath != "" {
		if len(m.TargetRepos) > 0 && !slices.Contains(m.TargetRepos, repoPath) {
			return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("repo_path %q is not part of mission target_repos", repoPath))
		}
		repoReq := auth.AuthzRequest{
			Action:        auth.ActionChangeMerge,
			ResourceID:    m.MissionID,
			Team:          m.Team,
			TenantID:      m.TenantID,
			Environment:   m.Environment,
			DataRegion:    m.DataRegion,
			RepoPath:      repoPath,
			Tier:          effectiveTier,
			Visibility:    m.Visibility,
			ProposerActor: authorActor,
			AuthorActor:   authorActor,
		}
		if s.cfg.Directory != nil {
			rs, rsErr := s.cfg.Directory.ResolveRepoScope(ctx, repoPath)
			if rsErr != nil {
				return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("resolve repo scope: %w", rsErr))
			}
			if rs.Team != "" {
				repoReq.Team = rs.Team
			}
			if rs.TenantID != "" {
				repoReq.TenantID = rs.TenantID
			}
			if rs.Environment != "" {
				repoReq.Environment = rs.Environment
			}
			if rs.DataRegion != "" {
				repoReq.DataRegion = rs.DataRegion
			}
			if rs.TierFloor > repoReq.Tier {
				repoReq.Tier = rs.TierFloor
				effectiveTier = rs.TierFloor
			}
		}
		if fail := s.authorizeStrict(ctx, p, repoReq); fail != nil {
			s.recordAuthzAudit(ctx, p, auth.ActionChangeMerge, "repo:"+repoPath, fail)
			return nil, connect.NewError(fail.connectCode, fail.err)
		}
	}

	if cerr := s.checkMissionMutation(ctx, p, auth.ActionChangeMerge, m, effectiveTier, authorActor); cerr != nil {
		return nil, cerr
	}
	if isAnyMissionAuthor(m, specs, p) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("SELF_APPROVAL_FORBIDDEN: mission author cannot self-approve merge"))
	}
	expectedHeadSHA := strings.TrimSpace(req.Msg.GetExpectedHeadSha())
	if expectedHeadSHA == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("expected_head_sha is required"))
	}

	var out MergeResult
	if s.cfg.MergeExecutor != nil {
		var err error
		out, err = s.cfg.MergeExecutor.ApproveAndMerge(ctx, MergeRequest{
			MissionID:       m.MissionID,
			WorkflowID:      wfID,
			RepoPath:        repoPath,
			ChangeID:        strings.TrimSpace(req.Msg.GetChangeId()),
			ExpectedHeadSHA: expectedHeadSHA,
			AuthorActor:     authorActor,
			ApproverActor:   p.ID,
			Comment:         comment,
		})
		if err != nil {
			return nil, connect.NewError(connect.CodeFailedPrecondition, err)
		}
	} else {
		out = MergeResult{
			Merged:                   false,
			RequiresManualForgeMerge: true,
			Message:                  "Manual forge merge required: no automated Studio MergeExecutor is configured.",
		}
	}

	if out.Merged {
		m.State = workflows.MissionStateConverged
		m.WaitingOn = ""
		m.UpdatedAt = time.Now().UTC()
		if err := s.cfg.MissionIndex.UpsertMission(ctx, m); err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
		if s.cfg.MissionController != nil && m.WorkflowID != "" {
			if s.cfg.UseTemporalUpdates {
				if mu, ok := s.cfg.MissionController.(MissionUpdateController); ok && mu != nil {
					if _, err := mu.UpdateMissionControl(ctx, m.WorkflowID, workflows.MissionControlUpdateRequest{
						Action:           "approve_and_merge",
						RepoPath:         repoPath,
						TargetWorkflowID: wfID,
						ExpectedHeadSHA:  out.HeadSHA,
						Actor:            p.ID,
						CallerKind:       string(p.Kind),
						CallerChannel:    string(p.Channel),
					}); err != nil {
						return nil, mapUpdateError(err)
					}
					return connect.NewResponse(&convergev1.ApproveAndMergeResponse{
						Merged:                   out.Merged,
						RequiresManualForgeMerge: out.RequiresManualForgeMerge,
						ChangeUrl:                out.ChangeURL,
						Message:                  out.Message,
						Summary:                  missionRecordToProto(m),
					}), nil
				}
			}
			if err := s.cfg.MissionController.SignalMission(ctx, m.WorkflowID, workflows.SignalMissionApproveAndMerge, workflows.MissionApproveAndMergeSignal{
				RepoPath:        repoPath,
				WorkflowID:      wfID,
				ChangeID:        strings.TrimSpace(req.Msg.GetChangeId()),
				ExpectedHeadSHA: out.HeadSHA,
				AuthorActor:     authorActor,
				ApproverActor:   p.ID,
				CallerKind:      string(p.Kind),
				CallerChannel:   string(p.Channel),
			}); err != nil {
				return nil, connect.NewError(connect.CodeInternal, err)
			}
		}
	}

	return connect.NewResponse(&convergev1.ApproveAndMergeResponse{
		Merged:                   out.Merged,
		RequiresManualForgeMerge: out.RequiresManualForgeMerge,
		ChangeUrl:                out.ChangeURL,
		Message:                  out.Message,
		Summary:                  missionRecordToProto(m),
	}), nil
}

func isAnyMissionAuthor(m index.MissionRecord, specs []index.MissionSpecVersionRecord, p auth.Principal) bool {
	if p.MatchesActor(m.CreatedBy) {
		return true
	}
	for _, sp := range specs {
		if p.MatchesActor(sp.AuthorActor) {
			return true
		}
	}
	return false
}

// ListTemplates returns available Converge Studio mission starter templates.
func (s *Server) ListTemplates(ctx context.Context, req *connect.Request[convergev1.ListTemplatesRequest]) (*connect.Response[convergev1.ListTemplatesResponse], error) {
	if s.cfg.MissionIndex == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("mission index is not configured"))
	}
	p, err := s.authenticateConnect(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	scope, err := s.scopedReadScope(ctx, p)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if !scope.GlobalRead && len(scope.ReadableTeams) == 0 && len(scope.ReadableTenants) == 0 {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("FORBIDDEN: principal lacks mission:read scope"))
	}
	all, err := s.cfg.MissionIndex.ListTemplates(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	wantLane := protoToMissionLane(req.Msg.GetLane())
	if req.Msg.GetLane() == convergev1.MissionLane_MISSION_LANE_UNSPECIFIED {
		wantLane = ""
	}
	out := make([]*convergev1.MissionTemplate, 0, len(all))
	for _, tpl := range all {
		if wantLane != "" && tpl.Lane != wantLane {
			continue
		}
		if s.cfg.Directory != nil && len(tpl.TargetRepos) > 0 && !scope.GlobalRead {
			allowed := true
			for _, repo := range tpl.TargetRepos {
				rs, err := s.cfg.Directory.ResolveRepoScope(ctx, repo)
				if err == nil && (rs.Team != "" || rs.TenantID != "" || rs.DataRegion != "") {
					if !index.ScopeAllowsMission(scope, index.MissionRecord{
						DataRegion: rs.DataRegion,
						Team:       rs.Team,
						TenantID:   rs.TenantID,
						Visibility: auth.VisibilityTeamScoped,
					}) {
						allowed = false
						break
					}
				}
			}
			if !allowed {
				continue
			}
		}
		out = append(out, templateToProto(tpl))
	}
	return connect.NewResponse(&convergev1.ListTemplatesResponse{Templates: out}), nil
}

// SaveTemplate validates and persists a Converge Studio starter template.
func (s *Server) SaveTemplate(ctx context.Context, req *connect.Request[convergev1.SaveTemplateRequest]) (*connect.Response[convergev1.SaveTemplateResponse], error) {
	if s.cfg.MissionIndex == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("mission index is not configured"))
	}
	p, err := s.authenticateConnect(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tpl := req.Msg.GetTemplate()
	if tpl == nil || strings.TrimSpace(tpl.GetName()) == "" || strings.TrimSpace(tpl.GetPromptTemplate()) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("template.name and template.prompt_template are required"))
	}
	for _, txt := range []string{tpl.GetName(), tpl.GetDescription(), tpl.GetPromptTemplate()} {
		if hits, dlpErr := s.checkDLPText(ctx, txt); dlpErr != nil || len(hits) > 0 {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("template rejected by DLP policy (%s)", strings.Join(hits, ",")))
		}
	}
	id := strings.TrimSpace(tpl.GetId())
	if id != "" {
		existingList, listErr := s.cfg.MissionIndex.ListTemplates(ctx)
		if listErr != nil {
			return nil, connect.NewError(connect.CodeInternal, listErr)
		}
		for _, ex := range existingList {
			if ex.ID != id {
				continue
			}
			exTier := parseMissionTierString(ex.DefaultTier)
			if len(ex.TargetRepos) == 0 {
				if ex.CreatedBy != "" && !strings.EqualFold(ex.CreatedBy, p.ID) && !slices.Contains(p.GlobalRoles, "platform-admin") {
					return nil, connect.NewError(connect.CodePermissionDenied, errors.New("FORBIDDEN: cannot overwrite template owned by another principal"))
				}
			} else {
				if _, cerr := s.authorizeCreateMissionRepos(ctx, p, "", "", "dev", s.resolveMissionRegion(""), auth.VisibilityTeamScoped, exTier, 0, ex.TargetRepos); cerr != nil {
					return nil, cerr
				}
			}
			break
		}
	}

	repos := tpl.GetTargetRepos()
	if len(repos) == 0 {
		if _, cerr := s.authorizeCreateMissionRepos(ctx, p, "", "", "dev", s.resolveMissionRegion(""), auth.VisibilityTeamScoped, converge.AutonomyTierFromProto(tpl.GetDefaultTier()), 0, nil); cerr != nil {
			return nil, cerr
		}
	} else {
		if _, cerr := s.authorizeCreateMissionRepos(ctx, p, "", "", "dev", s.resolveMissionRegion(""), auth.VisibilityTeamScoped, converge.AutonomyTierFromProto(tpl.GetDefaultTier()), 0, repos); cerr != nil {
			return nil, cerr
		}
		s.recordAuthzAudit(ctx, p, auth.ActionMissionCreate, "template:save", nil)
	}
	now := time.Now().UTC()
	if id == "" {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%d", tpl.GetName(), now.UnixNano())))
		id = "tpl-" + hex.EncodeToString(sum[:8])
	}
	rec := index.MissionTemplateRecord{
		ID:             id,
		Name:           strings.TrimSpace(tpl.GetName()),
		Description:    strings.TrimSpace(tpl.GetDescription()),
		Lane:           protoToMissionLane(tpl.GetLane()),
		DefaultTier:    missionTierToString(converge.AutonomyTierFromProto(tpl.GetDefaultTier())),
		PromptTemplate: strings.TrimSpace(tpl.GetPromptTemplate()),
		TargetRepos:    slices.Clone(tpl.GetTargetRepos()),
		CreatedBy:      p.ID,
		UpdatedAt:      now,
	}
	if err := s.cfg.MissionIndex.SaveTemplate(ctx, rec); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&convergev1.SaveTemplateResponse{Template: templateToProto(rec)}), nil
}

type plannerTurnOutcome struct {
	humanMsg   index.MissionMessageRecord
	plannerMsg index.MissionMessageRecord
	specRec    index.MissionSpecVersionRecord
	payload    storedSpecPayload
}

func (s *Server) applyPlannerTurn(ctx context.Context, m *index.MissionRecord, actor, humanBody, feedback string) (plannerTurnOutcome, error) {
	var out plannerTurnOutcome
	allScope := auth.ReadScope{GlobalRead: true}

	if humanBody != "" {
		msg, err := s.cfg.MissionIndex.AppendMissionMessage(ctx, index.MissionMessageRecord{
			MissionID:    m.MissionID,
			Role:         "human",
			Actor:        actor,
			BodyMarkdown: humanBody,
		})
		if err != nil {
			return out, err
		}
		out.humanMsg = msg
		if s.cfg.MissionStream != nil {
			_ = s.cfg.MissionStream.PublishMission(ctx, m.MissionID, msg)
		}
	}

	sources, err := s.cfg.MissionIndex.ListMissionSources(ctx, allScope, m.MissionID)
	if err != nil {
		return out, err
	}
	msgs, err := s.cfg.MissionIndex.ListMissionMessages(ctx, allScope, m.MissionID, 0, 200)
	if err != nil {
		return out, err
	}
	specs, err := s.cfg.MissionIndex.ListSpecVersions(ctx, allScope, m.MissionID)
	if err != nil {
		return out, err
	}

	var prevVersion int32
	var currentDraft *planner.SpecDraft
	if len(specs) > 0 {
		prev := specs[len(specs)-1]
		prevVersion = prev.Version
		var p storedSpecPayload
		if json.Unmarshal(prev.SpecJSON, &p) == nil {
			p.Draft.Frozen = false
			currentDraft = &p.Draft
		}
	}

	allowMultimodal := residency.AllowMultimodalLLM(s.cfg.Residency)
	planMsgs := make([]planner.PlanMessage, 0, len(msgs))
	for _, mm := range msgs {
		body := mm.BodyMarkdown
		if !allowMultimodal {
			body = scrubMultimodalDataURIs(body)
		}
		planMsgs = append(planMsgs, planner.PlanMessage{
			Role:         mm.Role,
			BodyMarkdown: body,
		})
	}
	ingestSources := make([]ingest.SourceSnapshot, 0, len(sources))
	for _, src := range sources {
		summary := src.SanitizedSummary
		if !allowMultimodal {
			summary = scrubMultimodalDataURIs(summary)
		}
		snap := ingest.SourceSnapshot{
			ID:               src.ID,
			Kind:             ingest.SourceKind(src.Kind),
			CanonicalURI:     src.CanonicalURI,
			ExternalRevision: src.ExternalRevision,
			ContentSHA256:    src.ContentSHA256,
			Title:            src.Title,
			SanitizedSummary: summary,
			FetchedBy:        src.FetchedBy,
			FetchedAt:        src.FetchedAt,
		}
		if !allowMultimodal {
			snap.ArtifactData = nil
			snap.ArtifactContentType = ""
			snap.RawFramedText = scrubMultimodalDataURIs(snap.RawFramedText)
		}
		ingestSources = append(ingestSources, snap)
	}

	planResp, err := s.effectiveSpecPlanner().PlanTurn(ctx, planner.PlanRequest{
		MissionID:     m.MissionID,
		Title:         m.Title,
		Lane:          m.Lane,
		RequestedTier: parseMissionTierString(m.Tier),
		DataRegion:    m.DataRegion,
		Team:          m.Team,
		TenantID:      m.TenantID,
		TargetRepos:   m.TargetRepos,
		Messages:      planMsgs,
		Sources:       ingestSources,
		CurrentDraft:  currentDraft,
		BudgetCents:   m.PlanningBudgetCents,
		Feedback:      feedback,
	})
	if err != nil {
		return out, err
	}
	if err := s.clampPlannerOutput(ctx, m, &planResp); err != nil {
		return out, err
	}

	payload := storedSpecPayload{Draft: planResp.DraftSpec, Plan: planResp.Plan}
	payloadJSON, _ := json.Marshal(payload)
	nextVersion := prevVersion + 1
	specRec := index.MissionSpecVersionRecord{
		MissionID:   m.MissionID,
		Version:     nextVersion,
		SpecSHA256:  planResp.DraftSpec.SpecSHA256,
		SpecJSON:    payloadJSON,
		AuthorActor: actor,
	}
	if err := s.cfg.MissionIndex.SaveSpecVersion(ctx, specRec); err != nil {
		return out, err
	}

	var cardJSON []byte
	if len(planResp.Clarifications) > 0 {
		cardJSON, _ = json.Marshal(planResp.Clarifications)
	}
	plannerMsg, err := s.cfg.MissionIndex.AppendMissionMessage(ctx, index.MissionMessageRecord{
		MissionID:          m.MissionID,
		Role:               "planner",
		Actor:              "converge-planner",
		BodyMarkdown:       planResp.ReplyMarkdown,
		StructuredCardJSON: cardJSON,
	})
	if err != nil {
		return out, err
	}
	if s.cfg.MissionStream != nil {
		_ = s.cfg.MissionStream.PublishMission(ctx, m.MissionID, plannerMsg)
	}

	m.State = workflows.MissionStateClarifying
	m.ActiveSpecVersion = nextVersion
	m.ActiveSpecSHA256 = planResp.DraftSpec.SpecSHA256
	m.PlanningSpendCents += planResp.SpendCents
	m.WaitingOn = "clarification"
	m.UpdatedAt = time.Now().UTC()
	if err := s.cfg.MissionIndex.UpsertMission(ctx, *m); err != nil {
		return out, err
	}

	out.plannerMsg = plannerMsg
	out.specRec = specRec
	out.payload = payload
	return out, nil
}

var multimodalDataURIRe = regexp.MustCompile(`(?i)data:(?:image/[a-z0-9.+-]+|application/pdf|application/octet-stream)(?:;[a-z0-9=.+-]+)*;base64,[A-Za-z0-9+/=_-]+`)

const multimodalRedactedPlaceholder = "[multimodal-content-redacted-by-residency-policy]"

func scrubMultimodalDataURIs(s string) string {
	if s == "" || !strings.Contains(strings.ToLower(s), "data:") {
		return s
	}
	return multimodalDataURIRe.ReplaceAllString(s, multimodalRedactedPlaceholder)
}

func (s *Server) clampPlannerOutput(ctx context.Context, m *index.MissionRecord, resp *planner.PlanResponse) error {
	if resp == nil {
		return nil
	}
	mutated := false

	allowedMissionRepos := make(map[string]bool, len(m.TargetRepos))
	for _, raw := range m.TargetRepos {
		if r := strings.TrimSpace(raw); r != "" {
			allowedMissionRepos[r] = true
		}
	}

	repoAllowed := func(repo string) bool {
		if len(allowedMissionRepos) > 0 {
			return allowedMissionRepos[repo]
		}
		if s.cfg.Residency != nil && s.cfg.Directory != nil {
			rs, err := s.cfg.Directory.ResolveRepoScope(ctx, repo)
			if err != nil {
				return false
			}
			if err := residency.CheckRepoRegion(s.cfg.Residency, rs.DataRegion); err != nil {
				return false
			}
		}
		return true
	}

	// 1. Clamp DraftSpec.TargetRepos.
	filteredRepos := make([]string, 0, len(resp.DraftSpec.TargetRepos))
	seenRepos := make(map[string]bool, len(resp.DraftSpec.TargetRepos))
	for _, raw := range resp.DraftSpec.TargetRepos {
		r := strings.TrimSpace(raw)
		if r == "" || seenRepos[r] {
			mutated = true
			continue
		}
		if !repoAllowed(r) {
			mutated = true
			continue
		}
		seenRepos[r] = true
		filteredRepos = append(filteredRepos, r)
	}
	if len(allowedMissionRepos) > 0 && len(filteredRepos) == 0 {
		filteredRepos = slices.Clone(m.TargetRepos)
		mutated = true
	}
	if !slices.Equal(resp.DraftSpec.TargetRepos, filteredRepos) {
		resp.DraftSpec.TargetRepos = filteredRepos
		mutated = true
	}

	// 2. Clamp Plan.Steps and prune dropped step IDs from DependsOn.
	if len(resp.Plan.Steps) > 0 {
		keptSteps := make([]planner.ExecutionStep, 0, len(resp.Plan.Steps))
		keptIDs := make(map[string]bool, len(resp.Plan.Steps))
		for _, step := range resp.Plan.Steps {
			repo := strings.TrimSpace(step.RepoPath)
			if repo != "" && !repoAllowed(repo) {
				mutated = true
				continue
			}
			keptSteps = append(keptSteps, step)
			if id := strings.TrimSpace(step.StepID); id != "" {
				keptIDs[id] = true
			}
		}
		for i := range keptSteps {
			if len(keptSteps[i].DependsOn) == 0 {
				continue
			}
			deps := make([]string, 0, len(keptSteps[i].DependsOn))
			for _, dep := range keptSteps[i].DependsOn {
				d := strings.TrimSpace(dep)
				if d == "" || !keptIDs[d] {
					mutated = true
					continue
				}
				deps = append(deps, dep)
			}
			if !slices.Equal(keptSteps[i].DependsOn, deps) {
				keptSteps[i].DependsOn = deps
				mutated = true
			}
		}
		if len(keptSteps) != len(resp.Plan.Steps) {
			resp.Plan.Steps = keptSteps
			mutated = true
		}
	}

	// 3. Enforce autonomy tier floor across mission and all referenced repos.
	minTier := parseMissionTierString(m.Tier)
	uniqueRepos := make([]string, 0, len(m.TargetRepos)+len(resp.DraftSpec.TargetRepos)+len(resp.Plan.Steps))
	seenTierRepos := make(map[string]bool)
	addRepo := func(raw string) {
		r := strings.TrimSpace(raw)
		if r == "" || seenTierRepos[r] {
			return
		}
		seenTierRepos[r] = true
		uniqueRepos = append(uniqueRepos, r)
	}
	for _, r := range m.TargetRepos {
		addRepo(r)
	}
	for _, r := range resp.DraftSpec.TargetRepos {
		addRepo(r)
	}
	for _, step := range resp.Plan.Steps {
		addRepo(step.RepoPath)
	}

	if s.cfg.Directory != nil {
		isSovereign := s.cfg.Residency != nil && s.cfg.Residency.Mode == residency.ModeSovereignCell
		for _, repo := range uniqueRepos {
			rs, err := s.cfg.Directory.ResolveRepoScope(ctx, repo)
			if err != nil {
				if isSovereign {
					return fmt.Errorf("resolve repo scope for %s: %w", repo, err)
				}
				continue
			}
			if rs.TierFloor > minTier {
				minTier = rs.TierFloor
			}
		}
	}
	if resp.Plan.EffectiveTier < minTier {
		resp.Plan.EffectiveTier = minTier
		mutated = true
	}
	if resp.Plan.EffectiveTier >= converge.AutonomyTier2MultiRepo && !resp.Plan.RequiresHumanPlanAck {
		resp.Plan.RequiresHumanPlanAck = true
		mutated = true
	}

	// 4. Recompute canonical SpecSHA256 if clamping modified DraftSpec/Plan or hash is empty.
	if mutated || strings.TrimSpace(resp.DraftSpec.SpecSHA256) == "" {
		resp.DraftSpec.SpecSHA256 = planner.ComputeSpecSHA256(resp.DraftSpec, resp.Plan)
	}
	return nil
}

func (s *Server) buildMissionDetail(ctx context.Context, scope auth.ReadScope, missionID string) (*convergev1.MissionDetail, *connect.Error) {
	m, err := s.cfg.MissionIndex.GetMission(ctx, scope, missionID)
	if err != nil {
		if errors.Is(err, index.ErrNotFound) {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("mission not found"))
		}
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	sources, _ := s.cfg.MissionIndex.ListMissionSources(ctx, scope, missionID)
	specs, _ := s.cfg.MissionIndex.ListSpecVersions(ctx, scope, missionID)
	msgs, _ := s.cfg.MissionIndex.ListMissionMessages(ctx, scope, missionID, 0, 200)
	threads, _ := s.cfg.MissionIndex.ListReviewThreads(ctx, scope, missionID)

	detail := &convergev1.MissionDetail{
		Summary: missionRecordToProto(m),
	}
	for _, src := range sources {
		detail.Sources = append(detail.Sources, missionSourceToProto(src))
	}
	for _, sp := range specs {
		var p storedSpecPayload
		_ = json.Unmarshal(sp.SpecJSON, &p)
		detail.SpecVersions = append(detail.SpecVersions, specVersionToProto(sp, p))
	}
	for _, msg := range msgs {
		detail.Messages = append(detail.Messages, missionMessageToProto(msg))
	}
	for _, th := range threads {
		detail.ReviewThreads = append(detail.ReviewThreads, reviewThreadToProto(th))
	}
	if s.cfg.RunIndex != nil {
		if runsPage, err := s.cfg.RunIndex.ListRuns(ctx, scope, index.ListRunsFilter{MissionID: missionID, PageSize: 100}); err == nil {
			for _, r := range runsPage.Runs {
				detail.Runs = append(detail.Runs, runRecordToProto(r))
			}
		}
	}
	return detail, nil
}

func defaultFactorySpecPreview(m index.MissionRecord, payload storedSpecPayload) *convergev1.FactoryRunSpec {
	dag := make([]*convergev1.RepoStep, 0, len(payload.Plan.Steps))
	idToRepo := make(map[string]string, len(payload.Plan.Steps))
	for _, st := range payload.Plan.Steps {
		idToRepo[st.StepID] = st.RepoPath
	}
	for _, st := range payload.Plan.Steps {
		var deps []string
		for _, d := range st.DependsOn {
			if r, ok := idToRepo[d]; ok {
				deps = append(deps, r)
			} else {
				deps = append(deps, d)
			}
		}
		dag = append(dag, &convergev1.RepoStep{
			RepoPath:           st.RepoPath,
			DependsOn:          deps,
			RequiredProofKinds: slices.Clone(st.RequiredProofKinds),
		})
	}
	criteria := make([]*convergev1.AcceptanceCriterion, 0, len(payload.Plan.Criteria))
	for _, c := range payload.Plan.Criteria {
		criteria = append(criteria, &convergev1.AcceptanceCriterion{
			Id:                 c.ID,
			Description:        c.Description,
			RequiredProofKinds: slices.Clone(c.RequiredProofKinds),
		})
	}
	return &convergev1.FactoryRunSpec{
		Order: &convergev1.WorkOrder{
			RunId:         "run-" + m.MissionID,
			Tier:          converge.AutonomyTierToProto(payload.Plan.EffectiveTier),
			Priority:      converge.PriorityToProto(parseMissionPriorityString(m.Priority)),
			Team:          m.Team,
			TargetRepos:   slices.Clone(m.TargetRepos),
			IntentSummary: payload.Draft.ProblemStatement,
			DataRegion:    m.DataRegion,
			Environment:   m.Environment,
			TenantId:      m.TenantID,
			MissionId:     m.MissionID,
		},
		Plan: &convergev1.ExecutionPlan{
			EffectiveTier:        converge.AutonomyTierToProto(payload.Plan.EffectiveTier),
			RequiresHumanPlanAck: payload.Plan.RequiresHumanPlanAck,
			Dag:                  dag,
			Criteria:             criteria,
		},
		Concurrency: 4,
	}
}

func protoToMissionLane(l convergev1.MissionLane) string {
	switch l {
	case convergev1.MissionLane_MISSION_LANE_FAST:
		return "FAST"
	case convergev1.MissionLane_MISSION_LANE_HIGH_ASSURANCE:
		return "HIGH_ASSURANCE"
	default:
		return "SPEC"
	}
}

func missionLaneToProto(s string) convergev1.MissionLane {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "FAST":
		return convergev1.MissionLane_MISSION_LANE_FAST
	case "HIGH_ASSURANCE":
		return convergev1.MissionLane_MISSION_LANE_HIGH_ASSURANCE
	case "SPEC":
		return convergev1.MissionLane_MISSION_LANE_SPEC
	default:
		return convergev1.MissionLane_MISSION_LANE_UNSPECIFIED
	}
}

func protoToMissionState(s convergev1.MissionState) string {
	switch s {
	case convergev1.MissionState_MISSION_STATE_DRAFT:
		return workflows.MissionStateDraft
	case convergev1.MissionState_MISSION_STATE_CLARIFYING:
		return workflows.MissionStateClarifying
	case convergev1.MissionState_MISSION_STATE_READY_FOR_BUILD:
		return workflows.MissionStateReadyForBuild
	case convergev1.MissionState_MISSION_STATE_PLAN_REVIEW:
		return workflows.MissionStatePlanReview
	case convergev1.MissionState_MISSION_STATE_EXECUTING:
		return workflows.MissionStateExecuting
	case convergev1.MissionState_MISSION_STATE_REVIEWING:
		return workflows.MissionStateReviewing
	case convergev1.MissionState_MISSION_STATE_CONVERGED:
		return workflows.MissionStateConverged
	case convergev1.MissionState_MISSION_STATE_ABORTED:
		return workflows.MissionStateAborted
	default:
		return ""
	}
}

func missionStateToProto(s string) convergev1.MissionState {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case workflows.MissionStateDraft:
		return convergev1.MissionState_MISSION_STATE_DRAFT
	case workflows.MissionStateClarifying:
		return convergev1.MissionState_MISSION_STATE_CLARIFYING
	case workflows.MissionStateReadyForBuild:
		return convergev1.MissionState_MISSION_STATE_READY_FOR_BUILD
	case workflows.MissionStatePlanReview:
		return convergev1.MissionState_MISSION_STATE_PLAN_REVIEW
	case workflows.MissionStateExecuting:
		return convergev1.MissionState_MISSION_STATE_EXECUTING
	case workflows.MissionStateReviewing:
		return convergev1.MissionState_MISSION_STATE_REVIEWING
	case workflows.MissionStateConverged:
		return convergev1.MissionState_MISSION_STATE_CONVERGED
	case workflows.MissionStateAborted:
		return convergev1.MissionState_MISSION_STATE_ABORTED
	default:
		return convergev1.MissionState_MISSION_STATE_UNSPECIFIED
	}
}

func parseMissionTierString(s string) converge.AutonomyTier {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "tier_0", "tier_0_automated", "0":
		return converge.AutonomyTier0Automated
	case "tier_1", "tier_1_scoped", "1":
		return converge.AutonomyTier1Scoped
	case "tier_2", "tier_2_multi_repo", "2":
		return converge.AutonomyTier2MultiRepo
	case "tier_3", "tier_3_high_assurance", "3":
		return converge.AutonomyTier3HighAssurance
	default:
		return converge.AutonomyTierUnspecified
	}
}

func missionTierToString(t converge.AutonomyTier) string {
	switch t {
	case converge.AutonomyTier0Automated:
		return "tier_0_automated"
	case converge.AutonomyTier1Scoped:
		return "tier_1_scoped"
	case converge.AutonomyTier2MultiRepo:
		return "tier_2_multi_repo"
	case converge.AutonomyTier3HighAssurance:
		return "tier_3_high_assurance"
	default:
		return ""
	}
}

func parseMissionPriorityString(s string) converge.Priority {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "p0", "p0_security":
		return converge.PriorityP0Security
	case "p1", "p1_fleet":
		return converge.PriorityP1Fleet
	case "p2", "p2_product":
		return converge.PriorityP2Product
	case "p3", "p3_backlog":
		return converge.PriorityP3Backlog
	default:
		return converge.PriorityUnspecified
	}
}

func missionPriorityToString(p converge.Priority) string {
	switch p {
	case converge.PriorityP0Security:
		return "p0_security"
	case converge.PriorityP1Fleet:
		return "p1_fleet"
	case converge.PriorityP2Product:
		return "p2_product"
	case converge.PriorityP3Backlog:
		return "p3_backlog"
	default:
		return ""
	}
}

func missionRecordToProto(m index.MissionRecord) *convergev1.MissionSummary {
	return &convergev1.MissionSummary{
		MissionId:           m.MissionID,
		DataRegion:          m.DataRegion,
		Team:                m.Team,
		Environment:         m.Environment,
		TenantId:            m.TenantID,
		Visibility:          m.Visibility,
		Lane:                missionLaneToProto(m.Lane),
		State:               missionStateToProto(m.State),
		Tier:                converge.AutonomyTierToProto(parseMissionTierString(m.Tier)),
		Priority:            converge.PriorityToProto(parseMissionPriorityString(m.Priority)),
		Title:               m.Title,
		TargetRepos:         slices.Clone(m.TargetRepos),
		WaitingOn:           m.WaitingOn,
		ActiveSpecVersion:   m.ActiveSpecVersion,
		ActiveSpecSha256:    m.ActiveSpecSHA256,
		WorkflowId:          m.WorkflowID,
		CreatedBy:           m.CreatedBy,
		PlanningBudgetCents: m.PlanningBudgetCents,
		PlanningSpendCents:  m.PlanningSpendCents,
		ExecutionSpendCents: m.ExecutionSpendCents,
		ContentRedacted:     m.ContentRedacted,
		CreatedAt:           timestamppb.New(m.CreatedAt),
		UpdatedAt:           timestamppb.New(m.UpdatedAt),
	}
}

func missionSourceToProto(s index.MissionSourceRecord) *convergev1.SourceAttachment {
	return &convergev1.SourceAttachment{
		Id:               s.ID,
		MissionId:        s.MissionID,
		Kind:             s.Kind,
		CanonicalUri:     s.CanonicalURI,
		ExternalRevision: s.ExternalRevision,
		ContentSha256:    s.ContentSHA256,
		Title:            s.Title,
		SanitizedSummary: s.SanitizedSummary,
		ArtifactId:       s.ArtifactID,
		DriftDetected:    s.DriftDetected,
		FetchedBy:        s.FetchedBy,
		FetchedAt:        timestamppb.New(s.FetchedAt),
	}
}

func clarificationToProto(q planner.ClarificationQuestion) *convergev1.ClarificationQuestion {
	opts := make([]*convergev1.ClarificationOption, 0, len(q.Options))
	for _, o := range q.Options {
		opts = append(opts, &convergev1.ClarificationOption{
			Id:          o.ID,
			Label:       o.Label,
			Description: o.Description,
			Recommended: o.Recommended,
		})
	}
	return &convergev1.ClarificationQuestion{
		Id:               q.ID,
		Prompt:           q.Prompt,
		Options:          opts,
		SelectedOptionId: q.SelectedOptionID,
		FreeTextAnswer:   q.FreeTextAnswer,
		Answered:         q.Answered,
	}
}

func specVersionToProto(sp index.MissionSpecVersionRecord, p storedSpecPayload) *convergev1.SpecVersion {
	steps := make([]*convergev1.ExecutionStep, 0, len(p.Plan.Steps))
	for _, st := range p.Plan.Steps {
		steps = append(steps, &convergev1.ExecutionStep{
			StepId:             st.StepID,
			RepoPath:           st.RepoPath,
			DependsOn:          slices.Clone(st.DependsOn),
			RequiredProofKinds: slices.Clone(st.RequiredProofKinds),
			Command:            st.Command,
			Summary:            st.Summary,
		})
	}
	criteria := make([]*convergev1.AcceptanceCriterion, 0, len(p.Plan.Criteria))
	for _, c := range p.Plan.Criteria {
		criteria = append(criteria, &convergev1.AcceptanceCriterion{
			Id:                 c.ID,
			Description:        c.Description,
			RequiredProofKinds: slices.Clone(c.RequiredProofKinds),
		})
	}
	out := &convergev1.SpecVersion{
		MissionId:  sp.MissionID,
		Version:    sp.Version,
		SpecSha256: sp.SpecSHA256,
		Draft: &convergev1.SpecDraft{
			ProblemStatement: p.Draft.ProblemStatement,
			NonGoals:         slices.Clone(p.Draft.NonGoals),
			Constraints:      slices.Clone(p.Draft.Constraints),
			TargetRepos:      slices.Clone(p.Draft.TargetRepos),
			SpecSha256:       p.Draft.SpecSHA256,
			Frozen:           p.Draft.Frozen,
		},
		Plan: &convergev1.MissionPlan{
			EffectiveTier:          converge.AutonomyTierToProto(p.Plan.EffectiveTier),
			RequiresHumanPlanAck:   p.Plan.RequiresHumanPlanAck,
			Steps:                  steps,
			Criteria:               criteria,
			EstimatedSpendCentsUsd: p.Plan.EstimatedSpendCentsUSD,
		},
		AuthorActor: sp.AuthorActor,
		ApprovedBy:  sp.ApprovedBy,
	}
	if sp.ApprovedAt != nil && !sp.ApprovedAt.IsZero() {
		out.ApprovedAt = timestamppb.New(*sp.ApprovedAt)
	}
	return out
}

func missionMessageToProto(msg index.MissionMessageRecord) *convergev1.MissionMessage {
	var qs []planner.ClarificationQuestion
	if len(msg.StructuredCardJSON) > 0 {
		_ = json.Unmarshal(msg.StructuredCardJSON, &qs)
	}
	pqs := make([]*convergev1.ClarificationQuestion, 0, len(qs))
	for _, q := range qs {
		pqs = append(pqs, clarificationToProto(q))
	}
	return &convergev1.MissionMessage{
		Id:             msg.ID,
		MissionId:      msg.MissionID,
		Seq:            msg.Seq,
		Role:           msg.Role,
		Actor:          msg.Actor,
		BodyMarkdown:   msg.BodyMarkdown,
		Clarifications: pqs,
		CreatedAt:      timestamppb.New(msg.CreatedAt),
	}
}

func reviewThreadToProto(th index.ReviewThreadRecord) *convergev1.ReviewThread {
	return &convergev1.ReviewThread{
		Id:          th.ID,
		MissionId:   th.MissionID,
		WorkflowId:  th.WorkflowID,
		AnchorKind:  th.AnchorKind,
		AnchorRef:   th.AnchorRef,
		AuthorActor: th.AuthorActor,
		Body:        th.Body,
		Status:      th.Status,
		CreatedAt:   timestamppb.New(th.CreatedAt),
	}
}

func templateToProto(tpl index.MissionTemplateRecord) *convergev1.MissionTemplate {
	return &convergev1.MissionTemplate{
		Id:             tpl.ID,
		Name:           tpl.Name,
		Description:    tpl.Description,
		Lane:           missionLaneToProto(tpl.Lane),
		DefaultTier:    converge.AutonomyTierToProto(parseMissionTierString(tpl.DefaultTier)),
		PromptTemplate: tpl.PromptTemplate,
		TargetRepos:    slices.Clone(tpl.TargetRepos),
		CreatedBy:      tpl.CreatedBy,
		UpdatedAt:      timestamppb.New(tpl.UpdatedAt),
	}
}
