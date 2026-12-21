package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/index"
	"github.com/divergedev/converge/pkg/workflows"
	sdkclient "go.temporal.io/sdk/client"
	"go.temporal.io/sdk/temporal"
)

type stubLiveTaskCtrl struct {
	paused  []string
	resumed []workflows.ResumeSignal
	steered []workflows.TaskSteerSignal
	rollout []struct {
		wfID   string
		action string
		sig    workflows.RolloutControlSignal
	}
}

func (s *stubLiveTaskCtrl) StartRepoTask(context.Context, workflows.RepoTaskInput) (sdkclient.WorkflowRun, error) {
	return nil, nil
}
func (s *stubLiveTaskCtrl) StartFleetRollout(context.Context, workflows.FleetRolloutInput) (sdkclient.WorkflowRun, error) {
	return nil, nil
}
func (s *stubLiveTaskCtrl) StartFactoryRun(context.Context, workflows.FactoryRunInput) (sdkclient.WorkflowRun, error) {
	return nil, nil
}
func (s *stubLiveTaskCtrl) QueryTaskState(context.Context, string) (workflows.TaskStateSnapshot, error) {
	return workflows.TaskStateSnapshot{RunID: "r1", RepoPath: "acme/svc", State: "PAUSED", PausedFrom: "BUILDING"}, nil
}
func (s *stubLiveTaskCtrl) QueryRolloutState(context.Context, string) (workflows.RolloutStateSnapshot, error) {
	return workflows.RolloutStateSnapshot{}, nil
}
func (s *stubLiveTaskCtrl) AbortTask(context.Context, string, string, string) error { return nil }
func (s *stubLiveTaskCtrl) PauseTask(_ context.Context, wfID, _, _ string) error {
	s.paused = append(s.paused, wfID)
	return nil
}
func (s *stubLiveTaskCtrl) ResumeTask(_ context.Context, _ string, sig workflows.ResumeSignal) error {
	s.resumed = append(s.resumed, sig)
	return nil
}
func (s *stubLiveTaskCtrl) SteerTask(_ context.Context, _ string, sig workflows.TaskSteerSignal) error {
	s.steered = append(s.steered, sig)
	return nil
}
func (s *stubLiveTaskCtrl) ControlRollout(_ context.Context, wfID, action string, sig workflows.RolloutControlSignal) error {
	s.rollout = append(s.rollout, struct {
		wfID   string
		action string
		sig    workflows.RolloutControlSignal
	}{wfID: wfID, action: action, sig: sig})
	return nil
}

type staticPrincipalAuth struct {
	p auth.Principal
}

func (a staticPrincipalAuth) Authenticate(context.Context, *http.Request) (auth.Principal, error) {
	return a.p, nil
}

func TestLiveControl_StandaloneAndAGENTOBOGuardrails(t *testing.T) {
	mem := index.NewMemoryStore()
	t.Cleanup(func() { _ = mem.Close() })
	now := time.Now().UTC()
	_ = mem.UpsertRun(t.Context(), index.RunRecord{
		WorkflowID: "converge-task-r1",
		RunID:      "r1",
		Team:       "platform",
		DataRegion: "us",
		Tier:       "tier_1_scoped",
		RepoPath:   "acme/svc",
		Visibility: auth.VisibilityTeamScoped,
		State:      "BUILDING",
		CreatedAt:  now,
		UpdatedAt:  now,
	})
	_ = mem.UpsertRun(t.Context(), index.RunRecord{
		WorkflowID: "converge-task-t2",
		RunID:      "t2",
		Team:       "platform",
		DataRegion: "us",
		Tier:       "tier_2_multi_repo",
		RepoPath:   "acme/svc",
		Visibility: auth.VisibilityTeamScoped,
		State:      "BUILDING",
		CreatedAt:  now,
		UpdatedAt:  now,
	})

	ctrl := &stubLiveTaskCtrl{}
	mCtrl := &stubMissionCtrl{}
	pol, err := auth.NewPolicyEngine(auth.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(Config{
		Authenticator:     staticPrincipalAuth{p: auth.Principal{ID: "eng@example.com", Kind: auth.PrincipalHuman, Channel: auth.ChannelCLIJWT, ScopedRoles: map[string]string{"team:platform": "engineer"}, GlobalRoles: []string{"factory-fleet-operator"}}},
		Authorizer:        pol,
		Controller:        ctrl,
		MissionController: mCtrl,
		RunIndex:          mem,
		MissionIndex:      mem,
	})

	// 1. Standalone ControlTask pause/resume via CLI_JWT.
	if resp, err := srv.ControlTask(t.Context(), connect.NewRequest(&convergev1.ControlTaskRequest{
		WorkflowId: "converge-task-r1",
		Action:     "pause",
		Reason:     "operator_pause",
	})); err != nil || !resp.Msg.GetApplied() || resp.Msg.GetSnapshot().GetPausedFrom() != "BUILDING" {
		t.Fatalf("ControlTask pause failed: resp=%v err=%v", resp, err)
	}
	if _, err := srv.ControlTask(t.Context(), connect.NewRequest(&convergev1.ControlTaskRequest{
		WorkflowId:   "converge-task-r1",
		Action:       "resume",
		Instructions: "add retry backoff",
	})); err != nil {
		t.Fatalf("ControlTask resume failed: %v", err)
	}
	if len(ctrl.paused) != 1 || len(ctrl.resumed) != 1 {
		t.Fatalf("expected 1 pause & 1 resume, got paused=%v resumed=%v", ctrl.paused, ctrl.resumed)
	}

	// 2. Standalone SteerTask allowed for human CLI.
	if _, err := srv.SteerTask(t.Context(), connect.NewRequest(&convergev1.SteerTaskRequest{
		WorkflowId:     "converge-task-r1",
		Instructions:   "fix edge case",
		PreemptCurrent: true,
	})); err != nil {
		t.Fatalf("human SteerTask failed: %v", err)
	}
	if len(ctrl.steered) != 1 || !ctrl.steered[0].PreemptCurrent {
		t.Fatalf("expected preempt steer recorded, got %+v", ctrl.steered)
	}

	// 3. AGENT_OBO via MCP bridge: denied pause, denied preempt_current=true, denied Tier 2 steer, allowed Tier 1 non-preempting steer.
	oboCtx := auth.WithPrincipal(t.Context(), auth.Principal{
		ID:               "eng@example.com",
		Kind:             auth.PrincipalHuman,
		Channel:          auth.ChannelAgentOBO,
		DelegatedByAgent: "mcp",
		ScopedRoles:      map[string]string{"team:platform": "engineer"},
	})
	bridge := srv.MCPHandler("")
	if _, err := bridge.ControlTask(oboCtx, &convergev1.ControlTaskRequest{
		WorkflowId: "converge-task-r1",
		Action:     "pause",
	}); err == nil || connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected AGENT_OBO ControlTask(pause) denied, got %v", err)
	}
	if _, err := bridge.SteerTask(oboCtx, &convergev1.SteerTaskRequest{
		WorkflowId:     "converge-task-r1",
		Instructions:   "interrupt now",
		PreemptCurrent: true,
	}); err == nil || connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected AGENT_OBO preempt steer denied, got %v", err)
	}
	if _, err := bridge.SteerTask(oboCtx, &convergev1.SteerTaskRequest{
		WorkflowId:   "converge-task-t2",
		Instructions: "steer tier 2",
	}); err == nil || connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected AGENT_OBO tier 2 steer denied, got %v", err)
	}
	if _, err := bridge.SteerTask(oboCtx, &convergev1.SteerTaskRequest{
		WorkflowId:   "converge-task-r1",
		Instructions: "queue tier 1 note",
	}); err != nil {
		t.Fatalf("expected AGENT_OBO tier 1 non-preempting steer allowed, got %v", err)
	}

	// 4. ControlRollout signals MissionWorkflow instead of overwriting MissionIndex directly.
	_ = mem.UpsertMission(t.Context(), index.MissionRecord{
		MissionID:  "m-live-1",
		WorkflowID: "wf-m-live-1",
		Team:       "platform",
		DataRegion: "us",
		Visibility: auth.VisibilityTeamScoped,
		Tier:       "tier_1_scoped",
		State:      workflows.MissionStateExecuting,
		WaitingOn:  "execution",
		CreatedBy:  "alice@example.com",
		CreatedAt:  now,
		UpdatedAt:  now,
	})
	webSrv := NewServer(Config{
		Authenticator: staticPrincipalAuth{p: auth.Principal{
			ID:          "op@example.com",
			Kind:        auth.PrincipalHuman,
			Channel:     auth.ChannelWebInteractive,
			AuthTime:    now,
			GlobalRoles: []string{"factory-fleet-operator"},
			ScopedRoles: map[string]string{"team:platform": "lead"},
		}},
		Authorizer:        pol,
		Controller:        ctrl,
		MissionController: mCtrl,
		RunIndex:          mem,
		MissionIndex:      mem,
		AllowedOrigins:    []string{"https://studio.example.com"},
	})
	req := connect.NewRequest(&convergev1.ControlRolloutRequest{
		MissionId: "m-live-1",
		Action:    "pause",
		Mode:      "freeze_all",
		Reason:    "operator_pause",
	})
	req.Header().Set("Origin", "https://studio.example.com")
	if _, err := webSrv.ControlRollout(t.Context(), req); err != nil {
		t.Fatalf("ControlRollout pause failed: %v", err)
	}
	if len(mCtrl.signals) != 1 || mCtrl.signals[0].name != workflows.SignalMissionPause {
		t.Fatalf("expected SignalMissionPause sent, got %+v", mCtrl.signals)
	}
	mAfter, err := mem.GetMission(t.Context(), auth.ReadScope{GlobalRead: true}, "m-live-1")
	if err != nil {
		t.Fatal(err)
	}
	if mAfter.WaitingOn != "execution" {
		t.Fatalf("expected MissionIndex NOT directly overwritten (single-writer), got WaitingOn=%q", mAfter.WaitingOn)
	}

	// Ensure invalid mode is rejected cleanly.
	invalidReq := connect.NewRequest(&convergev1.ControlRolloutRequest{
		MissionId: "m-live-1",
		Action:    "pause",
		Mode:      "bogus_mode",
	})
	invalidReq.Header().Set("Origin", "https://studio.example.com")
	_, err = webSrv.ControlRollout(t.Context(), invalidReq)
	if err == nil || !strings.Contains(err.Error(), "drain_and_hold") {
		t.Fatalf("expected invalid mode rejection, got %v", err)
	}

	// Ensure HTTP /mcp endpoint registers ControlTask.
	h := webSrv.MCPHTTPHandler()
	rr := httptest.NewRecorder()
	httpReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	httpReq.Header.Set("Origin", "https://studio.example.com")
	h.ServeHTTP(rr, httpReq)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), convergev1.ConvergeService_ControlTaskName) {
		t.Fatalf("expected %s registered on /mcp, code=%d body=%s", convergev1.ConvergeService_ControlTaskName, rr.Code, rr.Body.String())
	}
}

type stubPromoteCtrl struct {
	stubLiveTaskCtrl
	gotPromotes []workflows.PromoteCellSignal
	gotUpdates  []workflows.TaskControlUpdateRequest
}

func (s *stubPromoteCtrl) PromoteCell(_ context.Context, _ string, sig workflows.PromoteCellSignal) error {
	s.gotPromotes = append(s.gotPromotes, sig)
	return nil
}

func (s *stubPromoteCtrl) UpdateTaskControl(_ context.Context, _ string, req workflows.TaskControlUpdateRequest) (workflows.TaskControlUpdateResponse, error) {
	s.gotUpdates = append(s.gotUpdates, req)
	return workflows.TaskControlUpdateResponse{Accepted: true, State: "PUBLISHED", HeadSHA: "head-1"}, nil
}

func TestGetRunDetail_CheckpointAndRedaction(t *testing.T) {
	now := time.Now().UTC()
	mem := index.NewMemoryStore()
	t.Cleanup(func() { _ = mem.Close() })
	snapJSON, _ := json.Marshal(map[string]any{
		"state": "PAUSED",
		"checkpoint": map[string]any{
			"uri":          "runs/r1/wip.patch",
			"sha256":       "abc123",
			"baseSha":      "base-1",
			"diffBytes":    256,
			"filesChanged": []string{"pkg/a.go"},
		},
	})
	_ = mem.UpsertRun(t.Context(), index.RunRecord{
		WorkflowID:   "wf-chk-open",
		RunID:        "r1",
		Team:         "platform",
		DataRegion:   "us",
		Visibility:   auth.VisibilityTeamScoped,
		State:        "PAUSED",
		SnapshotJSON: snapJSON,
		UpdatedAt:    now,
	})
	_ = mem.UpsertRun(t.Context(), index.RunRecord{
		WorkflowID:      "wf-chk-redacted",
		RunID:           "r2",
		Team:            "platform",
		DataRegion:      "us",
		Visibility:      auth.VisibilityTeamScoped,
		State:           "PAUSED",
		ContentRedacted: true,
		SnapshotJSON:    snapJSON,
		UpdatedAt:       now,
	})
	pol, err := auth.NewPolicyEngine(auth.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	webSrv := NewServer(Config{
		Authenticator: staticPrincipalAuth{p: auth.Principal{
			ID:          "lead@example.com",
			Kind:        auth.PrincipalHuman,
			Channel:     auth.ChannelWebInteractive,
			AuthTime:    now,
			ScopedRoles: map[string]string{"team:platform": "lead"},
		}},
		Authorizer:     pol,
		RunIndex:       mem,
		AllowedOrigins: []string{"https://studio.example.com"},
	})

	reqOpen := connect.NewRequest(&convergev1.GetRunDetailRequest{WorkflowId: "wf-chk-open"})
	reqOpen.Header().Set("Origin", "https://studio.example.com")
	respOpen, err := webSrv.GetRunDetail(t.Context(), reqOpen)
	if err != nil {
		t.Fatalf("GetRunDetail open: %v", err)
	}
	chk := respOpen.Msg.GetDetail().GetSnapshot().GetCheckpoint()
	if chk == nil || chk.GetUri() != "runs/r1/wip.patch" || chk.GetSha256() != "abc123" || chk.GetDiffBytes() != 256 || len(chk.GetFilesChanged()) != 1 {
		t.Fatalf("expected checkpoint metadata in GetRunDetail, got %+v", chk)
	}

	reqRedacted := connect.NewRequest(&convergev1.GetRunDetailRequest{WorkflowId: "wf-chk-redacted"})
	reqRedacted.Header().Set("Origin", "https://studio.example.com")
	respRedacted, err := webSrv.GetRunDetail(t.Context(), reqRedacted)
	if err != nil {
		t.Fatalf("GetRunDetail redacted: %v", err)
	}
	if respRedacted.Msg.GetDetail().GetSnapshot().GetCheckpoint() != nil {
		t.Fatalf("expected checkpoint omitted when ContentRedacted=true, got %+v", respRedacted.Msg.GetDetail().GetSnapshot().GetCheckpoint())
	}
}

func TestPromoteCell_AuthzAndGetRunDetailArchiveCells(t *testing.T) {
	now := time.Now().UTC()
	mem := index.NewMemoryStore()
	t.Cleanup(func() { _ = mem.Close() })
	snapJSON, _ := json.Marshal(map[string]any{
		"state": "PUBLISHED",
		"archiveCells": []map[string]any{
			{
				"cellId":   "cell111111111111",
				"status":   "CANDIDATE",
				"key":      map[string]any{"baseSha": "base-1", "strategy": "test_first", "modelRung": "flash"},
				"diffLines": 12,
			},
		},
	})
	_ = mem.UpsertRun(t.Context(), index.RunRecord{
		WorkflowID:   "wf-arch-1",
		RunID:        "arch-1",
		Team:         "platform",
		DataRegion:   "us",
		Visibility:   auth.VisibilityTeamScoped,
		Tier:         "tier_3_high_assurance",
		State:        "PUBLISHED",
		HeadSHA:      "head-1",
		SnapshotJSON: snapJSON,
		UpdatedAt:    now,
	})
	pol, err := auth.NewPolicyEngine(auth.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	ctrl := &stubPromoteCtrl{}
	webSrv := NewServer(Config{
		Authenticator: staticPrincipalAuth{p: auth.Principal{
			ID:          "lead@example.com",
			Kind:        auth.PrincipalHuman,
			Channel:     auth.ChannelWebInteractive,
			AuthTime:    now,
			ScopedRoles: map[string]string{"team:platform": "lead"},
		}},
		Authorizer:         pol,
		Controller:         ctrl,
		RunIndex:           mem,
		UseTemporalUpdates: true,
		AllowedOrigins:     []string{"https://studio.example.com"},
	})

	// GetRunDetail returns archive_cells decoded from SnapshotJSON.
	dReq := connect.NewRequest(&convergev1.GetRunDetailRequest{WorkflowId: "wf-arch-1"})
	dReq.Header().Set("Origin", "https://studio.example.com")
	dResp, err := webSrv.GetRunDetail(t.Context(), dReq)
	if err != nil {
		t.Fatalf("GetRunDetail failed: %v", err)
	}
	if len(dResp.Msg.GetDetail().GetSnapshot().GetArchiveCells()) != 1 ||
		dResp.Msg.GetDetail().GetSnapshot().GetArchiveCells()[0].GetCellId() != "cell111111111111" {
		t.Fatalf("expected archive_cells in GetRunDetail, got %+v", dResp.Msg.GetDetail().GetSnapshot())
	}

	// AGENT_OBO via MCP bridge is denied PromoteCell and cell-fork SteerTask.
	bridge := webSrv.MCPHandler("")
	oboCtx := auth.WithPrincipal(t.Context(), auth.Principal{
		ID:          "lead@example.com",
		Kind:        auth.PrincipalHuman,
		Channel:     auth.ChannelAgentOBO,
		GlobalRoles: []string{"platform-admin"},
	})
	if _, err := bridge.PromoteCell(oboCtx, &convergev1.PromoteCellRequest{
		WorkflowId: "wf-arch-1",
		CellId:     "cell111111111111",
	}); err == nil || connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected AGENT_OBO PromoteCell denied, got %v", err)
	}
	if _, err := bridge.SteerTask(oboCtx, &convergev1.SteerTaskRequest{
		WorkflowId:   "wf-arch-1",
		Instructions: "fork",
		ForkFromCell: "cell111111111111",
	}); err == nil || connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected AGENT_OBO cell-fork SteerTask denied, got %v", err)
	}

	// WEB_INTERACTIVE Tier 3 PromoteCell dispatches UpdateTaskControl(action="promote_cell").
	pReq := connect.NewRequest(&convergev1.PromoteCellRequest{
		WorkflowId:      "wf-arch-1",
		CellId:          "cell111111111111",
		ExpectedHeadSha: "head-1",
	})
	pReq.Header().Set("Origin", "https://studio.example.com")
	if _, err := webSrv.PromoteCell(t.Context(), pReq); err != nil {
		t.Fatalf("expected WEB_INTERACTIVE PromoteCell allowed, got %v", err)
	}
	if len(ctrl.gotUpdates) != 1 || ctrl.gotUpdates[0].Action != "promote_cell" || ctrl.gotUpdates[0].CellID != "cell111111111111" {
		t.Fatalf("unexpected UpdateTaskControl calls: %+v", ctrl.gotUpdates)
	}

	// mapUpdateError maps UpdateErrCellNotFound -> CodeNotFound and UpdateErrStaleBase -> CodeFailedPrecondition.
	if got := connect.CodeOf(mapUpdateError(temporal.NewNonRetryableApplicationError("missing", workflows.UpdateErrCellNotFound, nil))); got != connect.CodeNotFound {
		t.Fatalf("UpdateErrCellNotFound code = %v, want NotFound", got)
	}
	if got := connect.CodeOf(mapUpdateError(temporal.NewNonRetryableApplicationError("stale", workflows.UpdateErrStaleBase, nil))); got != connect.CodeFailedPrecondition {
		t.Fatalf("UpdateErrStaleBase code = %v, want FailedPrecondition", got)
	}
}
