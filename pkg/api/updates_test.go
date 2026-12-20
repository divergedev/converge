package api

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"connectrpc.com/connect"
	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/index"
	"github.com/divergedev/converge/pkg/planner"
	"github.com/divergedev/converge/pkg/workflows"
	sdkclient "go.temporal.io/sdk/client"
	"go.temporal.io/sdk/temporal"
)

type stubTaskUpdateCtrl struct {
	stubLiveTaskCtrl
	updateErr  error
	lastUpdate *workflows.TaskControlUpdateRequest
	updateCnt  int
}

func (s *stubTaskUpdateCtrl) UpdateTaskControl(_ context.Context, _ string, req workflows.TaskControlUpdateRequest) (workflows.TaskControlUpdateResponse, error) {
	s.updateCnt++
	cp := req
	s.lastUpdate = &cp
	if s.updateErr != nil {
		return workflows.TaskControlUpdateResponse{}, s.updateErr
	}
	return workflows.TaskControlUpdateResponse{Accepted: true, State: "PAUSED"}, nil
}

type stubMissionUpdateCtrl struct {
	stubMissionCtrl
	updateErr  error
	lastUpdate *workflows.MissionControlUpdateRequest
	updateCnt  int
}

func (s *stubMissionUpdateCtrl) UpdateMissionControl(_ context.Context, _ string, req workflows.MissionControlUpdateRequest) (workflows.MissionControlUpdateResponse, error) {
	s.updateCnt++
	cp := req
	s.lastUpdate = &cp
	if s.updateErr != nil {
		return workflows.MissionControlUpdateResponse{}, s.updateErr
	}
	return workflows.MissionControlUpdateResponse{Accepted: true, State: workflows.MissionStateExecuting}, nil
}

func TestConnectRPC_UseTemporalUpdatesRoutingAndErrorMapping(t *testing.T) {
	mem := index.NewMemoryStore()
	t.Cleanup(func() { _ = mem.Close() })
	now := time.Now().UTC()

	_ = mem.UpsertRun(t.Context(), index.RunRecord{
		WorkflowID: "converge-task-u1",
		RunID:      "u1",
		Team:       "platform",
		DataRegion: "us",
		Tier:       "tier_1_scoped",
		RepoPath:   "acme/svc",
		Visibility: auth.VisibilityTeamScoped,
		State:      "BUILDING",
		CreatedAt:  now,
		UpdatedAt:  now,
	})

	specPayload := storedSpecPayload{
		Draft: planner.SpecDraft{ProblemStatement: "spec", Frozen: true, SpecSHA256: "sha-spec-1"},
		Plan:  planner.ExecutionPlan{},
	}
	specJSON, _ := json.Marshal(specPayload)
	_ = mem.UpsertMission(t.Context(), index.MissionRecord{
		MissionID:         "m-upd-1",
		WorkflowID:        "wf-m-upd-1",
		Team:              "platform",
		DataRegion:        "us",
		Visibility:        auth.VisibilityTeamScoped,
		Tier:              "tier_1_scoped",
		Lane:              "HIGH_ASSURANCE",
		State:             workflows.MissionStatePlanReview,
		ActiveSpecVersion: 1,
		ActiveSpecSHA256:  "sha-spec-1",
		CreatedBy:         "alice@example.com",
		CreatedAt:         now,
		UpdatedAt:         now,
	})
	_ = mem.SaveSpecVersion(t.Context(), index.MissionSpecVersionRecord{
		MissionID:   "m-upd-1",
		Version:     1,
		SpecSHA256:  "sha-spec-1",
		AuthorActor: "alice@example.com",
		SpecJSON:    specJSON,
	})

	pol, err := auth.NewPolicyEngine(auth.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	bob := auth.Principal{
		ID:          "bob@example.com",
		Kind:        auth.PrincipalHuman,
		Channel:     auth.ChannelWebInteractive,
		ScopedRoles: map[string]string{"team:platform": "lead"},
		GlobalRoles: []string{"factory-fleet-operator"},
		AuthTime:    now,
	}

	t.Run("UseTemporalUpdates false keeps Signals", func(t *testing.T) {
		tc := &stubTaskUpdateCtrl{}
		mc := &stubMissionUpdateCtrl{}
		srv := NewServer(Config{
			Authenticator:      staticPrincipalAuth{p: bob},
			Authorizer:         pol,
			Controller:         tc,
			MissionController:  mc,
			RunIndex:           mem,
			MissionIndex:       mem,
			AllowedOrigins:     []string{"https://converge.example.com"},
			UseTemporalUpdates: false,
		})
		req := connect.NewRequest(&convergev1.ControlTaskRequest{
			WorkflowId: "converge-task-u1",
			Action:     "pause",
		})
		req.Header().Set("Origin", "https://converge.example.com")
		if _, err := srv.ControlTask(t.Context(), req); err != nil {
			t.Fatalf("ControlTask signal fallback failed: %v", err)
		}
		if tc.updateCnt != 0 || len(tc.paused) != 1 {
			t.Fatalf("expected signal path, got updates=%d paused=%v", tc.updateCnt, tc.paused)
		}
	})

	t.Run("UseTemporalUpdates true routes task and mission updates and maps error codes", func(t *testing.T) {
		tc := &stubTaskUpdateCtrl{}
		mc := &stubMissionUpdateCtrl{}
		srv := NewServer(Config{
			Authenticator:      staticPrincipalAuth{p: bob},
			Authorizer:         pol,
			Controller:         tc,
			MissionController:  mc,
			RunIndex:           mem,
			MissionIndex:       mem,
			MergeExecutor:      &stubMergeExecutor{},
			AllowedOrigins:     []string{"https://converge.example.com"},
			UseTemporalUpdates: true,
		})
		withOrigin := func(hdr interface{ Set(string, string) }) {
			hdr.Set("Origin", "https://converge.example.com")
		}

		cases := []struct {
			name     string
			errType  string
			wantCode connect.Code
		}{
			{"ALREADY_PAUSED", workflows.UpdateErrAlreadyPaused, connect.CodeFailedPrecondition},
			{"HEAD_SHA_STALE", workflows.UpdateErrHeadSHAStale, connect.CodeFailedPrecondition},
			{"INVALID_STATE", workflows.UpdateErrInvalidState, connect.CodeFailedPrecondition},
			{"SELF_APPROVAL_FORBIDDEN", workflows.UpdateErrSelfApprovalForbidden, connect.CodePermissionDenied},
		}
		for _, tcCase := range cases {
			tc.updateErr = temporal.NewNonRetryableApplicationError("rejected", tcCase.errType, nil)
			ctReq := connect.NewRequest(&convergev1.ControlTaskRequest{
				WorkflowId: "converge-task-u1",
				Action:     "pause",
			})
			withOrigin(ctReq.Header())
			_, err := srv.ControlTask(t.Context(), ctReq)
			if err == nil || connect.CodeOf(err) != tcCase.wantCode {
				t.Fatalf("%s ControlTask: got err=%v (code=%v), want %v", tcCase.name, err, connect.CodeOf(err), tcCase.wantCode)
			}
			stReq := connect.NewRequest(&convergev1.SteerTaskRequest{
				WorkflowId:      "converge-task-u1",
				Instructions:    "fix",
				ExpectedHeadSha: "stale",
			})
			withOrigin(stReq.Header())
			_, err = srv.SteerTask(t.Context(), stReq)
			if err == nil || connect.CodeOf(err) != tcCase.wantCode {
				t.Fatalf("%s SteerTask: got err=%v (code=%v), want %v", tcCase.name, err, connect.CodeOf(err), tcCase.wantCode)
			}
		}

		// Mission SPEC_SHA_MISMATCH & SELF_APPROVAL_FORBIDDEN
		mc.updateErr = temporal.NewNonRetryableApplicationError("mismatch", workflows.UpdateErrSpecSHAMismatch, nil)
		apReq := connect.NewRequest(&convergev1.ApprovePlanRequest{
			MissionId:          "m-upd-1",
			ExpectedSpecSha256: "sha-spec-1",
		})
		withOrigin(apReq.Header())
		if _, err := srv.ApprovePlan(t.Context(), apReq); err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("ApprovePlan SPEC_SHA_MISMATCH: got %v (code=%v)", err, connect.CodeOf(err))
		}

		mc.updateErr = temporal.NewNonRetryableApplicationError("sod", workflows.UpdateErrSelfApprovalForbidden, nil)
		amReq := connect.NewRequest(&convergev1.ApproveAndMergeRequest{
			MissionId:       "m-upd-1",
			ExpectedHeadSha: "sha-1",
		})
		withOrigin(amReq.Header())
		if _, err := srv.ApproveAndMerge(t.Context(), amReq); err == nil || connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Fatalf("ApproveAndMerge SELF_APPROVAL_FORBIDDEN: got %v (code=%v)", err, connect.CodeOf(err))
		}

		mc.updateErr = nil
		crReq := connect.NewRequest(&convergev1.ControlRolloutRequest{
			MissionId: "m-upd-1",
			Action:    "pause",
		})
		withOrigin(crReq.Header())
		if _, err := srv.ControlRollout(t.Context(), crReq); err != nil {
			t.Fatalf("ControlRollout update failed: %v", err)
		}
		if mc.lastUpdate == nil || mc.lastUpdate.Action != "pause" || len(mc.signals) != 0 {
			t.Fatalf("expected UpdateMissionControl(pause) with zero signals, got last=%+v signals=%v", mc.lastUpdate, mc.signals)
		}
	})
}

var _ sdkclient.WorkflowRun = fakeWorkflowRun{}
