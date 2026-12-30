package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"
	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/gen/converge/v1/convergev1connect"
	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/residency"
	"github.com/divergedev/converge/pkg/workflows"
	"github.com/protocgen/proto2mcp/pkg/mcpruntime"
	sdkclient "go.temporal.io/sdk/client"
	"google.golang.org/protobuf/types/known/durationpb"
)

type fakeWorkflowRun struct {
	id    string
	runID string
}

func (f fakeWorkflowRun) GetID() string                  { return f.id }
func (f fakeWorkflowRun) GetRunID() string               { return f.runID }
func (f fakeWorkflowRun) GetFirstExecutionRunID() string { return f.runID }
func (f fakeWorkflowRun) Get(context.Context, any) error { return nil }
func (f fakeWorkflowRun) GetWithOptions(context.Context, any, sdkclient.WorkflowRunGetOptions) error {
	return nil
}

type spyController struct {
	lastTask    *workflows.RepoTaskInput
	lastFleet   *workflows.FleetRolloutInput
	lastFactory *workflows.FactoryRunInput
	abortedWF   string
	abortReason string
	abortActor  string
}

type spyAborterController struct {
	spyController
	lastAbortChange *workflows.AbortChangeInput
}

func (s *spyAborterController) StartAbortChange(_ context.Context, in workflows.AbortChangeInput) (sdkclient.WorkflowRun, error) {
	cp := in
	s.lastAbortChange = &cp
	return fakeWorkflowRun{id: "converge-abort-" + in.ChangeID, runID: "temporal-run-abort"}, nil
}

func (s *spyController) StartRepoTask(_ context.Context, in workflows.RepoTaskInput) (sdkclient.WorkflowRun, error) {
	cp := in
	s.lastTask = &cp
	return fakeWorkflowRun{id: "converge-task-" + in.Order.RunID, runID: "temporal-run-task"}, nil
}

func (s *spyController) StartFleetRollout(_ context.Context, in workflows.FleetRolloutInput) (sdkclient.WorkflowRun, error) {
	cp := in
	s.lastFleet = &cp
	return fakeWorkflowRun{id: "converge-fleet-" + in.Order.RunID, runID: "temporal-run-fleet"}, nil
}

func (s *spyController) StartFactoryRun(_ context.Context, in workflows.FactoryRunInput) (sdkclient.WorkflowRun, error) {
	cp := in
	s.lastFactory = &cp
	return fakeWorkflowRun{id: "converge-factory-" + in.Order.RunID, runID: "temporal-run-factory"}, nil
}

func (s *spyController) QueryTaskState(_ context.Context, workflowID string) (workflows.TaskStateSnapshot, error) {
	return workflows.TaskStateSnapshot{
		RunID:    workflowID,
		RepoPath: "acme/service",
		State:    "VERIFYING",
		Attempts: 2,
		ChangeID: "42",
		HeadSHA:  "abc123",
	}, nil
}

func (s *spyController) QueryRolloutState(_ context.Context, workflowID string) (workflows.RolloutStateSnapshot, error) {
	return workflows.RolloutStateSnapshot{
		RunID:      workflowID,
		TotalRepos: 10,
		Completed:  7,
		Merged:     6,
		Escalated:  1,
	}, nil
}

func (s *spyController) AbortTask(_ context.Context, workflowID, reason, actor string) error {
	s.abortedWF = workflowID
	s.abortReason = reason
	s.abortActor = actor
	return nil
}

type stubControlFlagsProvider struct {
	flags activities.ControlFlags
}

func (p stubControlFlagsProvider) GetControlFlags(context.Context) (activities.ControlFlags, error) {
	return p.flags, nil
}

func TestConnectRPC_ConvergeServiceLifecycleAndAuth(t *testing.T) {
	ctrl := &spyController{}
	srv := NewServer(Config{
		AuthToken:  "secret-api-tok",
		Controller: ctrl,
		ControlFlags: stubControlFlagsProvider{
			flags: activities.ControlFlags{Paused: false, AutoMergePaused: true},
		},
		PreflightChecks: []TaskPreflightCheck{
			func(_ context.Context, in workflows.RepoTaskInput, opts map[string]string) *PreflightError {
				if in.RepoPath == "acme/blocked" && opts["allow_stale_sdk"] != "true" {
					return &PreflightError{
						Code:        "SDK-VERSION-STALE",
						Message:     "stale sdk detected",
						HTTPStatus:  http.StatusConflict,
						ConnectCode: connect.CodeFailedPrecondition,
					}
				}
				return nil
			},
		},
	})
	mux := http.NewServeMux()
	srv.Register(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	client := convergev1connect.NewConvergeServiceClient(ts.Client(), ts.URL)
	ctx := t.Context()

	// Unauthenticated request fails with CodeUnauthenticated.
	unauthReq := connect.NewRequest(&convergev1.GetControlFlagsRequest{})
	if _, err := client.GetControlFlags(ctx, unauthReq); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected CodeUnauthenticated, got %v", err)
	}

	authCall := func(headerSetter http.Header) {
		headerSetter.Set("Authorization", "Bearer secret-api-tok")
	}

	// DLP rejection on secret token inside WorkOrder.
	dlpReq := connect.NewRequest(&convergev1.SubmitWorkOrderRequest{
		Spec: &convergev1.SubmitWorkOrderRequest_Task{
			Task: &convergev1.RepoTaskSpec{
				Order: &convergev1.WorkOrder{
					RunId:         "run-dlp",
					IntentSummary: "use " + "glpat-" + "synthetic999",
				},
				RepoPath: "acme/service",
			},
		},
	})
	authCall(dlpReq.Header())
	if _, err := client.SubmitWorkOrder(ctx, dlpReq); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected CodeInvalidArgument for DLP violation, got %v", err)
	}

	// Preflight rejection.
	pfReq := connect.NewRequest(&convergev1.SubmitWorkOrderRequest{
		Spec: &convergev1.SubmitWorkOrderRequest_Task{
			Task: &convergev1.RepoTaskSpec{
				Order:    &convergev1.WorkOrder{RunId: "run-pf"},
				RepoPath: "acme/blocked",
			},
		},
	})
	authCall(pfReq.Header())
	if _, err := client.SubmitWorkOrder(ctx, pfReq); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition, got %v", err)
	}

	// Successful task submission with duration fields.
	taskReq := connect.NewRequest(&convergev1.SubmitWorkOrderRequest{
		Spec: &convergev1.SubmitWorkOrderRequest_Task{
			Task: &convergev1.RepoTaskSpec{
				Order: &convergev1.WorkOrder{
					RunId:          "run-task-1",
					Tier:           convergev1.AutonomyTier_AUTONOMY_TIER_0_AUTOMATED,
					Priority:       convergev1.Priority_PRIORITY_P1_FLEET,
					AllowAutoMerge: true,
				},
				RepoPath:      "acme/service",
				EffectiveTier: convergev1.AutonomyTier_AUTONOMY_TIER_0_AUTOMATED,
				CodemodOnly:   true,
				Command:       "gofmt -w .",
				PollInterval:  durationpb.New(45 * time.Second),
			},
		},
	})
	authCall(taskReq.Header())
	taskResp, err := client.SubmitWorkOrder(ctx, taskReq)
	if err != nil {
		t.Fatalf("SubmitWorkOrder(task) failed: %v", err)
	}
	if taskResp.Msg.GetWorkflowId() != "converge-task-run-task-1" || taskResp.Msg.GetRunId() != "temporal-run-task" {
		t.Fatalf("unexpected task submit response: %+v", taskResp.Msg)
	}
	if ctrl.lastTask == nil || ctrl.lastTask.PollInterval != 45*time.Second || ctrl.lastTask.Order.Tier != converge.AutonomyTier0Automated {
		t.Fatalf("unexpected decoded RepoTaskInput: %+v", ctrl.lastTask)
	}

	// Fleet & Factory submissions.
	fleetReq := connect.NewRequest(&convergev1.SubmitWorkOrderRequest{
		Spec: &convergev1.SubmitWorkOrderRequest_Fleet{
			Fleet: &convergev1.FleetRolloutSpec{
				Order:       &convergev1.WorkOrder{RunId: "wave-1", Team: "platform"},
				Concurrency: 4,
			},
		},
	})
	authCall(fleetReq.Header())
	if _, err := client.SubmitWorkOrder(ctx, fleetReq); err != nil {
		t.Fatalf("SubmitWorkOrder(fleet) failed: %v", err)
	}
	if ctrl.lastFleet == nil || ctrl.lastFleet.Concurrency != 4 {
		t.Fatalf("unexpected FleetRolloutInput: %+v", ctrl.lastFleet)
	}

	facReq := connect.NewRequest(&convergev1.SubmitWorkOrderRequest{
		Spec: &convergev1.SubmitWorkOrderRequest_Factory{
			Factory: &convergev1.FactoryRunSpec{
				Order: &convergev1.WorkOrder{RunId: "fac-1"},
				Plan: &convergev1.ExecutionPlan{
					EffectiveTier: convergev1.AutonomyTier_AUTONOMY_TIER_2_MULTI_REPO,
					Dag:           []*convergev1.RepoStep{{RepoPath: "acme/lib"}},
				},
			},
		},
	})
	authCall(facReq.Header())
	if _, err := client.SubmitWorkOrder(ctx, facReq); err != nil {
		t.Fatalf("SubmitWorkOrder(factory) failed: %v", err)
	}
	if ctrl.lastFactory == nil || len(ctrl.lastFactory.Steps) != 1 || ctrl.lastFactory.EffectiveTier != converge.AutonomyTier2MultiRepo {
		t.Fatalf("unexpected FactoryRunInput: %+v", ctrl.lastFactory)
	}

	// Queries, AbortTask, and GetControlFlags.
	tsReq := connect.NewRequest(&convergev1.GetTaskStatusRequest{WorkflowId: "converge-task-run-task-1"})
	authCall(tsReq.Header())
	tsResp, err := client.GetTaskStatus(ctx, tsReq)
	if err != nil || tsResp.Msg.GetSnapshot().GetState() != "VERIFYING" || tsResp.Msg.GetSnapshot().GetAttempts() != 2 {
		t.Fatalf("GetTaskStatus failed: resp=%+v err=%v", tsResp, err)
	}

	rsReq := connect.NewRequest(&convergev1.GetRolloutStatusRequest{WorkflowId: "converge-fleet-wave-1"})
	authCall(rsReq.Header())
	rsResp, err := client.GetRolloutStatus(ctx, rsReq)
	if err != nil || rsResp.Msg.GetSnapshot().GetMerged() != 6 {
		t.Fatalf("GetRolloutStatus failed: resp=%+v err=%v", rsResp, err)
	}

	abortReq := connect.NewRequest(&convergev1.AbortTaskRequest{WorkflowId: "converge-task-run-task-1", Reason: "manual_stop", Actor: "ops"})
	authCall(abortReq.Header())
	abortResp, err := client.AbortTask(ctx, abortReq)
	if err != nil || !abortResp.Msg.GetSignaled() || ctrl.abortedWF != "converge-task-run-task-1" {
		t.Fatalf("AbortTask failed: resp=%+v ctrl=%+v err=%v", abortResp, ctrl, err)
	}

	cfReq := connect.NewRequest(&convergev1.GetControlFlagsRequest{})
	authCall(cfReq.Header())
	cfResp, err := client.GetControlFlags(ctx, cfReq)
	if err != nil || cfResp.Msg.GetFlags().GetPaused() || !cfResp.Msg.GetFlags().GetAutoMergePaused() {
		t.Fatalf("GetControlFlags failed: resp=%+v err=%v", cfResp, err)
	}
}

func TestLegacyWorkOrderHandler_AuthDLPPreflightAndAccepted(t *testing.T) {
	ctrl := &spyController{}
	srv := NewServer(Config{
		AuthToken:  "legacy-tok",
		Controller: ctrl,
		PreflightChecks: []TaskPreflightCheck{
			func(_ context.Context, in workflows.RepoTaskInput, opts map[string]string) *PreflightError {
				if in.RepoPath == "acme/needs-prepare" && opts["allow_missing_prepare"] != "true" {
					return &PreflightError{
						Code:       "CODE-REVIEW-PREPARE-MISSING",
						HTTPStatus: http.StatusConflict,
					}
				}
				return nil
			},
		},
	})
	mux := http.NewServeMux()
	srv.Register(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	post := func(body any, token string) *http.Response {
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, ts.URL+"/api/v1/workorders", bytes.NewReader(raw))
		if token != "" {
			req.Header.Set("X-Factory-Token", token)
		}
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	if resp := post(SubmitRequest{Kind: "task"}, ""); resp.StatusCode != http.StatusUnauthorized {
		_ = resp.Body.Close()
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}

	badDLP := SubmitRequest{
		Kind: "task",
		Task: &workflows.RepoTaskInput{
			RepoPath: "acme/svc",
			Order:    converge.WorkOrder{RunID: "r1", IntentSummary: "ssn 123-45-6789"},
		},
	}
	if resp := post(badDLP, "legacy-tok"); resp.StatusCode != http.StatusUnprocessableEntity {
		_ = resp.Body.Close()
		t.Fatalf("expected 422, got %d", resp.StatusCode)
	}

	blocked := SubmitRequest{
		Kind: "task",
		Task: &workflows.RepoTaskInput{
			RepoPath: "acme/needs-prepare",
			Order:    converge.WorkOrder{RunID: "r2"},
		},
	}
	if resp := post(blocked, "legacy-tok"); resp.StatusCode != http.StatusConflict {
		_ = resp.Body.Close()
		t.Fatalf("expected 409, got %d", resp.StatusCode)
	}

	blocked.AllowMissingPrepare = true
	resp := post(blocked, "legacy-tok")
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted when AllowMissingPrepare=true, got %d", resp.StatusCode)
	}
}

func TestConnectRPC_SubmitWorkOrderForwardsFixupFieldsAndAbortChange(t *testing.T) {
	ctrl := &spyAborterController{}
	srv := NewServer(Config{
		AuthToken:  "phase2-tok",
		Controller: ctrl,
		ControlFlags: stubControlFlagsProvider{
			flags: activities.ControlFlags{Paused: false, AutoMergePaused: true},
		},
	})
	mux := http.NewServeMux()
	srv.Register(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	client := convergev1connect.NewConvergeServiceClient(ts.Client(), ts.URL)
	ctx := t.Context()
	authCall := func(h http.Header) { h.Set("Authorization", "Bearer phase2-tok") }

	// SubmitWorkOrder forwards M3 fixup & sandbox pool fields.
	req := connect.NewRequest(&convergev1.SubmitWorkOrderRequest{
		Spec: &convergev1.SubmitWorkOrderRequest_Task{
			Task: &convergev1.RepoTaskSpec{
				Order: &convergev1.WorkOrder{
					RunId:         "fixup-1",
					Tier:          convergev1.AutonomyTier_AUTONOMY_TIER_1_SCOPED,
					Priority:      convergev1.Priority_PRIORITY_P1_FLEET,
					Team:          "platform",
					IntentSummary: "address ci failure",
				},
				RepoPath:         "acme/service",
				EffectiveTier:    convergev1.AutonomyTier_AUTONOMY_TIER_1_SCOPED,
				ExistingChangeId: "19",
				ExistingBranch:   "converge/fixup-1",
				ExpectedHeadSha:  "deadbeef",
				SandboxPoolRef:   "sandbox-go",
				FixInstructions:  "fix failing lint check",
				FixActor:         "reviewer",
				NotProvenNotes:   []string{"lint failed"},
			},
		},
	})
	authCall(req.Header())
	if _, err := client.SubmitWorkOrder(ctx, req); err != nil {
		t.Fatalf("SubmitWorkOrder(fixup) failed: %v", err)
	}
	if ctrl.lastTask == nil || ctrl.lastTask.ExistingChangeID != "19" || ctrl.lastTask.SandboxPoolRef != "sandbox-go" || len(ctrl.lastTask.NotProvenNotes) != 1 {
		t.Fatalf("expected M3 fixup fields to propagate, got %+v", ctrl.lastTask)
	}

	// AbortChange happy path.
	acReq := connect.NewRequest(&convergev1.AbortChangeRequest{
		Spec: &convergev1.AbortChangeSpec{
			Order:            &convergev1.WorkOrder{RunId: "abort-1"},
			RepoPath:         "acme/service",
			ChangeId:         "19",
			Branch:           "converge/fixup-1",
			Reason:           "superseded by manual fix",
			Actor:            "operator",
			LeaseWaitTimeout: durationpb.New(45 * time.Second),
		},
	})
	authCall(acReq.Header())
	acResp, err := client.AbortChange(ctx, acReq)
	if err != nil {
		t.Fatalf("AbortChange failed: %v", err)
	}
	if acResp.Msg.GetWorkflowId() != "converge-abort-19" || ctrl.lastAbortChange == nil || ctrl.lastAbortChange.LeaseWaitTimeout != 45*time.Second {
		t.Fatalf("unexpected AbortChange result: resp=%+v captured=%+v", acResp.Msg, ctrl.lastAbortChange)
	}

	// AbortChange unauthenticated, missing fields, and DLP rejection.
	if _, err := client.AbortChange(ctx, connect.NewRequest(&convergev1.AbortChangeRequest{})); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated, got %v", err)
	}
	badSpecReq := connect.NewRequest(&convergev1.AbortChangeRequest{
		Spec: &convergev1.AbortChangeSpec{RepoPath: "acme/service"},
	})
	authCall(badSpecReq.Header())
	if _, err := client.AbortChange(ctx, badSpecReq); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument on missing change_id, got %v", err)
	}
	dlpReq := connect.NewRequest(&convergev1.AbortChangeRequest{
		Spec: &convergev1.AbortChangeSpec{
			RepoPath: "acme/service",
			ChangeId: "19",
			Reason:   "leaked token ghp_1234567890abcdef",
		},
	})
	authCall(dlpReq.Header())
	if _, err := client.AbortChange(ctx, dlpReq); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument on DLP hit, got %v", err)
	}

	// Unimplemented controller without ChangeAborter returns CodeUnimplemented.
	noAbortSrv := NewServer(Config{AuthToken: "t", Controller: &spyController{}})
	noAbortReq := connect.NewRequest(&convergev1.AbortChangeRequest{
		Spec: &convergev1.AbortChangeSpec{RepoPath: "acme/service", ChangeId: "19"},
	})
	noAbortReq.Header().Set("Authorization", "Bearer t")
	if _, err := noAbortSrv.AbortChange(ctx, noAbortReq); connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Fatalf("expected Unimplemented, got %v", err)
	}
}

func TestProto2MCP_RegisterConvergeServiceTools(t *testing.T) {
	ctrl := &spyAborterController{}
	srv := NewServer(Config{
		AuthToken:  "mcp-secret",
		Controller: ctrl,
		ControlFlags: stubControlFlagsProvider{
			flags: activities.ControlFlags{Paused: false, AutoMergePaused: true},
		},
	})

	reg := mcpruntime.NewToolRegistry()
	srv.RegisterMCP(reg, "mcp-secret")

	tools := reg.Tools()
	if len(tools) != 55 {
		t.Fatalf("expected 55 MCP tools from ConvergeService, got %d", len(tools))
	}
	for _, tool := range tools {
		var schema map[string]any
		if err := json.Unmarshal(tool.InputSchema, &schema); err != nil {
			t.Fatalf("tool %s has invalid InputSchema JSON: %v", tool.Name, err)
		}
	}

	handler, ok := reg.Lookup(convergev1.ConvergeService_GetControlFlagsName)
	if !ok {
		t.Fatalf("expected %s to be registered", convergev1.ConvergeService_GetControlFlagsName)
	}
	res, err := handler(t.Context(), mcpruntime.ToolRequest{
		ToolName:  convergev1.ConvergeService_GetControlFlagsName,
		Arguments: json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatalf("CallTool GetControlFlags failed: %v", err)
	}
	if res.IsError {
		t.Fatalf("unexpected MCP tool error: %+v", res)
	}
}

func TestMCPHTTPHandler_AuthInitializeListAndCall(t *testing.T) {
	unconfiguredSrv := NewServer(Config{})
	unconfiguredMux := http.NewServeMux()
	unconfiguredSrv.Register(unconfiguredMux)
	unconfiguredRec := httptest.NewRecorder()
	unconfiguredMux.ServeHTTP(unconfiguredRec, httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{}`)))
	if unconfiguredRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when auth token is empty, got %d", unconfiguredRec.Code)
	}

	ctrl := &spyAborterController{}
	srv := NewServer(Config{
		AuthToken:  "mcp-http-secret",
		Controller: ctrl,
		ControlFlags: stubControlFlagsProvider{
			flags: activities.ControlFlags{Paused: false, AutoMergePaused: true},
		},
	})
	mux := http.NewServeMux()
	srv.Register(mux)
	httpSrv := httptest.NewServer(mux)
	defer httpSrv.Close()

	postMCP := func(token, body string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, httpSrv.URL+"/mcp", bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Missing / wrong auth -> 401.
	resp := postMCP("", `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}
	resp = postMCP("wrong-secret", `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong token, got %d", resp.StatusCode)
	}

	// Non-POST -> 405 with Allow: POST.
	getReq, _ := http.NewRequest(http.MethodGet, httpSrv.URL+"/mcp", nil)
	getReq.Header.Set("Authorization", "Bearer mcp-http-secret")
	getResp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusMethodNotAllowed || getResp.Header.Get("Allow") != http.MethodPost {
		t.Fatalf("expected 405 with Allow: POST, got status=%d allow=%q", getResp.StatusCode, getResp.Header.Get("Allow"))
	}

	// initialize -> 200.
	resp = postMCP("mcp-http-secret", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	var initOut struct {
		Result struct {
			ProtocolVersion string         `json:"protocolVersion"`
			Capabilities    map[string]any `json:"capabilities"`
		} `json:"result"`
		Error *mcpRPCError `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&initOut); err != nil {
		_ = resp.Body.Close()
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || initOut.Error != nil || initOut.Result.ProtocolVersion != "2025-06-18" || initOut.Result.Capabilities["tools"] == nil {
		t.Fatalf("unexpected initialize response status=%d body=%+v", resp.StatusCode, initOut)
	}

	// notifications/initialized -> 202.
	resp = postMCP("mcp-http-secret", `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 for notification, got %d", resp.StatusCode)
	}

	// ping -> 200.
	resp = postMCP("mcp-http-secret", `{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for ping, got %d", resp.StatusCode)
	}

	// tools/list -> 6 sorted tools.
	resp = postMCP("mcp-http-secret", `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
	var listOut struct {
		Result struct {
			Tools []mcpToolListEntry `json:"tools"`
		} `json:"result"`
		Error *mcpRPCError `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&listOut); err != nil {
		_ = resp.Body.Close()
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if listOut.Error != nil || len(listOut.Result.Tools) != 55 {
		t.Fatalf("expected 55 tools, got err=%+v len=%d", listOut.Error, len(listOut.Result.Tools))
	}
	seenTools := make(map[string]bool, len(listOut.Result.Tools))
	for i, tool := range listOut.Result.Tools {
		seenTools[tool.Name] = true
		if i > 0 && listOut.Result.Tools[i-1].Name >= tool.Name {
			t.Fatalf("expected strictly sorted tools, got %q before %q", listOut.Result.Tools[i-1].Name, tool.Name)
		}
	}
	if !seenTools[convergev1.ConvergeService_AbortChangeName] || !seenTools[convergev1.ConvergeService_GetControlFlagsName] || !seenTools[convergev1.ConvergeService_ControlTaskName] || !seenTools[convergev1.ConvergeService_PromoteCellName] {
		t.Fatalf("missing expected tools in %+v", seenTools)
	}

	// tools/call GetControlFlags -> structuredContent.flags.auto_merge_paused == true.
	resp = postMCP("mcp-http-secret", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"`+convergev1.ConvergeService_GetControlFlagsName+`","arguments":{}}}`)
	var flagsOut struct {
		Result struct {
			IsError           bool `json:"isError"`
			StructuredContent struct {
				Flags struct {
					AutoMergePaused bool `json:"auto_merge_paused"`
				} `json:"flags"`
			} `json:"structuredContent"`
		} `json:"result"`
		Error *mcpRPCError `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&flagsOut); err != nil {
		_ = resp.Body.Close()
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if flagsOut.Error != nil || flagsOut.Result.IsError || !flagsOut.Result.StructuredContent.Flags.AutoMergePaused {
		t.Fatalf("unexpected GetControlFlags tool response: %+v", flagsOut)
	}

	// tools/call AbortChange -> invokes ChangeAborter.
	resp = postMCP("mcp-http-secret", `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"`+convergev1.ConvergeService_AbortChangeName+`","arguments":{"spec":{"repo_path":"acme/service","change_id":"42","branch":"converge/run-1"}}}}`)
	var abortOut struct {
		Result struct {
			IsError bool `json:"isError"`
		} `json:"result"`
		Error *mcpRPCError `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&abortOut); err != nil {
		_ = resp.Body.Close()
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if abortOut.Error != nil || abortOut.Result.IsError || ctrl.lastAbortChange == nil || ctrl.lastAbortChange.ChangeID != "42" {
		t.Fatalf("unexpected AbortChange tool call: out=%+v ctrl=%+v", abortOut, ctrl.lastAbortChange)
	}

	// Unknown tool -> -32602.
	resp = postMCP("mcp-http-secret", `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"ConvergeService_DoesNotExist","arguments":{}}}`)
	var unknownOut mcpRPCResponse
	if err := json.NewDecoder(resp.Body).Decode(&unknownOut); err != nil {
		_ = resp.Body.Close()
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if unknownOut.Error == nil || unknownOut.Error.Code != -32602 {
		t.Fatalf("expected -32602 for unknown tool, got %+v", unknownOut)
	}

	// Malformed JSON -> -32700.
	resp = postMCP("mcp-http-secret", `{not-json`)
	var parseOut mcpRPCResponse
	if err := json.NewDecoder(resp.Body).Decode(&parseOut); err != nil {
		_ = resp.Body.Close()
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if parseOut.Error == nil || parseOut.Error.Code != -32700 {
		t.Fatalf("expected -32700 for malformed JSON, got %+v", parseOut)
	}
}

type stubDirectory struct {
	scopes map[string]auth.RepoScope
	enrich func(auth.Principal) auth.Principal
}

func (d stubDirectory) Enrich(_ context.Context, p auth.Principal) (auth.Principal, error) {
	if d.enrich != nil {
		return d.enrich(p), nil
	}
	return p, nil
}

func (d stubDirectory) ResolveRepoScope(_ context.Context, repoPath string) (auth.RepoScope, error) {
	if s, ok := d.scopes[repoPath]; ok {
		return s, nil
	}
	return auth.RepoScope{RepoPath: repoPath}, nil
}

func TestServer_SSO_Identity_MCP_OBO_ActorInjection_AndResidency(t *testing.T) {
	gwAuth, err := auth.NewGatewayHeaderAuthenticator(auth.GatewayHeaderConfig{
		HMACSecret:        "gw-hmac-secret",
		SessionRefreshURL: "https://auth.example.com/refresh",
	})
	if err != nil {
		t.Fatal(err)
	}
	chain := &auth.ChainAuthenticator{
		Authenticators: []auth.Authenticator{
			gwAuth,
			auth.NewStaticTokenAuthenticator("svc-tok"),
		},
	}
	polEng, err := auth.NewPolicyEngine(auth.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	resCfg, err := residency.LoadConfig([]byte(`
mode: sovereign_cell
cell_region: eu
allowed_cloud_regions: ["europe-west4"]
auth:
  require_principal_region_claim: true
  allowed_principal_regions: ["eu"]
repos:
  allowed_data_regions: ["eu"]
  require_explicit_repo_region: true
`))
	if err != nil {
		t.Fatal(err)
	}

	ctrl := &spyAborterController{}
	srv := NewServer(Config{
		Authenticator: chain,
		Directory: stubDirectory{
			scopes: map[string]auth.RepoScope{
				"acme/service": {RepoPath: "acme/service", Team: "platform", DataRegion: "eu"},
				"acme/eu-svc":  {RepoPath: "acme/eu-svc", Team: "platform", DataRegion: "eu"},
				"acme/us-svc":  {RepoPath: "acme/us-svc", Team: "platform", DataRegion: "us"},
			},
			enrich: func(p auth.Principal) auth.Principal {
				if p.ID == "alice@example.com" {
					p.ScopedRoles = map[string]string{"team:platform": "lead"}
				}
				return p
			},
		},
		Authorizer:          polEng,
		Residency:           resCfg,
		ConfirmationBaseURL: "https://factory.eu.example.com",
		Controller:          ctrl,
		ControlFlags:        stubControlFlagsProvider{},
	})

	mux := http.NewServeMux()
	srv.Register(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	client := convergev1connect.NewConvergeServiceClient(ts.Client(), ts.URL)
	ctx := t.Context()

	setGW := func(h http.Header, email, groups, regions string) {
		tsStr := time.Now().UTC().Format(time.RFC3339)
		h.Set("X-Auth-Request-Email", email)
		h.Set("X-Auth-Request-Groups", groups)
		h.Set("X-Auth-Request-Regions", regions)
		h.Set("X-Converge-Proxy-Timestamp", tsStr)
		h.Set("X-Converge-Proxy-Signature", auth.SignGatewayHeaders("gw-hmac-secret", auth.GatewaySignedHeaders{
			Timestamp: tsStr,
			Email:     email,
			Groups:    groups,
			Regions:   regions,
		}))
		h.Set("Sec-Fetch-Site", "same-origin")
		h.Set("X-Verified-Principal", "spoofed-admin")
	}

	// 1. GetCallerIdentity returns enriched SSO identity, cellRegion, and capabilities.
	idReq := connect.NewRequest(&convergev1.GetCallerIdentityRequest{})
	setGW(idReq.Header(), "alice@example.com", "security-auditor", "eu")
	idResp, err := client.GetCallerIdentity(ctx, idReq)
	if err != nil {
		t.Fatalf("GetCallerIdentity failed: %v", err)
	}
	idMsg := idResp.Msg.GetIdentity()
	if idMsg.GetId() != "alice@example.com" || idMsg.GetCellRegion() != "eu" || !idMsg.GetCapabilities().GetCanExplainAuthz() || !idMsg.GetCapabilities().GetInteractiveWebSession() {
		t.Fatalf("unexpected CallerIdentity: %+v", idMsg)
	}

	// 2. ExplainAuthz returns evaluation trace for authorized auditor.
	expReq := connect.NewRequest(&convergev1.ExplainAuthzRequest{
		Action:   string(auth.ActionFleetRollout),
		RepoPath: "acme/eu-svc",
	})
	setGW(expReq.Header(), "alice@example.com", "security-auditor", "eu")
	expResp, err := client.ExplainAuthz(ctx, expReq)
	if err != nil {
		t.Fatalf("ExplainAuthz failed: %v", err)
	}
	if expResp.Msg.GetAllowed() || len(expResp.Msg.GetEvaluationTrace()) == 0 {
		t.Fatalf("unexpected ExplainAuthzResponse: %+v", expResp.Msg)
	}

	// 3. Verified Principal.ID overrides client-supplied Actor on AbortTask and AbortChange.
	abortReq := connect.NewRequest(&convergev1.AbortTaskRequest{
		WorkflowId: "wf-1",
		Reason:     "manual_stop",
		Actor:      "spoofed-client-actor",
	})
	setGW(abortReq.Header(), "alice@example.com", "lead", "eu")
	if _, err := client.AbortTask(ctx, abortReq); err != nil {
		t.Fatalf("AbortTask failed: %v", err)
	}
	if ctrl.abortActor != "alice@example.com" {
		t.Fatalf("expected verified Principal.ID actor, got %q", ctrl.abortActor)
	}

	acReq := connect.NewRequest(&convergev1.AbortChangeRequest{
		Spec: &convergev1.AbortChangeSpec{
			RepoPath: "acme/eu-svc",
			ChangeId: "42",
			Actor:    "spoofed-client-actor",
		},
	})
	setGW(acReq.Header(), "alice@example.com", "lead", "eu")
	if _, err := client.AbortChange(ctx, acReq); err != nil {
		t.Fatalf("AbortChange failed: %v", err)
	}
	if ctrl.lastAbortChange == nil || ctrl.lastAbortChange.Actor != "alice@example.com" {
		t.Fatalf("expected verified Principal.ID on AbortChange, got %+v", ctrl.lastAbortChange)
	}

	// 4. Out-of-region principal and out-of-region repo are rejected.
	usUserReq := connect.NewRequest(&convergev1.GetCallerIdentityRequest{})
	setGW(usUserReq.Header(), "bob@example.com", "viewer", "us")
	if _, err := client.GetCallerIdentity(ctx, usUserReq); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied for US principal in EU cell, got %v", err)
	}

	usRepoReq := connect.NewRequest(&convergev1.SubmitWorkOrderRequest{
		Spec: &convergev1.SubmitWorkOrderRequest_Task{
			Task: &convergev1.RepoTaskSpec{
				Order:    &convergev1.WorkOrder{RunId: "r-us", Team: "platform"},
				RepoPath: "acme/us-svc",
			},
		},
	})
	setGW(usRepoReq.Header(), "alice@example.com", "lead", "eu")
	if _, err := client.SubmitWorkOrder(ctx, usRepoReq); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied for us-svc in EU cell, got %v", err)
	}

	// 5. MCP stamps ChannelAgentOBO + DelegatedByAgent="mcp", blocking critical gate fleet:rollout.
	mcpBody := `{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"` + convergev1.ConvergeService_SubmitWorkOrderName + `","arguments":{"fleet":{"order":{"run_id":"fleet-obo","team":"platform","data_region":"eu"}}}}}`
	mcpHTTPReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/mcp", bytes.NewBufferString(mcpBody))
	mcpHTTPReq.Header.Set("Content-Type", "application/json")
	setGW(mcpHTTPReq.Header, "alice@example.com", "platform-admin", "eu")
	mcpResp, err := ts.Client().Do(mcpHTTPReq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mcpResp.Body.Close() }()
	var mcpOut struct {
		Result *mcpToolCallResultPayload `json:"result"`
		Error  *mcpRPCError              `json:"error"`
	}
	if err := json.NewDecoder(mcpResp.Body).Decode(&mcpOut); err != nil {
		t.Fatal(err)
	}
	if mcpOut.Error == nil && (mcpOut.Result == nil || !mcpOut.Result.IsError) {
		t.Fatalf("expected MCP AGENT_OBO fleet:rollout to be rejected, got %+v", mcpOut)
	}
}

type taskStateController struct {
	spyAborterController
	states   map[string]workflows.TaskStateSnapshot
	queryErr error
}

func (c *taskStateController) QueryTaskState(ctx context.Context, workflowID string) (workflows.TaskStateSnapshot, error) {
	if c.queryErr != nil {
		return workflows.TaskStateSnapshot{}, c.queryErr
	}
	if snap, ok := c.states[workflowID]; ok {
		return snap, nil
	}
	return c.spyAborterController.QueryTaskState(ctx, workflowID)
}

func TestServer_AbortTask_ScopedRepoAuthz(t *testing.T) {
	gwAuth, err := auth.NewGatewayHeaderAuthenticator(auth.GatewayHeaderConfig{
		HMACSecret: "abort-hmac-secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	polEng, err := auth.NewPolicyEngine(auth.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	ctrl := &taskStateController{
		states: map[string]workflows.TaskStateSnapshot{
			"wf-platform": {RunID: "wf-platform", RepoPath: "acme/platform-svc", State: "VERIFYING"},
			"wf-octane":   {RunID: "wf-octane", RepoPath: "acme/octane-svc", State: "VERIFYING"},
		},
	}
	srv := NewServer(Config{
		Authenticator: gwAuth,
		Directory: stubDirectory{
			scopes: map[string]auth.RepoScope{
				"acme/platform-svc": {RepoPath: "acme/platform-svc", Team: "platform", DataRegion: "us"},
				"acme/octane-svc":   {RepoPath: "acme/octane-svc", Team: "octane", DataRegion: "us"},
			},
			enrich: func(p auth.Principal) auth.Principal {
				// Pod-scoped engineer only (zero GlobalRoles).
				p.GlobalRoles = nil
				p.ScopedRoles = map[string]string{"team:platform": "engineer"}
				return p
			},
		},
		Authorizer: polEng,
		Controller: ctrl,
	})

	mux := http.NewServeMux()
	srv.Register(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	client := convergev1connect.NewConvergeServiceClient(ts.Client(), ts.URL)
	ctx := t.Context()

	signGW := func(h http.Header) {
		tsStr := time.Now().UTC().Format(time.RFC3339)
		h.Set("X-Auth-Request-Email", "eng@example.com")
		h.Set("X-Auth-Request-Groups", "")
		h.Set("X-Converge-Proxy-Timestamp", tsStr)
		h.Set("X-Converge-Proxy-Signature", auth.SignGatewayHeaders("abort-hmac-secret", auth.GatewaySignedHeaders{
			Timestamp: tsStr,
			Email:     "eng@example.com",
		}))
		h.Set("Sec-Fetch-Site", "same-origin")
	}

	// Allowed on platform repo workflow.
	okReq := connect.NewRequest(&convergev1.AbortTaskRequest{WorkflowId: "wf-platform", Reason: "stop"})
	signGW(okReq.Header())
	if resp, err := client.AbortTask(ctx, okReq); err != nil || !resp.Msg.GetSignaled() {
		t.Fatalf("expected pod-scoped engineer to AbortTask on platform repo, got resp=%+v err=%v", resp, err)
	}

	// Denied on octane repo workflow.
	denyReq := connect.NewRequest(&convergev1.AbortTaskRequest{WorkflowId: "wf-octane", Reason: "stop"})
	signGW(denyReq.Header())
	if _, err := client.AbortTask(ctx, denyReq); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied for octane repo workflow, got %v", err)
	}

	// Fail closed when QueryTaskState fails and caller is pod-scoped.
	ctrl.queryErr = context.DeadlineExceeded
	failReq := connect.NewRequest(&convergev1.AbortTaskRequest{WorkflowId: "wf-unknown", Reason: "stop"})
	signGW(failReq.Header())
	if _, err := client.AbortTask(ctx, failReq); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied when QueryTaskState fails for pod-scoped caller, got %v", err)
	}
}

func TestServer_MultiRepo_FactoryAndFleet_TargetReposEnrichment(t *testing.T) {
	gwAuth, err := auth.NewGatewayHeaderAuthenticator(auth.GatewayHeaderConfig{
		HMACSecret: "multi-hmac-secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	polEng, err := auth.NewPolicyEngine(auth.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	resCfg, err := residency.LoadConfig([]byte(`
mode: sovereign_cell
cell_region: eu
allowed_cloud_regions: ["europe-west4"]
auth:
  require_principal_region_claim: true
  allowed_principal_regions: ["eu"]
repos:
  allowed_data_regions: ["eu"]
  require_explicit_repo_region: true
`))
	if err != nil {
		t.Fatal(err)
	}

	ctrl := &spyAborterController{}
	srv := NewServer(Config{
		Authenticator: gwAuth,
		Directory: stubDirectory{
			scopes: map[string]auth.RepoScope{
				"acme/plat-a":     {RepoPath: "acme/plat-a", Team: "platform", DataRegion: "eu"},
				"acme/plat-b":     {RepoPath: "acme/plat-b", Team: "platform", DataRegion: "eu"},
				"acme/octane-a":   {RepoPath: "acme/octane-a", Team: "octane", DataRegion: "eu"},
				"acme/plat-us":    {RepoPath: "acme/plat-us", Team: "platform", DataRegion: "us"},
				"acme/plat-tier3": {RepoPath: "acme/plat-tier3", Team: "platform", DataRegion: "eu", TierFloor: converge.AutonomyTier3HighAssurance},
			},
			enrich: func(p auth.Principal) auth.Principal {
				if p.ID == "eng@example.com" {
					p.GlobalRoles = nil
					p.ScopedRoles = map[string]string{"team:platform": "engineer"}
				}
				return p
			},
		},
		Authorizer: polEng,
		Residency:  resCfg,
		Controller: ctrl,
	})

	mux := http.NewServeMux()
	srv.Register(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	client := convergev1connect.NewConvergeServiceClient(ts.Client(), ts.URL)
	ctx := t.Context()

	signGW := func(h http.Header, email, groups string) {
		tsStr := time.Now().UTC().Format(time.RFC3339)
		h.Set("X-Auth-Request-Email", email)
		h.Set("X-Auth-Request-Groups", groups)
		h.Set("X-Auth-Request-Regions", "eu")
		h.Set("X-Converge-Proxy-Timestamp", tsStr)
		h.Set("X-Converge-Proxy-Signature", auth.SignGatewayHeaders("multi-hmac-secret", auth.GatewaySignedHeaders{
			Timestamp: tsStr,
			Email:     email,
			Groups:    groups,
			Regions:   "eu",
		}))
		h.Set("Sec-Fetch-Site", "same-origin")
	}

	// 1. Factory run where all steps belong to platform in EU succeeds for platform engineer.
	okFac := connect.NewRequest(&convergev1.SubmitWorkOrderRequest{
		Spec: &convergev1.SubmitWorkOrderRequest_Factory{
			Factory: &convergev1.FactoryRunSpec{
				Order: &convergev1.WorkOrder{RunId: "fac-ok", Team: "platform"},
				Plan: &convergev1.ExecutionPlan{
					EffectiveTier: convergev1.AutonomyTier_AUTONOMY_TIER_2_MULTI_REPO,
					Dag: []*convergev1.RepoStep{
						{RepoPath: "acme/plat-a"},
						{RepoPath: "acme/plat-b"},
					},
				},
			},
		},
	})
	signGW(okFac.Header(), "eng@example.com", "")
	if _, err := client.SubmitWorkOrder(ctx, okFac); err != nil {
		t.Fatalf("expected FactoryRun across platform EU repos to succeed, got %v", err)
	}

	// 2. Factory run sneaking an octane repo (even with Order.Team="platform") is denied.
	badTeamFac := connect.NewRequest(&convergev1.SubmitWorkOrderRequest{
		Spec: &convergev1.SubmitWorkOrderRequest_Factory{
			Factory: &convergev1.FactoryRunSpec{
				Order: &convergev1.WorkOrder{RunId: "fac-bad-team", Team: "platform"},
				Plan: &convergev1.ExecutionPlan{
					EffectiveTier: convergev1.AutonomyTier_AUTONOMY_TIER_2_MULTI_REPO,
					Dag: []*convergev1.RepoStep{
						{RepoPath: "acme/plat-a"},
						{RepoPath: "acme/octane-a"},
					},
				},
			},
		},
	})
	signGW(badTeamFac.Header(), "eng@example.com", "")
	if _, err := client.SubmitWorkOrder(ctx, badTeamFac); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied when factory step touches octane repo, got %v", err)
	}

	// 3. Factory run touching a TierFloor=Tier3 repo exceeds engineer's max_tier (Tier2).
	badTierFac := connect.NewRequest(&convergev1.SubmitWorkOrderRequest{
		Spec: &convergev1.SubmitWorkOrderRequest_Factory{
			Factory: &convergev1.FactoryRunSpec{
				Order: &convergev1.WorkOrder{RunId: "fac-bad-tier", Team: "platform"},
				Plan: &convergev1.ExecutionPlan{
					EffectiveTier: convergev1.AutonomyTier_AUTONOMY_TIER_1_SCOPED,
					Dag: []*convergev1.RepoStep{
						{RepoPath: "acme/plat-a"},
						{RepoPath: "acme/plat-tier3"},
					},
				},
			},
		},
	})
	signGW(badTierFac.Header(), "eng@example.com", "")
	if _, err := client.SubmitWorkOrder(ctx, badTierFac); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied when factory step has TierFloor=Tier3 for engineer, got %v", err)
	}

	// 4. Fleet rollout touching a US-pinned repo in EU cell is denied even for platform-admin.
	badRegionFleet := connect.NewRequest(&convergev1.SubmitWorkOrderRequest{
		Spec: &convergev1.SubmitWorkOrderRequest_Fleet{
			Fleet: &convergev1.FleetRolloutSpec{
				Order: &convergev1.WorkOrder{
					RunId:       "fleet-bad-region",
					Team:        "platform",
					TargetRepos: []string{"acme/plat-a", "acme/plat-us"},
				},
			},
		},
	})
	signGW(badRegionFleet.Header(), "admin@example.com", "platform-admin")
	if _, err := client.SubmitWorkOrder(ctx, badRegionFleet); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied when fleet TargetRepos includes US repo in EU cell, got %v", err)
	}

	// 5. Legacy /api/v1/workorders also enforces per-repo TargetRepos scope for factory.
	legacyBody, _ := json.Marshal(SubmitRequest{
		Kind: "factory",
		Factory: &workflows.FactoryRunInput{
			Order:         converge.WorkOrder{RunID: "legacy-fac", Team: "platform"},
			EffectiveTier: converge.AutonomyTier2MultiRepo,
			Steps: []converge.RepoStep{
				{RepoPath: "acme/plat-a"},
				{RepoPath: "acme/octane-a"},
			},
		},
	})
	legacyReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/workorders", bytes.NewReader(legacyBody))
	signGW(legacyReq.Header, "eng@example.com", "")
	legacyResp, err := ts.Client().Do(legacyReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = legacyResp.Body.Close()
	if legacyResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on legacy factory targeting octane repo, got %d", legacyResp.StatusCode)
	}

	// 6. Legacy /api/v1/workorders rejects untrusted childRouter overrides on fleet and factory payloads.
	for _, tc := range []struct {
		name string
		body SubmitRequest
	}{
		{
			name: "fleet",
			body: SubmitRequest{
				Kind: "fleet",
				Fleet: &workflows.FleetRolloutInput{
					Order:       converge.WorkOrder{RunID: "legacy-fleet-router", Team: "platform", TargetRepos: []string{"acme/plat-a"}},
					ChildRouter: &converge.ChildTaskRouter{WorkflowType: "ArbitraryWorkflow", IDPrefix: "x-"},
				},
			},
		},
		{
			name: "factory",
			body: SubmitRequest{
				Kind: "factory",
				Factory: &workflows.FactoryRunInput{
					Order:       converge.WorkOrder{RunID: "legacy-fac-router", Team: "platform"},
					Steps:       []converge.RepoStep{{RepoPath: "acme/plat-a"}},
					ChildRouter: &converge.ChildTaskRouter{WorkflowType: "ArbitraryWorkflow"},
				},
			},
		},
	} {
		raw, _ := json.Marshal(tc.body)
		r, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/workorders", bytes.NewReader(raw))
		signGW(r.Header, "admin@example.com", "platform-admin")
		resp, err := ts.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		var errBody map[string]string
		_ = json.NewDecoder(resp.Body).Decode(&errBody)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest || errBody["error"] != "child_router_not_allowed" {
			t.Fatalf("%s: expected 400 child_router_not_allowed, got status=%d body=%v", tc.name, resp.StatusCode, errBody)
		}
	}
}

func TestServer_GatewaySSO_CSRF_And_Read404Masking(t *testing.T) {
	gwAuth, err := auth.NewGatewayHeaderAuthenticator(auth.GatewayHeaderConfig{
		HMACSecret: "csrf-hmac-secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	polEng, err := auth.NewPolicyEngine(auth.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	resCfg, err := residency.LoadConfig([]byte(`
mode: sovereign_cell
cell_region: eu
allowed_cloud_regions: ["europe-west4"]
auth:
  require_principal_region_claim: true
  allowed_principal_regions: ["eu"]
repos:
  allowed_data_regions: ["eu"]
  require_explicit_repo_region: true
`))
	if err != nil {
		t.Fatal(err)
	}

	ctrl := &taskStateController{
		states: map[string]workflows.TaskStateSnapshot{
			"wf-tenant-b":       {RunID: "wf-tenant-b", RepoPath: "acme/tenant-b-svc", State: "VERIFYING"},
			"wf-octane-prd":   {RunID: "wf-octane-prd", RepoPath: "acme/octane-prd", State: "VERIFYING"},
			"wf-us-region":    {RunID: "wf-us-region", RepoPath: "acme/us-svc", State: "VERIFYING"},
			"wf-plat-allowed": {RunID: "wf-plat-allowed", RepoPath: "acme/plat-svc", State: "VERIFYING"},
		},
	}

	srv := NewServer(Config{
		Authenticator: gwAuth,
		Directory: stubDirectory{
			scopes: map[string]auth.RepoScope{
				"acme/tenant-b-svc": {RepoPath: "acme/tenant-b-svc", Team: "platform", TenantID: "tenant-b", DataRegion: "eu"},
				"acme/octane-prd": {RepoPath: "acme/octane-prd", Team: "octane", Environment: "prd", DataRegion: "eu"},
				"acme/us-svc":     {RepoPath: "acme/us-svc", Team: "platform", DataRegion: "us"},
				"acme/plat-svc":   {RepoPath: "acme/plat-svc", Team: "platform", TenantID: "tenant-a", DataRegion: "eu"},
			},
			enrich: func(p auth.Principal) auth.Principal {
				p.GlobalRoles = nil
				p.ScopedRoles = map[string]string{
					"team:platform": "engineer",
					"tenant:tenant-a": "viewer",
				}
				return p
			},
		},
		Authorizer:     polEng,
		Residency:      resCfg,
		AllowedOrigins: []string{"https://factory.eu.example.com"},
		Controller:     ctrl,
	})

	mux := http.NewServeMux()
	srv.Register(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	client := convergev1connect.NewConvergeServiceClient(ts.Client(), ts.URL)
	ctx := t.Context()

	setGWNoOrigin := func(h http.Header) {
		tsStr := time.Now().UTC().Format(time.RFC3339)
		h.Set("X-Auth-Request-Email", "eng@example.com")
		h.Set("X-Auth-Request-Regions", "eu")
		h.Set("X-Converge-Proxy-Timestamp", tsStr)
		h.Set("X-Converge-Proxy-Signature", auth.SignGatewayHeaders("csrf-hmac-secret", auth.GatewaySignedHeaders{
			Timestamp: tsStr,
			Email:     "eng@example.com",
			Regions:   "eu",
		}))
	}

	// C1: Mutating gateway-sso request without Origin/Sec-Fetch-Site is rejected with CSRF failure.
	csrfMissing := connect.NewRequest(&convergev1.AbortTaskRequest{WorkflowId: "wf-plat-allowed", Reason: "stop"})
	setGWNoOrigin(csrfMissing.Header())
	if _, err := client.AbortTask(ctx, csrfMissing); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied (CSRF) when Origin/Sec-Fetch-Site missing on gateway-sso, got %v", err)
	}

	// C1: Cross-site gateway-sso request is rejected.
	csrfCross := connect.NewRequest(&convergev1.AbortTaskRequest{WorkflowId: "wf-plat-allowed", Reason: "stop"})
	setGWNoOrigin(csrfCross.Header())
	csrfCross.Header().Set("Origin", "https://evil.example.com")
	csrfCross.Header().Set("Sec-Fetch-Site", "cross-site")
	if _, err := client.AbortTask(ctx, csrfCross); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied (CSRF) on cross-site gateway-sso, got %v", err)
	}

	// H2: Cross-tenant, restricted-visibility, and cross-region GetTaskStatus reads are masked as 404 (CodeNotFound).
	for _, wfID := range []string{"wf-tenant-b", "wf-octane-prd", "wf-us-region"} {
		readReq := connect.NewRequest(&convergev1.GetTaskStatusRequest{WorkflowId: wfID})
		setGWNoOrigin(readReq.Header())
		readReq.Header().Set("Origin", "https://factory.eu.example.com")
		readReq.Header().Set("Sec-Fetch-Site", "same-origin")
		if _, err := client.GetTaskStatus(ctx, readReq); connect.CodeOf(err) != connect.CodeNotFound {
			t.Fatalf("GetTaskStatus(%s): expected CodeNotFound (404 masking), got %v", wfID, err)
		}
	}

	// Authorized GetTaskStatus on tenant:tenant-a succeeds.
	okRead := connect.NewRequest(&convergev1.GetTaskStatusRequest{WorkflowId: "wf-plat-allowed"})
	setGWNoOrigin(okRead.Header())
	okRead.Header().Set("Origin", "https://factory.eu.example.com")
	okRead.Header().Set("Sec-Fetch-Site", "same-origin")
	if resp, err := client.GetTaskStatus(ctx, okRead); err != nil || resp.Msg.GetSnapshot().GetRunId() != "wf-plat-allowed" {
		t.Fatalf("expected authorized GetTaskStatus to succeed, got resp=%+v err=%v", resp, err)
	}
}

func TestGetCallerIdentity_DiagnosticEnclaveURL(t *testing.T) {
	ctx := t.Context()
	for _, tc := range []struct {
		name string
		raw  string
		want string
	}{
		{"valid https", "https://diag-enclave.regional.example.internal", "https://diag-enclave.regional.example.internal"},
		{"invalid scheme", "javascript:alert(1)", ""},
		{"empty", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := NewServer(Config{
				AuthToken: "tok",
				Residency: &residency.Config{
					Mode:                 residency.ModeSovereignCell,
					CellRegion:           "us",
					DiagnosticEnclaveURL: tc.raw,
				},
			})
			mux := http.NewServeMux()
			srv.Register(mux)
			ts := httptest.NewServer(mux)
			defer ts.Close()
			client := convergev1connect.NewConvergeServiceClient(ts.Client(), ts.URL)
			req := connect.NewRequest(&convergev1.GetCallerIdentityRequest{})
			req.Header().Set("Authorization", "Bearer tok")
			resp, err := client.GetCallerIdentity(ctx, req)
			if err != nil {
				t.Fatalf("GetCallerIdentity failed: %v", err)
			}
			if got := resp.Msg.GetIdentity().GetDiagnosticEnclaveUrl(); got != tc.want {
				t.Fatalf("diagnostic_enclave_url = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestServer_UnscopedServicePrincipalDeniedInSovereignCell(t *testing.T) {
	ctx := t.Context()
	srv := NewServer(Config{
		Authenticator: auth.NewStaticTokenAuthenticator("unscoped-svc-token"),
		Controller:    &spyController{},
		Residency: &residency.Config{
			Mode:       residency.ModeSovereignCell,
			CellRegion: "us-central1",
			Auth: residency.AuthResidencyConfig{
				AllowedPrincipalRegions:     []string{"us-central1"},
				RequirePrincipalRegionClaim: false,
			},
		},
	})
	mux := http.NewServeMux()
	srv.Register(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	// Legacy HTTP endpoint must return 403 with region access denied message.
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/workorders", bytes.NewBufferString(`{"kind":"task"}`))
	if err != nil {
		t.Fatal(err)
	}
	httpReq.Header.Set("Authorization", "Bearer unscoped-svc-token")
	httpReq.Header.Set("Content-Type", "application/json")
	httpResp, err := ts.Client().Do(httpReq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = httpResp.Body.Close() }()
	var errBody map[string]any
	if err := json.NewDecoder(httpResp.Body).Decode(&errBody); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	if httpResp.StatusCode != http.StatusForbidden {
		t.Fatalf("legacy workorders status = %d, want %d (body=%v)", httpResp.StatusCode, http.StatusForbidden, errBody)
	}
	if errMsg, _ := errBody["error"].(string); !bytes.Contains([]byte(errMsg), []byte(residency.ErrRegionAccessDenied.Error())) {
		t.Fatalf("legacy workorders error = %v, want substring %q", errBody, residency.ErrRegionAccessDenied.Error())
	}

	// ConnectRPC endpoint must return CodePermissionDenied with ErrRegionAccessDenied.
	client := convergev1connect.NewConvergeServiceClient(ts.Client(), ts.URL)
	rpcReq := connect.NewRequest(&convergev1.GetCallerIdentityRequest{})
	rpcReq.Header().Set("Authorization", "Bearer unscoped-svc-token")
	if _, err := client.GetCallerIdentity(ctx, rpcReq); err == nil {
		t.Fatal("expected GetCallerIdentity error for unscoped service principal in sovereign_cell")
	} else if connect.CodeOf(err) != connect.CodePermissionDenied || !bytes.Contains([]byte(err.Error()), []byte(residency.ErrRegionAccessDenied.Error())) {
		t.Fatalf("expected PermissionDenied/%q, got code=%v err=%v", residency.ErrRegionAccessDenied.Error(), connect.CodeOf(err), err)
	}

	// Internal auth failure carries HTTP 403 and REGION_ACCESS_DENIED code (used by /ext/ proxy).
	if _, fail := srv.authenticateHTTPRequest(ctx, httpReq); fail == nil {
		t.Fatal("expected authFailure for unscoped service principal")
	} else if fail.httpStatus != http.StatusForbidden || fail.code != "REGION_ACCESS_DENIED" || !errors.Is(fail.err, residency.ErrRegionAccessDenied) {
		t.Fatalf("unexpected authFailure: %+v", fail)
	}

	// NewServer with AuthToken + Residency binds the static token principal to the cell region.
	boundSrv := NewServer(Config{
		AuthToken: "bound-svc-token",
		Residency: &residency.Config{
			Mode:       residency.ModeSovereignCell,
			CellRegion: "us-central1",
		},
	})
	boundMux := http.NewServeMux()
	boundSrv.Register(boundMux)
	boundTS := httptest.NewServer(boundMux)
	defer boundTS.Close()

	boundClient := convergev1connect.NewConvergeServiceClient(boundTS.Client(), boundTS.URL)
	boundReq := connect.NewRequest(&convergev1.GetCallerIdentityRequest{})
	boundReq.Header().Set("Authorization", "Bearer bound-svc-token")
	if resp, err := boundClient.GetCallerIdentity(ctx, boundReq); err != nil {
		t.Fatalf("expected cell-bound static token to succeed, got %v", err)
	} else if got := resp.Msg.GetIdentity().GetAllowedRegions(); len(got) != 1 || got[0] != "us-central1" {
		t.Fatalf("bound identity AllowedRegions = %v, want [us-central1]", got)
	}

	// In single mode, CellRegion must NOT restrict static tokens by default.
	singleSrv := NewServer(Config{
		AuthToken: "single-svc-token",
		Residency: &residency.Config{
			Mode:       residency.ModeSingle,
			CellRegion: "eu",
		},
	})
	singleMux := http.NewServeMux()
	singleSrv.Register(singleMux)
	singleTS := httptest.NewServer(singleMux)
	defer singleTS.Close()

	singleClient := convergev1connect.NewConvergeServiceClient(singleTS.Client(), singleTS.URL)
	singleReq := connect.NewRequest(&convergev1.GetCallerIdentityRequest{})
	singleReq.Header().Set("Authorization", "Bearer single-svc-token")
	if resp, err := singleClient.GetCallerIdentity(ctx, singleReq); err != nil {
		t.Fatalf("expected single-mode static token to succeed, got %v", err)
	} else if got := resp.Msg.GetIdentity().GetAllowedRegions(); len(got) != 0 {
		t.Fatalf("single-mode identity AllowedRegions = %v, want empty", got)
	}
}
