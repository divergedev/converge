package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"connectrpc.com/connect"
	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/gen/converge/v1/convergev1connect"
	"github.com/divergedev/converge/pkg/activities"
	convergeclient "github.com/divergedev/converge/pkg/client"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/dlp"
	"github.com/divergedev/converge/pkg/workflows"
	sdkclient "go.temporal.io/sdk/client"
)

const defaultMaxBodyBytes int64 = 256 << 10

// WorkflowController starts, queries, and signals Converge Temporal workflows.
type WorkflowController interface {
	StartRepoTask(ctx context.Context, in workflows.RepoTaskInput) (sdkclient.WorkflowRun, error)
	StartFleetRollout(ctx context.Context, in workflows.FleetRolloutInput) (sdkclient.WorkflowRun, error)
	StartFactoryRun(ctx context.Context, in workflows.FactoryRunInput) (sdkclient.WorkflowRun, error)
	QueryTaskState(ctx context.Context, workflowID string) (workflows.TaskStateSnapshot, error)
	QueryRolloutState(ctx context.Context, workflowID string) (workflows.RolloutStateSnapshot, error)
	AbortTask(ctx context.Context, workflowID, reason, actor string) error
}

// ChangeAborter is optionally implemented by WorkflowController backends that support
// post-completion change cleanup via AbortChangeWorkflow.
type ChangeAborter interface {
	StartAbortChange(ctx context.Context, in workflows.AbortChangeInput) (sdkclient.WorkflowRun, error)
}

var (
	_ WorkflowController = (*convergeclient.Client)(nil)
	_ ChangeAborter      = (*convergeclient.Client)(nil)
)

// PreflightError describes a domain preflight rejection with explicit ConnectRPC and HTTP semantics.
type PreflightError struct {
	Code        string
	Message     string
	HTTPStatus  int
	ConnectCode connect.Code
	Details     any
}

func (e *PreflightError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Message)
	}
	return e.Code
}

// TaskPreflightCheck validates a RepoTaskInput before workflow dispatch.
type TaskPreflightCheck func(ctx context.Context, in workflows.RepoTaskInput, options map[string]string) *PreflightError

// Config configures the fail-closed ConnectRPC ConvergeService and legacy REST intake server.
type Config struct {
	AuthToken       string
	Controller      WorkflowController
	ControlFlags    activities.ControlFlagsProvider
	PreflightChecks []TaskPreflightCheck
	MaxBodyBytes    int64
}

// SubmitRequest is the JSON envelope accepted by the backwards-compatible POST /api/v1/workorders handler.
type SubmitRequest struct {
	Kind                string                       `json:"kind"` // task | fleet | factory
	AllowStaleSDK       bool                         `json:"allowStaleSdk,omitempty"`
	AllowMissingPrepare bool                         `json:"allowMissingPrepare,omitempty"`
	Options             map[string]string            `json:"options,omitempty"`
	Task                *workflows.RepoTaskInput     `json:"task,omitempty"`
	Fleet               *workflows.FleetRolloutInput `json:"fleet,omitempty"`
	Factory             *workflows.FactoryRunInput   `json:"factory,omitempty"`
}

// Server serves convergev1connect.ConvergeServiceHandler alongside POST /api/v1/workorders.
type Server struct {
	cfg Config
}

var _ convergev1connect.ConvergeServiceHandler = (*Server)(nil)

// NewServer constructs a fail-closed Converge API Server.
func NewServer(cfg Config) *Server {
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = defaultMaxBodyBytes
	}
	return &Server{cfg: cfg}
}

// Register mounts the ConnectRPC ConvergeService handler, /mcp JSON-RPC endpoint,
// embedded Converge Web UI (/ui/), and legacy POST /api/v1/workorders onto mux.
func (s *Server) Register(mux *http.ServeMux) {
	if mux == nil {
		return
	}
	path, handler := convergev1connect.NewConvergeServiceHandler(s)
	mux.Handle(path, handler)
	mux.Handle("/mcp", s.MCPHTTPHandler())
	mux.Handle("/ui/", http.StripPrefix("/ui", s.UIHandler()))
	mux.Handle("/api/v1/workorders", s.LegacyWorkOrderHandler())
}

// SubmitWorkOrder validates bearer auth, scans WorkOrder text for DLP hits, runs task preflight checks,
// and launches the requested Converge Temporal workflow.
func (s *Server) SubmitWorkOrder(ctx context.Context, req *connect.Request[convergev1.SubmitWorkOrderRequest]) (*connect.Response[convergev1.SubmitWorkOrderResponse], error) {
	if strings.TrimSpace(s.cfg.AuthToken) == "" || s.cfg.Controller == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("workorder intake not configured"))
	}
	if !authorizedHeader(s.cfg.AuthToken, req.Header()) {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("unauthorized"))
	}
	if req.Msg == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("request body is required"))
	}

	opts := copyOptions(req.Msg.GetOptions())
	switch spec := req.Msg.Spec.(type) {
	case *convergev1.SubmitWorkOrderRequest_Task:
		in := RepoTaskInputFromProto(spec.Task)
		wfID, runID, err := s.dispatchTask(ctx, in, opts)
		if err != nil {
			return nil, err
		}
		return connect.NewResponse(&convergev1.SubmitWorkOrderResponse{WorkflowId: wfID, RunId: runID}), nil
	case *convergev1.SubmitWorkOrderRequest_Fleet:
		in := FleetRolloutInputFromProto(spec.Fleet)
		wfID, runID, err := s.dispatchFleet(ctx, in)
		if err != nil {
			return nil, err
		}
		return connect.NewResponse(&convergev1.SubmitWorkOrderResponse{WorkflowId: wfID, RunId: runID}), nil
	case *convergev1.SubmitWorkOrderRequest_Factory:
		in := FactoryRunInputFromProto(spec.Factory)
		wfID, runID, err := s.dispatchFactory(ctx, in)
		if err != nil {
			return nil, err
		}
		return connect.NewResponse(&convergev1.SubmitWorkOrderResponse{WorkflowId: wfID, RunId: runID}), nil
	default:
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("oneof spec (task, fleet, or factory) is required"))
	}
}

// GetTaskStatus queries live state from a RepoTaskWorkflow.
func (s *Server) GetTaskStatus(ctx context.Context, req *connect.Request[convergev1.GetTaskStatusRequest]) (*connect.Response[convergev1.GetTaskStatusResponse], error) {
	if strings.TrimSpace(s.cfg.AuthToken) == "" || s.cfg.Controller == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("converge api not configured"))
	}
	if !authorizedHeader(s.cfg.AuthToken, req.Header()) {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("unauthorized"))
	}
	wfID := strings.TrimSpace(req.Msg.GetWorkflowId())
	if wfID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("workflow_id is required"))
	}
	snap, err := s.cfg.Controller.QueryTaskState(ctx, wfID)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&convergev1.GetTaskStatusResponse{
		Snapshot: TaskStateSnapshotToProto(snap),
	}), nil
}

// GetRolloutStatus queries live progress counters from FleetRolloutWorkflow or FactoryRunWorkflow.
func (s *Server) GetRolloutStatus(ctx context.Context, req *connect.Request[convergev1.GetRolloutStatusRequest]) (*connect.Response[convergev1.GetRolloutStatusResponse], error) {
	if strings.TrimSpace(s.cfg.AuthToken) == "" || s.cfg.Controller == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("converge api not configured"))
	}
	if !authorizedHeader(s.cfg.AuthToken, req.Header()) {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("unauthorized"))
	}
	wfID := strings.TrimSpace(req.Msg.GetWorkflowId())
	if wfID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("workflow_id is required"))
	}
	snap, err := s.cfg.Controller.QueryRolloutState(ctx, wfID)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&convergev1.GetRolloutStatusResponse{
		Snapshot: RolloutStateSnapshotToProto(snap),
	}), nil
}

// AbortTask sends a graceful abort signal to a running RepoTaskWorkflow.
func (s *Server) AbortTask(ctx context.Context, req *connect.Request[convergev1.AbortTaskRequest]) (*connect.Response[convergev1.AbortTaskResponse], error) {
	if strings.TrimSpace(s.cfg.AuthToken) == "" || s.cfg.Controller == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("converge api not configured"))
	}
	if !authorizedHeader(s.cfg.AuthToken, req.Header()) {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("unauthorized"))
	}
	wfID := strings.TrimSpace(req.Msg.GetWorkflowId())
	if wfID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("workflow_id is required"))
	}
	if err := s.cfg.Controller.AbortTask(ctx, wfID, req.Msg.GetReason(), req.Msg.GetActor()); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&convergev1.AbortTaskResponse{Signaled: true}), nil
}

// GetControlFlags reads the active circuit-breaker flags.
func (s *Server) GetControlFlags(ctx context.Context, req *connect.Request[convergev1.GetControlFlagsRequest]) (*connect.Response[convergev1.GetControlFlagsResponse], error) {
	if strings.TrimSpace(s.cfg.AuthToken) == "" {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("converge api not configured"))
	}
	if !authorizedHeader(s.cfg.AuthToken, req.Header()) {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("unauthorized"))
	}
	if s.cfg.ControlFlags == nil {
		return connect.NewResponse(&convergev1.GetControlFlagsResponse{
			Flags: &convergev1.ControlFlags{},
		}), nil
	}
	flags, err := s.cfg.ControlFlags.GetControlFlags(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&convergev1.GetControlFlagsResponse{
		Flags: ControlFlagsToProto(flags),
	}), nil
}

// AbortChange validates bearer auth and DLP constraints, then launches AbortChangeWorkflow
// to close an open change request and remove its temporary automation branch.
func (s *Server) AbortChange(ctx context.Context, req *connect.Request[convergev1.AbortChangeRequest]) (*connect.Response[convergev1.AbortChangeResponse], error) {
	if strings.TrimSpace(s.cfg.AuthToken) == "" || s.cfg.Controller == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("converge api not configured"))
	}
	if !authorizedHeader(s.cfg.AuthToken, req.Header()) {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("unauthorized"))
	}
	if req.Msg == nil || req.Msg.GetSpec() == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("abort change spec is required"))
	}
	in := AbortChangeInputFromProto(req.Msg.GetSpec())
	if strings.TrimSpace(in.RepoPath) == "" || strings.TrimSpace(in.ChangeID) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("repo_path and change_id are required"))
	}
	scanOrder := in.Order
	if scanOrder.IntentSummary == "" {
		scanOrder.IntentSummary = in.Reason
	} else if in.Reason != "" {
		scanOrder.IntentSummary = scanOrder.IntentSummary + "\n" + in.Reason
	}
	if hits := dlp.CheckWorkOrder(scanOrder); len(hits) > 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("dlp_violation: %s", strings.Join(hits, ",")))
	}

	aborter, ok := s.cfg.Controller.(ChangeAborter)
	if !ok {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("controller does not support AbortChange"))
	}
	run, err := aborter.StartAbortChange(ctx, in)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	wfID, runID := workflowRunIDs(run)
	return connect.NewResponse(&convergev1.AbortChangeResponse{
		WorkflowId: wfID,
		RunId:      runID,
	}), nil
}

// LegacyWorkOrderHandler serves backwards-compatible POST /api/v1/workorders JSON submissions.
func (s *Server) LegacyWorkOrderHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		if strings.TrimSpace(s.cfg.AuthToken) == "" || s.cfg.Controller == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "workorder intake not configured"})
			return
		}
		if !authorizedHeader(s.cfg.AuthToken, r.Header) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxBodyBytes)
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body too large"})
				return
			}
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
			return
		}

		var req SubmitRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "malformed json"})
			return
		}

		order, err := extractWorkOrder(req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}

		if hits := dlp.CheckWorkOrder(order); len(hits) > 0 {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
				"error":      "dlp_violation",
				"violations": hits,
			})
			return
		}

		ctx := r.Context()
		opts := copyOptions(req.Options)
		if req.AllowStaleSDK {
			opts["allow_stale_sdk"] = "true"
		}
		if req.AllowMissingPrepare {
			opts["allow_missing_prepare"] = "true"
		}

		var run sdkclient.WorkflowRun
		switch req.Kind {
		case "task":
			if pfErr := s.runTaskPreflights(ctx, *req.Task, opts); pfErr != nil {
				status := pfErr.HTTPStatus
				if status <= 0 {
					status = http.StatusConflict
				}
				resp := map[string]any{"error": pfErr.Code}
				if pfErr.Message != "" {
					resp["message"] = pfErr.Message
				}
				if pfErr.Details != nil {
					resp["details"] = pfErr.Details
				}
				writeJSON(w, status, resp)
				return
			}
			run, err = s.cfg.Controller.StartRepoTask(ctx, *req.Task)
		case "fleet":
			run, err = s.cfg.Controller.StartFleetRollout(ctx, *req.Fleet)
		case "factory":
			run, err = s.cfg.Controller.StartFactoryRun(ctx, *req.Factory)
		}
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{
				"error":   "workflow_start_failed",
				"message": err.Error(),
			})
			return
		}

		wfID, runID := workflowRunIDs(run)
		writeJSON(w, http.StatusAccepted, map[string]string{
			"workflowId": wfID,
			"runId":      runID,
		})
	})
}

func (s *Server) dispatchTask(ctx context.Context, in workflows.RepoTaskInput, opts map[string]string) (string, string, error) {
	if hits := dlp.CheckWorkOrder(in.Order); len(hits) > 0 {
		return "", "", connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("dlp_violation: %s", strings.Join(hits, ",")))
	}
	if pfErr := s.runTaskPreflights(ctx, in, opts); pfErr != nil {
		code := pfErr.ConnectCode
		if code == 0 {
			code = connect.CodeFailedPrecondition
		}
		return "", "", connect.NewError(code, pfErr)
	}
	run, err := s.cfg.Controller.StartRepoTask(ctx, in)
	if err != nil {
		return "", "", connect.NewError(connect.CodeInternal, err)
	}
	wfID, runID := workflowRunIDs(run)
	return wfID, runID, nil
}

func (s *Server) dispatchFleet(ctx context.Context, in workflows.FleetRolloutInput) (string, string, error) {
	if hits := dlp.CheckWorkOrder(in.Order); len(hits) > 0 {
		return "", "", connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("dlp_violation: %s", strings.Join(hits, ",")))
	}
	run, err := s.cfg.Controller.StartFleetRollout(ctx, in)
	if err != nil {
		return "", "", connect.NewError(connect.CodeInternal, err)
	}
	wfID, runID := workflowRunIDs(run)
	return wfID, runID, nil
}

func (s *Server) dispatchFactory(ctx context.Context, in workflows.FactoryRunInput) (string, string, error) {
	if hits := dlp.CheckWorkOrder(in.Order); len(hits) > 0 {
		return "", "", connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("dlp_violation: %s", strings.Join(hits, ",")))
	}
	run, err := s.cfg.Controller.StartFactoryRun(ctx, in)
	if err != nil {
		return "", "", connect.NewError(connect.CodeInternal, err)
	}
	wfID, runID := workflowRunIDs(run)
	return wfID, runID, nil
}

func (s *Server) runTaskPreflights(ctx context.Context, in workflows.RepoTaskInput, opts map[string]string) *PreflightError {
	for _, check := range s.cfg.PreflightChecks {
		if check == nil {
			continue
		}
		if pfErr := check(ctx, in, opts); pfErr != nil {
			return pfErr
		}
	}
	return nil
}

func extractWorkOrder(req SubmitRequest) (converge.WorkOrder, error) {
	switch req.Kind {
	case "task":
		if req.Task == nil {
			return converge.WorkOrder{}, errors.New("task payload is required when kind=task")
		}
		return req.Task.Order, nil
	case "fleet":
		if req.Fleet == nil {
			return converge.WorkOrder{}, errors.New("fleet payload is required when kind=fleet")
		}
		return req.Fleet.Order, nil
	case "factory":
		if req.Factory == nil {
			return converge.WorkOrder{}, errors.New("factory payload is required when kind=factory")
		}
		return req.Factory.Order, nil
	default:
		return converge.WorkOrder{}, errors.New("kind must be task, fleet, or factory")
	}
}

func authorizedHeader(expected string, h http.Header) bool {
	var got string
	if tok := strings.TrimSpace(h.Get("X-Converge-Token")); tok != "" {
		got = tok
	} else if tok := strings.TrimSpace(h.Get("X-Factory-Token")); tok != "" {
		got = tok
	}
	if auth := strings.TrimSpace(h.Get("Authorization")); strings.HasPrefix(auth, "Bearer ") {
		got = strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	}
	return len(got) == len(expected) && subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1
}

func copyOptions(in map[string]string) map[string]string {
	out := make(map[string]string, len(in)+2)
	for k, v := range in {
		out[k] = v
	}
	return out
}

func workflowRunIDs(run sdkclient.WorkflowRun) (string, string) {
	if run == nil {
		return "", ""
	}
	return run.GetID(), run.GetRunID()
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
