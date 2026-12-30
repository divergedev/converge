package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"

	"connectrpc.com/connect"
	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/protocgen/proto2mcp/pkg/mcpruntime"
)

const defaultMCPProtocolVersion = "2025-06-18"

type mcpRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *mcpRPCError    `json:"error,omitempty"`
}

type mcpToolListEntry struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

type mcpTextContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type mcpToolCallResultPayload struct {
	Content           []mcpTextContent `json:"content"`
	IsError           bool             `json:"isError"`
	StructuredContent json.RawMessage  `json:"structuredContent,omitempty"`
}

type serverMCPBridge struct {
	srv       *Server
	authToken string
}

func callMCP[Req any, Resp any](
	ctx context.Context,
	srv *Server,
	authToken string,
	msg *Req,
	fn func(context.Context, *connect.Request[Req]) (*connect.Response[Resp], error),
) (*Resp, error) {
	cReq := connect.NewRequest(msg)
	if p, hasPrincipal := auth.PrincipalFromContext(ctx); hasPrincipal {
		p.Channel = auth.ChannelAgentOBO
		if strings.TrimSpace(p.DelegatedByAgent) == "" {
			p.DelegatedByAgent = "mcp"
		}
		ctx = auth.WithPrincipal(ctx, p)
	} else if tok := strings.TrimSpace(authToken); tok != "" {
		if srv != nil {
			fakeReq, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, "/mcp", nil)
			if reqErr == nil {
				fakeReq.Header.Set("Authorization", "Bearer "+tok)
				if p, fail := srv.authenticateHTTPRequest(ctx, fakeReq); fail == nil {
					p.Channel = auth.ChannelAgentOBO
					if strings.TrimSpace(p.DelegatedByAgent) == "" {
						p.DelegatedByAgent = "mcp"
					}
					ctx = auth.WithPrincipal(ctx, p)
				} else {
					cReq.Header().Set("Authorization", "Bearer "+tok)
				}
			}
		} else {
			cReq.Header().Set("Authorization", "Bearer "+tok)
		}
	}
	cResp, err := fn(ctx, cReq)
	if err != nil {
		return nil, err
	}
	if cResp == nil {
		return nil, nil
	}
	return cResp.Msg, nil
}

func (b *serverMCPBridge) SubmitWorkOrder(ctx context.Context, req *convergev1.SubmitWorkOrderRequest) (*convergev1.SubmitWorkOrderResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.SubmitWorkOrder)
}

func (b *serverMCPBridge) GetTaskStatus(ctx context.Context, req *convergev1.GetTaskStatusRequest) (*convergev1.GetTaskStatusResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.GetTaskStatus)
}

func (b *serverMCPBridge) GetRolloutStatus(ctx context.Context, req *convergev1.GetRolloutStatusRequest) (*convergev1.GetRolloutStatusResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.GetRolloutStatus)
}

func (b *serverMCPBridge) AbortTask(ctx context.Context, req *convergev1.AbortTaskRequest) (*convergev1.AbortTaskResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.AbortTask)
}

func (b *serverMCPBridge) GetControlFlags(ctx context.Context, req *convergev1.GetControlFlagsRequest) (*convergev1.GetControlFlagsResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.GetControlFlags)
}

func (b *serverMCPBridge) AbortChange(ctx context.Context, req *convergev1.AbortChangeRequest) (*convergev1.AbortChangeResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.AbortChange)
}

func (b *serverMCPBridge) GetCallerIdentity(ctx context.Context, req *convergev1.GetCallerIdentityRequest) (*convergev1.GetCallerIdentityResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.GetCallerIdentity)
}

func (b *serverMCPBridge) ExplainAuthz(ctx context.Context, req *convergev1.ExplainAuthzRequest) (*convergev1.ExplainAuthzResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.ExplainAuthz)
}

func (b *serverMCPBridge) ListRuns(ctx context.Context, req *convergev1.ListRunsRequest) (*convergev1.ListRunsResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.ListRuns)
}

func (b *serverMCPBridge) GetRunDetail(ctx context.Context, req *convergev1.GetRunDetailRequest) (*convergev1.GetRunDetailResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.GetRunDetail)
}

func (b *serverMCPBridge) ListActionInbox(ctx context.Context, req *convergev1.ListActionInboxRequest) (*convergev1.ListActionInboxResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.ListActionInbox)
}

func (b *serverMCPBridge) ListLeases(ctx context.Context, req *convergev1.ListLeasesRequest) (*convergev1.ListLeasesResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.ListLeases)
}

func (b *serverMCPBridge) ListCatalogRepos(ctx context.Context, req *convergev1.ListCatalogReposRequest) (*convergev1.ListCatalogReposResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.ListCatalogRepos)
}

func (b *serverMCPBridge) GetWorkOrderOptions(ctx context.Context, req *convergev1.GetWorkOrderOptionsRequest) (*convergev1.GetWorkOrderOptionsResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.GetWorkOrderOptions)
}

func (b *serverMCPBridge) GetFactorySummary(ctx context.Context, req *convergev1.GetFactorySummaryRequest) (*convergev1.GetFactorySummaryResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.GetFactorySummary)
}

func (b *serverMCPBridge) GetRunDiff(ctx context.Context, req *convergev1.GetRunDiffRequest) (*convergev1.GetRunDiffResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.GetRunDiff)
}

func (b *serverMCPBridge) GetRunArtifact(ctx context.Context, req *convergev1.GetRunArtifactRequest) (*convergev1.GetRunArtifactResponse, error) {
	resp, err := callMCP(ctx, b.srv, b.authToken, req, b.srv.GetRunArtifact)
	if err == nil && resp != nil && resp.GetArtifact() != nil {
		resp.Artifact.Data = nil
	}
	return resp, err
}

func (b *serverMCPBridge) SetControlFlags(ctx context.Context, req *convergev1.SetControlFlagsRequest) (*convergev1.SetControlFlagsResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.SetControlFlags)
}

func (b *serverMCPBridge) ResetCanaryCircuit(ctx context.Context, req *convergev1.ResetCanaryCircuitRequest) (*convergev1.ResetCanaryCircuitResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.ResetCanaryCircuit)
}

func (b *serverMCPBridge) VerifyAuditChain(ctx context.Context, req *convergev1.VerifyAuditChainRequest) (*convergev1.VerifyAuditChainResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.VerifyAuditChain)
}

func (b *serverMCPBridge) RedactMissionContent(ctx context.Context, req *convergev1.RedactMissionContentRequest) (*convergev1.RedactMissionContentResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.RedactMissionContent)
}

func (b *serverMCPBridge) CreateMission(ctx context.Context, req *convergev1.CreateMissionRequest) (*convergev1.CreateMissionResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.CreateMission)
}

func (b *serverMCPBridge) ListMissions(ctx context.Context, req *convergev1.ListMissionsRequest) (*convergev1.ListMissionsResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.ListMissions)
}

func (b *serverMCPBridge) GetMissionDetail(ctx context.Context, req *convergev1.GetMissionDetailRequest) (*convergev1.GetMissionDetailResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.GetMissionDetail)
}

func (b *serverMCPBridge) AttachMissionSource(ctx context.Context, req *convergev1.AttachMissionSourceRequest) (*convergev1.AttachMissionSourceResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.AttachMissionSource)
}

func (b *serverMCPBridge) SendMissionChat(ctx context.Context, req *convergev1.SendMissionChatRequest) (*convergev1.SendMissionChatResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.SendMissionChat)
}

func (b *serverMCPBridge) AnswerClarification(ctx context.Context, req *convergev1.AnswerClarificationRequest) (*convergev1.AnswerClarificationResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.AnswerClarification)
}

func (b *serverMCPBridge) MarkMissionReady(ctx context.Context, req *convergev1.MarkMissionReadyRequest) (*convergev1.MarkMissionReadyResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.MarkMissionReady)
}

func (b *serverMCPBridge) ApprovePlan(ctx context.Context, req *convergev1.ApprovePlanRequest) (*convergev1.ApprovePlanResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.ApprovePlan)
}

func (b *serverMCPBridge) RevisePlan(ctx context.Context, req *convergev1.RevisePlanRequest) (*convergev1.RevisePlanResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.RevisePlan)
}

func (b *serverMCPBridge) PreviewWorkOrder(ctx context.Context, req *convergev1.PreviewWorkOrderRequest) (*convergev1.PreviewWorkOrderResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.PreviewWorkOrder)
}

func (b *serverMCPBridge) CreateReviewThread(ctx context.Context, req *convergev1.CreateReviewThreadRequest) (*convergev1.CreateReviewThreadResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.CreateReviewThread)
}

func (b *serverMCPBridge) SteerTask(ctx context.Context, req *convergev1.SteerTaskRequest) (*convergev1.SteerTaskResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.SteerTask)
}

func (b *serverMCPBridge) ControlTask(ctx context.Context, req *convergev1.ControlTaskRequest) (*convergev1.ControlTaskResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.ControlTask)
}

func (b *serverMCPBridge) ControlRollout(ctx context.Context, req *convergev1.ControlRolloutRequest) (*convergev1.ControlRolloutResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.ControlRollout)
}

func (b *serverMCPBridge) ApproveAndMerge(ctx context.Context, req *convergev1.ApproveAndMergeRequest) (*convergev1.ApproveAndMergeResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.ApproveAndMerge)
}

func (b *serverMCPBridge) ListTemplates(ctx context.Context, req *convergev1.ListTemplatesRequest) (*convergev1.ListTemplatesResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.ListTemplates)
}

func (b *serverMCPBridge) SaveTemplate(ctx context.Context, req *convergev1.SaveTemplateRequest) (*convergev1.SaveTemplateResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.SaveTemplate)
}

func (b *serverMCPBridge) ProposeFactoryRule(ctx context.Context, req *convergev1.ProposeFactoryRuleRequest) (*convergev1.ProposeFactoryRuleResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.ProposeFactoryRule)
}

func (b *serverMCPBridge) EscalateRun(ctx context.Context, req *convergev1.EscalateRunRequest) (*convergev1.EscalateRunResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.EscalateRun)
}

func (b *serverMCPBridge) ListConnectedOAuth(ctx context.Context, req *convergev1.ListConnectedOAuthRequest) (*convergev1.ListConnectedOAuthResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.ListConnectedOAuth)
}

func (b *serverMCPBridge) StartOAuthConnect(ctx context.Context, req *convergev1.StartOAuthConnectRequest) (*convergev1.StartOAuthConnectResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.StartOAuthConnect)
}

func (b *serverMCPBridge) RevokeConnectedOAuth(ctx context.Context, req *convergev1.RevokeConnectedOAuthRequest) (*convergev1.RevokeConnectedOAuthResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.RevokeConnectedOAuth)
}

func (b *serverMCPBridge) CommentOnChange(ctx context.Context, req *convergev1.CommentOnChangeRequest) (*convergev1.CommentOnChangeResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.CommentOnChange)
}

func (b *serverMCPBridge) PromoteCell(ctx context.Context, req *convergev1.PromoteCellRequest) (*convergev1.PromoteCellResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.PromoteCell)
}

func (b *serverMCPBridge) RegisterPushDevice(ctx context.Context, req *convergev1.RegisterPushDeviceRequest) (*convergev1.RegisterPushDeviceResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.RegisterPushDevice)
}

func (b *serverMCPBridge) UnregisterPushDevice(ctx context.Context, req *convergev1.UnregisterPushDeviceRequest) (*convergev1.UnregisterPushDeviceResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.UnregisterPushDevice)
}

func (b *serverMCPBridge) GetEconomicsRollup(ctx context.Context, req *convergev1.GetEconomicsRollupRequest) (*convergev1.GetEconomicsRollupResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.GetEconomicsRollup)
}

func (b *serverMCPBridge) ListFailureMemories(ctx context.Context, req *convergev1.ListFailureMemoriesRequest) (*convergev1.ListFailureMemoriesResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.ListFailureMemories)
}

func (b *serverMCPBridge) ListRepoReadiness(ctx context.Context, req *convergev1.ListRepoReadinessRequest) (*convergev1.ListRepoReadinessResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.ListRepoReadiness)
}

func (b *serverMCPBridge) GetRunAutoMergeExplanation(ctx context.Context, req *convergev1.GetRunAutoMergeExplanationRequest) (*convergev1.GetRunAutoMergeExplanationResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.GetRunAutoMergeExplanation)
}

func (b *serverMCPBridge) ApplyRepoAutonomyAction(ctx context.Context, req *convergev1.ApplyRepoAutonomyActionRequest) (*convergev1.ApplyRepoAutonomyActionResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.ApplyRepoAutonomyAction)
}

func (b *serverMCPBridge) GetCompliancePosture(ctx context.Context, req *convergev1.GetCompliancePostureRequest) (*convergev1.GetCompliancePostureResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.GetCompliancePosture)
}

func (b *serverMCPBridge) ExportComplianceProof(ctx context.Context, req *convergev1.ExportComplianceProofRequest) (*convergev1.ExportComplianceProofResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.ExportComplianceProof)
}

func (b *serverMCPBridge) GetRunSandboxStatus(ctx context.Context, req *convergev1.GetRunSandboxStatusRequest) (*convergev1.GetRunSandboxStatusResponse, error) {
	return callMCP(ctx, b.srv, b.authToken, req, b.srv.GetRunSandboxStatus)
}

// MCPHandler adapts Server onto the generated convergev1.ConvergeServiceMCPHandler interface.
func (s *Server) MCPHandler(authToken string) convergev1.ConvergeServiceMCPHandler {
	return &serverMCPBridge{srv: s, authToken: authToken}
}

// RegisterMCP registers all ConvergeService tools into registry using the generated proto2mcp bridge.
func (s *Server) RegisterMCP(registry mcpruntime.Registry, authToken string, opts ...mcpruntime.Option) {
	if s == nil || registry == nil {
		return
	}
	convergev1.RegisterConvergeServiceMCP(registry, s.MCPHandler(authToken), opts...)
	s.registerCodeGraphMCPTool(registry, authToken)
}

// MCPHTTPHandler returns an authenticated fail-closed JSON-RPC 2.0 HTTP handler serving
// ConvergeService MCP tools over POST /mcp (initialize, notifications/*, ping, tools/list, tools/call).
func (s *Server) MCPHTTPHandler() http.Handler {
	if s == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "mcp endpoint not configured"})
		})
	}
	reg := mcpruntime.NewToolRegistry()
	s.RegisterMCP(reg, "")
	maxBytes := s.cfg.MaxBodyBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxBodyBytes
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.isAuthConfigured() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "mcp endpoint not configured"})
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		p, fail := s.authenticateHTTPRequest(r.Context(), r)
		if fail != nil {
			writeJSON(w, fail.httpStatus, map[string]string{"error": fail.err.Error()})
			return
		}
		p.Channel = auth.ChannelAgentOBO
		if strings.TrimSpace(p.DelegatedByAgent) == "" {
			p.DelegatedByAgent = "mcp"
		}
		mcpCtx := auth.WithPrincipal(r.Context(), p)

		r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
		var rpcReq mcpRPCRequest
		dec := json.NewDecoder(r.Body)
		if err := dec.Decode(&rpcReq); err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body too large"})
				return
			}
			writeMCPRPCError(w, nil, -32700, "parse error")
			return
		}

		if rpcReq.JSONRPC != "2.0" || strings.TrimSpace(rpcReq.Method) == "" {
			writeMCPRPCError(w, rpcReq.ID, -32600, "invalid request")
			return
		}
		if strings.HasPrefix(rpcReq.Method, "notifications/") && len(bytes.TrimSpace(rpcReq.ID)) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}

		switch rpcReq.Method {
		case "initialize":
			var params struct {
				ProtocolVersion string `json:"protocolVersion"`
			}
			if len(bytes.TrimSpace(rpcReq.Params)) > 0 && !bytes.Equal(bytes.TrimSpace(rpcReq.Params), []byte("null")) {
				if err := json.Unmarshal(rpcReq.Params, &params); err != nil {
					writeMCPRPCError(w, rpcReq.ID, -32602, "invalid params")
					return
				}
			}
			pv := strings.TrimSpace(params.ProtocolVersion)
			if pv == "" {
				pv = defaultMCPProtocolVersion
			}
			writeMCPRPCResult(w, rpcReq.ID, map[string]any{
				"protocolVersion": pv,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]string{"name": "converge", "version": "1"},
			})

		case "ping":
			writeMCPRPCResult(w, rpcReq.ID, map[string]any{})

		case "tools/list":
			defs := reg.Tools()
			sort.Slice(defs, func(i, j int) bool {
				return defs[i].Name < defs[j].Name
			})
			entries := make([]mcpToolListEntry, 0, len(defs))
			for _, def := range defs {
				entries = append(entries, mcpToolListEntry{
					Name:        def.Name,
					Description: def.Description,
					InputSchema: def.InputSchema,
				})
			}
			writeMCPRPCResult(w, rpcReq.ID, map[string]any{"tools": entries})

		case "tools/call":
			var params struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			}
			if err := json.Unmarshal(rpcReq.Params, &params); err != nil {
				writeMCPRPCError(w, rpcReq.ID, -32602, "invalid params")
				return
			}
			name := strings.TrimSpace(params.Name)
			if name == "" {
				writeMCPRPCError(w, rpcReq.ID, -32602, "tool name is required")
				return
			}
			handler, ok := reg.Lookup(name)
			if !ok {
				writeMCPRPCError(w, rpcReq.ID, -32602, "unknown tool: "+name)
				return
			}
			args := params.Arguments
			if trimmed := bytes.TrimSpace(args); len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
				args = json.RawMessage(`{}`)
			}
			res, err := handler(mcpCtx, mcpruntime.ToolRequest{
				ToolName:  name,
				Arguments: args,
			})
			if err != nil {
				writeMCPRPCError(w, rpcReq.ID, -32603, err.Error())
				return
			}
			var rawContent json.RawMessage
			var isError bool
			if res != nil {
				rawContent = res.Content
				isError = res.IsError
			}
			payload := mcpToolCallResultPayload{
				Content: []mcpTextContent{{
					Type: "text",
					Text: string(rawContent),
				}},
				IsError: isError,
			}
			if trimmed := bytes.TrimSpace(rawContent); len(trimmed) > 0 && trimmed[0] == '{' && json.Valid(trimmed) {
				payload.StructuredContent = json.RawMessage(trimmed)
			}
			writeMCPRPCResult(w, rpcReq.ID, payload)

		default:
			writeMCPRPCError(w, rpcReq.ID, -32601, "method not found")
		}
	})
}

func normalizeRPCID(id json.RawMessage) json.RawMessage {
	if trimmed := bytes.TrimSpace(id); len(trimmed) > 0 {
		return json.RawMessage(trimmed)
	}
	return json.RawMessage(`null`)
}

func writeMCPRPCResult(w http.ResponseWriter, id json.RawMessage, result any) {
	writeJSON(w, http.StatusOK, mcpRPCResponse{
		JSONRPC: "2.0",
		ID:      normalizeRPCID(id),
		Result:  result,
	})
}

func writeMCPRPCError(w http.ResponseWriter, id json.RawMessage, code int, message string) {
	writeJSON(w, http.StatusOK, mcpRPCResponse{
		JSONRPC: "2.0",
		ID:      normalizeRPCID(id),
		Error: &mcpRPCError{
			Code:    code,
			Message: message,
		},
	})
}
