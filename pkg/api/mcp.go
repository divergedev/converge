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
	authToken string,
	msg *Req,
	fn func(context.Context, *connect.Request[Req]) (*connect.Response[Resp], error),
) (*Resp, error) {
	cReq := connect.NewRequest(msg)
	if tok := strings.TrimSpace(authToken); tok != "" {
		cReq.Header().Set("Authorization", "Bearer "+tok)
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
	return callMCP(ctx, b.authToken, req, b.srv.SubmitWorkOrder)
}

func (b *serverMCPBridge) GetTaskStatus(ctx context.Context, req *convergev1.GetTaskStatusRequest) (*convergev1.GetTaskStatusResponse, error) {
	return callMCP(ctx, b.authToken, req, b.srv.GetTaskStatus)
}

func (b *serverMCPBridge) GetRolloutStatus(ctx context.Context, req *convergev1.GetRolloutStatusRequest) (*convergev1.GetRolloutStatusResponse, error) {
	return callMCP(ctx, b.authToken, req, b.srv.GetRolloutStatus)
}

func (b *serverMCPBridge) AbortTask(ctx context.Context, req *convergev1.AbortTaskRequest) (*convergev1.AbortTaskResponse, error) {
	return callMCP(ctx, b.authToken, req, b.srv.AbortTask)
}

func (b *serverMCPBridge) GetControlFlags(ctx context.Context, req *convergev1.GetControlFlagsRequest) (*convergev1.GetControlFlagsResponse, error) {
	return callMCP(ctx, b.authToken, req, b.srv.GetControlFlags)
}

func (b *serverMCPBridge) AbortChange(ctx context.Context, req *convergev1.AbortChangeRequest) (*convergev1.AbortChangeResponse, error) {
	return callMCP(ctx, b.authToken, req, b.srv.AbortChange)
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
	s.RegisterMCP(reg, s.cfg.AuthToken)
	maxBytes := s.cfg.MaxBodyBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxBodyBytes
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.TrimSpace(s.cfg.AuthToken) == "" {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "mcp endpoint not configured"})
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		if !authorizedHeader(s.cfg.AuthToken, r.Header) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}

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
			res, err := handler(r.Context(), mcpruntime.ToolRequest{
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
