package api

import (
	"context"
	"strings"

	"connectrpc.com/connect"
	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/protocgen/proto2mcp/pkg/mcpruntime"
)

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
