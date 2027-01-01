package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"connectrpc.com/connect"
	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/gen/converge/v1/convergev1connect"
	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/auth"
	convergeclient "github.com/divergedev/converge/pkg/client"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/dlp"
	"github.com/divergedev/converge/pkg/driver"
	"github.com/divergedev/converge/pkg/egress"
	"github.com/divergedev/converge/pkg/index"
	"github.com/divergedev/converge/pkg/ingest"
	"github.com/divergedev/converge/pkg/metrics"
	"github.com/divergedev/converge/pkg/planner"
	"github.com/divergedev/converge/pkg/residency"
	"github.com/divergedev/converge/pkg/workflows"
	sdkclient "go.temporal.io/sdk/client"
	"go.temporal.io/sdk/temporal"
)

const (
	defaultMaxBodyBytes            int64 = 256 << 10
	defaultStreamKeepaliveInterval       = 25 * time.Second
)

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

// TaskController is optionally implemented by WorkflowController backends that support
// live pause, resume, and steering signals on RepoTaskWorkflow.
type TaskController interface {
	PauseTask(ctx context.Context, workflowID, reason, actor string) error
	ResumeTask(ctx context.Context, workflowID string, sig workflows.ResumeSignal) error
	SteerTask(ctx context.Context, workflowID string, sig workflows.TaskSteerSignal) error
}

// RolloutController is optionally implemented by WorkflowController backends that support
// live pause, resume, and abort signals on FleetRolloutWorkflow or FactoryRunWorkflow.
type RolloutController interface {
	ControlRollout(ctx context.Context, workflowID, action string, sig workflows.RolloutControlSignal) error
}

// TaskUpdateController is optionally implemented by WorkflowController backends that support
// synchronous Temporal Update calls on RepoTaskWorkflow.
type TaskUpdateController interface {
	UpdateTaskControl(ctx context.Context, workflowID string, req workflows.TaskControlUpdateRequest) (workflows.TaskControlUpdateResponse, error)
}

// TaskCellPromoter is optionally implemented by WorkflowController backends that support
// signaling archived cell promotion outside Temporal Updates.
type TaskCellPromoter interface {
	PromoteCell(ctx context.Context, workflowID string, sig workflows.PromoteCellSignal) error
}

// MissionUpdateController is optionally implemented by MissionController backends that support
// synchronous Temporal Update calls on MissionWorkflow.
type MissionUpdateController interface {
	UpdateMissionControl(ctx context.Context, workflowID string, req workflows.MissionControlUpdateRequest) (workflows.MissionControlUpdateResponse, error)
}

var (
	_ WorkflowController      = (*convergeclient.Client)(nil)
	_ ChangeAborter           = (*convergeclient.Client)(nil)
	_ TaskController          = (*convergeclient.Client)(nil)
	_ RolloutController       = (*convergeclient.Client)(nil)
	_ TaskUpdateController    = (*convergeclient.Client)(nil)
	_ MissionUpdateController = (*convergeclient.Client)(nil)
)

func mapUpdateError(err error) error {
	if err == nil {
		return nil
	}
	var appErr *temporal.ApplicationError
	if errors.As(err, &appErr) {
		switch appErr.Type() {
		case workflows.UpdateErrSelfApprovalForbidden,
			workflows.UpdateErrAgentOBODenied:
			return connect.NewError(connect.CodePermissionDenied, err)
		case workflows.UpdateErrCellNotFound:
			return connect.NewError(connect.CodeNotFound, err)
		case workflows.UpdateErrSpecSHAMismatch,
			workflows.UpdateErrHeadSHAStale,
			workflows.UpdateErrAlreadyPaused,
			workflows.UpdateErrInvalidState,
			workflows.UpdateErrStaleBase:
			return connect.NewError(connect.CodeFailedPrecondition, err)
		}
	}
	return connect.NewError(connect.CodeInternal, err)
}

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
	AuthToken               string
	Authenticator           auth.Authenticator
	AuthDiscovery           *AuthDiscoveryConfig
	DisableEmbeddedUI       bool
	UIDir                   string
	Directory               auth.DirectoryProvider
	Authorizer              auth.Authorizer
	Residency               *residency.Config
	TokenVault              auth.TokenVault
	OAuthBroker             *auth.OAuthBroker
	ConfirmationBaseURL     string
	AllowedOrigins          []string
	StreamKeepaliveInterval time.Duration
	Controller          WorkflowController
	ControlFlags        activities.ControlFlagsProvider
	RunIndex            index.RunIndex
	Stream              index.StreamBroker
	FailureMemory       index.FailureMemoryStore
	EconomicsProvider   metrics.EconomicsReader
	ControlFlagsWriter  ControlFlagsWriter
	CanaryResetter      CanaryResetter
	AuditVerifier       AuditVerifier
	ComplianceProvider  ComplianceReporter
	PushDevices         index.PushDeviceStore
	DiffReader          DiffReader
	ArtifactReader      ArtifactReader
	LeaseLister         LeaseLister
	CatalogLister       CatalogLister
	ReadinessProvider   ReadinessProvider
	SandboxObserver     SandboxObserver
	MissionController             MissionController
	MissionIndex                  index.MissionIndex
	MissionStream                 index.MissionStreamBroker
	MissionRepoTaskWorkflowName   string
	MissionFactoryRunWorkflowName string
	MissionFactoryChildRouter     *converge.ChildTaskRouter
	MissionTaskQueues             workflows.TaskQueues
	UseTemporalUpdates            bool
	ReadBroker          *ingest.ReadBroker
	SpecPlanner         planner.SpecPlanner
	CodeGraph           converge.CodeGraph
	MergeExecutor       MergeExecutor
	DAGPlanner          DAGPlanner
	RuleProposer        RuleProposer
	ChangeCommenter     ChangeCommenter
	EscalationLadder    *driver.EscalationLadder
	RunEscalator        RunEscalator
	RunPauseBrake       converge.BudgetPauser
	ProgressSigningKey  string
	ProgressNonceStore  *egress.NonceBudgetStore
	ProgressNow         func() time.Time
	PreflightChecks     []TaskPreflightCheck
	ModelLister         ModelLister
	// DefaultModel advertises the preferred ModelEffortOption.model in GetWorkOrderOptions
	// when matched in ModelLister; it is discovery metadata only and is not injected on submit.
	DefaultModel string
	// DefaultBudgetCentsUSD caps model-backed orders submitted without a budget.
	// Fleet and factory orders apply it to each repository. Zero leaves them uncapped.
	DefaultBudgetCentsUSD int
	DLPInspector          dlp.Inspector
	MaxBodyBytes          int64
	ExtModules            map[string]ExtModuleTarget
	ExtProxyMaxBytes      int64
	WebSessionStore       WebSessionStore
	WebStepUpRedirectURL  string
	WebStepUpHMACSecret   string
	Metrics               *metrics.Registry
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
	cfg           Config
	defaultEngine auth.Authorizer
}

var _ convergev1connect.ConvergeServiceHandler = (*Server)(nil)

type httpRequestContextKey struct{}

// NewServer constructs a fail-closed Converge API Server.
func NewServer(cfg Config) *Server {
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = defaultMaxBodyBytes
	}
	if cfg.PushDevices == nil && cfg.RunIndex != nil {
		if ps, ok := cfg.RunIndex.(index.PushDeviceStore); ok {
			cfg.PushDevices = ps
		}
	}
	if cfg.Authenticator == nil && strings.TrimSpace(cfg.AuthToken) != "" {
		staticAuth := auth.NewStaticTokenAuthenticator(cfg.AuthToken)
		if regions := residencyPrincipalRegions(cfg.Residency); len(regions) > 0 {
			staticAuth.Template = newStaticServiceTemplate(regions)
		}
		cfg.Authenticator = staticAuth
	}
	if len(cfg.AllowedOrigins) == 0 && cfg.Residency != nil && len(cfg.Residency.AllowedOrigins) > 0 {
		cfg.AllowedOrigins = append([]string(nil), cfg.Residency.AllowedOrigins...)
	}
	if cfg.TokenVault != nil && cfg.OAuthBroker != nil {
		if _, already := cfg.TokenVault.(*auth.RefreshingTokenVault); !already {
			if rv, err := auth.NewRefreshingTokenVault(auth.RefreshingTokenVaultConfig{
				Vault:     cfg.TokenVault,
				Refresher: cfg.OAuthBroker,
				Now:       cfg.OAuthBroker.Now,
			}); err == nil {
				cfg.TokenVault = rv
			}
		}
	}
	defaultEng, _ := auth.NewPolicyEngine(auth.DefaultPolicy())
	return &Server{cfg: cfg, defaultEngine: defaultEng}
}

func residencyPrincipalRegions(cfg *residency.Config) []string {
	if cfg == nil || cfg.Mode != residency.ModeSovereignCell {
		return nil
	}
	var out []string
	for _, r := range cfg.Auth.AllowedPrincipalRegions {
		if trimmed := strings.TrimSpace(r); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) > 0 {
		return out
	}
	if cell := strings.TrimSpace(cfg.CellRegion); cell != "" {
		return []string{cell}
	}
	return nil
}

func newStaticServiceTemplate(regions []string) *auth.Principal {
	return &auth.Principal{
		ID:             "static-service",
		Kind:           auth.PrincipalService,
		Channel:        auth.ChannelService,
		AuthMode:       "static-token",
		GlobalRoles:    []string{"platform-admin"},
		AllowedRegions: append([]string(nil), regions...),
	}
}

// Register mounts the ConnectRPC ConvergeService handler, /mcp JSON-RPC endpoint,
// embedded Converge Web UI (/ui/), and legacy POST /api/v1/workorders onto mux.
func (s *Server) Register(mux *http.ServeMux) {
	if mux == nil {
		return
	}
	path, handler := convergev1connect.NewConvergeServiceHandler(s)
	mux.Handle(path, s.withHTTPContext(handler))
	mux.Handle("/mcp", s.MCPHTTPHandler())
	mux.Handle("/auth/config", s.AuthConfigHandler())
	mux.Handle("/auth/web/step-up", s.WebStepUpHandler())
	mux.Handle("/auth/web/step-up/callback", s.WebStepUpCallbackHandler())
	mux.Handle("/auth/web/step-up/callback.js", s.WebStepUpCallbackScriptHandler())
	mux.Handle("/ext/", s.ExtProxyHandler())
	if !s.cfg.DisableEmbeddedUI {
		mux.Handle("/ui/", http.StripPrefix("/ui", s.UIHandler()))
	}
	mux.Handle("/api/v1/oauth/callback", s.OAuthCallbackHandler())
	mux.Handle("/api/v1/workorders", s.LegacyWorkOrderHandler())
	mux.Handle("/internal/v1/sandbox-progress/", s.SandboxProgressHandler())
	mux.Handle(codeGraphAPIRoute, s.CodeGraphHandler())
}

func (s *Server) withHTTPContext(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth.StripUntrustedGatewayHeaders(r)
		if r.URL != nil && r.URL.Path == convergev1connect.ConvergeServiceGetRunArtifactProcedure {
			w.Header().Set("Cache-Control", "no-store")
		}
		ctx := context.WithValue(r.Context(), httpRequestContextKey{}, r)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) keepaliveInterval() time.Duration {
	if s != nil && s.cfg.StreamKeepaliveInterval > 0 {
		return s.cfg.StreamKeepaliveInterval
	}
	return defaultStreamKeepaliveInterval
}

func (s *Server) isAuthConfigured() bool {
	return s.cfg.Authenticator != nil || strings.TrimSpace(s.cfg.AuthToken) != ""
}

type authFailure struct {
	httpStatus  int
	connectCode connect.Code
	code        string
	err         error
}

func (s *Server) authenticateHTTPRequest(ctx context.Context, r *http.Request) (auth.Principal, *authFailure) {
	if !s.isAuthConfigured() {
		return auth.Principal{}, &authFailure{
			httpStatus:  http.StatusServiceUnavailable,
			connectCode: connect.CodeUnavailable,
			code:        "UNAVAILABLE",
			err:         errors.New("converge api not configured"),
		}
	}
	auth.StripUntrustedGatewayHeaders(r)

	p, err := s.cfg.Authenticator.Authenticate(ctx, r)
	if err != nil {
		return auth.Principal{}, &authFailure{
			httpStatus:  http.StatusUnauthorized,
			connectCode: connect.CodeUnauthenticated,
			code:        "UNAUTHENTICATED",
			err:         errors.New("unauthorized"),
		}
	}

	if p.Channel == auth.ChannelWebInteractive {
		if csrfErr := auth.CheckSameOriginCSRF(r, s.cfg.AllowedOrigins); csrfErr != nil {
			return auth.Principal{}, &authFailure{
				httpStatus:  http.StatusForbidden,
				connectCode: connect.CodePermissionDenied,
				code:        "CSRF_FAILED",
				err:         csrfErr,
			}
		}
	}

	if s.cfg.Directory != nil {
		enriched, enrichErr := s.cfg.Directory.Enrich(ctx, p)
		if enrichErr != nil {
			return auth.Principal{}, &authFailure{
				httpStatus:  http.StatusInternalServerError,
				connectCode: connect.CodeInternal,
				code:        "DIRECTORY_ERROR",
				err:         enrichErr,
			}
		}
		p = enriched
	}

	if s.cfg.Residency != nil {
		if regErr := residency.CheckPrincipalRegion(s.cfg.Residency, p, time.Now().UTC()); regErr != nil {
			return auth.Principal{}, &authFailure{
				httpStatus:  http.StatusForbidden,
				connectCode: connect.CodePermissionDenied,
				code:        "REGION_ACCESS_DENIED",
				err:         regErr,
			}
		}
	}

	if s.cfg.Metrics != nil && r != nil && r.URL != nil {
		if route := normalizeMetricRoute(r.URL.Path); route != "" {
			s.cfg.Metrics.IncRemoteRPC(string(p.Channel), route)
		}
	}

	return p, nil
}

func (s *Server) authenticateConnect(ctx context.Context, hdr http.Header) (auth.Principal, error) {
	if !s.isAuthConfigured() {
		return auth.Principal{}, connect.NewError(connect.CodeUnavailable, errors.New("converge api not configured"))
	}
	if p, ok := auth.PrincipalFromContext(ctx); ok {
		return p, nil
	}
	var req *http.Request
	if rawReq, ok := ctx.Value(httpRequestContextKey{}).(*http.Request); ok && rawReq != nil {
		req = rawReq
	} else {
		cloned := http.Header{}
		if hdr != nil {
			cloned = hdr.Clone()
		}
		req = &http.Request{Method: http.MethodPost, Header: cloned}
	}
	p, fail := s.authenticateHTTPRequest(ctx, req)
	if fail != nil {
		return auth.Principal{}, connect.NewError(fail.connectCode, fail.err)
	}

	return p, nil
}

func (s *Server) enrichAuthzRequests(ctx context.Context, req auth.AuthzRequest) ([]auth.AuthzRequest, *authFailure) {
	if s.cfg.Residency != nil && req.DataRegion != "" {
		if err := residency.CheckRepoRegion(s.cfg.Residency, req.DataRegion); err != nil {
			return nil, &authFailure{
				httpStatus:  http.StatusForbidden,
				connectCode: connect.CodePermissionDenied,
				code:        "REPO_REGION_DENIED",
				err:         err,
			}
		}
	}

	repos := make([]string, 0, 1+len(req.TargetRepos))
	seenRepos := make(map[string]struct{}, 1+len(req.TargetRepos))
	addRepo := func(r string) {
		trimmed := strings.TrimSpace(r)
		if trimmed == "" {
			return
		}
		if _, ok := seenRepos[trimmed]; ok {
			return
		}
		seenRepos[trimmed] = struct{}{}
		repos = append(repos, trimmed)
	}
	addRepo(req.RepoPath)
	for _, r := range req.TargetRepos {
		addRepo(r)
	}

	if len(repos) == 0 {
		return []auth.AuthzRequest{req}, nil
	}

	out := make([]auth.AuthzRequest, 0, len(repos)+1)
	if len(req.TargetRepos) > 0 && (req.Team != "" || req.TenantID != "" || req.Environment != "" || req.DataRegion != "") {
		orderReq := req
		orderReq.RepoPath = ""
		orderReq.TargetRepos = nil
		out = append(out, orderReq)
	}

	for _, repo := range repos {
		repoReq := req
		repoReq.RepoPath = repo
		repoReq.TargetRepos = nil

		if s.cfg.Directory != nil {
			scope, err := s.cfg.Directory.ResolveRepoScope(ctx, repo)
			if err != nil {
				return nil, &authFailure{
					httpStatus:  http.StatusForbidden,
					connectCode: connect.CodePermissionDenied,
					code:        "REPO_SCOPE_ERROR",
					err:         fmt.Errorf("resolve repo scope for %q: %w", repo, err),
				}
			}
			if scope.Team != "" {
				repoReq.Team = scope.Team
			}
			if scope.TenantID != "" {
				repoReq.TenantID = scope.TenantID
			}
			if scope.Environment != "" {
				repoReq.Environment = scope.Environment
			}
			if scope.DataRegion != "" {
				repoReq.DataRegion = scope.DataRegion
			}
			if scope.TierFloor > repoReq.Tier {
				repoReq.Tier = scope.TierFloor
			}
		}

		if s.cfg.Residency != nil {
			if err := residency.CheckRepoRegion(s.cfg.Residency, repoReq.DataRegion); err != nil {
				return nil, &authFailure{
					httpStatus:  http.StatusForbidden,
					connectCode: connect.CodePermissionDenied,
					code:        "REPO_REGION_DENIED",
					err:         err,
				}
			}
		}
		out = append(out, repoReq)
	}

	return out, nil
}

func (s *Server) authorize(ctx context.Context, req auth.AuthzRequest) *authFailure {
	reqs, fail := s.enrichAuthzRequests(ctx, req)
	if fail != nil {
		return fail
	}
	if s.cfg.Authorizer == nil {
		return nil
	}
	for _, r := range reqs {
		if r.ConfirmationBaseURL == "" {
			r.ConfirmationBaseURL = s.cfg.ConfirmationBaseURL
		}
		dec, err := s.cfg.Authorizer.Authorize(ctx, r)
		if err != nil {
			return &authFailure{
				httpStatus:  http.StatusInternalServerError,
				connectCode: connect.CodeInternal,
				code:        "AUTHZ_ERROR",
				err:         err,
			}
		}
		if !dec.Allowed {
			msg := fmt.Sprintf("%s: %s", dec.Code, dec.Reason)
			if dec.ConfirmationURL != "" {
				msg = fmt.Sprintf("%s (confirm at: %s)", msg, dec.ConfirmationURL)
			}
			return &authFailure{
				httpStatus:  http.StatusForbidden,
				connectCode: connect.CodePermissionDenied,
				code:        dec.Code,
				err:         errors.New(msg),
			}
		}
	}
	return nil
}

func mapReadAuthzFailure(action auth.Action, fail *authFailure) *authFailure {
	if fail == nil {
		return nil
	}
	switch action {
	case auth.ActionRunRead, auth.ActionMissionRead, auth.ActionDiffRead, auth.ActionArtifactRead:
	default:
		return fail
	}
	switch fail.code {
	case "TENANT_ACCESS_DENIED", "REGION_ACCESS_DENIED", "REPO_REGION_DENIED", "VISIBILITY_RESTRICTED":
		return &authFailure{
			httpStatus:  http.StatusNotFound,
			connectCode: connect.CodeNotFound,
			code:        "NOT_FOUND",
			err:         errors.New("task not found"),
		}
	}
	return fail
}

func (s *Server) effectiveAuthorizer() auth.Authorizer {
	if s.cfg.Authorizer != nil {
		return s.cfg.Authorizer
	}
	return s.defaultEngine
}

// GetCallerIdentity returns the verified Principal, cell region, and evaluated UI capabilities.
func (s *Server) GetCallerIdentity(ctx context.Context, req *connect.Request[convergev1.GetCallerIdentityRequest]) (*connect.Response[convergev1.GetCallerIdentityResponse], error) {
	var hdr http.Header
	if req != nil {
		hdr = req.Header()
	}
	p, err := s.authenticateConnect(ctx, hdr)
	if err != nil {
		return nil, err
	}
	caps, err := s.effectiveAuthorizer().Capabilities(ctx, p)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	cellRegion := s.cellRegion()
	identity := CallerIdentityToProto(p, caps, cellRegion)
	var cellDisplayName string
	if s.cfg.Residency != nil {
		cellDisplayName = strings.TrimSpace(s.cfg.Residency.DisplayName)
	}
	identity.CellDisplayName = cellDisplayName
	if cellRegion != "" || cellDisplayName != "" {
		identity.AvailableCells = append(identity.AvailableCells, &convergev1.StudioCellInfo{
			Region:      cellRegion,
			DisplayName: cellDisplayName,
			Current:     true,
		})
	}
	if s.cfg.Residency != nil {
		for _, peer := range s.cfg.Residency.PeerCells {
			peerRegion := strings.ToLower(strings.TrimSpace(peer.Region))
			if peerRegion == "" {
				continue
			}
			if len(p.AllowedRegions) > 0 && !slicesContainsFoldOrWildcard(p.AllowedRegions, peerRegion) {
				continue
			}
			studioURL := strings.TrimSpace(peer.StudioURL)
			u, uErr := url.Parse(studioURL)
			if uErr != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
				continue
			}
			identity.AvailableCells = append(identity.AvailableCells, &convergev1.StudioCellInfo{
				Region:      peerRegion,
				DisplayName: strings.TrimSpace(peer.DisplayName),
				StudioUrl:   studioURL,
				Current:     false,
			})
		}
		if rawDiagURL := strings.TrimSpace(s.cfg.Residency.DiagnosticEnclaveURL); rawDiagURL != "" {
			if u, uErr := url.Parse(rawDiagURL); uErr == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" {
				identity.DiagnosticEnclaveUrl = rawDiagURL
			}
		}
	}
	if s.cfg.TokenVault != nil && strings.TrimSpace(p.ID) != "" {
		if vr, vrErr := s.vaultRegion(); vrErr == nil {
			connected, listErr := s.cfg.TokenVault.ListConnected(ctx, p.ID, vr)
			if listErr == nil && len(connected) > 0 {
				identity.ConnectedOauthConnectors = connected
			}
		}
	}
	return connect.NewResponse(&convergev1.GetCallerIdentityResponse{
		Identity: identity,
	}), nil
}

// ExplainAuthz evaluates and explains an authorization check for the caller.
func (s *Server) ExplainAuthz(ctx context.Context, req *connect.Request[convergev1.ExplainAuthzRequest]) (*connect.Response[convergev1.ExplainAuthzResponse], error) {
	var hdr http.Header
	if req != nil {
		hdr = req.Header()
	}
	p, err := s.authenticateConnect(ctx, hdr)
	if err != nil {
		return nil, err
	}
	if fail := s.authorize(ctx, auth.AuthzRequest{
		Principal: p,
		Action:    auth.ActionAuthzExplain,
	}); fail != nil {
		return nil, connect.NewError(fail.connectCode, fail.err)
	}
	if req == nil || req.Msg == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("request body is required"))
	}
	authzReq := auth.AuthzRequest{
		Principal:           p,
		Action:              auth.Action(strings.TrimSpace(req.Msg.GetAction())),
		ResourceID:          req.Msg.GetResourceId(),
		Team:                req.Msg.GetTeam(),
		TenantID:            req.Msg.GetTenantId(),
		Environment:         req.Msg.GetEnvironment(),
		DataRegion:          req.Msg.GetDataRegion(),
		RepoPath:            req.Msg.GetRepoPath(),
		Tier:                converge.AutonomyTierFromProto(req.Msg.GetTier()),
		Priority:            converge.PriorityFromProto(req.Msg.GetPriority()),
		BudgetCentsUSD:      int(req.Msg.GetBudgetCentsUsd()),
		ConfirmationBaseURL: s.cfg.ConfirmationBaseURL,
	}
	if authzReq.RepoPath != "" && s.cfg.Directory != nil {
		if scope, err := s.cfg.Directory.ResolveRepoScope(ctx, authzReq.RepoPath); err == nil {
			if authzReq.Team == "" {
				authzReq.Team = scope.Team
			}
			if authzReq.TenantID == "" {
				authzReq.TenantID = scope.TenantID
			}
			if authzReq.Environment == "" {
				authzReq.Environment = scope.Environment
			}
			if authzReq.DataRegion == "" {
				authzReq.DataRegion = scope.DataRegion
			}
		}
	}
	res, err := s.effectiveAuthorizer().Explain(ctx, authzReq)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(ExplainAuthzResponseFromResult(res)), nil
}

// SubmitWorkOrder validates auth, scans WorkOrder text for DLP hits, runs task preflight checks,
// and launches the requested Converge Temporal workflow.
func (s *Server) SubmitWorkOrder(ctx context.Context, req *connect.Request[convergev1.SubmitWorkOrderRequest]) (*connect.Response[convergev1.SubmitWorkOrderResponse], error) {
	if !s.isAuthConfigured() || s.cfg.Controller == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("workorder intake not configured"))
	}
	p, err := s.authenticateConnect(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if req.Msg == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("request body is required"))
	}

	opts := copyOptions(req.Msg.GetOptions())
	switch spec := req.Msg.Spec.(type) {
	case *convergev1.SubmitWorkOrderRequest_Task:
		in := RepoTaskInputFromProto(spec.Task)
		if !in.Order.Kind.IsValid() {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid work_order kind"))
		}
		if in.Order.BudgetCentsUSD < 0 {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("budget_cents_usd must not be negative"))
		}
		s.applyDefaultBudget(&in.Order, in.CodemodOnly)
		tier := in.EffectiveTier
		if tier == converge.AutonomyTierUnspecified {
			tier = in.Order.Tier
		}
		if fail := s.authorize(ctx, auth.AuthzRequest{
			Principal:      p,
			Action:         auth.ActionTaskSubmit,
			ResourceID:     in.Order.RunID,
			Team:           in.Order.Team,
			TenantID:       in.Order.TenantID,
			Environment:    in.Order.Environment,
			DataRegion:     in.Order.DataRegion,
			RepoPath:       in.RepoPath,
			Tier:           tier,
			Priority:       in.Order.Priority,
			BudgetCentsUSD: in.Order.BudgetCentsUSD,
			AllowAutoMerge: in.Order.AllowAutoMerge,
		}); fail != nil {
			return nil, connect.NewError(fail.connectCode, fail.err)
		}
		if p.ID != "" && (in.FixActor != "" || in.FixInstructions != "") {
			in.FixActor = p.ID
		}
		wfID, runID, err := s.dispatchTask(ctx, in, opts)
		if err != nil {
			return nil, err
		}
		return connect.NewResponse(&convergev1.SubmitWorkOrderResponse{WorkflowId: wfID, RunId: runID}), nil

	case *convergev1.SubmitWorkOrderRequest_Fleet:
		in := FleetRolloutInputFromProto(spec.Fleet)
		if !in.Order.Kind.IsValid() {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid work_order kind"))
		}
		if in.Order.BudgetCentsUSD < 0 {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("budget_cents_usd must not be negative"))
		}
		s.applyDefaultBudget(&in.Order, in.CodemodOnly)
		if fail := s.authorize(ctx, auth.AuthzRequest{
			Principal:      p,
			Action:         auth.ActionFleetRollout,
			ResourceID:     in.Order.RunID,
			Team:           in.Order.Team,
			TenantID:       in.Order.TenantID,
			Environment:    in.Order.Environment,
			DataRegion:     in.Order.DataRegion,
			TargetRepos:    in.Order.TargetRepos,
			Tier:           in.Order.Tier,
			Priority:       in.Order.Priority,
			BudgetCentsUSD: in.Order.BudgetCentsUSD,
			AllowAutoMerge: in.Order.AllowAutoMerge,
		}); fail != nil {
			return nil, connect.NewError(fail.connectCode, fail.err)
		}
		wfID, runID, err := s.dispatchFleet(ctx, in)
		if err != nil {
			return nil, err
		}
		return connect.NewResponse(&convergev1.SubmitWorkOrderResponse{WorkflowId: wfID, RunId: runID}), nil

	case *convergev1.SubmitWorkOrderRequest_Factory:
		in := FactoryRunInputFromProto(spec.Factory)
		if !in.Order.Kind.IsValid() {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid work_order kind"))
		}
		if in.Order.BudgetCentsUSD < 0 {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("budget_cents_usd must not be negative"))
		}
		s.applyDefaultBudget(&in.Order, in.CodemodOnly)
		tier := in.EffectiveTier
		if tier == converge.AutonomyTierUnspecified {
			tier = in.Order.Tier
		}
		stepRepos := make([]string, 0, len(in.Steps)+len(in.Order.TargetRepos))
		for _, st := range in.Steps {
			stepRepos = append(stepRepos, st.RepoPath)
		}
		stepRepos = append(stepRepos, in.Order.TargetRepos...)
		if fail := s.authorize(ctx, auth.AuthzRequest{
			Principal:      p,
			Action:         auth.ActionTaskSubmit,
			ResourceID:     in.Order.RunID,
			Team:           in.Order.Team,
			TenantID:       in.Order.TenantID,
			Environment:    in.Order.Environment,
			DataRegion:     in.Order.DataRegion,
			TargetRepos:    stepRepos,
			Tier:           tier,
			Priority:       in.Order.Priority,
			BudgetCentsUSD: in.Order.BudgetCentsUSD,
			AllowAutoMerge: in.Order.AllowAutoMerge,
		}); fail != nil {
			return nil, connect.NewError(fail.connectCode, fail.err)
		}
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
	if !s.isAuthConfigured() || s.cfg.Controller == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("converge api not configured"))
	}
	p, err := s.authenticateConnect(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	wfID := strings.TrimSpace(req.Msg.GetWorkflowId())
	if wfID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("workflow_id is required"))
	}
	snap, err := s.cfg.Controller.QueryTaskState(ctx, wfID)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if fail := mapReadAuthzFailure(auth.ActionRunRead, s.authorize(ctx, auth.AuthzRequest{
		Principal:  p,
		Action:     auth.ActionRunRead,
		ResourceID: wfID,
		RepoPath:   snap.RepoPath,
	})); fail != nil {
		return nil, connect.NewError(fail.connectCode, fail.err)
	}
	return connect.NewResponse(&convergev1.GetTaskStatusResponse{
		Snapshot: TaskStateSnapshotToProto(snap),
	}), nil
}

// GetRolloutStatus queries live progress counters from FleetRolloutWorkflow or FactoryRunWorkflow.
func (s *Server) GetRolloutStatus(ctx context.Context, req *connect.Request[convergev1.GetRolloutStatusRequest]) (*connect.Response[convergev1.GetRolloutStatusResponse], error) {
	if !s.isAuthConfigured() || s.cfg.Controller == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("converge api not configured"))
	}
	p, err := s.authenticateConnect(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	wfID := strings.TrimSpace(req.Msg.GetWorkflowId())
	if wfID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("workflow_id is required"))
	}
	if fail := mapReadAuthzFailure(auth.ActionRunRead, s.authorize(ctx, auth.AuthzRequest{
		Principal:  p,
		Action:     auth.ActionRunRead,
		ResourceID: wfID,
	})); fail != nil {
		return nil, connect.NewError(fail.connectCode, fail.err)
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
	if !s.isAuthConfigured() || s.cfg.Controller == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("converge api not configured"))
	}
	p, err := s.authenticateConnect(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	wfID := strings.TrimSpace(req.Msg.GetWorkflowId())
	if wfID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("workflow_id is required"))
	}
	snap, queryErr := s.cfg.Controller.QueryTaskState(ctx, wfID)
	repoPath := ""
	if queryErr == nil {
		repoPath = snap.RepoPath
	}
	if fail := s.authorize(ctx, auth.AuthzRequest{
		Principal:  p,
		Action:     auth.ActionTaskAbort,
		ResourceID: wfID,
		RepoPath:   repoPath,
	}); fail != nil {
		return nil, connect.NewError(fail.connectCode, fail.err)
	}
	if queryErr != nil && s.cfg.Authorizer != nil && s.cfg.Directory != nil {
		rs, rsErr := s.cfg.Authorizer.ReadScope(ctx, p)
		if rsErr != nil || !rs.GlobalRead {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("FORBIDDEN: unable to resolve workflow repository scope"))
		}
	}
	actor := req.Msg.GetActor()
	if p.ID != "" {
		actor = p.ID
	}
	if err := s.cfg.Controller.AbortTask(ctx, wfID, req.Msg.GetReason(), actor); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&convergev1.AbortTaskResponse{Signaled: true}), nil
}

// GetControlFlags reads the active circuit-breaker flags.
func (s *Server) GetControlFlags(ctx context.Context, req *connect.Request[convergev1.GetControlFlagsRequest]) (*connect.Response[convergev1.GetControlFlagsResponse], error) {
	if !s.isAuthConfigured() {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("converge api not configured"))
	}
	p, err := s.authenticateConnect(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if fail := s.authorize(ctx, auth.AuthzRequest{
		Principal: p,
		Action:    auth.ActionRunRead,
	}); fail != nil {
		return nil, connect.NewError(fail.connectCode, fail.err)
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

// AbortChange validates auth, authorization, and DLP constraints, then launches AbortChangeWorkflow
// to close an open change request and remove its temporary automation branch.
func (s *Server) AbortChange(ctx context.Context, req *connect.Request[convergev1.AbortChangeRequest]) (*connect.Response[convergev1.AbortChangeResponse], error) {
	if !s.isAuthConfigured() || s.cfg.Controller == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("converge api not configured"))
	}
	p, err := s.authenticateConnect(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if req.Msg == nil || req.Msg.GetSpec() == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("abort change spec is required"))
	}
	in := AbortChangeInputFromProto(req.Msg.GetSpec())
	if strings.TrimSpace(in.RepoPath) == "" || strings.TrimSpace(in.ChangeID) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("repo_path and change_id are required"))
	}
	if fail := s.authorize(ctx, auth.AuthzRequest{
		Principal:   p,
		Action:      auth.ActionChangeAbort,
		ResourceID:  in.ChangeID,
		Team:        in.Order.Team,
		TenantID:    in.Order.TenantID,
		Environment: in.Order.Environment,
		DataRegion:  in.Order.DataRegion,
		RepoPath:    in.RepoPath,
	}); fail != nil {
		return nil, connect.NewError(fail.connectCode, fail.err)
	}
	if p.ID != "" {
		in.Actor = p.ID
	}

	scanOrder := in.Order
	if scanOrder.IntentSummary == "" {
		scanOrder.IntentSummary = in.Reason
	} else if in.Reason != "" {
		scanOrder.IntentSummary = scanOrder.IntentSummary + "\n" + in.Reason
	}
	// Keep emergency MR close/cleanup independent of external DLPInspector availability;
	// deterministic built-in rules still block secrets and PHI in abort payloads.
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
		if !s.isAuthConfigured() || s.cfg.Controller == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "workorder intake not configured"})
			return
		}
		ctx := r.Context()
		p, fail := s.authenticateHTTPRequest(ctx, r)
		if fail != nil {
			writeJSON(w, fail.httpStatus, map[string]string{"error": fail.err.Error()})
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
		if (req.Fleet != nil && req.Fleet.ChildRouter != nil) || (req.Factory != nil && req.Factory.ChildRouter != nil) {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error":   "child_router_not_allowed",
				"message": "childRouter is not permitted on API submissions",
			})
			return
		}

		s.applySubmitDefaults(&req)
		order, err := extractWorkOrder(req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if !order.Kind.IsValid() {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid work order kind"})
			return
		}
		if order.BudgetCentsUSD < 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "budgetCentsUsd must not be negative"})
			return
		}

		var (
			repoPath    string
			targetRepos []string
			tier        = order.Tier
		)
		action := auth.ActionTaskSubmit
		switch req.Kind {
		case "task":
			repoPath = req.Task.RepoPath
			if req.Task.EffectiveTier != converge.AutonomyTierUnspecified {
				tier = req.Task.EffectiveTier
			}
		case "fleet":
			action = auth.ActionFleetRollout
			targetRepos = order.TargetRepos
		case "factory":
			if req.Factory.EffectiveTier != converge.AutonomyTierUnspecified {
				tier = req.Factory.EffectiveTier
			}
			for _, st := range req.Factory.Steps {
				targetRepos = append(targetRepos, st.RepoPath)
			}
			targetRepos = append(targetRepos, order.TargetRepos...)
		}
		if authzFail := s.authorize(ctx, auth.AuthzRequest{
			Principal:      p,
			Action:         action,
			ResourceID:     order.RunID,
			Team:           order.Team,
			TenantID:       order.TenantID,
			Environment:    order.Environment,
			DataRegion:     order.DataRegion,
			RepoPath:       repoPath,
			TargetRepos:    targetRepos,
			Tier:           tier,
			Priority:       order.Priority,
			BudgetCentsUSD: order.BudgetCentsUSD,
			AllowAutoMerge: order.AllowAutoMerge,
		}); authzFail != nil {
			writeJSON(w, authzFail.httpStatus, map[string]string{
				"error":   authzFail.code,
				"message": authzFail.err.Error(),
			})
			return
		}

		if hits, dlpErr := s.checkDLPWorkOrder(ctx, order); dlpErr != nil || len(hits) > 0 {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
				"error":      "dlp_violation",
				"violations": hits,
			})
			return
		}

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
			if p.ID != "" && (req.Task.FixActor != "" || req.Task.FixInstructions != "") {
				req.Task.FixActor = p.ID
			}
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

func (s *Server) checkDLPText(ctx context.Context, raw string) ([]string, error) {
	return dlp.CheckTextWith(ctx, s.cfg.DLPInspector, raw)
}

func (s *Server) checkDLPWorkOrder(ctx context.Context, order converge.WorkOrder) ([]string, error) {
	hits := dlp.CheckWorkOrder(order)
	if s.cfg.DLPInspector == nil {
		return hits, nil
	}
	fields := make([]string, 0, 3+len(order.TargetRepos))
	fields = append(fields, order.RunID, order.SourceRef, order.IntentSummary)
	fields = append(fields, order.TargetRepos...)
	seen := make(map[string]struct{}, len(hits))
	for _, h := range hits {
		seen[h] = struct{}{}
	}
	var firstErr error
	for _, f := range fields {
		if strings.TrimSpace(f) == "" {
			continue
		}
		extraHits, err := s.cfg.DLPInspector.CheckText(ctx, f)
		for _, h := range extraHits {
			if _, ok := seen[h]; !ok {
				seen[h] = struct{}{}
				hits = append(hits, h)
			}
		}
		if err != nil {
			if _, ok := seen["dlp_inspector_error"]; !ok {
				seen["dlp_inspector_error"] = struct{}{}
				hits = append(hits, "dlp_inspector_error")
			}
			if firstErr == nil {
				firstErr = dlp.ErrInspectorFailed
			}
		}
	}
	return hits, firstErr
}

func (s *Server) dispatchTask(ctx context.Context, in workflows.RepoTaskInput, opts map[string]string) (string, string, error) {
	if hits, dlpErr := s.checkDLPWorkOrder(ctx, in.Order); dlpErr != nil || len(hits) > 0 {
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
	if hits, dlpErr := s.checkDLPWorkOrder(ctx, in.Order); dlpErr != nil || len(hits) > 0 {
		return "", "", connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("dlp_violation: %s", strings.Join(hits, ",")))
	}
	// TaskQueues is deployment-owned; strip caller-supplied overrides so the controller sets them.
	in.TaskQueues = workflows.TaskQueues{}
	run, err := s.cfg.Controller.StartFleetRollout(ctx, in)
	if err != nil {
		return "", "", connect.NewError(connect.CodeInternal, err)
	}
	wfID, runID := workflowRunIDs(run)
	return wfID, runID, nil
}

func (s *Server) dispatchFactory(ctx context.Context, in workflows.FactoryRunInput) (string, string, error) {
	if hits, dlpErr := s.checkDLPWorkOrder(ctx, in.Order); dlpErr != nil || len(hits) > 0 {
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
