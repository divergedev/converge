package auth

import (
	"context"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/converge"
)

// PrincipalKind distinguishes human identities from automation service identities.
type PrincipalKind string

const (
	PrincipalHuman   PrincipalKind = "HUMAN"
	PrincipalService PrincipalKind = "SERVICE"
)

// CallerChannel identifies how the authenticated principal reached Converge.
type CallerChannel string

const (
	ChannelWebInteractive    CallerChannel = "WEB_INTERACTIVE"
	ChannelMobileInteractive CallerChannel = "MOBILE_INTERACTIVE"
	ChannelCLIJWT            CallerChannel = "CLI_JWT"
	ChannelAgentOBO          CallerChannel = "AGENT_OBO"
	ChannelService           CallerChannel = "SERVICE"
)

// Action is a normalized permission identifier evaluated by Authorizer.
type Action string

const (
	ActionMissionRead                Action = "mission:read"
	ActionMissionCreate              Action = "mission:create"
	ActionMissionChat                Action = "mission:chat"
	ActionMissionAttachSource        Action = "mission:attach_source"
	ActionMissionAnswerClarification Action = "mission:answer_clarification"
	ActionMissionMarkReady           Action = "mission:mark_ready"
	ActionMissionRedact              Action = "mission:redact"
	ActionRunRead                    Action = "run:read"
	ActionDiffRead                   Action = "diff:read"
	ActionArtifactRead               Action = "artifact:read"
	ActionAuditRead                  Action = "audit:read"
	ActionAuditVerify                Action = "audit:verify"
	ActionAuthzExplain               Action = "authz:explain"
	ActionTaskSubmit                 Action = "task:submit"
	ActionTaskSteer                  Action = "task:steer"
	ActionTaskPromoteCell            Action = "task:promote_cell"
	ActionTaskPause                  Action = "task:pause"
	ActionTaskAbort                  Action = "task:abort"
	ActionChangeAbort                Action = "change:abort"
	ActionChangeMerge                Action = "change:merge"
	ActionChangeAdopt                Action = "change:adopt"
	ActionExternalTriage             Action = "external:triage"
	ActionPlanApprove                Action = "plan:approve"
	ActionFleetRollout               Action = "fleet:rollout"
	ActionFleetControlWave           Action = "fleet:control_wave"
	ActionFlagsWrite                 Action = "flags:write"
	ActionCanaryReset                Action = "canary:reset"
	ActionRulePropose                Action = "rule:propose"
	ActionWorkspaceHandoff           Action = "workspace:handoff"
	ActionDiagnosticRequest          Action = "diagnostic:request"
	ActionDiagnosticApprove          Action = "diagnostic:approve"
	ActionDiagnosticSignOff          Action = "diagnostic:signoff"
	ActionDiagnosticRevoke           Action = "diagnostic:revoke"
	ActionDiagnosticReadAudit        Action = "diagnostic:read_audit"
)

// Principal represents a verified caller identity resolved by an Authenticator
// and optionally enriched by a DirectoryProvider.
type Principal struct {
	ID                string            `json:"id"`
	Email             string            `json:"email,omitempty"`
	Name              string            `json:"name,omitempty"`
	Kind              PrincipalKind     `json:"kind"`
	Channel           CallerChannel     `json:"channel"`
	ClientID          string            `json:"clientId,omitempty"`
	AMR               []string          `json:"amr,omitempty"`
	DelegatedByAgent  string            `json:"delegatedByAgent,omitempty"`
	AuthMode          string            `json:"authMode,omitempty"`
	AuthTime          time.Time         `json:"authTime,omitempty"`
	GlobalRoles       []string          `json:"globalRoles,omitempty"`
	ScopedRoles       map[string]string `json:"scopedRoles,omitempty"`
	AllowedRegions    []string          `json:"allowedRegions,omitempty"`
	ExternalIDs       map[string]string `json:"externalIds,omitempty"`
	SessionRefreshURL string            `json:"sessionRefreshUrl,omitempty"`
}

// MatchesActor reports whether actor matches this principal's canonical ID,
// email address, or any mapped external identity (case-insensitively).
func (p Principal) MatchesActor(actor string) bool {
	a := strings.TrimSpace(actor)
	if a == "" {
		return false
	}
	if id := strings.TrimSpace(p.ID); id != "" && strings.EqualFold(a, id) {
		return true
	}
	if email := strings.TrimSpace(p.Email); email != "" && strings.EqualFold(a, email) {
		return true
	}
	for _, ext := range p.ExternalIDs {
		if trimmed := strings.TrimSpace(ext); trimmed != "" && strings.EqualFold(a, trimmed) {
			return true
		}
	}
	return false
}

// AuthzRequest carries the caller principal, normalized action, and resource
// attributes evaluated by Authorizer.
type AuthzRequest struct {
	Principal              Principal
	Action                 Action
	ResourceID             string
	Team                   string
	TenantID               string
	Environment            string
	DataRegion             string
	Visibility             string
	RepoPath               string
	TargetRepos            []string
	Tier                   converge.AutonomyTier
	Priority               converge.Priority
	BudgetCentsUSD         int
	PlanningBudgetCentsUSD int
	AllowAutoMerge         bool
	ProposerActor          string
	AuthorActor            string
	RequesterActor         string
	ConfirmationBaseURL    string
	Now                    time.Time
}

// Decision captures the outcome and remediation metadata of an authorization check.
type Decision struct {
	Allowed         bool   `json:"allowed"`
	Code            string `json:"code"`
	Reason          string `json:"reason"`
	RuleMatched     string `json:"ruleMatched,omitempty"`
	RequiredRole    string `json:"requiredRole,omitempty"`
	ElevationHint   string `json:"elevationHint,omitempty"`
	ConfirmationURL string `json:"confirmationUrl,omitempty"`
}

// ReadScope describes the visibility and multi-tenant boundaries pushed down to read queries.
type ReadScope struct {
	GlobalRead           bool     `json:"globalRead"`
	DefaultVisibility    string   `json:"defaultVisibility,omitempty"`
	ReadableTeams        []string `json:"readableTeams,omitempty"`
	ReadableTenants      []string `json:"readableTenants,omitempty"`
	NonRestrictedTenants []string `json:"nonRestrictedTenants,omitempty"`
	ReadableEnvs         []string `json:"readableEnvs,omitempty"`
	AllowedRegions       []string `json:"allowedRegions,omitempty"`
}

// Capabilities summarizes UI-safe action permissions and ceilings for an authenticated Principal.
type Capabilities struct {
	CanCreateMission      bool              `json:"canCreateMission"`
	CanChat               bool              `json:"canChat"`
	CanSubmitTask         bool              `json:"canSubmitTask"`
	CanSteerTask          bool              `json:"canSteerTask"`
	CanPromoteCell        bool              `json:"canPromoteCell"`
	CanPauseTask          bool              `json:"canPauseTask"`
	CanAbortTask          bool              `json:"canAbortTask"`
	CanAbortChange        bool              `json:"canAbortChange"`
	CanApprovePlan        bool              `json:"canApprovePlan"`
	CanMergeChange        bool              `json:"canMergeChange"`
	CanFleetRollout       bool              `json:"canFleetRollout"`
	CanWriteFlags         bool              `json:"canWriteFlags"`
	CanResetCanary        bool              `json:"canResetCanary"`
	CanVerifyAudit        bool              `json:"canVerifyAudit"`
	CanExplainAuthz       bool              `json:"canExplainAuthz"`
	CanRedactContent      bool              `json:"canRedactContent"`
	CanHandoffWorkspace   bool              `json:"canHandoffWorkspace"`
	CanProposeRule           bool              `json:"canProposeRule"`
	InteractiveWebSession    bool              `json:"interactiveWebSession"`
	InteractiveMobileSession bool              `json:"interactiveMobileSession"`
	MaxTier               int               `json:"maxTier"`
	MaxBudgetCentsUSD     int               `json:"maxBudgetCentsUsd"`
	ReadableTeams         []string          `json:"readableTeams,omitempty"`
	WritableTeams         []string          `json:"writableTeams,omitempty"`
	ReadableTenants       []string          `json:"readableTenants,omitempty"`
	WritableTenants       []string          `json:"writableTenants,omitempty"`
	ElevationHints        map[string]string `json:"elevationHints,omitempty"`
}

// ExplainResult returns the authorization Decision plus a step-by-step evaluation trace.
type ExplainResult struct {
	Decision        Decision `json:"decision"`
	EvaluationTrace []string `json:"evaluationTrace"`
}

// RepoScope describes directory-resolved ownership and residency metadata for a repository.
type RepoScope struct {
	RepoPath           string                `json:"repoPath"`
	Team               string                `json:"team,omitempty"`
	TenantID           string                `json:"tenantId,omitempty"`
	Environment        string                `json:"environment,omitempty"`
	DataRegion         string                `json:"dataRegion,omitempty"`
	TierFloor          converge.AutonomyTier `json:"tierFloor,omitempty"`
	CodeownersRequired bool                  `json:"codeownersRequired,omitempty"`
	AllowStudioMerge   bool                  `json:"allowStudioMerge,omitempty"`
}

// OAuthToken stores an encrypted/vaulted delegated OAuth token for external connectors.
type OAuthToken struct {
	AccessToken  string    `json:"accessToken"`
	RefreshToken string    `json:"refreshToken,omitempty"`
	TokenType    string    `json:"tokenType,omitempty"`
	Scopes       []string  `json:"scopes,omitempty"`
	ExpiresAt    time.Time `json:"expiresAt,omitempty"`
}

type principalContextKey struct{}

// WithPrincipal attaches a verified Principal to ctx.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, principalContextKey{}, p)
}

// PrincipalFromContext retrieves the verified Principal from ctx, if present.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	if ctx == nil {
		return Principal{}, false
	}
	p, ok := ctx.Value(principalContextKey{}).(Principal)
	if !ok || p.ID == "" {
		return Principal{}, false
	}
	return p, true
}
