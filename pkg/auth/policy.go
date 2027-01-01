package auth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/converge"
	"go.yaml.in/yaml/v3"
)

const (
	VisibilityOrgWide    = "org_wide"
	VisibilityTeamScoped = "team_scoped"
	VisibilityRestricted = "restricted"
)

// AuthzPolicy defines declarative multi-tenant RBAC, visibility, retention,
// channel-binding guardrails, separation of duties, and connector scope bindings.
type AuthzPolicy struct {
	APIVersion string                         `yaml:"apiVersion" json:"apiVersion"`
	Kind       string                         `yaml:"kind" json:"kind"`
	Visibility VisibilityPolicy               `yaml:"visibility" json:"visibility"`
	Retention  RetentionPolicy                `yaml:"retention" json:"retention"`
	Roles      map[string]RolePolicy          `yaml:"roles" json:"roles"`
	Guardrails GuardrailsPolicy               `yaml:"guardrails" json:"guardrails"`
	Connectors map[string]ConnectorAuthPolicy `yaml:"connectors" json:"connectors"`
}

// VisibilityPolicy controls default mission visibility and multi-tenant isolation.
type VisibilityPolicy struct {
	DefaultMissionVisibility         string   `yaml:"default_mission_visibility" json:"default_mission_visibility"`
	AllowVisibilityOverrideOnMission bool     `yaml:"allow_visibility_override_on_mission" json:"allow_visibility_override_on_mission"`
	RequireExplicitTenantGrant       bool     `yaml:"require_explicit_tenant_grant" json:"require_explicit_tenant_grant"`
	ForceRestrictedWhen              []string `yaml:"force_restricted_when" json:"force_restricted_when"`
	GlobalReadRoles                  []string `yaml:"global_read_roles" json:"global_read_roles"`
}

// RetentionPolicy configures operational content TTL ceilings.
type RetentionPolicy struct {
	DefaultOperationalContentTTLDays int            `yaml:"default_operational_content_ttl_days" json:"default_operational_content_ttl_days"`
	PerTenantTTLDays                 map[string]int `yaml:"per_tenant_ttl_days" json:"per_tenant_ttl_days"`
}

// RolePolicy configures one RBAC role with optional inheritance and ceilings.
type RolePolicy struct {
	Scope         string          `yaml:"scope" json:"scope"` // "scoped" | "global"
	Inherits      []string        `yaml:"inherits" json:"inherits"`
	JITEligible   bool            `yaml:"jit_eligible" json:"jit_eligible"`
	ElevationHint string          `yaml:"elevation_hint" json:"elevation_hint"`
	Allow         []string        `yaml:"allow" json:"allow"`
	Deny          []string        `yaml:"deny" json:"deny"`
	Constraints   RoleConstraints `yaml:"constraints" json:"constraints"`
}

// RoleConstraints bounds tier, execution budget, and planning budget for a role.
type RoleConstraints struct {
	MaxPlanningBudgetCentsUSD int    `yaml:"max_planning_budget_cents_usd" json:"max_planning_budget_cents_usd"`
	MaxTier                   string `yaml:"max_tier" json:"max_tier"`
	MaxBudgetCentsUSD         int    `yaml:"max_budget_cents_usd" json:"max_budget_cents_usd"`
	AllowAutoMergeRequest     *bool  `yaml:"allow_auto_merge_request" json:"allow_auto_merge_request"`
}

// GuardrailsPolicy enforces human-only gates, interactive session channel binding, fresh auth, and SoD.
type GuardrailsPolicy struct {
	RequireHumanPrincipal          []string                 `yaml:"require_human_principal" json:"require_human_principal"`
	RequireInteractiveWebSession   []string                 `yaml:"require_interactive_web_session" json:"require_interactive_web_session"`
	AllowMobileInteractiveForGates bool                     `yaml:"allow_mobile_interactive_for_gates" json:"allow_mobile_interactive_for_gates"`
	RequireMobilePasskeyAMR        []string                 `yaml:"require_mobile_passkey_amr" json:"require_mobile_passkey_amr"`
	RequireMFAActions              []string                 `yaml:"require_mfa_actions" json:"require_mfa_actions"`
	RequireMFAAMR                  []string                 `yaml:"require_mfa_amr" json:"require_mfa_amr"`
	DenyAgentOBO                   []string                 `yaml:"deny_agent_obo" json:"deny_agent_obo"`
	RequireFreshAuthMinutes        map[string]int           `yaml:"require_fresh_auth_minutes" json:"require_fresh_auth_minutes"`
	SeparationOfDuties             SeparationOfDutiesPolicy `yaml:"separation_of_duties" json:"separation_of_duties"`
}

// SeparationOfDutiesPolicy enforces non-self-merge and non-self-plan-ack invariants.
type SeparationOfDutiesPolicy struct {
	NoSelfMerge              bool     `yaml:"no_self_merge" json:"no_self_merge"`
	NoSelfPlanAckMinTier     string   `yaml:"no_self_plan_ack_min_tier" json:"no_self_plan_ack_min_tier"`
	DualHumanAckTiers        []string `yaml:"dual_human_ack_tiers" json:"dual_human_ack_tiers"`
	NoSelfDiagnosticApproval bool     `yaml:"no_self_diagnostic_approval" json:"no_self_diagnostic_approval"`
	NoSelfDiagnosticSignOff  bool     `yaml:"no_self_diagnostic_sign_off" json:"no_self_diagnostic_sign_off"`
}

// ConnectorAuthPolicy defines scope-mapped external connector permissions.
type ConnectorAuthPolicy struct {
	ReadMode      string            `yaml:"read_mode" json:"read_mode"`
	WriteMode     string            `yaml:"write_mode" json:"write_mode"`
	ScopeBindings map[string]string `yaml:"scope_bindings" json:"scope_bindings"`
}

// DefaultPolicy returns the built-in OSS baseline AuthzPolicy.
func DefaultPolicy() *AuthzPolicy {
	allowAutoMerge := true
	return &AuthzPolicy{
		APIVersion: "converge.divergedev.io/v1alpha1",
		Kind:       "AuthzPolicy",
		Visibility: VisibilityPolicy{
			DefaultMissionVisibility:         VisibilityTeamScoped,
			AllowVisibilityOverrideOnMission: true,
			RequireExplicitTenantGrant:       true,
			ForceRestrictedWhen: []string{
				"mission.environment == 'prd'",
				"mission.tenant_id != ''",
				"mission.priority == 'PRIORITY_P0_SECURITY'",
				"mission.tier == 'AUTONOMY_TIER_3_HIGH_ASSURANCE'",
			},
			GlobalReadRoles: []string{"platform-admin", "security-auditor"},
		},
		Retention: RetentionPolicy{
			DefaultOperationalContentTTLDays: 90,
		},
		Roles: map[string]RolePolicy{
			"viewer": {
				Scope: "scoped",
				Allow: []string{"mission:read", "run:read", "diff:read", "artifact:read", "audit:read"},
			},
			"spec-contributor": {
				Scope: "scoped",
				Allow: []string{
					"mission:read",
					"mission:create",
					"mission:chat",
					"mission:attach_source",
					"mission:answer_clarification",
					"mission:mark_ready",
					"artifact:read",
				},
				Deny: []string{"task:*", "plan:approve", "change:merge", "fleet:*", "mission:redact"},
				Constraints: RoleConstraints{
					MaxPlanningBudgetCentsUSD: 150,
				},
			},
			"engineer": {
				Scope:    "scoped",
				Inherits: []string{"spec-contributor", "viewer"},
				Allow:    []string{"task:submit", "task:steer", "task:promote_cell", "task:pause", "task:abort", "rule:propose", "workspace:handoff"},
				Constraints: RoleConstraints{
					MaxTier:               "AUTONOMY_TIER_2_MULTI_REPO",
					MaxBudgetCentsUSD:     500,
					AllowAutoMergeRequest: &allowAutoMerge,
				},
			},
			"sre": {
				Scope: "global",
				Allow: []string{"mission:read", "run:read", "diff:read", "artifact:read", "audit:read", "task:pause"},
			},
			"lead": {
				Scope:    "scoped",
				Inherits: []string{"engineer"},
				Allow:    []string{"plan:approve", "change:abort", "change:merge", "change:adopt"},
				Constraints: RoleConstraints{
					MaxTier:           "AUTONOMY_TIER_3_HIGH_ASSURANCE",
					MaxBudgetCentsUSD: 2500,
				},
			},
			"factory-operator": {
				Scope:    "global",
				Inherits: []string{"lead"},
				Allow:    []string{"flags:write", "canary:reset", "mission:redact", "external:triage"},
			},
			"factory-fleet-operator": {
				Scope:         "global",
				JITEligible:   true,
				ElevationHint: "Request temporary factory-fleet-operator role in your IdP, then click Refresh Roles.",
				Allow:         []string{"fleet:rollout", "fleet:control_wave"},
			},
			"security-auditor": {
				Scope: "global",
				Allow: []string{"mission:read", "run:read", "diff:read", "artifact:read", "audit:read", "audit:verify", "authz:explain", "diagnostic:read_audit"},
			},
			"diag-requester": {
				Scope:         "global",
				JITEligible:   true,
				ElevationHint: "Request temporary diag-requester role in your IdP, then click Refresh Roles.",
				Allow:         []string{"diagnostic:request", "diagnostic:revoke"},
			},
			"diag-approver": {
				Scope:         "global",
				JITEligible:   true,
				ElevationHint: "Request temporary diag-approver role in your IdP, then click Refresh Roles.",
				Allow:         []string{"diagnostic:approve", "diagnostic:revoke"},
			},
			"diag-signer": {
				Scope:         "global",
				JITEligible:   true,
				ElevationHint: "Request temporary diag-signer role in your IdP, then click Refresh Roles.",
				Allow:         []string{"diagnostic:signoff"},
			},
			"platform-admin": {
				Scope: "global",
				Allow: []string{"*"},
			},
		},
		Guardrails: GuardrailsPolicy{
			RequireHumanPrincipal: []string{
				"plan:approve", "change:merge", "flags:write", "canary:reset", "fleet:rollout", "fleet:control_wave", "mission:redact",
				"diagnostic:request", "diagnostic:approve", "diagnostic:signoff", "diagnostic:revoke", "diagnostic:read_audit",
			},
			RequireInteractiveWebSession: []string{
				"plan:approve", "change:merge", "flags:write", "canary:reset", "fleet:rollout", "fleet:control_wave", "mission:redact",
				"task:steer:AUTONOMY_TIER_3_HIGH_ASSURANCE", "task:promote_cell:AUTONOMY_TIER_3_HIGH_ASSURANCE",
				"diagnostic:request", "diagnostic:approve", "diagnostic:signoff", "diagnostic:revoke", "diagnostic:read_audit",
			},
			RequireMFAActions: []string{"diagnostic:request", "diagnostic:approve", "diagnostic:signoff"},
			RequireMFAAMR:     []string{"mfa", "hwk", "fido", "webauthn", "otp", "totp"},
			DenyAgentOBO:      []string{"plan:approve", "change:merge", "change:adopt", "external:triage", "flags:write", "canary:reset", "fleet:rollout", "fleet:control_wave", "mission:redact", "workspace:handoff", "task:pause", "task:promote_cell", "diagnostic:*"},
			RequireFreshAuthMinutes: map[string]int{
				"flags:write":                                 15,
				"canary:reset":                                15,
				"fleet:control_wave":                          15,
				"mission:redact":                              15,
				"plan:approve:AUTONOMY_TIER_3_HIGH_ASSURANCE": 30,
				"diagnostic:request":                          15,
				"diagnostic:approve":                          15,
				"diagnostic:signoff":                          15,
			},
			SeparationOfDuties: SeparationOfDutiesPolicy{
				NoSelfMerge:              true,
				NoSelfPlanAckMinTier:     "AUTONOMY_TIER_3_HIGH_ASSURANCE",
				NoSelfDiagnosticApproval: true,
				NoSelfDiagnosticSignOff:  true,
			},
		},
	}
}

// LoadPolicy parses YAML or JSON AuthzPolicy bytes and validates role inheritance and predicates.
func LoadPolicy(data []byte) (*AuthzPolicy, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, errors.New("empty authz policy")
	}
	var pol AuthzPolicy
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&pol); err != nil {
		return nil, fmt.Errorf("parse authz policy: %w", err)
	}
	if err := validatePolicy(&pol); err != nil {
		return nil, err
	}
	return &pol, nil
}

// LoadPolicyFile reads and validates an AuthzPolicy YAML or JSON file from disk.
func LoadPolicyFile(path string) (*AuthzPolicy, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read authz policy %q: %w", path, err)
	}
	return LoadPolicy(raw)
}

func validatePolicy(pol *AuthzPolicy) error {
	if pol == nil {
		return errors.New("authz policy is nil")
	}
	if pol.Visibility.DefaultMissionVisibility == "" {
		pol.Visibility.DefaultMissionVisibility = VisibilityTeamScoped
	}
	switch pol.Visibility.DefaultMissionVisibility {
	case VisibilityOrgWide, VisibilityTeamScoped, VisibilityRestricted:
	default:
		return fmt.Errorf("invalid default_mission_visibility %q", pol.Visibility.DefaultMissionVisibility)
	}
	for _, expr := range pol.Visibility.ForceRestrictedWhen {
		if _, err := parsePredicate(expr); err != nil {
			return fmt.Errorf("invalid force_restricted_when predicate %q: %w", expr, err)
		}
	}
	for roleName := range pol.Roles {
		if err := detectRoleCycle(pol.Roles, roleName, make(map[string]int)); err != nil {
			return err
		}
	}
	for _, gr := range pol.Visibility.GlobalReadRoles {
		if _, exists := pol.Roles[gr]; !exists {
			return fmt.Errorf("global_read_roles references unknown role %q", gr)
		}
	}
	return nil
}

func detectRoleCycle(roles map[string]RolePolicy, name string, state map[string]int) error {
	switch state[name] {
	case 1:
		return fmt.Errorf("role inheritance cycle involving %q", name)
	case 2:
		return nil
	}
	state[name] = 1
	role, ok := roles[name]
	if ok {
		for _, parent := range role.Inherits {
			if _, exists := roles[parent]; !exists {
				return fmt.Errorf("role %q inherits unknown role %q", name, parent)
			}
			if err := detectRoleCycle(roles, parent, state); err != nil {
				return err
			}
		}
	}
	state[name] = 2
	return nil
}

type compiledRole struct {
	name        string
	scope       string
	jitEligible bool
	hint        string
	ownAllow    []string
	ownDeny     []string
	parents     []compiledRole
	constraints RoleConstraints
}

// PolicyEngine evaluates AuthzPolicy deterministically in pure Go.
type PolicyEngine struct {
	policy     *AuthzPolicy
	predicates []predicateNode
	roles      map[string]compiledRole
}

var _ Authorizer = (*PolicyEngine)(nil)

// NewPolicyEngine constructs a PolicyEngine from pol (defaulting to DefaultPolicy if nil).
func NewPolicyEngine(pol *AuthzPolicy) (*PolicyEngine, error) {
	if pol == nil {
		pol = DefaultPolicy()
	}
	if err := validatePolicy(pol); err != nil {
		return nil, err
	}
	preds := make([]predicateNode, 0, len(pol.Visibility.ForceRestrictedWhen))
	for _, expr := range pol.Visibility.ForceRestrictedWhen {
		node, err := parsePredicate(expr)
		if err != nil {
			return nil, err
		}
		preds = append(preds, node)
	}
	compiled := make(map[string]compiledRole, len(pol.Roles))
	for name := range pol.Roles {
		compiled[name] = compileRole(pol.Roles, name)
	}
	return &PolicyEngine{
		policy:     pol,
		predicates: preds,
		roles:      compiled,
	}, nil
}

func compileRole(roles map[string]RolePolicy, name string) compiledRole {
	raw := roles[name]
	parents := make([]compiledRole, 0, len(raw.Inherits))
	var constraints RoleConstraints

	for _, parentName := range raw.Inherits {
		parent := compileRole(roles, parentName)
		parents = append(parents, parent)
		constraints = mergeConstraints(constraints, parent.constraints)
	}

	constraints = mergeConstraints(constraints, raw.Constraints)
	scope := strings.ToLower(strings.TrimSpace(raw.Scope))
	if scope == "" {
		scope = "scoped"
	}
	return compiledRole{
		name:        name,
		scope:       scope,
		jitEligible: raw.JITEligible,
		hint:        raw.ElevationHint,
		ownAllow:    slices.Clone(raw.Allow),
		ownDeny:     slices.Clone(raw.Deny),
		parents:     parents,
		constraints: constraints,
	}
}

func mergeConstraints(base, overlay RoleConstraints) RoleConstraints {
	out := base
	if overlay.MaxPlanningBudgetCentsUSD > 0 {
		out.MaxPlanningBudgetCentsUSD = overlay.MaxPlanningBudgetCentsUSD
	}
	if overlay.MaxTier != "" {
		out.MaxTier = overlay.MaxTier
	}
	if overlay.MaxBudgetCentsUSD > 0 {
		out.MaxBudgetCentsUSD = overlay.MaxBudgetCentsUSD
	}
	if overlay.AllowAutoMergeRequest != nil {
		v := *overlay.AllowAutoMergeRequest
		out.AllowAutoMergeRequest = &v
	}
	return out
}

func roleAllowsAction(cr compiledRole, action Action) bool {
	if matchesAnyPattern(cr.ownDeny, action, converge.AutonomyTierUnspecified) {
		return false
	}
	if matchesAnyAllowPattern(cr.ownAllow, action, converge.AutonomyTierUnspecified) {
		return true
	}
	for _, parent := range cr.parents {
		if roleAllowsAction(parent, action) {
			return true
		}
	}
	return false
}

// Authorize evaluates whether req is permitted under the loaded AuthzPolicy.
func (e *PolicyEngine) Authorize(ctx context.Context, req AuthzRequest) (Decision, error) {
	res, err := e.Explain(ctx, req)
	return res.Decision, err
}

// Explain evaluates req and returns both the Decision and step-by-step evaluation trace.
func (e *PolicyEngine) Explain(_ context.Context, req AuthzRequest) (ExplainResult, error) {
	var trace []string
	deny := func(d Decision) (ExplainResult, error) {
		trace = append(trace, fmt.Sprintf("DENY code=%s rule=%s reason=%s", d.Code, d.RuleMatched, d.Reason))
		return ExplainResult{Decision: d, EvaluationTrace: trace}, nil
	}

	p := req.Principal
	if strings.TrimSpace(p.ID) == "" {
		return deny(Decision{
			Code:        "UNAUTHENTICATED",
			Reason:      "principal identity is required",
			RuleMatched: "authn.principal",
		})
	}
	trace = append(trace, fmt.Sprintf("principal=%s kind=%s channel=%s action=%s", p.ID, p.Kind, p.Channel, req.Action))

	if req.DataRegion != "" && len(p.AllowedRegions) > 0 {
		if !containsFold(p.AllowedRegions, req.DataRegion) && !containsFold(p.AllowedRegions, "*") {
			return deny(Decision{
				Code:        "REGION_ACCESS_DENIED",
				Reason:      fmt.Sprintf("principal lacks access to data_region %q", req.DataRegion),
				RuleMatched: "residency.allowed_regions",
			})
		}
		trace = append(trace, fmt.Sprintf("region check passed for %q", req.DataRegion))
	}

	effVis := e.effectiveVisibility(req)
	trace = append(trace, fmt.Sprintf("effective_visibility=%s", effVis))

	g := e.policy.Guardrails
	if matchesAnyPattern(g.RequireHumanPrincipal, req.Action, req.Tier) && p.Kind != PrincipalHuman {
		return deny(Decision{
			Code:            "HUMAN_PRINCIPAL_REQUIRED",
			Reason:          fmt.Sprintf("action %q requires a HUMAN principal", req.Action),
			RuleMatched:     "guardrails.require_human_principal",
			ConfirmationURL: confirmationURL(req),
		})
	}

	if matchesAnyPattern(g.RequireInteractiveWebSession, req.Action, req.Tier) {
		allowMobile := g.AllowMobileInteractiveForGates && !isStrictWebOnlyDiagnosticAction(req.Action)
		if req.Action == ActionDiagnosticRevoke {
			allowMobile = true
		}
		switch {
		case p.Channel == ChannelWebInteractive:
			// Allowed
		case p.Channel == ChannelMobileInteractive && allowMobile:
			if len(g.RequireMobilePasskeyAMR) > 0 && !amrSatisfied(p.AMR, g.RequireMobilePasskeyAMR) {
				return deny(Decision{
					Code:        "PASSKEY_REQUIRED",
					Reason:      fmt.Sprintf("action %q on mobile requires phishing-resistant MFA (%v)", req.Action, g.RequireMobilePasskeyAMR),
					RuleMatched: "guardrails.require_mobile_passkey_amr",
				})
			}
		default:
			return deny(Decision{
				Code:            "HUMAN_CONFIRMATION_REQUIRED",
				Reason:          fmt.Sprintf("action %q requires an interactive session (channel=%s rejected)", req.Action, p.Channel),
				RuleMatched:     "guardrails.require_interactive_web_session",
				ConfirmationURL: confirmationURL(req),
			})
		}
	}

	if matchesAnyPattern(g.DenyAgentOBO, req.Action, req.Tier) && p.Channel == ChannelAgentOBO {
		return deny(Decision{
			Code:            "AGENT_OBO_DENIED",
			Reason:          fmt.Sprintf("action %q is denied for AGENT_OBO callers", req.Action),
			RuleMatched:     "guardrails.deny_agent_obo",
			ConfirmationURL: confirmationURL(req),
		})
	}

	if matchesAnyPattern(g.RequireMFAActions, req.Action, req.Tier) && len(g.RequireMFAAMR) > 0 && !amrSatisfied(p.AMR, g.RequireMFAAMR) {
		return deny(Decision{
			Code:            "MFA_REQUIRED",
			Reason:          fmt.Sprintf("action %q requires MFA authentication (%v)", req.Action, g.RequireMFAAMR),
			RuleMatched:     "guardrails.require_mfa_amr",
			ConfirmationURL: confirmationURL(req),
		})
	}

	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if maxMins, ok := e.freshAuthWindowMinutes(req.Action, req.Tier); ok && maxMins > 0 {
		if p.AuthTime.IsZero() || now.Sub(p.AuthTime) > time.Duration(maxMins)*time.Minute {
			return deny(Decision{
				Code:            "FRESH_AUTH_REQUIRED",
				Reason:          fmt.Sprintf("action %q requires authentication within the last %d minutes", req.Action, maxMins),
				RuleMatched:     "guardrails.require_fresh_auth_minutes",
				ConfirmationURL: confirmationURL(req),
			})
		}
		trace = append(trace, fmt.Sprintf("fresh auth check passed (window=%dm)", maxMins))
	}

	if g.SeparationOfDuties.NoSelfMerge && req.Action == ActionChangeMerge && p.MatchesActor(req.AuthorActor) {
		return deny(Decision{
			Code:        "SEPARATION_OF_DUTIES",
			Reason:      "author cannot approve/merge their own change",
			RuleMatched: "guardrails.separation_of_duties.no_self_merge",
		})
	}
	if req.Action == ActionPlanApprove && g.SeparationOfDuties.NoSelfPlanAckMinTier != "" {
		minTier := parseAutonomyTier(g.SeparationOfDuties.NoSelfPlanAckMinTier)
		if req.Tier >= minTier && p.MatchesActor(req.ProposerActor) {
			return deny(Decision{
				Code:        "SEPARATION_OF_DUTIES",
				Reason:      fmt.Sprintf("proposer cannot self-approve plan at tier >= %s", g.SeparationOfDuties.NoSelfPlanAckMinTier),
				RuleMatched: "guardrails.separation_of_duties.no_self_plan_ack_min_tier",
			})
		}
	}
	diagRequester := strings.TrimSpace(req.RequesterActor)
	if diagRequester == "" {
		diagRequester = strings.TrimSpace(req.ProposerActor)
	}
	if g.SeparationOfDuties.NoSelfDiagnosticApproval && req.Action == ActionDiagnosticApprove {
		if diagRequester == "" {
			return deny(Decision{
				Code:        "SEPARATION_OF_DUTIES",
				Reason:      "requester identity is required to verify diagnostic break-glass approval separation of duties",
				RuleMatched: "guardrails.separation_of_duties.no_self_diagnostic_approval",
			})
		}
		if p.MatchesActor(diagRequester) {
			return deny(Decision{
				Code:        "SEPARATION_OF_DUTIES",
				Reason:      "requester cannot self-approve their own diagnostic break-glass session",
				RuleMatched: "guardrails.separation_of_duties.no_self_diagnostic_approval",
			})
		}
	}
	if g.SeparationOfDuties.NoSelfDiagnosticSignOff && req.Action == ActionDiagnosticSignOff {
		if diagRequester == "" {
			return deny(Decision{
				Code:        "SEPARATION_OF_DUTIES",
				Reason:      "requester identity is required to verify diagnostic brief sign-off separation of duties",
				RuleMatched: "guardrails.separation_of_duties.no_self_diagnostic_sign_off",
			})
		}
		if p.MatchesActor(diagRequester) {
			return deny(Decision{
				Code:        "SEPARATION_OF_DUTIES",
				Reason:      "requester cannot self-sign-off their own diagnostic brief",
				RuleMatched: "guardrails.separation_of_duties.no_self_diagnostic_sign_off",
			})
		}
	}

	isRead := isReadAction(req.Action)
	if req.TenantID != "" && e.policy.Visibility.RequireExplicitTenantGrant {
		if !e.hasTenantOrGlobalAccess(p, req.TenantID, req.Action, isRead) {
			return deny(Decision{
				Code:         "TENANT_ACCESS_DENIED",
				Reason:       fmt.Sprintf("caller lacks explicit grant for tenant %q", req.TenantID),
				RuleMatched:  "visibility.require_explicit_tenant_grant",
				RequiredRole: "tenant:" + req.TenantID,
			})
		}
		trace = append(trace, fmt.Sprintf("tenant grant verified for %q", req.TenantID))
	}

	candidateRoles := e.candidateRolesForRequest(p, req, effVis, isRead)
	trace = append(trace, fmt.Sprintf("candidate_roles=%v", candidateRoles))

	var constraintFailure *Decision
	for _, roleName := range candidateRoles {
		cr, exists := e.roles[roleName]
		if !exists {
			continue
		}
		if !roleAllowsAction(cr, req.Action) {
			continue
		}
		if d := checkRoleConstraints(cr, req); d != nil {
			trace = append(trace, fmt.Sprintf("role %q matched action but failed constraint: %s", roleName, d.Reason))
			if constraintFailure == nil {
				constraintFailure = d
			}
			continue
		}
		d := Decision{
			Allowed:     true,
			Code:        "OK",
			Reason:      fmt.Sprintf("authorized by role %q", roleName),
			RuleMatched: "role:" + roleName,
		}
		trace = append(trace, fmt.Sprintf("ALLOW rule=%s", d.RuleMatched))
		return ExplainResult{Decision: d, EvaluationTrace: trace}, nil
	}

	if constraintFailure != nil {
		return deny(*constraintFailure)
	}

	if isRead && effVis == VisibilityRestricted {
		reqRole, hint := e.findRequiredRoleHint(req.Action)
		return deny(Decision{
			Code:          "VISIBILITY_RESTRICTED",
			Reason:        fmt.Sprintf("principal %q lacks access to restricted resource for %q", p.ID, req.Action),
			RuleMatched:   "visibility.restricted",
			RequiredRole:  reqRole,
			ElevationHint: hint,
		})
	}

	reqRole, hint := e.findRequiredRoleHint(req.Action)
	return deny(Decision{
		Code:          "FORBIDDEN",
		Reason:        fmt.Sprintf("principal %q lacks role permitting %q", p.ID, req.Action),
		RuleMatched:   "rbac.default_deny",
		RequiredRole:  reqRole,
		ElevationHint: hint,
	})
}

// EffectiveVisibility evaluates visibility policy and force_restricted_when predicates for req.
func (e *PolicyEngine) EffectiveVisibility(req AuthzRequest) string {
	return e.effectiveVisibility(req)
}

func (e *PolicyEngine) effectiveVisibility(req AuthzRequest) string {
	vis := strings.ToLower(strings.TrimSpace(req.Visibility))
	if vis == "" {
		vis = e.policy.Visibility.DefaultMissionVisibility
	}
	if vis == "" {
		vis = VisibilityTeamScoped
	}
	for _, pred := range e.predicates {
		if pred.Eval(req) {
			return VisibilityRestricted
		}
	}
	return vis
}

func (e *PolicyEngine) freshAuthWindowMinutes(action Action, tier converge.AutonomyTier) (int, bool) {
	var minWindow int
	var found bool
	candidates := []string{string(action)}
	if tier != converge.AutonomyTierUnspecified {
		candidates = append(candidates, fmt.Sprintf("%s:%s", action, tierToProtoString(tier)))
	}
	for _, k := range candidates {
		if mins, ok := e.policy.Guardrails.RequireFreshAuthMinutes[k]; ok && mins > 0 {
			if !found || mins < minWindow {
				minWindow = mins
				found = true
			}
		}
	}
	return minWindow, found
}

func (e *PolicyEngine) hasTenantOrGlobalAccess(p Principal, tenantID string, action Action, isRead bool) bool {
	if roleName, ok := p.ScopedRoles["tenant:"+tenantID]; ok && roleName != "" {
		if _, exists := e.roles[roleName]; exists {
			return true
		}
	}
	if roleName, ok := p.ScopedRoles["tenant:*"]; ok && roleName != "" {
		if _, exists := e.roles[roleName]; exists {
			return true
		}
	}
	for _, gr := range p.GlobalRoles {
		if isRead {
			if containsFold(e.policy.Visibility.GlobalReadRoles, gr) {
				return true
			}
			continue
		}
		if cr, ok := e.roles[gr]; ok && cr.scope == "global" && roleAllowsAction(cr, action) {
			return true
		}
	}
	return false
}

func (e *PolicyEngine) candidateRolesForRequest(p Principal, req AuthzRequest, effVis string, isRead bool) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(r string) {
		r = strings.TrimSpace(r)
		if r == "" {
			return
		}
		if _, ok := seen[r]; ok {
			return
		}
		seen[r] = struct{}{}
		out = append(out, r)
	}

	if isRead && effVis == VisibilityRestricted {
		for _, gr := range p.GlobalRoles {
			if containsFold(e.policy.Visibility.GlobalReadRoles, gr) {
				add(gr)
			}
		}
		if req.TenantID != "" {
			add(p.ScopedRoles["tenant:"+req.TenantID])
			add(p.ScopedRoles["tenant:*"])
		}
		return out
	}

	for _, gr := range p.GlobalRoles {
		cr, ok := e.roles[gr]
		if ok && cr.scope == "global" {
			add(gr)
			continue
		}
		if isRead && containsFold(e.policy.Visibility.GlobalReadRoles, gr) {
			add(gr)
			continue
		}
	}

	if req.TenantID != "" && e.policy.Visibility.RequireExplicitTenantGrant {
		add(p.ScopedRoles["tenant:"+req.TenantID])
		add(p.ScopedRoles["tenant:*"])
		return out
	}

	if req.Team != "" {
		add(p.ScopedRoles["team:"+req.Team])
		add(p.ScopedRoles["team:*"])
	}
	if req.TenantID != "" {
		add(p.ScopedRoles["tenant:"+req.TenantID])
		add(p.ScopedRoles["tenant:*"])
	}
	if req.Environment != "" {
		add(p.ScopedRoles["env:"+req.Environment])
		add(p.ScopedRoles["env:*"])
	}
	return out
}

func checkRoleConstraints(cr compiledRole, req AuthzRequest) *Decision {
	if cr.constraints.MaxTier != "" && req.Tier != converge.AutonomyTierUnspecified {
		maxTier := parseAutonomyTier(cr.constraints.MaxTier)
		if maxTier != converge.AutonomyTierUnspecified && req.Tier > maxTier {
			return &Decision{
				Code:        "TIER_EXCEEDED",
				Reason:      fmt.Sprintf("tier %s exceeds role %q max_tier %s", tierToProtoString(req.Tier), cr.name, cr.constraints.MaxTier),
				RuleMatched: "role:" + cr.name + ".constraints.max_tier",
			}
		}
	}
	if cr.constraints.MaxBudgetCentsUSD > 0 && req.BudgetCentsUSD > cr.constraints.MaxBudgetCentsUSD {
		return &Decision{
			Code:        "BUDGET_EXCEEDED",
			Reason:      fmt.Sprintf("budget %d cents exceeds role %q max_budget_cents_usd %d", req.BudgetCentsUSD, cr.name, cr.constraints.MaxBudgetCentsUSD),
			RuleMatched: "role:" + cr.name + ".constraints.max_budget_cents_usd",
		}
	}
	if cr.constraints.MaxPlanningBudgetCentsUSD > 0 && req.PlanningBudgetCentsUSD > cr.constraints.MaxPlanningBudgetCentsUSD {
		return &Decision{
			Code:        "BUDGET_EXCEEDED",
			Reason:      fmt.Sprintf("planning budget %d cents exceeds role %q max_planning_budget_cents_usd %d", req.PlanningBudgetCentsUSD, cr.name, cr.constraints.MaxPlanningBudgetCentsUSD),
			RuleMatched: "role:" + cr.name + ".constraints.max_planning_budget_cents_usd",
		}
	}
	if req.AllowAutoMerge && cr.constraints.AllowAutoMergeRequest != nil && !*cr.constraints.AllowAutoMergeRequest {
		return &Decision{
			Code:        "AUTO_MERGE_DENIED",
			Reason:      fmt.Sprintf("role %q does not permit allow_auto_merge requests", cr.name),
			RuleMatched: "role:" + cr.name + ".constraints.allow_auto_merge_request",
		}
	}
	return nil
}

func (e *PolicyEngine) findRequiredRoleHint(action Action) (string, string) {
	names := make([]string, 0, len(e.roles))
	for name := range e.roles {
		names = append(names, name)
	}
	sort.Strings(names)
	var firstMatch string
	for _, name := range names {
		cr := e.roles[name]
		if !roleAllowsAction(cr, action) {
			continue
		}
		if firstMatch == "" {
			firstMatch = name
		}
		if cr.jitEligible && cr.hint != "" {
			return name, cr.hint
		}
	}
	if firstMatch != "" {
		return firstMatch, e.roles[firstMatch].hint
	}
	return "", ""
}

// ReadScope computes the caller's multi-tenant visibility filters for read queries.
func (e *PolicyEngine) ReadScope(_ context.Context, p Principal) (ReadScope, error) {
	scope := ReadScope{
		DefaultVisibility: e.policy.Visibility.DefaultMissionVisibility,
		AllowedRegions:    slices.Clone(p.AllowedRegions),
	}
	teamSet := make(map[string]struct{})
	tenantSet := make(map[string]struct{})
	envSet := make(map[string]struct{})
	for _, gr := range p.GlobalRoles {
		cr, ok := e.roles[gr]
		if !ok {
			continue
		}
		if containsFold(e.policy.Visibility.GlobalReadRoles, gr) {
			scope.GlobalRead = true
			break
		}
		if cr.scope == "global" && roleAllowsAction(cr, ActionMissionRead) {
			teamSet["*"] = struct{}{}
		}
	}
	for k, roleName := range p.ScopedRoles {
		cr, ok := e.roles[roleName]
		if !ok || (!roleAllowsAction(cr, ActionMissionRead) && !roleAllowsAction(cr, ActionRunRead)) {
			continue
		}
		switch {
		case strings.HasPrefix(k, "team:"):
			teamSet[strings.TrimPrefix(k, "team:")] = struct{}{}
		case strings.HasPrefix(k, "tenant:"):
			tenantSet[strings.TrimPrefix(k, "tenant:")] = struct{}{}
		case strings.HasPrefix(k, "env:"):
			envSet[strings.TrimPrefix(k, "env:")] = struct{}{}
		}
	}
	scope.ReadableTeams = sortedKeys(teamSet)
	scope.ReadableTenants = sortedKeys(tenantSet)
	scope.ReadableEnvs = sortedKeys(envSet)
	return scope, nil
}

// ReadScopeForAction computes the caller's visibility filters restricted to roles that permit action.
func (e *PolicyEngine) ReadScopeForAction(_ context.Context, p Principal, action Action) (ReadScope, error) {
	scope := ReadScope{
		DefaultVisibility: e.policy.Visibility.DefaultMissionVisibility,
		AllowedRegions:    slices.Clone(p.AllowedRegions),
	}
	teamSet := make(map[string]struct{})
	tenantSet := make(map[string]struct{})
	nonRestrictedTenantSet := make(map[string]struct{})
	envSet := make(map[string]struct{})
	hasGlobalActionRole := false
	for _, gr := range p.GlobalRoles {
		cr, ok := e.roles[gr]
		if !ok {
			continue
		}
		if containsFold(e.policy.Visibility.GlobalReadRoles, gr) {
			if roleAllowsAction(cr, action) {
				scope.GlobalRead = true
				break
			}
			continue
		}
		if cr.scope == "global" && roleAllowsAction(cr, action) {
			teamSet["*"] = struct{}{}
			hasGlobalActionRole = true
		}
	}
	for k, roleName := range p.ScopedRoles {
		cr, ok := e.roles[roleName]
		if !ok {
			continue
		}
		if !roleAllowsAction(cr, action) {
			if hasGlobalActionRole && strings.HasPrefix(k, "tenant:") {
				nonRestrictedTenantSet[strings.TrimPrefix(k, "tenant:")] = struct{}{}
			}
			continue
		}
		switch {
		case strings.HasPrefix(k, "team:"):
			teamSet[strings.TrimPrefix(k, "team:")] = struct{}{}
		case strings.HasPrefix(k, "tenant:"):
			tenantSet[strings.TrimPrefix(k, "tenant:")] = struct{}{}
		case strings.HasPrefix(k, "env:"):
			envSet[strings.TrimPrefix(k, "env:")] = struct{}{}
		}
	}
	for tn := range tenantSet {
		delete(nonRestrictedTenantSet, tn)
	}
	scope.ReadableTeams = sortedKeys(teamSet)
	scope.ReadableTenants = sortedKeys(tenantSet)
	scope.NonRestrictedTenants = sortedKeys(nonRestrictedTenantSet)
	scope.ReadableEnvs = sortedKeys(envSet)
	return scope, nil
}

// Capabilities computes UI-safe action flags, ceilings, readable/writable scopes, and elevation hints.
func (e *PolicyEngine) Capabilities(ctx context.Context, p Principal) (Capabilities, error) {
	rs, err := e.ReadScope(ctx, p)
	if err != nil {
		return Capabilities{}, err
	}
	caps := Capabilities{
		InteractiveWebSession:    p.Channel == ChannelWebInteractive && p.Kind == PrincipalHuman,
		InteractiveMobileSession: p.Channel == ChannelMobileInteractive && p.Kind == PrincipalHuman,
		ReadableTeams:            rs.ReadableTeams,
		ReadableTenants:          rs.ReadableTenants,
		ElevationHints:           make(map[string]string),
	}

	can := func(action Action) bool {
		// Evaluate without tenant/team filter to summarize channel + role capabilities,
		// while checking both global and any scoped grants held by the principal.
		if d, _ := e.Authorize(ctx, AuthzRequest{Principal: p, Action: action}); d.Allowed {
			return true
		}
		for k := range p.ScopedRoles {
			req := AuthzRequest{Principal: p, Action: action}
			switch {
			case strings.HasPrefix(k, "team:"):
				req.Team = strings.TrimPrefix(k, "team:")
			case strings.HasPrefix(k, "tenant:"):
				req.TenantID = strings.TrimPrefix(k, "tenant:")
			case strings.HasPrefix(k, "env:"):
				req.Environment = strings.TrimPrefix(k, "env:")
			}
			if d, _ := e.Authorize(ctx, req); d.Allowed {
				return true
			}
		}
		return false
	}

	caps.CanCreateMission = can(ActionMissionCreate)
	caps.CanChat = can(ActionMissionChat)
	caps.CanSubmitTask = can(ActionTaskSubmit)
	caps.CanSteerTask = can(ActionTaskSteer)
	caps.CanPromoteCell = can(ActionTaskPromoteCell)
	caps.CanPauseTask = can(ActionTaskPause)
	caps.CanAbortTask = can(ActionTaskAbort)
	caps.CanAbortChange = can(ActionChangeAbort)
	caps.CanApprovePlan = can(ActionPlanApprove)
	caps.CanMergeChange = can(ActionChangeMerge)
	caps.CanFleetRollout = can(ActionFleetRollout)
	caps.CanWriteFlags = can(ActionFlagsWrite)
	caps.CanResetCanary = can(ActionCanaryReset)
	caps.CanVerifyAudit = can(ActionAuditVerify)
	caps.CanExplainAuthz = can(ActionAuthzExplain)
	caps.CanRedactContent = can(ActionMissionRedact)
	caps.CanHandoffWorkspace = can(ActionWorkspaceHandoff)
	caps.CanProposeRule = can(ActionRulePropose)

	// Compute writable teams/tenants and max ceilings across all roles held by principal.
	writeTeamSet := make(map[string]struct{})
	writeTenantSet := make(map[string]struct{})
	allRoles := append([]string(nil), p.GlobalRoles...)
	for k, roleName := range p.ScopedRoles {
		allRoles = append(allRoles, roleName)
		if cr, ok := e.roles[roleName]; ok && (roleAllowsAction(cr, ActionTaskSubmit) || roleAllowsAction(cr, ActionMissionCreate)) {
			if strings.HasPrefix(k, "team:") {
				writeTeamSet[strings.TrimPrefix(k, "team:")] = struct{}{}
			} else if strings.HasPrefix(k, "tenant:") {
				writeTenantSet[strings.TrimPrefix(k, "tenant:")] = struct{}{}
			}
		}
	}
	for _, rName := range allRoles {
		cr, ok := e.roles[rName]
		if !ok {
			continue
		}
		if t := int(parseAutonomyTier(cr.constraints.MaxTier)); t > caps.MaxTier {
			caps.MaxTier = t
		}
		if cr.constraints.MaxBudgetCentsUSD > caps.MaxBudgetCentsUSD {
			caps.MaxBudgetCentsUSD = cr.constraints.MaxBudgetCentsUSD
		}
		if cr.scope == "global" && roleAllowsAction(cr, ActionTaskSubmit) && caps.MaxTier == 0 {
			caps.MaxTier = int(converge.AutonomyTier3HighAssurance)
		}
	}
	caps.WritableTeams = sortedKeys(writeTeamSet)
	caps.WritableTenants = sortedKeys(writeTenantSet)

	// Populate elevation hints for denied critical actions.
	for _, item := range []struct {
		allowed bool
		action  Action
	}{
		{caps.CanCreateMission, ActionMissionCreate},
		{caps.CanSubmitTask, ActionTaskSubmit},
		{caps.CanSteerTask, ActionTaskSteer},
		{caps.CanPromoteCell, ActionTaskPromoteCell},
		{caps.CanPauseTask, ActionTaskPause},
		{caps.CanAbortTask, ActionTaskAbort},
		{caps.CanAbortChange, ActionChangeAbort},
		{caps.CanApprovePlan, ActionPlanApprove},
		{caps.CanMergeChange, ActionChangeMerge},
		{caps.CanFleetRollout, ActionFleetRollout},
		{caps.CanWriteFlags, ActionFlagsWrite},
		{caps.CanResetCanary, ActionCanaryReset},
		{caps.CanRedactContent, ActionMissionRedact},
		{caps.CanProposeRule, ActionRulePropose},
	} {
		if item.allowed {
			continue
		}
		if d, _ := e.Authorize(ctx, AuthzRequest{Principal: p, Action: item.action}); !d.Allowed {
			if d.ElevationHint != "" {
				caps.ElevationHints[string(item.action)] = d.ElevationHint
			} else if d.Reason != "" {
				caps.ElevationHints[string(item.action)] = d.Reason
			}
		}
	}

	return caps, nil
}

func confirmationURL(req AuthzRequest) string {
	base := strings.TrimRight(strings.TrimSpace(req.ConfirmationBaseURL), "/")
	if base == "" {
		return ""
	}
	q := url.Values{}
	if req.Action != "" {
		q.Set("action", string(req.Action))
	}
	if req.ResourceID != "" {
		q.Set("resource", req.ResourceID)
	}
	return base + "/ui/?confirm=1&" + q.Encode()
}

func isReadAction(a Action) bool {
	switch a {
	case ActionMissionRead, ActionRunRead, ActionDiffRead, ActionArtifactRead, ActionAuditRead, ActionAuditVerify, ActionAuthzExplain, ActionDiagnosticReadAudit:
		return true
	default:
		return false
	}
}

func isDiagnosticAction(a Action) bool {
	return strings.HasPrefix(string(a), "diagnostic:")
}

func isStrictWebOnlyDiagnosticAction(a Action) bool {
	return isDiagnosticAction(a) && a != ActionDiagnosticRevoke
}

// matchesAnyAllowPattern matches allowlist rules while preventing bare wildcard "*"
// from implicitly granting privileged diagnostic:* break-glass actions.
func matchesAnyAllowPattern(patterns []string, action Action, tier converge.AutonomyTier) bool {
	for _, pat := range patterns {
		if strings.TrimSpace(pat) == "*" && isDiagnosticAction(action) {
			continue
		}
		if matchActionPattern(pat, action) {
			return true
		}
		if tier != converge.AutonomyTierUnspecified && pat == fmt.Sprintf("%s:%s", action, tierToProtoString(tier)) {
			return true
		}
	}
	return false
}

func matchesAnyPattern(patterns []string, action Action, tier converge.AutonomyTier) bool {
	for _, pat := range patterns {
		if matchActionPattern(pat, action) {
			return true
		}
		if tier != converge.AutonomyTierUnspecified && pat == fmt.Sprintf("%s:%s", action, tierToProtoString(tier)) {
			return true
		}
	}
	return false
}

func matchActionPattern(pattern string, action Action) bool {
	p := strings.TrimSpace(pattern)
	a := string(action)
	if p == "" {
		return false
	}
	if p == "*" || p == a {
		return true
	}
	if strings.HasSuffix(p, ":*") {
		prefix := strings.TrimSuffix(p, "*")
		return strings.HasPrefix(a, prefix)
	}
	return false
}

func parseAutonomyTier(s string) converge.AutonomyTier {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "AUTONOMY_TIER_0_AUTOMATED", "TIER_0", "0":
		return converge.AutonomyTier0Automated
	case "AUTONOMY_TIER_1_SCOPED", "TIER_1", "1":
		return converge.AutonomyTier1Scoped
	case "AUTONOMY_TIER_2_MULTI_REPO", "TIER_2", "2":
		return converge.AutonomyTier2MultiRepo
	case "AUTONOMY_TIER_3_HIGH_ASSURANCE", "TIER_3", "3":
		return converge.AutonomyTier3HighAssurance
	default:
		return converge.AutonomyTierUnspecified
	}
}

func tierToProtoString(t converge.AutonomyTier) string {
	switch t {
	case converge.AutonomyTier0Automated:
		return "AUTONOMY_TIER_0_AUTOMATED"
	case converge.AutonomyTier1Scoped:
		return "AUTONOMY_TIER_1_SCOPED"
	case converge.AutonomyTier2MultiRepo:
		return "AUTONOMY_TIER_2_MULTI_REPO"
	case converge.AutonomyTier3HighAssurance:
		return "AUTONOMY_TIER_3_HIGH_ASSURANCE"
	default:
		return "AUTONOMY_TIER_UNSPECIFIED"
	}
}

func priorityToProtoString(p converge.Priority) string {
	switch p {
	case converge.PriorityP0Security:
		return "PRIORITY_P0_SECURITY"
	case converge.PriorityP1Fleet:
		return "PRIORITY_P1_FLEET"
	case converge.PriorityP2Product:
		return "PRIORITY_P2_PRODUCT"
	case converge.PriorityP3Backlog:
		return "PRIORITY_P3_BACKLOG"
	default:
		return "PRIORITY_UNSPECIFIED"
	}
}

func containsFold(items []string, target string) bool {
	for _, item := range items {
		if strings.EqualFold(strings.TrimSpace(item), strings.TrimSpace(target)) {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// --- Pure-Go Deterministic Predicate Evaluator ---

type predicateNode interface {
	Eval(req AuthzRequest) bool
}

type predOr struct{ left, right predicateNode }
type predAnd struct{ left, right predicateNode }
type predNot struct{ inner predicateNode }
type predCmp struct {
	field string
	op    string // "==" | "!=" | "in"
	vals  []string
}

func (n predOr) Eval(req AuthzRequest) bool  { return n.left.Eval(req) || n.right.Eval(req) }
func (n predAnd) Eval(req AuthzRequest) bool { return n.left.Eval(req) && n.right.Eval(req) }
func (n predNot) Eval(req AuthzRequest) bool { return !n.inner.Eval(req) }
func (n predCmp) Eval(req AuthzRequest) bool {
	actual := evalField(req, n.field)
	switch n.op {
	case "==":
		return len(n.vals) == 1 && actual == n.vals[0]
	case "!=":
		return len(n.vals) == 1 && actual != n.vals[0]
	case "in":
		for _, v := range n.vals {
			if actual == v {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func evalField(req AuthzRequest, field string) string {
	switch strings.ToLower(strings.TrimSpace(field)) {
	case "mission.environment", "req.environment", "environment":
		return req.Environment
	case "mission.tenant_id", "req.tenant_id", "tenant_id":
		return req.TenantID
	case "mission.team", "req.team", "team":
		return req.Team
	case "mission.data_region", "req.data_region", "data_region":
		return req.DataRegion
	case "mission.priority", "req.priority", "priority":
		return priorityToProtoString(req.Priority)
	case "mission.tier", "req.tier", "tier":
		return tierToProtoString(req.Tier)
	case "mission.visibility", "req.visibility", "visibility":
		return req.Visibility
	case "mission.repo_path", "req.repo_path", "repo_path":
		return req.RepoPath
	case "action", "req.action":
		return string(req.Action)
	default:
		return ""
	}
}

type predTokenKind int

const (
	tokEOF predTokenKind = iota
	tokIdent
	tokString
	tokEq
	tokNeq
	tokIn
	tokAnd
	tokOr
	tokNot
	tokLParen
	tokRParen
	tokLBrack
	tokRBrack
	tokComma
)

type predToken struct {
	kind predTokenKind
	val  string
}

func tokenizePredicate(expr string) ([]predToken, error) {
	var toks []predToken
	i := 0
	for i < len(expr) {
		ch := expr[i]
		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
			i++
			continue
		}
		switch {
		case strings.HasPrefix(expr[i:], "&&"):
			toks = append(toks, predToken{kind: tokAnd})
			i += 2
		case strings.HasPrefix(expr[i:], "||"):
			toks = append(toks, predToken{kind: tokOr})
			i += 2
		case strings.HasPrefix(expr[i:], "=="):
			toks = append(toks, predToken{kind: tokEq})
			i += 2
		case strings.HasPrefix(expr[i:], "!="):
			toks = append(toks, predToken{kind: tokNeq})
			i += 2
		case ch == '!':
			toks = append(toks, predToken{kind: tokNot})
			i++
		case ch == '(':
			toks = append(toks, predToken{kind: tokLParen})
			i++
		case ch == ')':
			toks = append(toks, predToken{kind: tokRParen})
			i++
		case ch == '[':
			toks = append(toks, predToken{kind: tokLBrack})
			i++
		case ch == ']':
			toks = append(toks, predToken{kind: tokRBrack})
			i++
		case ch == ',':
			toks = append(toks, predToken{kind: tokComma})
			i++
		case ch == '\'' || ch == '"':
			quote := ch
			i++
			start := i
			for i < len(expr) && expr[i] != quote {
				i++
			}
			if i >= len(expr) {
				return nil, errors.New("unterminated string literal")
			}
			toks = append(toks, predToken{kind: tokString, val: expr[start:i]})
			i++
		case isIdentStart(ch):
			start := i
			for i < len(expr) && isIdentChar(expr[i]) {
				i++
			}
			ident := expr[start:i]
			if ident == "in" {
				toks = append(toks, predToken{kind: tokIn, val: ident})
			} else {
				toks = append(toks, predToken{kind: tokIdent, val: ident})
			}
		default:
			return nil, fmt.Errorf("unexpected character %q at offset %d", ch, i)
		}
	}
	toks = append(toks, predToken{kind: tokEOF})
	return toks, nil
}

func isIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isIdentChar(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9') || c == '.'
}

type predParser struct {
	toks []predToken
	pos  int
}

func (p *predParser) peek() predToken {
	if p.pos >= len(p.toks) {
		return predToken{kind: tokEOF}
	}
	return p.toks[p.pos]
}

func (p *predParser) next() predToken {
	tok := p.peek()
	if p.pos < len(p.toks) {
		p.pos++
	}
	return tok
}

func parsePredicate(expr string) (predicateNode, error) {
	toks, err := tokenizePredicate(expr)
	if err != nil {
		return nil, err
	}
	p := &predParser{toks: toks}
	node, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.peek().kind != tokEOF {
		return nil, fmt.Errorf("unexpected trailing token %q", p.peek().val)
	}
	return node, nil
}

func (p *predParser) parseOr() (predicateNode, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokOr {
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = predOr{left: left, right: right}
	}
	return left, nil
}

func (p *predParser) parseAnd() (predicateNode, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokAnd {
		p.next()
		right, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		left = predAnd{left: left, right: right}
	}
	return left, nil
}

func (p *predParser) parseUnary() (predicateNode, error) {
	if p.peek().kind == tokNot {
		p.next()
		inner, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return predNot{inner: inner}, nil
	}
	return p.parsePrimary()
}

func (p *predParser) parsePrimary() (predicateNode, error) {
	if p.peek().kind == tokLParen {
		p.next()
		inner, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if p.next().kind != tokRParen {
			return nil, errors.New("expected ')'")
		}
		return inner, nil
	}
	fieldTok := p.next()
	if fieldTok.kind != tokIdent {
		return nil, fmt.Errorf("expected field identifier, got %v", fieldTok)
	}
	opTok := p.next()
	switch opTok.kind {
	case tokEq, tokNeq:
		valTok := p.next()
		if valTok.kind != tokString {
			return nil, errors.New("expected string literal on right-hand side")
		}
		op := "=="
		if opTok.kind == tokNeq {
			op = "!="
		}
		return predCmp{field: fieldTok.val, op: op, vals: []string{valTok.val}}, nil
	case tokIn:
		if p.next().kind != tokLBrack {
			return nil, errors.New("expected '[' after 'in'")
		}
		var vals []string
		for p.peek().kind != tokRBrack {
			valTok := p.next()
			if valTok.kind != tokString {
				return nil, errors.New("expected string literal inside list")
			}
			vals = append(vals, valTok.val)
			if p.peek().kind == tokComma {
				p.next()
			} else if p.peek().kind != tokRBrack {
				return nil, errors.New("expected ',' or ']'")
			}
		}
		p.next()
		return predCmp{field: fieldTok.val, op: "in", vals: vals}, nil
	default:
		return nil, errors.New("expected '==', '!=', or 'in'")
	}
}

func amrSatisfied(principalAMR, requiredAMR []string) bool {
	if len(principalAMR) == 0 || len(requiredAMR) == 0 {
		return false
	}
	for _, have := range principalAMR {
		trimmedHave := strings.TrimSpace(have)
		if trimmedHave == "" {
			continue
		}
		for _, want := range requiredAMR {
			trimmedWant := strings.TrimSpace(want)
			if trimmedWant != "" && strings.EqualFold(trimmedHave, trimmedWant) {
				return true
			}
		}
	}
	return false
}
