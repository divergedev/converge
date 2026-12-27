// Package lockdown defines composable, monotonic security posture profiles,
// fail-closed startup validation, and SHA-256-sealed zero-PII compliance proof bundles.
package lockdown

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/residency"
)

const (
	// ProfileStandard is the baseline strict OSS posture profile.
	ProfileStandard = "standard"
	// ProfileRegulated requires WORM audit, DLP, patch SHA-256 integrity, SoD, MFA, and <=90d TTL.
	ProfileRegulated = "regulated"
	// ProfileSovereignCell is a strict superset of regulated adding sovereign residency and role-split workers.
	ProfileSovereignCell = "sovereign_cell"
)

var (
	// ErrLockdownViolation indicates a runtime posture fails one or more mandatory profile controls.
	ErrLockdownViolation = errors.New("lockdown: posture violates active profile")
	// ErrLockdownRelaxation indicates a composition overlay attempted to relax a mandatory base control.
	ErrLockdownRelaxation = errors.New("lockdown: overlay cannot relax mandatory profile control")
	// ErrUnknownProfile indicates an unrecognized lockdown profile name.
	ErrUnknownProfile = errors.New("lockdown: unknown profile name")
)

// CustomControlSpec declares an additional control required by a wrapper overlay.
type CustomControlSpec struct {
	ID       string `json:"id"`
	Category string `json:"category"`
	Required bool   `json:"required"`
}

// CustomControlEvaluator evaluates an overlay-defined control against live wrapper posture.
type CustomControlEvaluator func() ControlCheck

// ProfileSpec captures the effective monotonic lockdown requirements for a cell.
type ProfileSpec struct {
	Name                        string              `json:"name"`
	RequireWORM                 bool                `json:"requireWorm"`
	RequireDLP                  bool                `json:"requireDlp"`
	RequirePatchSHA256          bool                `json:"requirePatchSha256"`
	RequireNoSelfMerge          bool                `json:"requireNoSelfMerge"`
	RequireNoSelfPlanAck        bool                `json:"requireNoSelfPlanAck"`
	RequireDenyAgentOBOOnGates  bool                `json:"requireDenyAgentOboOnGates"`
	RequireMFAOnDiagnosticGates bool                `json:"requireMfaOnDiagnosticGates"`
	MaxOperationalTTLDays       int                 `json:"maxOperationalTtlDays"`
	RequireSovereignResidency   bool                `json:"requireSovereignResidency"`
	RequirePrincipalRegionClaim bool                `json:"requirePrincipalRegionClaim"`
	ForbidGlobalLLMEndpoints    bool                `json:"forbidGlobalLlmEndpoints"`
	RequireRoleSplitWorkers     bool                `json:"requireRoleSplitWorkers"`
	ExtraChecks                 []CustomControlSpec `json:"extraChecks,omitempty"`
}

// ProfileOverlay optionally tightens a base ProfileSpec. Attempting to relax any
// mandatory requirement fails closed with ErrLockdownRelaxation.
type ProfileOverlay struct {
	Name                        string              `json:"name,omitempty"`
	RequireWORM                 *bool               `json:"requireWorm,omitempty"`
	RequireDLP                  *bool               `json:"requireDlp,omitempty"`
	RequirePatchSHA256          *bool               `json:"requirePatchSha256,omitempty"`
	RequireNoSelfMerge          *bool               `json:"requireNoSelfMerge,omitempty"`
	RequireNoSelfPlanAck        *bool               `json:"requireNoSelfPlanAck,omitempty"`
	RequireDenyAgentOBOOnGates  *bool               `json:"requireDenyAgentOboOnGates,omitempty"`
	RequireMFAOnDiagnosticGates *bool               `json:"requireMfaOnDiagnosticGates,omitempty"`
	MaxOperationalTTLDays       *int                `json:"maxOperationalTtlDays,omitempty"`
	RequireSovereignResidency   *bool               `json:"requireSovereignResidency,omitempty"`
	RequirePrincipalRegionClaim *bool               `json:"requirePrincipalRegionClaim,omitempty"`
	ForbidGlobalLLMEndpoints    *bool               `json:"forbidGlobalLlmEndpoints,omitempty"`
	RequireRoleSplitWorkers     *bool               `json:"requireRoleSplitWorkers,omitempty"`
	ExtraChecks                 []CustomControlSpec `json:"extraChecks,omitempty"`
}

// BuiltInProfile returns the built-in monotonic ProfileSpec for name.
func BuiltInProfile(name string) (ProfileSpec, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case ProfileStandard:
		return ProfileSpec{
			Name:               ProfileStandard,
			RequireNoSelfMerge: true,
		}, nil
	case ProfileRegulated:
		return ProfileSpec{
			Name:                        ProfileRegulated,
			RequireWORM:                 true,
			RequireDLP:                  true,
			RequirePatchSHA256:          true,
			RequireNoSelfMerge:          true,
			RequireNoSelfPlanAck:        true,
			RequireDenyAgentOBOOnGates:  true,
			RequireMFAOnDiagnosticGates: true,
			MaxOperationalTTLDays:       90,
		}, nil
	case ProfileSovereignCell:
		return ProfileSpec{
			Name:                        ProfileSovereignCell,
			RequireWORM:                 true,
			RequireDLP:                  true,
			RequirePatchSHA256:          true,
			RequireNoSelfMerge:          true,
			RequireNoSelfPlanAck:        true,
			RequireDenyAgentOBOOnGates:  true,
			RequireMFAOnDiagnosticGates: true,
			MaxOperationalTTLDays:       90,
			RequireSovereignResidency:   true,
			RequirePrincipalRegionClaim: true,
			ForbidGlobalLLMEndpoints:    true,
			RequireRoleSplitWorkers:     true,
		}, nil
	default:
		return ProfileSpec{}, fmt.Errorf("%w: %q (expected standard, regulated, or sovereign_cell)", ErrUnknownProfile, strings.TrimSpace(name))
	}
}

func tightenBool(field string, base bool, override *bool) (bool, error) {
	if override == nil {
		return base, nil
	}
	if base && !*override {
		return false, fmt.Errorf("%w: %s cannot be disabled", ErrLockdownRelaxation, field)
	}
	return base || *override, nil
}

// Compose merges overlay onto base monotonically, failing closed if overlay relaxes any control.
func Compose(base ProfileSpec, overlay ProfileOverlay) (ProfileSpec, error) {
	out := base
	if trimmed := strings.TrimSpace(overlay.Name); trimmed != "" {
		out.Name = trimmed
	}
	var err error
	if out.RequireWORM, err = tightenBool("require_worm", out.RequireWORM, overlay.RequireWORM); err != nil {
		return ProfileSpec{}, err
	}
	if out.RequireDLP, err = tightenBool("require_dlp", out.RequireDLP, overlay.RequireDLP); err != nil {
		return ProfileSpec{}, err
	}
	if out.RequirePatchSHA256, err = tightenBool("require_patch_sha256", out.RequirePatchSHA256, overlay.RequirePatchSHA256); err != nil {
		return ProfileSpec{}, err
	}
	if out.RequireNoSelfMerge, err = tightenBool("require_no_self_merge", out.RequireNoSelfMerge, overlay.RequireNoSelfMerge); err != nil {
		return ProfileSpec{}, err
	}
	if out.RequireNoSelfPlanAck, err = tightenBool("require_no_self_plan_ack", out.RequireNoSelfPlanAck, overlay.RequireNoSelfPlanAck); err != nil {
		return ProfileSpec{}, err
	}
	if out.RequireDenyAgentOBOOnGates, err = tightenBool("require_deny_agent_obo_on_gates", out.RequireDenyAgentOBOOnGates, overlay.RequireDenyAgentOBOOnGates); err != nil {
		return ProfileSpec{}, err
	}
	if out.RequireMFAOnDiagnosticGates, err = tightenBool("require_mfa_on_diagnostic_gates", out.RequireMFAOnDiagnosticGates, overlay.RequireMFAOnDiagnosticGates); err != nil {
		return ProfileSpec{}, err
	}
	if out.RequireSovereignResidency, err = tightenBool("require_sovereign_residency", out.RequireSovereignResidency, overlay.RequireSovereignResidency); err != nil {
		return ProfileSpec{}, err
	}
	if out.RequirePrincipalRegionClaim, err = tightenBool("require_principal_region_claim", out.RequirePrincipalRegionClaim, overlay.RequirePrincipalRegionClaim); err != nil {
		return ProfileSpec{}, err
	}
	if out.ForbidGlobalLLMEndpoints, err = tightenBool("forbid_global_llm_endpoints", out.ForbidGlobalLLMEndpoints, overlay.ForbidGlobalLLMEndpoints); err != nil {
		return ProfileSpec{}, err
	}
	if out.RequireRoleSplitWorkers, err = tightenBool("require_role_split_workers", out.RequireRoleSplitWorkers, overlay.RequireRoleSplitWorkers); err != nil {
		return ProfileSpec{}, err
	}
	if overlay.MaxOperationalTTLDays != nil {
		ov := *overlay.MaxOperationalTTLDays
		if ov < 0 {
			return ProfileSpec{}, fmt.Errorf("%w: max_operational_ttl_days must be non-negative", ErrLockdownRelaxation)
		}
		if out.MaxOperationalTTLDays > 0 && (ov == 0 || ov > out.MaxOperationalTTLDays) {
			return ProfileSpec{}, fmt.Errorf("%w: max_operational_ttl_days (%d) cannot exceed base (%d)", ErrLockdownRelaxation, ov, out.MaxOperationalTTLDays)
		}
		if ov > 0 && (out.MaxOperationalTTLDays == 0 || ov < out.MaxOperationalTTLDays) {
			out.MaxOperationalTTLDays = ov
		}
	}
	if len(overlay.ExtraChecks) > 0 {
		out.ExtraChecks = append(append([]CustomControlSpec(nil), base.ExtraChecks...), overlay.ExtraChecks...)
	}
	return out, nil
}

// PostureInput supplies live cell configuration flags and policies evaluated against ProfileSpec.
type PostureInput struct {
	AuthzPolicy         *auth.AuthzPolicy
	Residency           *residency.Config
	WORMAuditEnabled    bool
	DLPInspectorEnabled bool
	RequirePatchSHA256  bool
	RoleSplitWorkers    bool
	CustomEvaluators    []CustomControlEvaluator
}

// ControlCheck records the zero-PII evaluation result for a single lockdown control.
type ControlCheck struct {
	ID       string `json:"id"`
	Category string `json:"category"`
	Required bool   `json:"required"`
	Passed   bool   `json:"passed"`
	Summary  string `json:"summary"`
}

// PostureReport summarizes evaluation of a cell's live posture against its ProfileSpec.
type PostureReport struct {
	Profile            string         `json:"profile"`
	Passed             bool           `json:"passed"`
	PolicyDigestSHA256 string         `json:"policyDigestSha256"`
	DataRegion         string         `json:"dataRegion"`
	Controls           []ControlCheck `json:"controls"`
}

// Evaluate deterministically verifies in against spec without echoing secrets or raw policy values.
func Evaluate(spec ProfileSpec, in PostureInput) PostureReport {
	dataRegion := "default"
	if in.Residency != nil && strings.TrimSpace(in.Residency.CellRegion) != "" {
		dataRegion = strings.ToLower(strings.TrimSpace(in.Residency.CellRegion))
	}

	checks := make([]ControlCheck, 0, 12+len(in.CustomEvaluators))
	add := func(id, category string, required, passed bool, okSummary, failSummary string) {
		summary := okSummary
		if !passed {
			summary = failSummary
		}
		checks = append(checks, ControlCheck{
			ID:       id,
			Category: category,
			Required: required,
			Passed:   passed,
			Summary:  summary,
		})
	}

	add("audit.worm", "audit", spec.RequireWORM, in.WORMAuditEnabled,
		"Immutable WORM audit archiver enabled",
		"WORM audit archiver is not configured")
	add("dlp.inspector", "dlp", spec.RequireDLP, in.DLPInspectorEnabled,
		"Fail-closed DLP inspector enabled",
		"DLP inspector is not configured")
	add("integrity.patch_sha256", "integrity", spec.RequirePatchSHA256, in.RequirePatchSHA256,
		"Mandatory patch SHA-256 verification enabled",
		"Mandatory patch SHA-256 verification is disabled")

	noSelfMerge := in.AuthzPolicy != nil && in.AuthzPolicy.Guardrails.SeparationOfDuties.NoSelfMerge
	add("authz.no_self_merge", "authz", spec.RequireNoSelfMerge, noSelfMerge,
		"Separation of duties enforces no self-merge",
		"Authz policy does not enforce no_self_merge")

	noSelfPlan := in.AuthzPolicy != nil && strings.TrimSpace(in.AuthzPolicy.Guardrails.SeparationOfDuties.NoSelfPlanAckMinTier) != ""
	add("authz.no_self_plan_ack", "authz", spec.RequireNoSelfPlanAck, noSelfPlan,
		"Separation of duties enforces no self plan approval",
		"Authz policy missing no_self_plan_ack_min_tier")

	denyOBO := in.AuthzPolicy != nil && hasPattern(in.AuthzPolicy.Guardrails.DenyAgentOBO, "change:merge") && hasPattern(in.AuthzPolicy.Guardrails.DenyAgentOBO, "flags:write")
	add("authz.deny_agent_obo_gates", "authz", spec.RequireDenyAgentOBOOnGates, denyOBO,
		"AGENT_OBO callers denied on merge and flag gates",
		"Authz policy does not deny AGENT_OBO on change:merge and flags:write")

	mfaDiag := in.AuthzPolicy != nil && len(in.AuthzPolicy.Guardrails.RequireMFAAMR) > 0 && hasPattern(in.AuthzPolicy.Guardrails.RequireMFAActions, "diagnostic:approve")
	add("authz.mfa_diagnostic_gates", "authz", spec.RequireMFAOnDiagnosticGates, mfaDiag,
		"MFA required for diagnostic approval gates",
		"Authz policy missing MFA enforcement on diagnostic:approve")

	ttlOK := true
	if spec.MaxOperationalTTLDays > 0 {
		ttl := 0
		if in.AuthzPolicy != nil {
			ttl = in.AuthzPolicy.Retention.DefaultOperationalContentTTLDays
		}
		if in.Residency != nil && in.Residency.Retention.MaxOperationalContentTTLDays > 0 {
			if ttl == 0 || in.Residency.Retention.MaxOperationalContentTTLDays < ttl {
				ttl = in.Residency.Retention.MaxOperationalContentTTLDays
			}
		}
		ttlOK = ttl > 0 && ttl <= spec.MaxOperationalTTLDays
	}
	add("retention.operational_ttl", "retention", spec.MaxOperationalTTLDays > 0, ttlOK,
		"Operational content TTL within profile ceiling",
		"Operational content TTL missing or exceeds profile ceiling")

	sovMode := in.Residency != nil &&
		strings.EqualFold(strings.TrimSpace(in.Residency.Mode), residency.ModeSovereignCell) &&
		strings.TrimSpace(in.Residency.CellRegion) != "" &&
		len(in.Residency.AllowedCloudRegions) > 0
	add("residency.sovereign_cell", "residency", spec.RequireSovereignResidency, sovMode,
		"Sovereign cell residency boundary configured",
		"Residency mode must be sovereign_cell with cell_region and allowed_cloud_regions")

	regionClaim := in.Residency != nil && in.Residency.Auth.RequirePrincipalRegionClaim
	add("residency.principal_region_claim", "residency", spec.RequirePrincipalRegionClaim, regionClaim,
		"Principal region claim enforcement enabled",
		"Residency config does not require principal region claim")

	noGlobalLLM := in.Residency != nil && in.Residency.Connectors.LLMEgress.ForbidGlobalLocation
	add("residency.forbid_global_llm", "residency", spec.ForbidGlobalLLMEndpoints, noGlobalLLM,
		"Global LLM inference endpoints forbidden",
		"Residency config does not forbid global LLM endpoints")

	add("workers.role_split", "isolation", spec.RequireRoleSplitWorkers, in.RoleSplitWorkers,
		"Role-split worker boundaries active",
		"Role-split worker isolation is not active")

	for _, evalFn := range in.CustomEvaluators {
		if evalFn == nil {
			continue
		}
		checks = append(checks, evalFn())
	}

	sort.Slice(checks, func(i, j int) bool {
		return checks[i].ID < checks[j].ID
	})

	passed := true
	for _, c := range checks {
		if c.Required && !c.Passed {
			passed = false
			break
		}
	}

	return PostureReport{
		Profile:            spec.Name,
		Passed:             passed,
		PolicyDigestSHA256: computePolicyDigest(spec, in),
		DataRegion:         dataRegion,
		Controls:           checks,
	}
}

// ValidateStartup evaluates posture against spec and fails closed if any required control fails.
func ValidateStartup(spec ProfileSpec, in PostureInput) error {
	report := Evaluate(spec, in)
	if report.Passed {
		return nil
	}
	var failed []string
	for _, c := range report.Controls {
		if c.Required && !c.Passed {
			failed = append(failed, c.ID)
		}
	}
	return fmt.Errorf("%w (profile=%s): failed controls: %s", ErrLockdownViolation, spec.Name, strings.Join(failed, ", "))
}

func hasPattern(patterns []string, target string) bool {
	target = strings.ToLower(strings.TrimSpace(target))
	for _, p := range patterns {
		norm := strings.ToLower(strings.TrimSpace(p))
		if norm == "*" || norm == target {
			return true
		}
		if strings.HasSuffix(norm, ":*") && strings.HasPrefix(target, strings.TrimSuffix(norm, "*")) {
			return true
		}
	}
	return false
}

func computePolicyDigest(spec ProfileSpec, in PostureInput) string {
	payload, _ := json.Marshal(struct {
		Spec                ProfileSpec       `json:"spec"`
		AuthzPolicy         *auth.AuthzPolicy `json:"authzPolicy,omitempty"`
		Residency           *residency.Config `json:"residency,omitempty"`
		WORMAuditEnabled    bool              `json:"wormAuditEnabled"`
		DLPInspectorEnabled bool              `json:"dlpInspectorEnabled"`
		RequirePatchSHA256  bool              `json:"requirePatchSha256"`
		RoleSplitWorkers    bool              `json:"roleSplitWorkers"`
	}{
		Spec:                spec,
		AuthzPolicy:         in.AuthzPolicy,
		Residency:           in.Residency,
		WORMAuditEnabled:    in.WORMAuditEnabled,
		DLPInspectorEnabled: in.DLPInspectorEnabled,
		RequirePatchSHA256:  in.RequirePatchSHA256,
		RoleSplitWorkers:    in.RoleSplitWorkers,
	})
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}
