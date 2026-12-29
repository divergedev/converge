package residency

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/auth"
)

var (
	// ErrResidencyViolation indicates startup or runtime configuration violates cell boundaries.
	ErrResidencyViolation = errors.New("residency boundary violation")
	// ErrRegionAccessDenied indicates a principal is not permitted in this sovereign cell.
	ErrRegionAccessDenied = errors.New("principal region access denied")
	// ErrRepoRegionDenied indicates a repository's data_region is not permitted in this cell.
	ErrRepoRegionDenied = errors.New("repository data_region denied")
	// ErrVCSHostDenied indicates a VCS host is outside the cell's allowed_hosts policy.
	ErrVCSHostDenied = errors.New("vcs host denied by residency policy")
)

// StartupTargets carries runtime infrastructure endpoints/regions verified at boot.
type StartupTargets struct {
	StorageRegion string
	SandboxRegion string
	ClusterRegion string
	LLMEndpoints  []string
	LLMRegions    []string
	VCSHost       string
	JWTAudience   string
}

// ValidateStartup fails closed if configured cloud regions, buckets, LLM endpoints,
// sandbox clusters, VCS hosts, or JWT audiences violate cfg.
func ValidateStartup(cfg *ResidencyConfig, targets StartupTargets) error {
	if cfg == nil {
		return nil
	}
	if cfg.Mode != ModeSovereignCell {
		return nil
	}
	if strings.TrimSpace(cfg.CellRegion) == "" {
		return fmt.Errorf("%w: cell_region is required in sovereign_cell mode", ErrResidencyViolation)
	}
	if len(cfg.AllowedCloudRegions) == 0 {
		return fmt.Errorf("%w: allowed_cloud_regions must be non-empty in sovereign_cell mode", ErrResidencyViolation)
	}

	for _, reg := range cfg.Connectors.LLMEgress.AllowedFallbackRegions {
		if isGlobalLocation(reg) {
			return fmt.Errorf("%w: llm fallback region %q violates sovereign cell", ErrResidencyViolation, reg)
		}
		if !containsFold(cfg.AllowedCloudRegions, reg) {
			return fmt.Errorf("%w: llm fallback region %q is outside allowed_cloud_regions %v", ErrResidencyViolation, reg, cfg.AllowedCloudRegions)
		}
	}
	for _, ep := range cfg.Connectors.LLMEgress.AllowedEndpoints {
		if cfg.Connectors.LLMEgress.ForbidGlobalLocation && isGlobalEndpoint(ep) {
			return fmt.Errorf("%w: llm endpoint %q uses forbidden global location", ErrResidencyViolation, ep)
		}
	}

	for label, reg := range map[string]string{
		"storage": targets.StorageRegion,
		"sandbox": targets.SandboxRegion,
		"cluster": targets.ClusterRegion,
	} {
		trimmed := strings.TrimSpace(reg)
		if trimmed == "" {
			continue
		}
		if !containsFold(cfg.AllowedCloudRegions, trimmed) {
			return fmt.Errorf("%w: %s region %q is outside allowed_cloud_regions %v", ErrResidencyViolation, label, trimmed, cfg.AllowedCloudRegions)
		}
	}

	for _, reg := range targets.LLMRegions {
		trimmed := strings.TrimSpace(reg)
		if trimmed == "" {
			continue
		}
		if isGlobalLocation(trimmed) {
			return fmt.Errorf("%w: llm region %q is forbidden in sovereign_cell mode", ErrResidencyViolation, trimmed)
		}
		if !containsFold(cfg.AllowedCloudRegions, trimmed) {
			return fmt.Errorf("%w: llm region %q is outside allowed_cloud_regions %v", ErrResidencyViolation, trimmed, cfg.AllowedCloudRegions)
		}
		if len(cfg.Connectors.LLMEgress.AllowedFallbackRegions) > 0 && !containsFold(cfg.Connectors.LLMEgress.AllowedFallbackRegions, trimmed) {
			return fmt.Errorf("%w: llm region %q is outside allowed_fallback_regions", ErrResidencyViolation, trimmed)
		}
	}

	for _, ep := range targets.LLMEndpoints {
		trimmed := strings.TrimSpace(ep)
		if trimmed == "" {
			continue
		}
		if (cfg.Connectors.LLMEgress.ForbidGlobalLocation || cfg.Mode == ModeSovereignCell) && isGlobalEndpoint(trimmed) {
			return fmt.Errorf("%w: llm endpoint %q uses forbidden locations/global", ErrResidencyViolation, trimmed)
		}
		if len(cfg.Connectors.LLMEgress.AllowedEndpoints) > 0 && !matchesAllowedEndpoint(cfg.Connectors.LLMEgress.AllowedEndpoints, trimmed) {
			return fmt.Errorf("%w: llm endpoint %q is not in connectors.llm_egress.allowed_endpoints", ErrResidencyViolation, trimmed)
		}
	}

	if strings.TrimSpace(targets.VCSHost) != "" {
		if err := CheckVCSHost(cfg, targets.VCSHost); err != nil {
			return err
		}
	}

	if strings.TrimSpace(targets.JWTAudience) != "" && strings.TrimSpace(cfg.Auth.RequiredJWTAudience) != "" {
		if strings.TrimSpace(targets.JWTAudience) != strings.TrimSpace(cfg.Auth.RequiredJWTAudience) {
			return fmt.Errorf("%w: jwt audience %q does not match required_jwt_audience %q", ErrResidencyViolation, targets.JWTAudience, cfg.Auth.RequiredJWTAudience)
		}
	}

	return nil
}

// CheckPrincipalRegion verifies that p is authorized to access this sovereign cell,
// enforcing allowed_principal_regions and bounded break-glass session windows.
func CheckPrincipalRegion(cfg *ResidencyConfig, p auth.Principal, now time.Time) error {
	if cfg == nil || cfg.Mode != ModeSovereignCell {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	var allowed []string
	for _, r := range cfg.Auth.AllowedPrincipalRegions {
		if trimmed := strings.TrimSpace(r); trimmed != "" {
			allowed = append(allowed, trimmed)
		}
	}
	if len(allowed) == 0 {
		if cell := strings.TrimSpace(cfg.CellRegion); cell != "" {
			allowed = []string{cell}
		}
	}

	if p.Kind == auth.PrincipalService {
		if len(p.AllowedRegions) == 0 {
			return fmt.Errorf("%w: service principal %q missing required region claim", ErrRegionAccessDenied, p.ID)
		}
		if sharesAnyFold(p.AllowedRegions, allowed) || containsFold(p.AllowedRegions, "*") {
			return nil
		}
		return fmt.Errorf("%w: service principal %q regions %v outside %v", ErrRegionAccessDenied, p.ID, p.AllowedRegions, allowed)
	}

	// Break-glass role bypass is strictly bounded by max_break_glass_session_minutes.
	if hasBreakGlassRole(p, cfg.Auth.BreakGlassRoles) {
		maxMins := cfg.Auth.MaxBreakGlassSessionMinutes
		if maxMins <= 0 {
			maxMins = 60
		}
		if p.AuthTime.IsZero() || now.Sub(p.AuthTime) > time.Duration(maxMins)*time.Minute {
			return fmt.Errorf("%w: break-glass session requires fresh auth within %dm", ErrRegionAccessDenied, maxMins)
		}
		return nil
	}

	if cfg.Auth.RequirePrincipalRegionClaim && len(p.AllowedRegions) == 0 {
		return fmt.Errorf("%w: principal %q missing required region claim", ErrRegionAccessDenied, p.ID)
	}
	if len(p.AllowedRegions) > 0 && !sharesAnyFold(p.AllowedRegions, allowed) && !containsFold(p.AllowedRegions, "*") {
		return fmt.Errorf("%w: principal %q regions %v outside allowed %v", ErrRegionAccessDenied, p.ID, p.AllowedRegions, allowed)
	}
	return nil
}

// CheckRepoRegion verifies that repoDataRegion is permitted inside cfg.
func CheckRepoRegion(cfg *ResidencyConfig, repoDataRegion string) error {
	if cfg == nil || cfg.Mode != ModeSovereignCell {
		return nil
	}
	reg := strings.TrimSpace(repoDataRegion)
	if reg == "" {
		if cfg.Repos.RequireExplicitRepoRegion {
			return fmt.Errorf("%w: repository lacks explicit data_region", ErrRepoRegionDenied)
		}
		return nil
	}
	allowed := cfg.Repos.AllowedDataRegions
	if len(allowed) == 0 && strings.TrimSpace(cfg.CellRegion) != "" {
		allowed = []string{cfg.CellRegion}
	}
	if !containsFold(allowed, reg) {
		return fmt.Errorf("%w: repository data_region %q is outside cell allowed_data_regions %v", ErrRepoRegionDenied, reg, allowed)
	}
	return nil
}

// CheckVCSHost verifies that rawHostOrURL matches cfg.VCS.AllowedHosts in sovereign cells.
func CheckVCSHost(cfg *ResidencyConfig, rawHostOrURL string) error {
	if cfg == nil || cfg.Mode != ModeSovereignCell {
		return nil
	}
	host := extractHost(rawHostOrURL)
	if host == "" {
		return fmt.Errorf("%w: empty vcs host", ErrVCSHostDenied)
	}
	if cfg.VCS.ResidencyMode == VCSEUHostOnly && len(cfg.VCS.AllowedHosts) == 0 {
		return fmt.Errorf("%w: vcs.allowed_hosts must be non-empty in eu_host_only mode", ErrVCSHostDenied)
	}
	if len(cfg.VCS.AllowedHosts) == 0 {
		return nil
	}
	for _, allowed := range cfg.VCS.AllowedHosts {
		a := strings.ToLower(strings.TrimSpace(allowed))
		if a == "" {
			continue
		}
		if strings.HasPrefix(a, ".") {
			if strings.HasSuffix(host, a) || host == strings.TrimPrefix(a, ".") {
				return nil
			}
		} else if host == a {
			return nil
		}
	}
	return fmt.Errorf("%w: host %q is not in vcs.allowed_hosts %v", ErrVCSHostDenied, host, cfg.VCS.AllowedHosts)
}

func extractHost(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if strings.Contains(trimmed, "://") {
		u, err := url.Parse(trimmed)
		if err != nil {
			return ""
		}
		return strings.ToLower(u.Hostname())
	}
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		return strings.ToLower(h)
	}
	return strings.ToLower(strings.SplitN(trimmed, "/", 2)[0])
}

func isGlobalLocation(region string) bool {
	lower := strings.ToLower(strings.TrimSpace(region))
	return lower == "global" || lower == "locations/global" || strings.HasSuffix(lower, "/global")
}

func isGlobalEndpoint(endpoint string) bool {
	trimmed := strings.TrimSpace(endpoint)
	decoded := trimmed
	if unescaped, err := url.PathUnescape(trimmed); err == nil {
		decoded = unescaped
	}
	for _, candidate := range []string{trimmed, decoded} {
		lower := strings.ToLower(candidate)
		if strings.Contains(lower, "locations/global") || strings.HasSuffix(lower, "/global") {
			return true
		}
		if u, err := url.Parse(candidate); err == nil {
			clean := strings.ToLower(path.Clean("/" + u.Path))
			if strings.Contains(clean, "locations/global") || strings.HasSuffix(clean, "/global") {
				return true
			}
		}
	}
	return false
}

func matchesAllowedEndpoint(allowed []string, target string) bool {
	parsedTarget, err := url.Parse(strings.TrimSpace(target))
	if err != nil || parsedTarget.Scheme == "" || parsedTarget.Host == "" {
		return false
	}
	if strings.Contains(parsedTarget.Path, "..") || strings.Contains(strings.ToLower(target), "%2e") {
		return false
	}
	tPath := strings.TrimRight(path.Clean("/"+parsedTarget.Path), "/")
	for _, a := range allowed {
		parsedAllowed, aErr := url.Parse(strings.TrimSpace(a))
		if aErr != nil || !strings.EqualFold(parsedAllowed.Scheme, parsedTarget.Scheme) || !strings.EqualFold(parsedAllowed.Host, parsedTarget.Host) {
			continue
		}
		normPath := strings.TrimRight(path.Clean("/"+parsedAllowed.Path), "/")
		if normPath == "" || normPath == "/" || tPath == normPath || strings.HasPrefix(tPath, normPath+"/") {
			return true
		}
	}
	return false
}

func hasBreakGlassRole(p auth.Principal, breakGlassRoles []string) bool {
	if len(breakGlassRoles) == 0 {
		return false
	}
	for _, gr := range p.GlobalRoles {
		if containsFold(breakGlassRoles, gr) {
			return true
		}
	}
	return false
}

func sharesAnyFold(a, b []string) bool {
	for _, item := range a {
		if containsFold(b, item) {
			return true
		}
	}
	return false
}

func containsFold(items []string, target string) bool {
	for _, item := range items {
		if strings.EqualFold(strings.TrimSpace(item), strings.TrimSpace(target)) {
			return true
		}
	}
	return false
}

// AllowMultimodalLLM reports whether binary/image/multimodal payloads may be sent to LLM planners.
// When unset explicitly, sovereign cells default to false and non-sovereign cells default to true.
func AllowMultimodalLLM(cfg *ResidencyConfig) bool {
	if cfg == nil {
		return true
	}
	if cfg.Connectors.LLMEgress.AllowMultimodalLLMInputs != nil {
		return *cfg.Connectors.LLMEgress.AllowMultimodalLLMInputs
	}
	return cfg.Mode != ModeSovereignCell
}
