package residency

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	// ModeSingle runs a standard single-region cell without sovereign boundary enforcement.
	ModeSingle = "single"
	// ModeSovereignCell enforces strict regional data, compute, identity, and egress pinning.
	ModeSovereignCell = "sovereign_cell"

	// VCSSharedHostDLPScrubbed allows a shared Git host with zero-data MR bodies and DLP checks.
	VCSSharedHostDLPScrubbed = "shared_host_dlp_scrubbed"
	// VCSEUHostOnly requires an explicitly allowlisted regional VCS host.
	VCSEUHostOnly = "eu_host_only"
)

// PeerCell describes another sovereign Converge Studio cell reachable via navigation-only link.
type PeerCell struct {
	Region      string `yaml:"region" json:"region"`
	DisplayName string `yaml:"display_name" json:"display_name"`
	StudioURL   string `yaml:"studio_url" json:"studio_url"`
}

// ResidencyConfig declares sovereign cell boundaries for compute, storage, LLM inference,
// identity claims, repositories, VCS hosts, and external connectors.
type ResidencyConfig struct {
	APIVersion          string                      `yaml:"apiVersion" json:"apiVersion"`
	Kind                string                      `yaml:"kind" json:"kind"`
	Mode                string                      `yaml:"mode" json:"mode"`
	CellRegion          string                      `yaml:"cell_region" json:"cell_region"`
	DisplayName         string                      `yaml:"display_name" json:"display_name"`
	AllowedOrigins      []string                    `yaml:"allowed_origins" json:"allowed_origins"`
	AllowedCloudRegions  []string                    `yaml:"allowed_cloud_regions" json:"allowed_cloud_regions"`
	PeerCells            []PeerCell                  `yaml:"peer_cells,omitempty" json:"peer_cells,omitempty"`
	DiagnosticEnclaveURL string                      `yaml:"diagnostic_enclave_url,omitempty" json:"diagnostic_enclave_url,omitempty"`
	Auth                 AuthResidencyConfig         `yaml:"auth" json:"auth"`
	Retention           RetentionResidencyConfig    `yaml:"retention" json:"retention"`
	Repos               ReposResidencyConfig        `yaml:"repos" json:"repos"`
	VCS                 VCSResidencyConfig          `yaml:"vcs" json:"vcs"`
	Connectors          ConnectorsResidencyConfig   `yaml:"connectors" json:"connectors"`
	Observability       ObservabilityResidencyConfig `yaml:"observability" json:"observability"`
}

// Config is an alias for ResidencyConfig for concise external package references.
type Config = ResidencyConfig

// AuthResidencyConfig defines JWT audience and principal region claim rules for a cell.
type AuthResidencyConfig struct {
	RequiredJWTAudience          string   `yaml:"required_jwt_audience" json:"required_jwt_audience"`
	RequirePrincipalRegionClaim  bool     `yaml:"require_principal_region_claim" json:"require_principal_region_claim"`
	AllowedPrincipalRegions      []string `yaml:"allowed_principal_regions" json:"allowed_principal_regions"`
	BreakGlassRoles              []string `yaml:"break_glass_roles" json:"break_glass_roles"`
	MaxBreakGlassSessionMinutes  int      `yaml:"max_break_glass_session_minutes" json:"max_break_glass_session_minutes"`
}

// RetentionResidencyConfig defines operational TTL ceilings for a cell.
type RetentionResidencyConfig struct {
	MaxOperationalContentTTLDays int `yaml:"max_operational_content_ttl_days" json:"max_operational_content_ttl_days"`
	StagingObjectTTLHours        int `yaml:"staging_object_ttl_hours" json:"staging_object_ttl_hours"`
}

// ReposResidencyConfig defines allowed repository data_region tags and runner pinning.
type ReposResidencyConfig struct {
	AllowedDataRegions       []string `yaml:"allowed_data_regions" json:"allowed_data_regions"`
	RequireExplicitRepoRegion bool    `yaml:"require_explicit_repo_region" json:"require_explicit_repo_region"`
	RequireRegionalCIRunners  bool    `yaml:"require_regional_ci_runners" json:"require_regional_ci_runners"`
}

// VCSResidencyConfig defines allowed Git hostnames and MR body scrubbing requirements.
type VCSResidencyConfig struct {
	ResidencyMode        string   `yaml:"residency_mode" json:"residency_mode"`
	AllowedHosts         []string `yaml:"allowed_hosts" json:"allowed_hosts"`
	RequireZeroDataMRBody bool    `yaml:"require_zero_data_mr_body" json:"require_zero_data_mr_body"`
	RequireRegionalJudge bool     `yaml:"require_eu_judge" json:"require_eu_judge"`
}

// ConnectorsResidencyConfig restricts external SaaS and LLM egress endpoints.
type ConnectorsResidencyConfig struct {
	IssueTracker ConnectorEgressPolicy `yaml:"issue_tracker" json:"issue_tracker"`
	WikiDoc      ConnectorEgressPolicy `yaml:"wiki_doc" json:"wiki_doc"`
	DesignSpec      ConnectorEgressPolicy `yaml:"design_spec" json:"design_spec"`
	DiagnosticBrief ConnectorEgressPolicy `yaml:"diagnostic_brief" json:"diagnostic_brief"`
	LLMEgress       LLMEgressPolicy       `yaml:"llm_egress" json:"llm_egress"`
}

// ConnectorEgressPolicy restricts base URLs and outbound writes for a connector kind.
type ConnectorEgressPolicy struct {
	AllowedBaseURLs   []string `yaml:"allowed_base_urls" json:"allowed_base_urls"`
	ReadOnly          bool     `yaml:"read_only" json:"read_only"`
	EgressWritePolicy string   `yaml:"egress_write_policy" json:"egress_write_policy"`
}

// LLMEgressPolicy enforces intra-region LLM endpoints and cache key isolation.
type LLMEgressPolicy struct {
	AllowedEndpoints         []string `yaml:"allowed_endpoints" json:"allowed_endpoints"`
	AllowedFallbackRegions   []string `yaml:"allowed_fallback_regions" json:"allowed_fallback_regions"`
	ForbidGlobalLocation     bool     `yaml:"forbid_global_location" json:"forbid_global_location"`
	CacheKeyScope            string   `yaml:"cache_key_scope" json:"cache_key_scope"`
	AllowMultimodalLLMInputs *bool    `yaml:"allow_multimodal_llm_inputs,omitempty" json:"allow_multimodal_llm_inputs,omitempty"`
}

// ObservabilityResidencyConfig governs cross-region telemetry exports.
type ObservabilityResidencyConfig struct {
	ExportCrossRegionMetrics bool `yaml:"export_cross_region_metrics" json:"export_cross_region_metrics"`
}

// LoadConfig parses YAML or JSON ResidencyConfig bytes and validates structural invariants.
func LoadConfig(data []byte) (*ResidencyConfig, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, errors.New("empty residency config")
	}
	var cfg ResidencyConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse residency config: %w", err)
	}
	if cfg.Mode == "" {
		cfg.Mode = ModeSingle
	}
	switch cfg.Mode {
	case ModeSingle, ModeSovereignCell:
	default:
		return nil, fmt.Errorf("invalid residency mode %q", cfg.Mode)
	}
	if cfg.VCS.ResidencyMode != "" {
		switch cfg.VCS.ResidencyMode {
		case VCSSharedHostDLPScrubbed, VCSEUHostOnly:
		default:
			return nil, fmt.Errorf("invalid vcs.residency_mode %q", cfg.VCS.ResidencyMode)
		}
	}
	selfRegion := strings.ToLower(strings.TrimSpace(cfg.CellRegion))
	seenPeerRegions := make(map[string]struct{}, len(cfg.PeerCells))
	for i := range cfg.PeerCells {
		reg := strings.ToLower(strings.TrimSpace(cfg.PeerCells[i].Region))
		if reg == "" {
			return nil, fmt.Errorf("peer_cells[%d].region is required", i)
		}
		if selfRegion != "" && reg == selfRegion {
			return nil, fmt.Errorf("peer_cells[%d].region %q must not match cell_region", i, reg)
		}
		if _, dup := seenPeerRegions[reg]; dup {
			return nil, fmt.Errorf("duplicate peer_cells region %q", reg)
		}
		seenPeerRegions[reg] = struct{}{}
		studioURL := strings.TrimSpace(cfg.PeerCells[i].StudioURL)
		u, err := url.Parse(studioURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return nil, fmt.Errorf("peer_cells[%d].studio_url %q must be a valid HTTP(S) URL", i, studioURL)
		}
		cfg.PeerCells[i].Region = reg
		cfg.PeerCells[i].DisplayName = strings.TrimSpace(cfg.PeerCells[i].DisplayName)
		cfg.PeerCells[i].StudioURL = studioURL
	}
	if rawDiagURL := strings.TrimSpace(cfg.DiagnosticEnclaveURL); rawDiagURL != "" {
		u, err := url.Parse(rawDiagURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return nil, fmt.Errorf("diagnostic_enclave_url %q must be a valid HTTP(S) URL", rawDiagURL)
		}
		cfg.DiagnosticEnclaveURL = rawDiagURL
	}
	if wp := strings.ToLower(strings.TrimSpace(cfg.Connectors.DiagnosticBrief.EgressWritePolicy)); wp != "" && wp != "disabled" {
		return nil, fmt.Errorf("connectors.diagnostic_brief.egress_write_policy %q must be \"disabled\"", cfg.Connectors.DiagnosticBrief.EgressWritePolicy)
	}
	return &cfg, nil
}

// LoadConfigFile reads and parses a ResidencyConfig YAML or JSON file from disk.
func LoadConfigFile(path string) (*ResidencyConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read residency config %q: %w", path, err)
	}
	return LoadConfig(raw)
}
