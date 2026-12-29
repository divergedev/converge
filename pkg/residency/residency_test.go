package residency

import (
	"errors"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/auth"
)

const testEUConfigYAML = `
apiVersion: converge.divergedev.io/v1alpha1
kind: ResidencyConfig
mode: sovereign_cell
cell_region: eu
display_name: "EU (europe-west4)"
allowed_origins:
  - "https://factory.eu.example.com"
allowed_cloud_regions:
  - "europe-west4"
  - "europe-west1"
  - "europe-west3"
auth:
  required_jwt_audience: "converge-eu"
  require_principal_region_claim: true
  allowed_principal_regions: ["eu"]
  break_glass_roles: ["eu-break-glass"]
  max_break_glass_session_minutes: 60
retention:
  max_operational_content_ttl_days: 30
  staging_object_ttl_hours: 24
repos:
  allowed_data_regions: ["eu"]
  require_explicit_repo_region: true
  require_regional_ci_runners: true
vcs:
  residency_mode: shared_host_dlp_scrubbed
  allowed_hosts: ["gitlab.com"]
  require_zero_data_mr_body: true
connectors:
  llm_egress:
    allowed_endpoints: ["https://gateway.eu.internal"]
    allowed_fallback_regions: ["europe-west4", "europe-west1", "europe-west3"]
    forbid_global_location: true
    cache_key_scope: "region_tenant_mission"
`

func TestLoadConfigAndValidateStartup(t *testing.T) {
	cfg, err := LoadConfig([]byte(testEUConfigYAML))
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}

	// Valid EU targets pass.
	if err := ValidateStartup(cfg, StartupTargets{
		StorageRegion: "europe-west4",
		SandboxRegion: "europe-west1",
		ClusterRegion: "europe-west4",
		LLMEndpoints:  []string{"https://gateway.eu.internal/v1"},
		LLMRegions:    []string{"europe-west4", "europe-west1"},
		VCSHost:       "https://gitlab.com/org/repo",
		JWTAudience:   "converge-eu",
	}); err != nil {
		t.Fatalf("expected valid EU startup to pass, got %v", err)
	}

	// Out-of-region storage bucket fails closed.
	if err := ValidateStartup(cfg, StartupTargets{
		StorageRegion: "us-central1",
	}); !errors.Is(err, ErrResidencyViolation) {
		t.Fatalf("expected ErrResidencyViolation for us-central1 bucket, got %v", err)
	}

	// locations/global LLM endpoint fails closed.
	if err := ValidateStartup(cfg, StartupTargets{
		LLMEndpoints: []string{"https://aiplatform.googleapis.com/v1/projects/p/locations/global"},
	}); !errors.Is(err, ErrResidencyViolation) {
		t.Fatalf("expected ErrResidencyViolation for locations/global endpoint, got %v", err)
	}

	// Out-of-region sandbox cluster fails closed.
	if err := ValidateStartup(cfg, StartupTargets{
		ClusterRegion: "us-east1",
	}); !errors.Is(err, ErrResidencyViolation) {
		t.Fatalf("expected ErrResidencyViolation for us-east1 cluster, got %v", err)
	}

	// Wrong JWT audience fails closed.
	if err := ValidateStartup(cfg, StartupTargets{
		JWTAudience: "converge-us",
	}); !errors.Is(err, ErrResidencyViolation) {
		t.Fatalf("expected ErrResidencyViolation for wrong JWT audience, got %v", err)
	}
}

func TestCheckPrincipalRepoAndVCSHost(t *testing.T) {
	cfg, err := LoadConfig([]byte(testEUConfigYAML))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)

	// EU principal succeeds; US principal and missing-region principal fail closed.
	if err := CheckPrincipalRegion(cfg, auth.Principal{
		ID:             "eu-dev@example.com",
		Kind:           auth.PrincipalHuman,
		AllowedRegions: []string{"eu"},
	}, now); err != nil {
		t.Fatalf("expected EU principal allowed, got %v", err)
	}
	if err := CheckPrincipalRegion(cfg, auth.Principal{
		ID:             "us-dev@example.com",
		Kind:           auth.PrincipalHuman,
		AllowedRegions: []string{"us"},
	}, now); !errors.Is(err, ErrRegionAccessDenied) {
		t.Fatalf("expected ErrRegionAccessDenied for US principal, got %v", err)
	}
	if err := CheckPrincipalRegion(cfg, auth.Principal{
		ID:   "no-region@example.com",
		Kind: auth.PrincipalHuman,
	}, now); !errors.Is(err, ErrRegionAccessDenied) {
		t.Fatalf("expected ErrRegionAccessDenied for missing region claim, got %v", err)
	}

	// Service principal must fail closed when AllowedRegions is empty in sovereign_cell,
	// even if require_principal_region_claim is false; succeeds when AllowedRegions matches CellRegion.
	if err := CheckPrincipalRegion(cfg, auth.Principal{
		ID:   "svc-no-region",
		Kind: auth.PrincipalService,
	}, now); !errors.Is(err, ErrRegionAccessDenied) {
		t.Fatalf("expected ErrRegionAccessDenied for service principal with empty AllowedRegions, got %v", err)
	}
	cfgNoClaimReq := *cfg
	cfgNoClaimReq.Auth.RequirePrincipalRegionClaim = false
	if err := CheckPrincipalRegion(&cfgNoClaimReq, auth.Principal{
		ID:   "svc-no-region",
		Kind: auth.PrincipalService,
	}, now); !errors.Is(err, ErrRegionAccessDenied) {
		t.Fatalf("expected ErrRegionAccessDenied for service principal with empty AllowedRegions even when RequirePrincipalRegionClaim=false, got %v", err)
	}
	if err := CheckPrincipalRegion(cfg, auth.Principal{
		ID:             "svc-eu",
		Kind:           auth.PrincipalService,
		AllowedRegions: []string{"eu"},
	}, now); err != nil {
		t.Fatalf("expected EU service principal allowed, got %v", err)
	}
	if err := CheckPrincipalRegion(cfg, auth.Principal{
		ID:             "svc-us",
		Kind:           auth.PrincipalService,
		AllowedRegions: []string{"us"},
	}, now); !errors.Is(err, ErrRegionAccessDenied) {
		t.Fatalf("expected ErrRegionAccessDenied for US service principal, got %v", err)
	}
	if err := CheckPrincipalRegion(&ResidencyConfig{Mode: ModeSingle}, auth.Principal{
		ID:   "svc-no-region",
		Kind: auth.PrincipalService,
	}, now); err != nil {
		t.Fatalf("expected service principal with empty AllowedRegions allowed in ModeSingle, got %v", err)
	}

	// Break-glass allowed only within 60m window.
	if err := CheckPrincipalRegion(cfg, auth.Principal{
		ID:          "oncall@example.com",
		Kind:        auth.PrincipalHuman,
		GlobalRoles: []string{"eu-break-glass"},
		AuthTime:    now.Add(-15 * time.Minute),
	}, now); err != nil {
		t.Fatalf("expected fresh break-glass allowed, got %v", err)
	}
	if err := CheckPrincipalRegion(cfg, auth.Principal{
		ID:          "oncall@example.com",
		Kind:        auth.PrincipalHuman,
		GlobalRoles: []string{"eu-break-glass"},
		AuthTime:    now.Add(-90 * time.Minute),
	}, now); !errors.Is(err, ErrRegionAccessDenied) {
		t.Fatalf("expected expired break-glass denied, got %v", err)
	}

	// Repo region checks.
	if err := CheckRepoRegion(cfg, "eu"); err != nil {
		t.Fatalf("expected eu repo allowed, got %v", err)
	}
	if err := CheckRepoRegion(cfg, "us"); !errors.Is(err, ErrRepoRegionDenied) {
		t.Fatalf("expected us repo denied, got %v", err)
	}
	if err := CheckRepoRegion(cfg, ""); !errors.Is(err, ErrRepoRegionDenied) {
		t.Fatalf("expected empty repo region denied when require_explicit_repo_region=true, got %v", err)
	}

	// VCS host checks.
	if err := CheckVCSHost(cfg, "https://gitlab.com/acme/svc"); err != nil {
		t.Fatalf("expected allowed vcs host, got %v", err)
	}
	if err := CheckVCSHost(cfg, "https://git.us.example.com/acme/svc"); !errors.Is(err, ErrVCSHostDenied) {
		t.Fatalf("expected ErrVCSHostDenied for unlisted host, got %v", err)
	}
}

func TestResidencyValidateStartup_RejectsEncodedGlobalAndPathTraversal(t *testing.T) {
	cfg := &ResidencyConfig{
		Mode:                ModeSovereignCell,
		CellRegion:          "eu",
		AllowedCloudRegions: []string{"europe-west4"},
		Connectors: ConnectorsResidencyConfig{
			LLMEgress: LLMEgressPolicy{
				ForbidGlobalLocation: true,
				AllowedEndpoints:     []string{"https://llm.eu.example/v1/regional"},
			},
		},
	}

	if err := ValidateStartup(cfg, StartupTargets{
		LLMEndpoints: []string{"https://llm.eu.example/v1/projects/p/locations%2fglobal"},
	}); err == nil {
		t.Fatal("expected URL-encoded locations%2fglobal endpoint to be rejected")
	}

	if err := ValidateStartup(cfg, StartupTargets{
		LLMEndpoints: []string{"https://llm.eu.example/v1/regional/../global-escape"},
	}); err == nil {
		t.Fatal("expected path-traversal escape from AllowedEndpoints prefix to be rejected")
	}
}

func TestAllowMultimodalLLM_DefaultsAndOverrides(t *testing.T) {
	if !AllowMultimodalLLM(nil) {
		t.Fatal("expected nil config to allow multimodal LLM inputs")
	}
	if !AllowMultimodalLLM(&ResidencyConfig{Mode: ModeSingle}) {
		t.Fatal("expected single mode to default allow multimodal LLM inputs")
	}
	if AllowMultimodalLLM(&ResidencyConfig{Mode: ModeSovereignCell}) {
		t.Fatal("expected sovereign_cell mode to default forbid multimodal LLM inputs")
	}

	rawTrue, err := LoadConfig([]byte(`
mode: sovereign_cell
cell_region: eu
connectors:
  llm_egress:
    allow_multimodal_llm_inputs: true
`))
	if err != nil {
		t.Fatalf("LoadConfig true: %v", err)
	}
	if !AllowMultimodalLLM(rawTrue) {
		t.Fatal("expected explicit allow_multimodal_llm_inputs=true override")
	}

	rawFalse, err := LoadConfig([]byte(`
mode: single
connectors:
  llm_egress:
    allow_multimodal_llm_inputs: false
`))
	if err != nil {
		t.Fatalf("LoadConfig false: %v", err)
	}
	if AllowMultimodalLLM(rawFalse) {
		t.Fatal("expected explicit allow_multimodal_llm_inputs=false override")
	}
}

func TestLoadConfig_PeerCellsValidation(t *testing.T) {
	cfg, err := LoadConfig([]byte(`
mode: sovereign_cell
cell_region: us
display_name: "US (us-central1)"
peer_cells:
  - region: " EU "
    display_name: " EU (europe-west4) "
    studio_url: "https://studio.eu.example.com"
`))
	if err != nil {
		t.Fatalf("LoadConfig valid peer_cells failed: %v", err)
	}
	if len(cfg.PeerCells) != 1 || cfg.PeerCells[0].Region != "eu" || cfg.PeerCells[0].DisplayName != "EU (europe-west4)" {
		t.Fatalf("unexpected normalized peer_cells: %+v", cfg.PeerCells)
	}

	for name, body := range map[string]string{
		"empty_region": `cell_region: us
peer_cells:
  - region: ""
    studio_url: "https://studio.eu.example.com"`,
		"self_region": `cell_region: us
peer_cells:
  - region: US
    studio_url: "https://studio.us.example.com"`,
		"duplicate_region": `cell_region: us
peer_cells:
  - region: eu
    studio_url: "https://studio.eu1.example.com"
  - region: EU
    studio_url: "https://studio.eu2.example.com"`,
		"javascript_scheme": `cell_region: us
peer_cells:
  - region: eu
    studio_url: "javascript:alert(1)"`,
		"data_scheme": `cell_region: us
peer_cells:
  - region: eu
    studio_url: "data:text/html,hi"`,
		"relative_url": `cell_region: us
peer_cells:
  - region: eu
    studio_url: "/eu/ui"`,
		"missing_host": `cell_region: us
peer_cells:
  - region: eu
    studio_url: "https://"`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadConfig([]byte(body)); err == nil {
				t.Fatalf("expected error for %s", name)
			}
		})
	}
}

func TestLoadConfig_DiagnosticEnclaveBoundaries(t *testing.T) {
	cfg, err := LoadConfig([]byte(`
mode: sovereign_cell
cell_region: us
diagnostic_enclave_url: "https://diag-enclave.us.example.internal"
connectors:
  diagnostic_brief:
    allowed_base_urls:
      - "https://diag-enclave.us.example.internal/v1/briefs"
    read_only: true
    egress_write_policy: disabled
`))
	if err != nil {
		t.Fatalf("expected valid diagnostic config, got %v", err)
	}
	if cfg.DiagnosticEnclaveURL != "https://diag-enclave.us.example.internal" {
		t.Fatalf("unexpected diagnostic_enclave_url: %q", cfg.DiagnosticEnclaveURL)
	}

	for name, body := range map[string]string{
		"bad_enclave_scheme": `cell_region: us
diagnostic_enclave_url: "javascript:alert(1)"`,
		"missing_enclave_host": `cell_region: us
diagnostic_enclave_url: "https://"`,
		"write_enabled": `cell_region: us
connectors:
  diagnostic_brief:
    read_only: true
    egress_write_policy: enabled`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadConfig([]byte(body)); err == nil {
				t.Fatalf("expected error for %s", name)
			}
		})
	}
}

func TestCheckPrincipalRegion_BlankAllowedPrincipalRegionsFallsBackToCell(t *testing.T) {
	cfg := &Config{
		Mode:       ModeSovereignCell,
		CellRegion: "eu",
		Auth: AuthResidencyConfig{
			AllowedPrincipalRegions: []string{" ", "\t"},
		},
	}
	euSvc := auth.Principal{
		ID:             "static-service",
		Kind:           auth.PrincipalService,
		AllowedRegions: []string{"eu"},
	}
	if err := CheckPrincipalRegion(cfg, euSvc, time.Now().UTC()); err != nil {
		t.Fatalf("expected eu service principal to pass with blank allowed_principal_regions fallback, got %v", err)
	}
	unscopedSvc := auth.Principal{
		ID:   "unscoped-service",
		Kind: auth.PrincipalService,
	}
	if err := CheckPrincipalRegion(cfg, unscopedSvc, time.Now().UTC()); !errors.Is(err, ErrRegionAccessDenied) {
		t.Fatalf("expected ErrRegionAccessDenied for unscoped service principal, got %v", err)
	}
}
