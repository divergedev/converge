package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/audit"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/index"
	"github.com/divergedev/converge/pkg/residency"
)

func TestWorkerConfig_ParseFlagsAndValidate(t *testing.T) {
	cfg, err := ParseFlags([]string{
		"--temporal-address", "temporal.internal:7233",
		"--temporal-namespace", "factory",
		"--task-queue", "converge-prod",
		"--webhook-addr", ":8080",
		"--metrics-addr", ":9090",
		"--diverge-api-server", "https://k8s.internal:6443",
		"--diverge-pool-ref", "go-warm-pool",
		"--diverge-runtime-class", "gvisor",
		"--validate-only",
	})
	if err != nil {
		t.Fatalf("ParseFlags failed: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	if cfg.TemporalAddress != "temporal.internal:7233" || cfg.TemporalNamespace != "factory" || cfg.TaskQueue != "converge-prod" || cfg.MetricsAddr != ":9090" || cfg.DivergePoolRef != "go-warm-pool" || cfg.DivergeRuntime != "gvisor" || !cfg.ValidateOnly {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}

	if err := (WorkerConfig{TemporalNamespace: "default", TaskQueue: "q"}).Validate(); err == nil {
		t.Fatal("expected error for empty TemporalAddress")
	}
	if err := (WorkerConfig{TemporalAddress: "localhost:7233", TaskQueue: "q"}).Validate(); err == nil {
		t.Fatal("expected error for empty TemporalNamespace")
	}
	if err := (WorkerConfig{TemporalAddress: "localhost:7233", TemporalNamespace: "default"}).Validate(); err == nil {
		t.Fatal("expected error for empty TaskQueue")
	}
	if err := (WorkerConfig{
		TemporalAddress:   "localhost:7233",
		TemporalNamespace: "default",
		TaskQueue:         "q",
		StorageAddr:       ":8090",
	}).Validate(); err == nil {
		t.Fatal("expected error when StorageAddr set without StorageDir")
	}
	if err := (WorkerConfig{
		TemporalAddress:   "localhost:7233",
		TemporalNamespace: "default",
		TaskQueue:         "q",
		EgressAddr:        ":8091",
		EgressUpstream:    "not-a-url",
	}).Validate(); err == nil {
		t.Fatal("expected error when EgressAddr set with invalid EgressUpstream")
	}
	if err := (WorkerConfig{
		TemporalAddress:   "localhost:7233",
		TemporalNamespace: "default",
		TaskQueue:         "q",
		StorageAddr:       ":8090",
		StorageDir:        "/tmp/converge-store",
		EgressAddr:        ":8091",
		EgressUpstream:    "https://api.example.com",
		VCSProvider:       "gitlab",
		VCSBaseURL:        "https://gitlab.example.com",
		SandboxEndpoint:   "https://sandbox.example.com",
	}).Validate(); err != nil {
		t.Fatalf("expected valid full config, got %v", err)
	}
	if err := (WorkerConfig{
		TemporalAddress:   "localhost:7233",
		TemporalNamespace: "default",
		TaskQueue:         "q",
		VCSProvider:       "bitbucket",
	}).Validate(); err == nil {
		t.Fatal("expected error for unsupported vcs-provider")
	}
	if err := (WorkerConfig{
		TemporalAddress:   "localhost:7233",
		TemporalNamespace: "default",
		TaskQueue:         "q",
		VCSProvider:       "gitlab",
	}).Validate(); err == nil {
		t.Fatal("expected error when gitlab vcs-provider lacks vcs-base-url")
	}
	if err := (WorkerConfig{
		TemporalAddress:   "localhost:7233",
		TemporalNamespace: "default",
		TaskQueue:         "q",
		SandboxEndpoint:   "not-a-url",
	}).Validate(); err == nil {
		t.Fatal("expected error for invalid sandbox-endpoint")
	}
	if err := (WorkerConfig{
		TemporalAddress:   "localhost:7233",
		TemporalNamespace: "default",
		TaskQueue:         "q",
		GitBaseURL:        "not-a-url",
	}).Validate(); err == nil {
		t.Fatal("expected error for invalid git-base-url")
	}
	if err := (WorkerConfig{
		TemporalAddress:   "localhost:7233",
		TemporalNamespace: "default",
		TaskQueue:         "q",
		DivergeAPIServer:  "not-a-url",
	}).Validate(); err == nil {
		t.Fatal("expected error for invalid diverge-api-server")
	}
	if err := (WorkerConfig{
		TemporalAddress:   "localhost:7233",
		TemporalNamespace: "default",
		TaskQueue:         "q",
		S3Endpoint:        "not-a-url",
		S3Bucket:          "artifacts",
	}).Validate(); err == nil {
		t.Fatal("expected error for invalid s3-endpoint")
	}
	if err := (WorkerConfig{
		TemporalAddress:   "localhost:7233",
		TemporalNamespace: "default",
		TaskQueue:         "q",
		S3Endpoint:        "https://storage.googleapis.com",
	}).Validate(); err == nil {
		t.Fatal("expected error when s3-bucket is missing")
	}
	s3Cfg, s3Err := ParseFlags([]string{
		"--s3-endpoint", "https://storage.googleapis.com",
		"--s3-bucket", "factory-artifacts",
		"--s3-region", "us-central1",
		"--s3-prefix", "ci",
	})
	if s3Err != nil {
		t.Fatalf("ParseFlags s3: %v", s3Err)
	}
	if err := s3Cfg.Validate(); err != nil {
		t.Fatalf("Validate s3: %v", err)
	}
	if s3Cfg.S3Bucket != "factory-artifacts" || s3Cfg.S3Region != "us-central1" || s3Cfg.S3Prefix != "ci" {
		t.Fatalf("unexpected s3 config parsed: %+v", s3Cfg)
	}
	if err := (WorkerConfig{
		TemporalAddress:   "localhost:7233",
		TemporalNamespace: "default",
		TaskQueue:         "q",
		StoragePublicURL:  "not-a-url",
	}).Validate(); err == nil {
		t.Fatal("expected error for invalid storage-public-url")
	}
	if err := (WorkerConfig{
		TemporalAddress:   "localhost:7233",
		TemporalNamespace: "default",
		TaskQueue:         "q",
		EgressPublicURL:   "not-a-url",
	}).Validate(); err == nil {
		t.Fatal("expected error for invalid egress-public-url")
	}
	pubCfg, pubErr := ParseFlags([]string{
		"--storage-public-url", "http://converge-worker.converge.svc.cluster.local:8090",
		"--egress-public-url", "http://converge-worker.converge.svc.cluster.local:8091",
	})
	if pubErr != nil {
		t.Fatalf("ParseFlags public urls: %v", pubErr)
	}
	if err := pubCfg.Validate(); err != nil {
		t.Fatalf("Validate public urls: %v", err)
	}
	if pubCfg.StoragePublicURL != "http://converge-worker.converge.svc.cluster.local:8090" || pubCfg.EgressPublicURL != "http://converge-worker.converge.svc.cluster.local:8091" {
		t.Fatalf("unexpected public URL config parsed: %+v", pubCfg)
	}
	if err := (WorkerConfig{
		TemporalAddress:   "localhost:7233",
		TemporalNamespace: "default",
		TaskQueue:         "q",
		JanitorInterval:   -1,
	}).Validate(); err == nil {
		t.Fatal("expected error for negative janitor-interval")
	}
	if err := (WorkerConfig{
		TemporalAddress:   "localhost:7233",
		TemporalNamespace: "default",
		TaskQueue:         "q",
		JanitorInterval:   6 * 1e9 * 3600,
	}).Validate(); err == nil {
		t.Fatal("expected error when janitor-max-age is non-positive with janitor-interval set")
	}
	janCfg, janErr := ParseFlags([]string{
		"--janitor-interval", "6h",
		"--janitor-max-age", "48h",
		"--janitor-schedule-id", "custom-janitor",
	})
	if janErr != nil {
		t.Fatalf("ParseFlags janitor: %v", janErr)
	}
	if err := janCfg.Validate(); err != nil {
		t.Fatalf("Validate janitor: %v", err)
	}
	if janCfg.JanitorScheduleID != "custom-janitor" || janCfg.JanitorMaxAge.Hours() != 48 || janCfg.JanitorInterval.Hours() != 6 {
		t.Fatalf("unexpected janitor config parsed: %+v", janCfg)
	}

	fullCfg, fullErr := ParseFlags([]string{
		"--api-addr", ":8085",
		"--gcs-bucket", "staging-bkt",
		"--gcs-prefix", "factory",
		"--gcs-sa-email", "sa@example.iam.gserviceaccount.com",
		"--gcs-base-url", "https://storage.googleapis.com",
		"--gcs-iam-base-url", "https://iamcredentials.googleapis.com",
		"--audit-gcs-bucket", "worm-audit-bkt",
		"--audit-gcs-base-url", "https://storage.googleapis.com",
		"--audit-prefix", "audit",
		"--vcs-provider", "gitlab",
		"--vcs-base-url", "https://gitlab.example.com",
		"--gitlab-digest-project", "org/digest",
		"--codeowners-audit",
		"--note-header-title", "Converge Factory",
		"--diverge-api-server", "https://k8s.example.com",
		"--diverge-template-ref", "sandbox-go",
		"--diverge-use-secret-env=false",
		"--diverge-enable-network-profile=false",
		"--diverge-egress-proxy-namespace", "factory-system",
		"--diverge-egress-proxy-app", "egress-proxy",
		"--diverge-allowed-egress-cidrs", "10.0.0.0/8,192.168.0.0/16",
	})
	if fullErr != nil {
		t.Fatalf("ParseFlags plug-and-play flags: %v", fullErr)
	}
	if err := fullCfg.Validate(); err != nil {
		t.Fatalf("Validate plug-and-play flags: %v", err)
	}
	if fullCfg.APIAddr != ":8085" || fullCfg.GCSBucket != "staging-bkt" || fullCfg.AuditGCSBucket != "worm-audit-bkt" ||
		!fullCfg.CodeownersAudit || fullCfg.DivergeTemplateRef != "sandbox-go" || fullCfg.DivergeUseSecretEnv || fullCfg.DivergeEnableNetworkProfile {
		t.Fatalf("unexpected plug-and-play config: %+v", fullCfg)
	}

	if err := (WorkerConfig{
		TemporalAddress:   "localhost:7233",
		TemporalNamespace: "default",
		TaskQueue:         "q",
		GCSBaseURL:        "not-a-url",
	}).Validate(); err == nil {
		t.Fatal("expected error for invalid gcs-base-url")
	}
	if err := (WorkerConfig{
		TemporalAddress:   "localhost:7233",
		TemporalNamespace: "default",
		TaskQueue:         "q",
		AuditS3Prefix:     "audit",
	}).Validate(); err == nil {
		t.Fatal("expected error when audit-s3-prefix set without s3-endpoint/s3-bucket")
	}
}

func TestResolveGitHTTPAuthHeader(t *testing.T) {
	if got := resolveGitHTTPAuthHeader("gitlab", "Bearer custom", "gl-tok", "gh-tok"); got != "Bearer custom" {
		t.Fatalf("expected explicit override, got %q", got)
	}
	if got := resolveGitHTTPAuthHeader("gitlab", "", "test-gl-tok", ""); got == "" || got[:6] != "Basic " {
		t.Fatalf("expected Basic auth header for gitlab, got %q", got)
	}
	if got := resolveGitHTTPAuthHeader("github", "", "", "test-gh-tok"); got == "" || got[:6] != "Basic " {
		t.Fatalf("expected Basic auth header for github, got %q", got)
	}
	if got := resolveGitHTTPAuthHeader("github", "", "test-gl-tok", ""); got != "" {
		t.Fatalf("expected empty header when provider token missing, got %q", got)
	}
}

func TestWorkerRun_ValidateOnly(t *testing.T) {
	tmp := t.TempDir()
	polPath := filepath.Join(tmp, "policy.json")
	if err := os.WriteFile(polPath, []byte(`{"highAssurancePatterns":["sec/"],"teams":{},"repos":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := run(context.Background(), []string{"--policy-file", polPath, "--validate-only"}); err != nil {
		t.Fatalf("expected validate-only with valid policy file to succeed, got %v", err)
	}

	missingPath := filepath.Join(tmp, "missing.json")
	if err := run(context.Background(), []string{"--policy-file", missingPath, "--validate-only"}); err == nil {
		t.Fatal("expected error when policy file does not exist")
	}
}

func TestWorkerConfig_AuditFormatProtoAndInitAuditor(t *testing.T) {
	cfg, err := ParseFlags([]string{"--audit-format", "proto"})
	if err != nil {
		t.Fatalf("ParseFlags failed: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected audit-format=proto to validate, got %v", err)
	}

	if err := (WorkerConfig{
		TemporalAddress:   "localhost:7233",
		TemporalNamespace: "default",
		TaskQueue:         "q",
		AuditFormat:       "xml",
	}).Validate(); err == nil {
		t.Fatal("expected error for unsupported audit-format")
	}

	auditPath := filepath.Join(t.TempDir(), "proto-audit.ndjson")
	acts := &activities.Activities{}
	closer, err := initAuditor(WorkerConfig{
		AuditFile:   auditPath,
		AuditFormat: "proto",
	}, acts, nil)
	if err != nil {
		t.Fatalf("initAuditor proto failed: %v", err)
	}
	if err := acts.Auditor.Archive(t.Context(), activities.AuditRecord{
		Order:   converge.WorkOrder{RunID: "worker-proto-1"},
		Outcome: "MERGED",
	}); err != nil {
		t.Fatal(err)
	}
	_ = closer.Close()

	f, err := os.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	n, err := audit.VerifyProtoChain(f)
	if err != nil || n != 1 {
		t.Fatalf("expected 1 verified proto audit record, got n=%d err=%v", n, err)
	}
}

func TestWorkerRun_AuthzResidencyAndGatewayFlags(t *testing.T) {
	tmp := t.TempDir()
	authzPath := filepath.Join(tmp, "authz.yaml")
	if err := os.WriteFile(authzPath, []byte(`
apiVersion: converge.divergedev.io/v1alpha1
kind: AuthzPolicy
visibility:
  default_mission_visibility: team_scoped
roles:
  viewer:
    scope: scoped
    allow: ["run:read"]
`), 0o644); err != nil {
		t.Fatal(err)
	}

	resPath := filepath.Join(tmp, "residency.yaml")
	if err := os.WriteFile(resPath, []byte(`
mode: sovereign_cell
cell_region: eu
allowed_cloud_regions: ["europe-west4"]
vcs:
  residency_mode: shared_host_dlp_scrubbed
  allowed_hosts: ["gitlab.com"]
connectors:
  llm_egress:
    allowed_endpoints: ["https://gateway.eu.internal"]
    forbid_global_location: true
`), 0o644); err != nil {
		t.Fatal(err)
	}

	// Valid flags & residency startup check pass in --validate-only mode.
	if err := run(context.Background(), []string{
		"--authz-policy-file", authzPath,
		"--residency-file", resPath,
		"--trust-gateway-headers",
		"--gateway-hmac-secret", "gw-secret",
		"--s3-endpoint", "https://s3.eu.internal",
		"--s3-bucket", "eu-bucket",
		"--s3-region", "europe-west4",
		"--egress-upstream", "https://gateway.eu.internal/v1",
		"--vcs-provider", "gitlab",
		"--vcs-base-url", "https://gitlab.com",
		"--validate-only",
	}); err != nil {
		t.Fatalf("expected valid authz/residency worker config to pass, got %v", err)
	}

	// --trust-gateway-headers without HMAC secret fails closed.
	if err := run(context.Background(), []string{
		"--trust-gateway-headers",
		"--validate-only",
	}); err == nil {
		t.Fatal("expected error when --trust-gateway-headers set without --gateway-hmac-secret")
	}

	// Out-of-region S3 bucket fails ValidateStartup.
	if err := run(context.Background(), []string{
		"--residency-file", resPath,
		"--s3-endpoint", "https://s3.us.internal",
		"--s3-bucket", "us-bucket",
		"--s3-region", "us-central1",
		"--validate-only",
	}); err == nil {
		t.Fatal("expected ValidateStartup error for us-central1 S3 bucket in EU cell")
	}

	// Global LLM endpoint fails ValidateStartup.
	if err := run(context.Background(), []string{
		"--residency-file", resPath,
		"--egress-upstream", "https://aiplatform.googleapis.com/v1/projects/p/locations/global",
		"--validate-only",
	}); err == nil {
		t.Fatal("expected ValidateStartup error for locations/global egress upstream")
	}
}

func TestWorkerConfig_IndexDriverAndWorkerRoleFlags(t *testing.T) {
	cfg, err := ParseFlags([]string{
		"--index-driver", "postgres",
		"--index-dsn", "postgres://user:pass@localhost:5432/converge",
		"--worker-role", "control",
		"--vcs-task-queue", "converge-edge-vcs",
		"--sandbox-task-queue", "converge-edge-sandbox",
		"--validate-only",
	})
	if err != nil {
		t.Fatalf("ParseFlags failed: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	if cfg.IndexDriver != "postgres" || cfg.WorkerRole != "control" || cfg.VCSTaskQueue != "converge-edge-vcs" || cfg.SandboxTaskQueue != "converge-edge-sandbox" {
		t.Fatalf("unexpected index/role flags: %+v", cfg)
	}

	// Postgres without DSN must fail closed.
	if err := (WorkerConfig{
		TemporalAddress:   "localhost:7233",
		TemporalNamespace: "default",
		TaskQueue:         "q",
		IndexDriver:       "postgres",
	}).Validate(); err == nil {
		t.Fatal("expected error for postgres index-driver without index-dsn")
	}
	// Unsupported role must fail closed.
	if err := (WorkerConfig{
		TemporalAddress:   "localhost:7233",
		TemporalNamespace: "default",
		TaskQueue:         "q",
		WorkerRole:        "unknown-role",
	}).Validate(); err == nil {
		t.Fatal("expected error for unsupported worker-role")
	}
	// SQLite RunIndex initializes cleanly offline.
	idx, broker, err := initRunIndex(context.Background(), WorkerConfig{
		IndexDriver: "sqlite",
		IndexDSN:    filepath.Join(t.TempDir(), "worker-index.db"),
	})
	if err != nil || idx == nil || broker == nil {
		t.Fatalf("initRunIndex(sqlite) failed: idx=%v broker=%v err=%v", idx, broker, err)
	}
	_ = idx.Close()
}

func TestInitTokenVault_FromEnv(t *testing.T) {
	idx := index.NewMemoryStore()
	vault, err := initTokenVault(WorkerConfig{TokenVaultKeyEnv: "TEST_CONVERGE_VAULT_KEY"}, idx)
	if err != nil || vault != nil {
		t.Fatalf("expected nil vault when env unset, got vault=%v err=%v", vault, err)
	}
	t.Setenv("TEST_CONVERGE_VAULT_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	vault, err = initTokenVault(WorkerConfig{TokenVaultKeyEnv: "TEST_CONVERGE_VAULT_KEY"}, idx)
	if err != nil || vault == nil {
		t.Fatalf("expected initialized vault from env, got vault=%v err=%v", vault, err)
	}

	ctx := context.Background()
	if err := vault.PutConnectorToken(ctx, "alice", "eu", "issue_tracker", auth.OAuthToken{AccessToken: "tok-v1"}); err != nil {
		t.Fatalf("PutConnectorToken v1: %v", err)
	}

	// Rotate to keyring k2 active + v1 retained; v1 remains readable and new writes use k2.
	t.Setenv("TEST_CONVERGE_VAULT_KEY", "k2=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210,v1=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	rotated, err := initTokenVault(WorkerConfig{TokenVaultKeyEnv: "TEST_CONVERGE_VAULT_KEY"}, idx)
	if err != nil || rotated == nil {
		t.Fatalf("expected rotated keyring vault, got vault=%v err=%v", rotated, err)
	}
	if got, err := rotated.GetConnectorToken(ctx, "alice", "eu", "issue_tracker"); err != nil || got.AccessToken != "tok-v1" {
		t.Fatalf("expected legacy v1 token decryptable after rotation, got %+v err=%v", got, err)
	}
	if err := rotated.PutConnectorToken(ctx, "alice", "eu", "wiki_doc", auth.OAuthToken{AccessToken: "tok-k2"}); err != nil {
		t.Fatalf("PutConnectorToken k2: %v", err)
	}
	k2Blob, err := idx.GetTokenBlob(ctx, "alice", "eu", "wiki_doc")
	if err != nil || len(k2Blob.EncryptedBlob) < 4 || k2Blob.EncryptedBlob[0] != 2 || string(k2Blob.EncryptedBlob[2:4]) != "k2" {
		t.Fatalf("expected v2 envelope sealed with k2, got err=%v blob=%x", err, k2Blob.EncryptedBlob)
	}
}

func TestWorkerRun_GatewaySignerValidateOnly(t *testing.T) {
	t.Setenv("CONVERGE_GATEWAY_SIGNER", "")
	t.Setenv("GATEWAY_SIGNER_UPSTREAM_URL", "http://auth.internal:8080")
	t.Setenv("GATEWAY_HMAC_SECRET", "test-hmac-secret")

	if err := run(context.Background(), []string{"--gateway-signer", "--validate-only"}); err != nil {
		t.Fatalf("expected --gateway-signer --validate-only to succeed without binding sockets, got %v", err)
	}

	t.Setenv("CONVERGE_GATEWAY_SIGNER", "true")
	if err := run(context.Background(), []string{"--validate-only"}); err != nil {
		t.Fatalf("expected CONVERGE_GATEWAY_SIGNER=true --validate-only to succeed, got %v", err)
	}

	t.Setenv("GATEWAY_SIGNER_UPSTREAM_URL", "")
	if err := run(context.Background(), []string{"--gateway-signer", "--validate-only"}); err == nil {
		t.Fatal("expected error when GATEWAY_SIGNER_UPSTREAM_URL is missing")
	}
}

func TestBuildStaticTokenAuthenticator_CellBinding(t *testing.T) {
	a := buildStaticTokenAuthenticator("tok", nil, "")
	if a.Template != nil {
		t.Fatalf("expected nil Template without residency or env override, got %+v", a.Template)
	}

	a = buildStaticTokenAuthenticator("tok", &residency.Config{
		Mode:       residency.ModeSingle,
		CellRegion: "eu",
	}, "")
	if a.Template != nil {
		t.Fatalf("expected nil Template in single mode without env override, got %+v", a.Template)
	}

	a = buildStaticTokenAuthenticator("tok", &residency.Config{
		Mode:       residency.ModeSovereignCell,
		CellRegion: "eu",
	}, "")
	if a.Template == nil || len(a.Template.AllowedRegions) != 1 || a.Template.AllowedRegions[0] != "eu" {
		t.Fatalf("expected CellRegion binding [eu], got %+v", a.Template)
	}
	if a.Template.Kind != auth.PrincipalService || a.Template.Channel != auth.ChannelService || a.Template.AuthMode != "static-token" || len(a.Template.GlobalRoles) != 1 || a.Template.GlobalRoles[0] != "platform-admin" {
		t.Fatalf("unexpected static template fields: %+v", a.Template)
	}

	a = buildStaticTokenAuthenticator("tok", &residency.Config{
		Mode:       residency.ModeSovereignCell,
		CellRegion: "eu",
		Auth:       residency.AuthResidencyConfig{AllowedPrincipalRegions: []string{"europe-west4"}},
	}, "us-central1, us-east1 ")
	if a.Template == nil || len(a.Template.AllowedRegions) != 2 || a.Template.AllowedRegions[0] != "us-central1" || a.Template.AllowedRegions[1] != "us-east1" {
		t.Fatalf("expected CONVERGE_API_TOKEN_REGIONS override, got %+v", a.Template)
	}
}

func TestWorkerRun_WebBFFValidateOnly(t *testing.T) {
	t.Setenv("CONVERGE_GATEWAY_SIGNER", "")
	t.Setenv("CONVERGE_WEB_BFF", "")
	t.Setenv("WEB_BFF_PUBLIC_ORIGIN", "https://converge.example.com")
	t.Setenv("WEB_BFF_OIDC_ISSUER", "https://idp.example.com")
	t.Setenv("WEB_BFF_OIDC_CLIENT_ID", "converge-web")
	t.Setenv("WEB_BFF_OIDC_CLIENT_SECRET", "oidc-client-secret")
	t.Setenv("WEB_BFF_UI_UPSTREAM_URL", "http://ui.internal:3000")
	t.Setenv("WEB_BFF_API_UPSTREAM_URL", "http://api.internal:8080")
	t.Setenv("GATEWAY_HMAC_SECRET", "hmac-secret-value")
	t.Setenv("WEB_BFF_TOKEN_ENC_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	t.Setenv("VALKEY_ADDR", "valkey.internal:6379")

	if err := run(context.Background(), []string{"--web-bff", "--validate-only"}); err != nil {
		t.Fatalf("expected --web-bff --validate-only to succeed, got %v", err)
	}

	t.Setenv("CONVERGE_WEB_BFF", "true")
	if err := run(context.Background(), []string{"--validate-only"}); err != nil {
		t.Fatalf("expected CONVERGE_WEB_BFF=true --validate-only to succeed, got %v", err)
	}

	// Short/invalid AES-256 key fails closed.
	t.Setenv("WEB_BFF_TOKEN_ENC_KEY", "too-short")
	if err := run(context.Background(), []string{"--web-bff", "--validate-only"}); err == nil {
		t.Fatal("expected error for non-32-byte WEB_BFF_TOKEN_ENC_KEY")
	}

	// Missing VALKEY_ADDR fails closed.
	t.Setenv("WEB_BFF_TOKEN_ENC_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	t.Setenv("VALKEY_ADDR", "")
	if err := run(context.Background(), []string{"--web-bff", "--validate-only"}); err == nil {
		t.Fatal("expected error when VALKEY_ADDR is missing")
	}
}
