package main

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/api"
	"github.com/divergedev/converge/pkg/audit"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/canary"
	convergeclient "github.com/divergedev/converge/pkg/client"
	"github.com/divergedev/converge/pkg/cloudauth"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/egress"
	"github.com/divergedev/converge/pkg/index"
	"github.com/divergedev/converge/pkg/ingest"
	"github.com/divergedev/converge/pkg/inspector"
	"github.com/divergedev/converge/pkg/janitor"
	"github.com/divergedev/converge/pkg/metrics"
	"github.com/divergedev/converge/pkg/planner"
	"github.com/divergedev/converge/pkg/policy"
	"github.com/divergedev/converge/pkg/residency"
	"github.com/divergedev/converge/pkg/sandbox"
	"github.com/divergedev/converge/pkg/storage"
	"github.com/divergedev/converge/pkg/vcs"
	"github.com/divergedev/converge/pkg/webhook"
	"github.com/divergedev/converge/pkg/worker"
	"github.com/divergedev/converge/pkg/workflows"
	"go.temporal.io/sdk/client"
	sdkworker "go.temporal.io/sdk/worker"
)

// WorkerConfig configures the Temporal worker process and optional sidecar HTTP listeners.
type WorkerConfig struct {
	TemporalAddress             string
	TemporalNamespace           string
	TaskQueue                   string
	WorkerRole                  string
	VCSTaskQueue                string
	SandboxTaskQueue            string
	IndexDriver                 string
	IndexDSN                    string
	PlannerEndpoint             string
	PlannerModel                string
	PolicyFile                  string
	AuthzPolicyFile             string
	ResidencyFile               string
	TrustGatewayHeaders         bool
	GatewayHMACSecret           string
	TokenVaultKeyEnv            string
	ControlFlagsFile            string
	WebhookAddr                 string
	APIAddr                     string
	DisableEmbeddedUI           bool
	UIDir                       string
	AuditFile                   string
	AuditFormat                 string
	AuditGCSBucket              string
	AuditGCSBaseURL             string
	AuditPrefix                 string
	AuditS3Prefix               string
	StorageDir                  string
	StorageAddr                 string
	StoragePublicURL            string
	GCSBucket                   string
	GCSPrefix                   string
	GCSSAEmail                  string
	GCSBaseURL                  string
	GCSIAMBaseURL               string
	EgressAddr                  string
	EgressPublicURL             string
	EgressUpstream              string
	VCSProvider                 string
	VCSBaseURL                  string
	GitBaseURL                  string
	GitLabDigestProject         string
	CodeownersAudit             bool
	NoteHeaderTitle             string
	SandboxEndpoint             string
	MetricsAddr                 string
	DivergeAPIServer            string
	DivergeNamespace            string
	DivergePoolRef              string
	DivergeTemplateRef          string
	DivergeRuntime              string
	DivergeImage                string
	DivergeUseSecretEnv         bool
	DivergeEnableNetworkProfile bool
	DivergeEgressProxyNamespace string
	DivergeEgressProxyApp       string
	DivergeAllowedEgressCIDRs   string
	S3Endpoint                  string
	S3Bucket                    string
	S3Region                    string
	S3Prefix                    string
	JanitorInterval             time.Duration
	JanitorMaxAge               time.Duration
	JanitorScheduleID           string
	GatewaySigner               bool
	WebBFF                      bool
	ValidateOnly                bool
}

// ParseFlags parses worker CLI flags into a WorkerConfig.
func ParseFlags(args []string) (WorkerConfig, error) {
	cfg := WorkerConfig{
		TemporalAddress:   client.DefaultHostPort,
		TemporalNamespace: client.DefaultNamespace,
		TaskQueue:         "converge-control-plane",
		WorkerRole:        "all",
		IndexDriver:       "memory",
		TokenVaultKeyEnv:  "CONVERGE_TOKEN_VAULT_KEY",
	}
	fs := flag.NewFlagSet("converge-worker", flag.ContinueOnError)
	fs.StringVar(&cfg.TemporalAddress, "temporal-address", cfg.TemporalAddress, "Temporal frontend host:port")
	fs.StringVar(&cfg.TemporalNamespace, "temporal-namespace", cfg.TemporalNamespace, "Temporal namespace")
	fs.StringVar(&cfg.TaskQueue, "task-queue", cfg.TaskQueue, "Temporal task queue name")
	fs.StringVar(&cfg.WorkerRole, "worker-role", cfg.WorkerRole, "Worker registration role (all|control|vcs|sandbox)")
	fs.StringVar(&cfg.VCSTaskQueue, "vcs-task-queue", "", "Optional Temporal task queue for isolated edge VCS activities")
	fs.StringVar(&cfg.SandboxTaskQueue, "sandbox-task-queue", "", "Optional Temporal task queue for isolated sandbox activities")
	fs.StringVar(&cfg.IndexDriver, "index-driver", cfg.IndexDriver, "RunIndex storage driver (memory|sqlite|postgres)")
	fs.StringVar(&cfg.IndexDSN, "index-dsn", "", "RunIndex database DSN (required for postgres; optional path for sqlite)")
	fs.StringVar(&cfg.PlannerEndpoint, "planner-endpoint", "", "Optional regional OpenAI-compatible LLM endpoint for SpecPlanner")
	fs.StringVar(&cfg.PlannerModel, "planner-model", "", "Model name passed to HTTP SpecPlanner when --planner-endpoint is set")
	fs.StringVar(&cfg.PolicyFile, "policy-file", "", "Path to JSON repository policy file")
	fs.StringVar(&cfg.AuthzPolicyFile, "authz-policy-file", "", "Path to YAML/JSON AuthzPolicy file")
	fs.StringVar(&cfg.ResidencyFile, "residency-file", "", "Path to YAML/JSON ResidencyConfig file")
	fs.BoolVar(&cfg.TrustGatewayHeaders, "trust-gateway-headers", false, "Enable verified ingress proxy SSO header authentication")
	fs.StringVar(&cfg.GatewayHMACSecret, "gateway-hmac-secret", "", "HMAC-SHA256 shared secret verifying gateway SSO headers")
	fs.StringVar(&cfg.TokenVaultKeyEnv, "token-vault-key-env", cfg.TokenVaultKeyEnv, "Environment variable holding the 32-byte/hex/base64 TokenVault encryption key")
	fs.StringVar(&cfg.ControlFlagsFile, "control-flags-file", "", "Path to JSON control flags file")
	fs.StringVar(&cfg.WebhookAddr, "webhook-addr", "", "Optional HTTP listen address for webhook router, ConnectRPC API, /mcp, /ui/, and /healthz")
	fs.StringVar(&cfg.APIAddr, "api-addr", "", "Optional dedicated HTTP listen address for ConnectRPC ConvergeService, /mcp, /ui/, and /api/v1/workorders")
	fs.BoolVar(&cfg.DisableEmbeddedUI, "disable-embedded-ui", false, "Disable mounting the embedded /ui/ web bundle (for decoupled remote-web deployments)")
	fs.StringVar(&cfg.UIDir, "ui-dir", "", "Optional directory overriding the embedded /ui/ web bundle")
	fs.StringVar(&cfg.AuditFile, "audit-file", "", "Optional NDJSON path for hash-chained audit archive")
	fs.StringVar(&cfg.AuditFormat, "audit-format", "legacy", "Audit file NDJSON format (legacy|proto)")
	fs.StringVar(&cfg.AuditGCSBucket, "audit-gcs-bucket", "", "Optional GCS WORM bucket name for create-only NDJSON audit records")
	fs.StringVar(&cfg.AuditGCSBaseURL, "audit-gcs-base-url", "", "Optional override base URL for GCS WORM audit uploads")
	fs.StringVar(&cfg.AuditPrefix, "audit-prefix", "audit", "Object key prefix for GCS/S3 WORM audit records")
	fs.StringVar(&cfg.AuditS3Prefix, "audit-s3-prefix", "", "Optional S3 object key prefix enabling S3 WORM audit archiving")
	fs.StringVar(&cfg.StorageDir, "storage-dir", "", "Root directory for HMAC-signed artifact storage")
	fs.StringVar(&cfg.StorageAddr, "storage-addr", "", "Optional HTTP listen address for signed artifact storage")
	fs.StringVar(&cfg.StoragePublicURL, "storage-public-url", "", "Optional externally reachable base URL for local storage listener (defaults to http://<storage-addr>)")
	fs.StringVar(&cfg.GCSBucket, "gcs-bucket", "", "Optional GCS bucket name for Workload Identity signed-URL artifact storage")
	fs.StringVar(&cfg.GCSPrefix, "gcs-prefix", "", "Optional object key prefix for GCS Workload Identity artifact storage")
	fs.StringVar(&cfg.GCSSAEmail, "gcs-sa-email", "", "Optional service account email for GCS IAM signBlob V4 presigning (defaults to metadata server)")
	fs.StringVar(&cfg.GCSBaseURL, "gcs-base-url", "", "Optional override base URL for GCS JSON/upload APIs")
	fs.StringVar(&cfg.GCSIAMBaseURL, "gcs-iam-base-url", "", "Optional override base URL for IAM Credentials signBlob API")
	fs.StringVar(&cfg.EgressAddr, "egress-addr", "", "Optional HTTP listen address for opaque-nonce LLM egress proxy")
	fs.StringVar(&cfg.EgressPublicURL, "egress-public-url", "", "Optional externally reachable base URL for LLM egress proxy (defaults to http://<egress-addr>)")
	fs.StringVar(&cfg.EgressUpstream, "egress-upstream", "", "Upstream HTTP(S) base URL for LLM egress proxy")
	fs.StringVar(&cfg.VCSProvider, "vcs-provider", "", "Optional VCS adapter (gitlab|github)")
	fs.StringVar(&cfg.VCSBaseURL, "vcs-base-url", "", "VCS API base URL (required for gitlab)")
	fs.StringVar(&cfg.GitBaseURL, "git-base-url", "", "Optional Git clone/push HTTP(S) base URL (defaults to vcs-base-url)")
	fs.StringVar(&cfg.GitLabDigestProject, "gitlab-digest-project", "", "Optional GitLab project path for wave failure digest issues")
	fs.BoolVar(&cfg.CodeownersAudit, "codeowners-audit", false, "Downgrade AllowAutoMerge when GitLab CODEOWNERS or approval rules require human review")
	fs.StringVar(&cfg.NoteHeaderTitle, "note-header-title", "", "Optional heading prefix for GitLab MR escalation/failure receipts")
	fs.StringVar(&cfg.SandboxEndpoint, "sandbox-endpoint", "", "Optional remote zero-credential sandbox executor HTTP(S) URL")
	fs.StringVar(&cfg.MetricsAddr, "metrics-addr", "", "Optional HTTP listen address for Prometheus /metrics and /healthz")
	fs.StringVar(&cfg.DivergeAPIServer, "diverge-api-server", "", "Optional Kubernetes API base URL for Diverge AgentTask sandboxes")
	fs.StringVar(&cfg.DivergeNamespace, "diverge-namespace", "factory-sandboxes", "Kubernetes namespace for Diverge AgentTask sandboxes")
	fs.StringVar(&cfg.DivergePoolRef, "diverge-pool-ref", "", "Optional SandboxWarmPool name for Diverge AgentTask")
	fs.StringVar(&cfg.DivergeTemplateRef, "diverge-template-ref", "", "Optional SandboxTemplate name for Diverge AgentTask")
	fs.StringVar(&cfg.DivergeRuntime, "diverge-runtime-class", "", "Optional Kubernetes RuntimeClassName for Diverge AgentTask (e.g. gvisor)")
	fs.StringVar(&cfg.DivergeImage, "diverge-image", "", "Optional sandbox container image override for Diverge AgentTask")
	fs.BoolVar(&cfg.DivergeUseSecretEnv, "diverge-use-secret-env", true, "Inject sensitive sandbox env via Kubernetes SecretRef for Diverge AgentTask")
	fs.BoolVar(&cfg.DivergeEnableNetworkProfile, "diverge-enable-network-profile", true, "Attach restricted egress NetworkPolicy profile to Diverge AgentTask")
	fs.StringVar(&cfg.DivergeEgressProxyNamespace, "diverge-egress-proxy-namespace", "converge", "Namespace hosting the egress proxy pods allowed by AgentTask NetworkPolicy")
	fs.StringVar(&cfg.DivergeEgressProxyApp, "diverge-egress-proxy-app", "converge-egress-proxy", "app.kubernetes.io/name label value of egress proxy pods allowed by AgentTask NetworkPolicy")
	fs.StringVar(&cfg.DivergeAllowedEgressCIDRs, "diverge-allowed-egress-cidrs", "", "Optional comma-separated extra CIDRs allowed for Diverge AgentTask egress")
	fs.StringVar(&cfg.S3Endpoint, "s3-endpoint", "", "Optional S3-compatible endpoint URL for artifact storage")
	fs.StringVar(&cfg.S3Bucket, "s3-bucket", "", "Optional bucket name for S3-compatible artifact storage")
	fs.StringVar(&cfg.S3Region, "s3-region", "us-east-1", "Region for S3 SigV4 presigned URLs")
	fs.StringVar(&cfg.S3Prefix, "s3-prefix", "", "Optional object key prefix for S3-compatible artifact storage")
	fs.DurationVar(&cfg.JanitorInterval, "janitor-interval", 0, "Optional recurring interval to auto-bootstrap JanitorWorkflow Temporal schedule (e.g. 6h)")
	fs.DurationVar(&cfg.JanitorMaxAge, "janitor-max-age", 24*time.Hour, "Maximum artifact/CR age used by auto-bootstrapped JanitorWorkflow schedule")
	fs.StringVar(&cfg.JanitorScheduleID, "janitor-schedule-id", "converge-janitor", "Temporal schedule ID for auto-bootstrapped JanitorWorkflow")
	fs.BoolVar(&cfg.GatewaySigner, "gateway-signer", false, "Run standalone fail-closed HMAC gateway signing proxy for ext_authz and exit without Temporal")
	fs.BoolVar(&cfg.WebBFF, "web-bff", false, "Run standalone Valkey-backed OIDC Web BFF reverse proxy and exit without Temporal")
	fs.BoolVar(&cfg.ValidateOnly, "validate-only", false, "Validate configuration and exit without connecting to Temporal")
	if err := fs.Parse(args); err != nil {
		return WorkerConfig{}, err
	}
	return cfg, nil
}

// Validate checks required WorkerConfig fields fail-closed.
func (c WorkerConfig) Validate() error {
	if strings.TrimSpace(c.TemporalAddress) == "" {
		return errors.New("temporal-address is required")
	}
	if strings.TrimSpace(c.TemporalNamespace) == "" {
		return errors.New("temporal-namespace is required")
	}
	if strings.TrimSpace(c.TaskQueue) == "" {
		return errors.New("task-queue is required")
	}
	if strings.TrimSpace(c.StorageAddr) != "" && strings.TrimSpace(c.StorageDir) == "" {
		return errors.New("storage-dir is required when storage-addr is set")
	}
	if strings.TrimSpace(c.EgressAddr) != "" && !isValidHTTPURL(c.EgressUpstream) {
		return errors.New("valid HTTP(S) egress-upstream is required when egress-addr is set")
	}
	switch strings.ToLower(strings.TrimSpace(c.VCSProvider)) {
	case "":
	case "gitlab":
		if !isValidHTTPURL(c.VCSBaseURL) {
			return errors.New("valid HTTP(S) vcs-base-url is required when vcs-provider is gitlab")
		}
	case "github":
		if strings.TrimSpace(c.VCSBaseURL) != "" && !isValidHTTPURL(c.VCSBaseURL) {
			return errors.New("vcs-base-url must be a valid HTTP(S) URL")
		}
	default:
		return fmt.Errorf("unsupported vcs-provider %q (expected gitlab or github)", c.VCSProvider)
	}
	if strings.TrimSpace(c.PlannerEndpoint) != "" && !isValidHTTPURL(c.PlannerEndpoint) {
		return errors.New("planner-endpoint must be a valid HTTP(S) URL")
	}
	for flagName, raw := range map[string]string{
		"sandbox-endpoint":   c.SandboxEndpoint,
		"git-base-url":       c.GitBaseURL,
		"diverge-api-server": c.DivergeAPIServer,
		"storage-public-url": c.StoragePublicURL,
		"egress-public-url":  c.EgressPublicURL,
		"gcs-base-url":       c.GCSBaseURL,
		"gcs-iam-base-url":   c.GCSIAMBaseURL,
		"audit-gcs-base-url": c.AuditGCSBaseURL,
	} {
		if strings.TrimSpace(raw) != "" && !isValidHTTPURL(raw) {
			return fmt.Errorf("%s must be a valid HTTP(S) URL", flagName)
		}
	}
	if strings.TrimSpace(c.S3Endpoint) != "" || strings.TrimSpace(c.S3Bucket) != "" {
		if !isValidHTTPURL(c.S3Endpoint) {
			return errors.New("s3-endpoint must be a valid HTTP(S) URL")
		}
		if strings.TrimSpace(c.S3Bucket) == "" {
			return errors.New("s3-bucket must not be empty when s3-endpoint is set")
		}
	}
	if strings.TrimSpace(c.AuditS3Prefix) != "" && (strings.TrimSpace(c.S3Endpoint) == "" || strings.TrimSpace(c.S3Bucket) == "") {
		return errors.New("s3-endpoint and s3-bucket are required when audit-s3-prefix is set")
	}
	switch strings.ToLower(strings.TrimSpace(c.AuditFormat)) {
	case "", "legacy", "proto":
	default:
		return fmt.Errorf("unsupported audit-format %q (expected legacy or proto)", c.AuditFormat)
	}
	if c.JanitorInterval < 0 {
		return errors.New("janitor-interval must not be negative")
	}
	if c.JanitorInterval > 0 && c.JanitorMaxAge <= 0 {
		return errors.New("janitor-max-age must be positive when janitor-interval is set")
	}
	if c.TrustGatewayHeaders && strings.TrimSpace(c.GatewayHMACSecret) == "" && strings.TrimSpace(os.Getenv("CONVERGE_GATEWAY_HMAC_SECRET")) == "" {
		return errors.New("gateway-hmac-secret (or CONVERGE_GATEWAY_HMAC_SECRET) is required when trust-gateway-headers is enabled")
	}
	switch strings.ToLower(strings.TrimSpace(c.WorkerRole)) {
	case "", "all", "control", "vcs", "sandbox":
	default:
		return fmt.Errorf("unsupported worker-role %q (expected all, control, vcs, or sandbox)", c.WorkerRole)
	}
	switch strings.ToLower(strings.TrimSpace(c.IndexDriver)) {
	case "", "memory", "sqlite":
	case "postgres":
		if strings.TrimSpace(c.IndexDSN) == "" && strings.TrimSpace(os.Getenv("CONVERGE_INDEX_DSN")) == "" {
			return errors.New("index-dsn (or CONVERGE_INDEX_DSN) is required when index-driver is postgres")
		}
	default:
		return fmt.Errorf("unsupported index-driver %q (expected memory, sqlite, or postgres)", c.IndexDriver)
	}
	return nil
}

func isValidHTTPURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

func parseCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func run(ctx context.Context, args []string) error {
	cfg, err := ParseFlags(args)
	if err != nil {
		return err
	}
	if cfg.GatewaySigner || strings.EqualFold(strings.TrimSpace(os.Getenv("CONVERGE_GATEWAY_SIGNER")), "true") {
		secret := strings.TrimSpace(cfg.GatewayHMACSecret)
		if secret == "" {
			secret = strings.TrimSpace(os.Getenv("GATEWAY_HMAC_SECRET"))
		}
		if secret == "" {
			secret = strings.TrimSpace(os.Getenv("CONVERGE_GATEWAY_HMAC_SECRET"))
		}
		signerCfg := auth.GatewaySignerServerConfig{
			ListenAddr:     os.Getenv("GATEWAY_SIGNER_LISTEN_ADDR"),
			HealthAddr:     os.Getenv("GATEWAY_SIGNER_HEALTH_ADDR"),
			UpstreamURL:    os.Getenv("GATEWAY_SIGNER_UPSTREAM_URL"),
			HMACSecret:     secret,
			HMACSecretFile: os.Getenv("GATEWAY_HMAC_SECRET_FILE"),
		}
		if cfg.ValidateOnly {
			return auth.ValidateGatewaySignerServerConfig(signerCfg)
		}
		return auth.RunGatewaySignerServer(ctx, signerCfg)
	}
	if cfg.WebBFF || strings.EqualFold(strings.TrimSpace(os.Getenv("CONVERGE_WEB_BFF")), "true") {
		bffCfg, bffErr := loadWebBFFServerConfigFromEnv(cfg.GatewayHMACSecret)
		if bffErr != nil {
			return bffErr
		}
		if cfg.ValidateOnly {
			return auth.ValidateWebBFFServerConfig(bffCfg)
		}
		return auth.RunWebBFFServer(ctx, bffCfg)
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	var policyStore converge.PolicyLoader
	if strings.TrimSpace(cfg.PolicyFile) != "" {
		ps, err := policy.LoadFromFile(cfg.PolicyFile)
		if err != nil {
			return fmt.Errorf("load policy file: %w", err)
		}
		policyStore = ps
	}

	var authorizer auth.Authorizer
	if strings.TrimSpace(cfg.AuthzPolicyFile) != "" {
		pol, err := auth.LoadPolicyFile(cfg.AuthzPolicyFile)
		if err != nil {
			return fmt.Errorf("load authz policy file: %w", err)
		}
		eng, err := auth.NewPolicyEngine(pol)
		if err != nil {
			return fmt.Errorf("init authz policy engine: %w", err)
		}
		authorizer = eng
	}

	var residencyCfg *residency.Config
	if strings.TrimSpace(cfg.ResidencyFile) != "" {
		rc, err := residency.LoadConfigFile(cfg.ResidencyFile)
		if err != nil {
			return fmt.Errorf("load residency file: %w", err)
		}
		var llmEndpoints []string
		if strings.TrimSpace(cfg.EgressUpstream) != "" {
			llmEndpoints = append(llmEndpoints, cfg.EgressUpstream)
		}
		var storageRegion string
		if strings.TrimSpace(cfg.S3Endpoint) != "" {
			storageRegion = cfg.S3Region
		}
		vcsHost := cfg.VCSBaseURL
		if strings.TrimSpace(vcsHost) == "" {
			vcsHost = cfg.GitBaseURL
		}
		if err := residency.ValidateStartup(rc, residency.StartupTargets{
			StorageRegion: storageRegion,
			LLMEndpoints:  llmEndpoints,
			VCSHost:       vcsHost,
		}); err != nil {
			return fmt.Errorf("residency startup check: %w", err)
		}
		residencyCfg = rc
	}

	if cfg.ValidateOnly {
		return nil
	}

	c, err := client.Dial(client.Options{
		HostPort:  cfg.TemporalAddress,
		Namespace: cfg.TemporalNamespace,
	})
	if err != nil {
		return fmt.Errorf("dial temporal: %w", err)
	}
	defer c.Close()

	cvClient, err := convergeclient.New(c, cfg.TaskQueue)
	if err != nil {
		return fmt.Errorf("init converge client: %w", err)
	}

	metricsReg := metrics.NewRegistry()
	budgetStore := egress.NewNonceBudgetStore()
	egressSigningKey := strings.TrimSpace(os.Getenv("CONVERGE_EGRESS_SIGNING_KEY"))
	webhookResolver := webhook.NewTemporalWorkflowResolver(c, cfg.TemporalNamespace)
	janitorSweeper := &janitor.CompositeSweeper{
		StorageRootDir: cfg.StorageDir,
	}
	circuitBreaker := &canary.CircuitBreakerFlags{
		Inner: policy.FileControlFlagsProvider{
			Path:                cfg.ControlFlagsFile,
			FailClosedOnMissing: cfg.ControlFlagsFile != "",
		},
	}

	runIdx, streamBroker, err := initRunIndex(ctx, cfg)
	if err != nil {
		return err
	}
	if runIdx != nil {
		defer func() { _ = runIdx.Close() }()
	}
	missionIdx, _ := runIdx.(index.MissionIndex)
	missionStream, _ := streamBroker.(index.MissionStreamBroker)
	tokenVault, err := initTokenVault(cfg, runIdx)
	if err != nil {
		return err
	}

	var specPlanner planner.SpecPlanner = planner.NewHeuristicPlanner()
	if strings.TrimSpace(cfg.PlannerEndpoint) != "" {
		hp, err := planner.NewHTTPPlanner(planner.HTTPPlannerConfig{
			Endpoint:  cfg.PlannerEndpoint,
			Model:     cfg.PlannerModel,
			APIKey:    os.Getenv("CONVERGE_PLANNER_API_KEY"),
			Residency: residencyCfg,
			Budget:    budgetStore,
		})
		if err != nil {
			return fmt.Errorf("init http planner: %w", err)
		}
		specPlanner = hp
	}
	readBroker := ingest.NewReadBroker(nil, &ingest.UploadConnector{}, &ingest.VCSChangeConnector{}, &ingest.APIContractConnector{}).
		WithTokenVault(tokenVault).
		WithResidency(residencyCfg)

	var notePoster *vcs.GitLabNotePoster
	acts := &activities.Activities{
		Budget:        budgetStore,
		Control:       circuitBreaker,
		RunIndex:      runIdx,
		Stream:        streamBroker,
		MissionIndex:  missionIdx,
		MissionStream: missionStream,
		Janitor:       janitorSweeper,
		LeaseEnsurer:  cvClient,
		Residency:     residencyCfg,
		OnAudit: func(rec activities.AuditRecord) {
			metricsReg.IncRunOutcome(rec.Outcome)
			if notePoster != nil {
				noteCtx, cancelNote := context.WithTimeout(ctx, 10*time.Second)
				defer cancelNote()
				_ = notePoster.PostAuditReceipt(noteCtx, rec)
			}
		},
		OnDraftOpened: webhookResolver.Bind,
	}

	var canaryReverter canary.Reverter
	vcsInit, err := initVCS(cfg, metricsReg, janitorSweeper, &policyStore)
	if err != nil {
		return err
	}
	acts.VCS = vcsInit.provider
	acts.Poller = vcsInit.poller
	acts.Digest = vcsInit.digest
	canaryReverter = vcsInit.reverter
	notePoster = vcsInit.notePoster
	if policyStore != nil {
		acts.Policy = policyStore
	}

	var servers []*http.Server
	startHTTP := func(label, addr string, handler http.Handler) {
		srv := &http.Server{
			Addr:              addr,
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
		}
		servers = append(servers, srv)
		go func() {
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				fmt.Fprintf(os.Stderr, "%s server error: %v\n", label, err)
			}
		}()
	}

	stageTarball, branchPusher, err := initGitOps(cfg, vcsInit.httpClient)
	if err != nil {
		return err
	}

	s3Store, storageSweepFn, err := initStorageAndInspector(cfg, acts, stageTarball, branchPusher, startHTTP)
	if err != nil {
		return err
	}
	if storageSweepFn != nil {
		janitorSweeper.DraftsFn = composeJanitorSweeps(janitorSweeper.DraftsFn, storageSweepFn)
	}

	if err := initSandbox(cfg, acts, janitorSweeper, budgetStore, egressSigningKey); err != nil {
		return err
	}

	auditCloser, err := initAuditor(cfg, acts, s3Store)
	if err != nil {
		return err
	}
	if auditCloser != nil {
		defer func() { _ = auditCloser.Close() }()
	}

	if err := initEgressListener(cfg, metricsReg, budgetStore, egressSigningKey, startHTTP); err != nil {
		return err
	}

	var apiServer *api.Server
	var authenticators []auth.Authenticator
	if cfg.TrustGatewayHeaders {
		gwSecret := strings.TrimSpace(cfg.GatewayHMACSecret)
		if gwSecret == "" {
			gwSecret = strings.TrimSpace(os.Getenv("CONVERGE_GATEWAY_HMAC_SECRET"))
		}
		gwAuth, err := auth.NewGatewayHeaderAuthenticator(auth.GatewayHeaderConfig{
			HMACSecret: gwSecret,
		})
		if err != nil {
			return fmt.Errorf("init gateway authenticator: %w", err)
		}
		authenticators = append(authenticators, gwAuth)
	}
	if apiToken := strings.TrimSpace(os.Getenv("CONVERGE_API_TOKEN")); apiToken != "" {
		authenticators = append(authenticators, buildStaticTokenAuthenticator(apiToken, residencyCfg, os.Getenv("CONVERGE_API_TOKEN_REGIONS")))
	}
	if len(authenticators) > 0 {
		disableEmbeddedUI := cfg.DisableEmbeddedUI || strings.EqualFold(strings.TrimSpace(os.Getenv("CONVERGE_DISABLE_EMBEDDED_UI")), "true")
		uiDir := strings.TrimSpace(cfg.UIDir)
		if uiDir == "" {
			uiDir = strings.TrimSpace(os.Getenv("CONVERGE_UI_DIR"))
		}
		apiServer = api.NewServer(api.Config{
			Authenticator:     &auth.ChainAuthenticator{Authenticators: authenticators},
			Authorizer:        authorizer,
			Residency:         residencyCfg,
			TokenVault:        tokenVault,
			DisableEmbeddedUI: disableEmbeddedUI,
			UIDir:             uiDir,
			Controller:        cvClient,
			ControlFlags:      circuitBreaker,
			RunIndex:          runIdx,
			Stream:            streamBroker,
			MissionController: cvClient,
			MissionIndex:      missionIdx,
			MissionStream:     missionStream,
			ReadBroker:        readBroker,
			SpecPlanner:       specPlanner,
			ChangeCommenter:   vcsInit.commenter,
		})
	}

	if strings.TrimSpace(cfg.WebhookAddr) != "" {
		mux := http.NewServeMux()
		router := webhook.NewRouter(webhook.RouterConfig{
			GitHubSecret:   os.Getenv("CONVERGE_GITHUB_WEBHOOK_SECRET"),
			GitLabSecret:   os.Getenv("CONVERGE_GITLAB_WEBHOOK_SECRET"),
			ConvergeSecret: os.Getenv("CONVERGE_WEBHOOK_SECRET"),
			Signaler:       c,
			Resolver:       webhookResolver,
		})
		if apiServer != nil {
			apiServer.Register(mux)
		}
		if canaryTok := strings.TrimSpace(os.Getenv("CONVERGE_CANARY_WEBHOOK_TOKEN")); canaryTok != "" {
			mux.Handle("/webhooks/canary", canary.NewWebhookHandler(canary.WebhookConfig{
				AuthToken: canaryTok,
				Breaker:   circuitBreaker,
				Reverter:  canaryReverter,
			}))
		}
		registerHealthAndMetrics(mux, metricsReg)
		mux.Handle("/", router)
		startHTTP("webhook", cfg.WebhookAddr, mux)
	}

	if strings.TrimSpace(cfg.APIAddr) != "" && apiServer != nil {
		apiMux := http.NewServeMux()
		apiServer.Register(apiMux)
		registerHealthAndMetrics(apiMux, metricsReg)
		startHTTP("api", cfg.APIAddr, apiMux)
	}

	if strings.TrimSpace(cfg.MetricsAddr) != "" {
		metricsMux := http.NewServeMux()
		registerHealthAndMetrics(metricsMux, metricsReg)
		startHTTP("metrics", cfg.MetricsAddr, metricsMux)
	}

	if cfg.JanitorInterval > 0 {
		schedCtx, cancelSched := context.WithTimeout(ctx, 15*time.Second)
		err := convergeclient.EnsureJanitorSchedule(schedCtx, c.ScheduleClient(), convergeclient.JanitorScheduleConfig{
			ScheduleID: cfg.JanitorScheduleID,
			Interval:   cfg.JanitorInterval,
			TaskQueue:  cfg.TaskQueue,
			Input: workflows.JanitorInput{
				MaxAge:                 cfg.JanitorMaxAge,
				EnableOrphanDrafts:     true,
				EnableOrphanSandboxes:  true,
				EnableAbandonedChanges: true,
				EnableResolvedDigests:  true,
				EnableHealthAudit:      true,
			},
		})
		cancelSched()
		if err != nil {
			return fmt.Errorf("ensure janitor schedule: %w", err)
		}
	}

	workers, err := startRoleWorkers(c, cfg, acts)
	if err != nil {
		return err
	}
	<-ctx.Done()
	for _, w := range workers {
		w.Stop()
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, srv := range servers {
		_ = srv.Shutdown(shutdownCtx)
	}
	return nil
}

func initRunIndex(ctx context.Context, cfg WorkerConfig) (index.RunIndex, index.StreamBroker, error) {
	driver := strings.ToLower(strings.TrimSpace(cfg.IndexDriver))
	if driver == "" {
		driver = "memory"
	}
	dsn := strings.TrimSpace(cfg.IndexDSN)
	if dsn == "" {
		dsn = strings.TrimSpace(os.Getenv("CONVERGE_INDEX_DSN"))
	}
	switch driver {
	case "memory":
		s := index.NewMemoryStore()
		return s, index.NewMemoryBroker(s), nil
	case "sqlite":
		s, err := index.NewSQLiteStore(ctx, dsn)
		if err != nil {
			return nil, nil, fmt.Errorf("init sqlite run index: %w", err)
		}
		return s, index.NewMemoryBroker(s), nil
	case "postgres":
		s, err := index.NewPostgresStore(ctx, dsn)
		if err != nil {
			return nil, nil, fmt.Errorf("init postgres run index: %w", err)
		}
		return s, index.NewPostgresBroker(s, dsn), nil
	default:
		return nil, nil, fmt.Errorf("unsupported index-driver %q", cfg.IndexDriver)
	}
}

func initTokenVault(cfg WorkerConfig, runIdx index.RunIndex) (auth.TokenVault, error) {
	envName := strings.TrimSpace(cfg.TokenVaultKeyEnv)
	if envName == "" {
		envName = "CONVERGE_TOKEN_VAULT_KEY"
	}
	rawKey := strings.TrimSpace(os.Getenv(envName))
	if rawKey == "" {
		return nil, nil
	}
	blobStore, ok := runIdx.(auth.TokenBlobStore)
	if !ok {
		return nil, fmt.Errorf("run index %T does not implement TokenBlobStore", runIdx)
	}
	activeKeyID, keys, err := auth.ParseKeyringSpec(rawKey)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", envName, err)
	}
	vault, err := auth.NewKeyringTokenVault(activeKeyID, keys, blobStore)
	if err != nil {
		return nil, fmt.Errorf("init encrypted token vault: %w", err)
	}
	return vault, nil
}

func startRoleWorkers(c client.Client, cfg WorkerConfig, acts *activities.Activities) ([]sdkworker.Worker, error) {
	role := strings.ToLower(strings.TrimSpace(cfg.WorkerRole))
	if role == "" {
		role = "all"
	}
	var started []sdkworker.Worker
	stopAll := func() {
		for _, w := range started {
			w.Stop()
		}
	}

	startQueue := func(queue string, registerFn func(sdkworker.Registry, *activities.Activities)) error {
		w := sdkworker.New(c, queue, sdkworker.Options{})
		registerFn(w, acts)
		if err := w.Start(); err != nil {
			stopAll()
			return fmt.Errorf("start worker on %q: %w", queue, err)
		}
		started = append(started, w)
		return nil
	}

	switch role {
	case "all":
		if err := startQueue(cfg.TaskQueue, worker.Register); err != nil {
			return nil, err
		}
		if q := strings.TrimSpace(cfg.VCSTaskQueue); q != "" && q != cfg.TaskQueue {
			if err := startQueue(q, worker.RegisterVCSEdge); err != nil {
				return nil, err
			}
		}
		if q := strings.TrimSpace(cfg.SandboxTaskQueue); q != "" && q != cfg.TaskQueue {
			if err := startQueue(q, worker.RegisterSandboxEdge); err != nil {
				return nil, err
			}
		}
	case "control":
		if err := startQueue(cfg.TaskQueue, worker.RegisterControl); err != nil {
			return nil, err
		}
	case "vcs":
		q := strings.TrimSpace(cfg.VCSTaskQueue)
		if q == "" {
			q = cfg.TaskQueue
		}
		if err := startQueue(q, worker.RegisterVCSEdge); err != nil {
			return nil, err
		}
	case "sandbox":
		q := strings.TrimSpace(cfg.SandboxTaskQueue)
		if q == "" {
			q = cfg.TaskQueue
		}
		if err := startQueue(q, worker.RegisterSandboxEdge); err != nil {
			return nil, err
		}
	}
	return started, nil
}

type vcsWiring struct {
	provider   converge.VCSProvider
	poller     activities.ChangeStatusPoller
	digest     activities.DigestReporter
	reverter   canary.Reverter
	commenter  api.ChangeCommenter
	notePoster *vcs.GitLabNotePoster
	httpClient *http.Client
}

func initVCS(cfg WorkerConfig, metricsReg *metrics.Registry, sweeper *janitor.CompositeSweeper, policyStore *converge.PolicyLoader) (vcsWiring, error) {
	switch strings.ToLower(strings.TrimSpace(cfg.VCSProvider)) {
	case "gitlab":
		glTok := strings.TrimSpace(os.Getenv("CONVERGE_GITLAB_TOKEN"))
		pubHTTPClient := vcs.NewRateLimitedHTTPClient(30*time.Second, vcs.HTTPTransportConfig{
			RequestsPerSecond: 10,
			Burst:             20,
			MaxRetries:        3,
			OnRequest: func(code int) {
				metricsReg.IncVCSRequest("gitlab", strconv.Itoa(code))
			},
		})
		reviewBotUsernames := parseCSVList(os.Getenv("CONVERGE_REVIEW_BOT_USERNAMES"))
		gl, err := vcs.NewGitLabProvider(vcs.GitLabConfig{
			BaseURL:            cfg.VCSBaseURL,
			Token:              glTok,
			DigestProject:      cfg.GitLabDigestProject,
			ReviewBotUsernames: reviewBotUsernames,
			HTTPClient:         pubHTTPClient,
		})
		if err != nil {
			return vcsWiring{}, fmt.Errorf("init gitlab provider: %w", err)
		}
		var baseVCS converge.VCSProvider = vcs.NewRateLimitedVCSProvider(gl, vcs.RateLimitConfig{
			ProviderName:      "gitlab",
			RequestsPerSecond: 10,
			Burst:             20,
			MaxRetries:        3,
			OnRequest:         metricsReg.IncVCSRequest,
		})
		if mergerTok := strings.TrimSpace(os.Getenv("CONVERGE_GITLAB_MERGER_TOKEN")); mergerTok != "" {
			mrgHTTPClient := vcs.NewRateLimitedHTTPClient(30*time.Second, vcs.HTTPTransportConfig{
				RequestsPerSecond: 10,
				Burst:             20,
				MaxRetries:        3,
				OnRequest: func(code int) {
					metricsReg.IncVCSRequest("gitlab-merger", strconv.Itoa(code))
				},
			})
			mrgGL, err := vcs.NewGitLabProvider(vcs.GitLabConfig{
				BaseURL:            cfg.VCSBaseURL,
				Token:              mergerTok,
				DigestProject:      cfg.GitLabDigestProject,
				ReviewBotUsernames: reviewBotUsernames,
				HTTPClient:         mrgHTTPClient,
			})
			if err != nil {
				return vcsWiring{}, fmt.Errorf("init gitlab merger provider: %w", err)
			}
			dual, err := vcs.NewDualIdentityProvider(vcs.DualIdentityConfig{
				Publisher: baseVCS,
				Merger:    mrgGL,
			})
			if err != nil {
				return vcsWiring{}, err
			}
			baseVCS = dual
		}
		sweeper.AbandonedChangesFn = gl.SweepAbandonedChanges
		sweeper.ResolvedDigestsFn = gl.SweepResolvedDigests
		sweeper.HealthAuditFn = gl.AuditHealth
		sweeper.DraftsFn = composeJanitorSweeps(sweeper.DraftsFn, gl.SweepOrphanDrafts)

		if cfg.CodeownersAudit && policyStore != nil && *policyStore != nil && glTok != "" {
			auditor, err := vcs.NewGitLabCodeownersAuditor(vcs.GitLabCodeownersConfig{
				BaseURL:    cfg.VCSBaseURL,
				Token:      glTok,
				HTTPClient: pubHTTPClient,
			})
			if err != nil {
				return vcsWiring{}, fmt.Errorf("init gitlab codeowners auditor: %w", err)
			}
			*policyStore = &vcs.AuditingPolicyLoader{
				Inner:   *policyStore,
				Auditor: auditor,
			}
		}

		var poster *vcs.GitLabNotePoster
		if glTok != "" {
			poster, err = vcs.NewGitLabNotePoster(cfg.VCSBaseURL, glTok, cfg.NoteHeaderTitle, pubHTTPClient)
			if err != nil {
				return vcsWiring{}, fmt.Errorf("init gitlab note poster: %w", err)
			}
		}

		return vcsWiring{
			provider:   baseVCS,
			poller:     gl,
			digest:     gl,
			reverter:   gl,
			commenter:  gl,
			notePoster: poster,
			httpClient: pubHTTPClient,
		}, nil

	case "github":
		gh, err := vcs.NewGitHubProvider(vcs.GitHubConfig{
			BaseURL: cfg.VCSBaseURL,
			Token:   os.Getenv("CONVERGE_GITHUB_TOKEN"),
		})
		if err != nil {
			return vcsWiring{}, fmt.Errorf("init github provider: %w", err)
		}
		return vcsWiring{
			commenter: gh,
			provider: vcs.NewRateLimitedVCSProvider(gh, vcs.RateLimitConfig{
				ProviderName:      "github",
				RequestsPerSecond: 10,
				Burst:             20,
				MaxRetries:        3,
				OnRequest:         metricsReg.IncVCSRequest,
			}),
			poller:   gh,
			digest:   gh,
			reverter: gh,
		}, nil
	default:
		return vcsWiring{}, nil
	}
}

func initGitOps(cfg WorkerConfig, vcsHTTPClient *http.Client) (storage.TarballStager, inspector.BranchPusher, error) {
	gitBase := strings.TrimRight(strings.TrimSpace(cfg.GitBaseURL), "/")
	if gitBase != "" {
		repoURLFor := func(repoPath string) string {
			return gitBase + "/" + strings.TrimPrefix(strings.TrimSuffix(repoPath, ".git"), "/") + ".git"
		}
		gitAuth := resolveGitHTTPAuthHeader(
			cfg.VCSProvider,
			os.Getenv("CONVERGE_GIT_AUTH_HEADER"),
			os.Getenv("CONVERGE_GITLAB_TOKEN"),
			os.Getenv("CONVERGE_GITHUB_TOKEN"),
		)
		return storage.GitArchiveTarballStagerWithAuth(repoURLFor, gitAuth), &inspector.LocalGitBranchPusher{
			RepoURLFor:     repoURLFor,
			HTTPAuthHeader: gitAuth,
		}, nil
	}

	switch strings.ToLower(strings.TrimSpace(cfg.VCSProvider)) {
	case "gitlab":
		if tok := strings.TrimSpace(os.Getenv("CONVERGE_GITLAB_TOKEN")); tok != "" {
			glCfg := vcs.GitLabConfig{BaseURL: cfg.VCSBaseURL, Token: tok, HTTPClient: vcsHTTPClient}
			stager, err := vcs.NewGitLabArchiveStager(glCfg)
			if err != nil {
				return nil, nil, fmt.Errorf("init gitlab http stager: %w", err)
			}
			pusher, err := vcs.NewGitLabCommitPusher(glCfg)
			if err != nil {
				return nil, nil, fmt.Errorf("init gitlab http pusher: %w", err)
			}
			return stager, pusher, nil
		}
	case "github":
		if tok := strings.TrimSpace(os.Getenv("CONVERGE_GITHUB_TOKEN")); tok != "" {
			ghCfg := vcs.GitHubConfig{BaseURL: cfg.VCSBaseURL, Token: tok}
			stager, err := vcs.NewGitHubArchiveStager(ghCfg)
			if err != nil {
				return nil, nil, fmt.Errorf("init github http stager: %w", err)
			}
			pusher, err := vcs.NewGitHubCommitPusher(ghCfg)
			if err != nil {
				return nil, nil, fmt.Errorf("init github http pusher: %w", err)
			}
			return stager, pusher, nil
		}
	}
	return nil, nil, nil
}

func initStorageAndInspector(
	cfg WorkerConfig,
	acts *activities.Activities,
	stageTarball storage.TarballStager,
	branchPusher inspector.BranchPusher,
	startHTTP func(label, addr string, handler http.Handler),
) (*storage.S3Store, janitor.SweepFunc, error) {
	var fetcher inspector.PatchFetcher
	var s3Store *storage.S3Store
	var sweepFn janitor.SweepFunc

	switch {
	case strings.TrimSpace(cfg.S3Endpoint) != "":
		s3, err := storage.NewS3Store(storage.S3Config{
			Endpoint:        cfg.S3Endpoint,
			Bucket:          cfg.S3Bucket,
			Region:          cfg.S3Region,
			Prefix:          cfg.S3Prefix,
			AccessKeyID:     os.Getenv("CONVERGE_S3_ACCESS_KEY_ID"),
			SecretAccessKey: os.Getenv("CONVERGE_S3_SECRET_ACCESS_KEY"),
			StageTarball:    stageTarball,
		})
		if err != nil {
			return nil, nil, fmt.Errorf("init s3 artifact storage: %w", err)
		}
		acts.Store = s3
		fetcher = s3
		s3Store = s3
		sweepFn = s3.SweepExpiredObjects

	case strings.TrimSpace(cfg.GCSBucket) != "":
		gcsStore, err := storage.NewGCSStore(storage.GCSConfig{
			Bucket:              cfg.GCSBucket,
			Prefix:              cfg.GCSPrefix,
			BaseURL:             cfg.GCSBaseURL,
			IAMBaseURL:          cfg.GCSIAMBaseURL,
			ServiceAccountEmail: cfg.GCSSAEmail,
			StageTarball:        stageTarball,
		})
		if err != nil {
			return nil, nil, fmt.Errorf("init gcs workload identity storage: %w", err)
		}
		acts.Store = gcsStore
		fetcher = gcsStore
		sweepFn = gcsStore.SweepExpiredObjects

	case strings.TrimSpace(cfg.StorageDir) != "":
		baseURL := strings.TrimRight(strings.TrimSpace(cfg.StoragePublicURL), "/")
		if baseURL == "" && strings.TrimSpace(cfg.StorageAddr) != "" {
			baseURL = "http://" + cfg.StorageAddr
		}
		store, err := storage.NewSignedLocalStore(storage.Config{
			BaseURL:       baseURL,
			RootDir:       cfg.StorageDir,
			SigningSecret: os.Getenv("CONVERGE_STORAGE_SECRET"),
			StageTarball:  stageTarball,
		})
		if err != nil {
			return nil, nil, fmt.Errorf("init artifact storage: %w", err)
		}
		acts.Store = store
		fetcher = store
		if strings.TrimSpace(cfg.StorageAddr) != "" {
			startHTTP("storage", cfg.StorageAddr, store)
		}
	}

	if fetcher != nil {
		if glPusher, ok := branchPusher.(*vcs.GitLabCommitPusher); ok {
			glPusher.WithPatchFetcher(fetcher)
		}
		if replacer, ok := branchPusher.(converge.BranchReplacer); ok {
			acts.BranchReplacer = replacer
		}
		acts.Inspector = &inspector.PatchInspector{
			Fetcher:             fetcher,
			Pusher:              branchPusher,
			DiffRules:           inspector.DefaultDiffContentRules(),
			BlockOnDiffRuleHits: true,
		}
	}
	return s3Store, sweepFn, nil
}

func initSandbox(
	cfg WorkerConfig,
	acts *activities.Activities,
	sweeper *janitor.CompositeSweeper,
	budgetStore *egress.NonceBudgetStore,
	signingKey string,
) error {
	nonceLookup := budgetStore.NonceForRun
	if signingKey != "" {
		nonceLookup = func(runID string) (string, bool) {
			tok := egress.SignNonce(signingKey, runID, time.Now().UTC().Add(time.Hour))
			return tok, tok != ""
		}
	}

	switch {
	case strings.TrimSpace(cfg.DivergeAPIServer) != "":
		egressBase := strings.TrimRight(strings.TrimSpace(cfg.EgressPublicURL), "/")
		if egressBase == "" && strings.TrimSpace(cfg.EgressAddr) != "" {
			egressBase = "http://" + cfg.EgressAddr
		}
		var (
			tokenFile  string
			caCertFile string
			k8sClient  *http.Client
		)
		if cloudauth.IsInClusterAPIServer(cfg.DivergeAPIServer) {
			if _, statErr := os.Stat("/var/run/secrets/kubernetes.io/serviceaccount/token"); statErr == nil {
				tokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
			}
			if _, statErr := os.Stat("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"); statErr == nil {
				caCertFile = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
			}
		} else if strings.TrimSpace(os.Getenv("CONVERGE_K8S_TOKEN")) == "" {
			k8sClient = cloudauth.NewWorkloadIdentityClient(cloudauth.MetadataServerTokenProvider(nil))
		}
		var proxySelector map[string]string
		if app := strings.TrimSpace(cfg.DivergeEgressProxyApp); app != "" {
			proxySelector = map[string]string{"app.kubernetes.io/name": app}
		}
		exec, err := sandbox.NewDivergeAgentTaskExecutor(sandbox.DivergeAgentTaskConfig{
			APIServerURL:           cfg.DivergeAPIServer,
			Namespace:              cfg.DivergeNamespace,
			BearerToken:            os.Getenv("CONVERGE_K8S_TOKEN"),
			TokenFile:              tokenFile,
			CACertFile:             caCertFile,
			HTTPClient:             k8sClient,
			PoolRef:                cfg.DivergePoolRef,
			TemplateRef:            cfg.DivergeTemplateRef,
			RuntimeClassName:       cfg.DivergeRuntime,
			Image:                  cfg.DivergeImage,
			EgressBaseURL:          egressBase,
			NonceLookup:            nonceLookup,
			UseSecretEnv:           cfg.DivergeUseSecretEnv,
			EnableNetworkProfile:   cfg.DivergeEnableNetworkProfile,
			EgressProxyNamespace:   cfg.DivergeEgressProxyNamespace,
			EgressProxyPodSelector: proxySelector,
			AllowedEgressCIDRs:     parseCSV(cfg.DivergeAllowedEgressCIDRs),
			UseWatch:               true,
		})
		if err != nil {
			return fmt.Errorf("init diverge AgentTask executor: %w", err)
		}
		acts.Sandbox = exec
		sweeper.SandboxesFn = exec.SweepOrphanAgentTasks

	case strings.TrimSpace(cfg.SandboxEndpoint) != "":
		rem, err := sandbox.NewRemoteSandboxExecutor(sandbox.RemoteSandboxConfig{
			Endpoint:    cfg.SandboxEndpoint,
			BearerToken: os.Getenv("CONVERGE_SANDBOX_TOKEN"),
		})
		if err != nil {
			return fmt.Errorf("init remote sandbox executor: %w", err)
		}
		acts.Sandbox = rem

	default:
		acts.Sandbox = sandbox.NewCommandSandboxExecutor(sandbox.CommandSandboxConfig{
			NonceLookup: nonceLookup,
		})
	}
	return nil
}

func initAuditor(cfg WorkerConfig, acts *activities.Activities, s3Store *storage.S3Store) (interface{ Close() error }, error) {
	switch {
	case strings.TrimSpace(cfg.AuditFile) != "":
		var (
			archiver activities.AuditArchiver
			closer   interface{ Close() error }
			err      error
		)
		if strings.EqualFold(strings.TrimSpace(cfg.AuditFormat), "proto") {
			archiver, closer, err = audit.NewProtoFileArchiver(cfg.AuditFile)
		} else {
			archiver, closer, err = audit.NewFileArchiver(cfg.AuditFile)
		}
		if err != nil {
			return nil, fmt.Errorf("open audit archive: %w", err)
		}
		acts.Auditor = archiver
		return closer, nil

	case strings.TrimSpace(cfg.AuditGCSBucket) != "":
		gcsArchiver, err := audit.NewGCSWORMArchiver(audit.GCSWORMConfig{
			Bucket:  cfg.AuditGCSBucket,
			Prefix:  cfg.AuditPrefix,
			BaseURL: cfg.AuditGCSBaseURL,
		})
		if err != nil {
			return nil, fmt.Errorf("init gcs worm audit archiver: %w", err)
		}
		acts.Auditor = gcsArchiver

	case strings.TrimSpace(cfg.AuditS3Prefix) != "" && s3Store != nil:
		s3Archiver, err := audit.NewS3AuditArchiver(s3Store, cfg.AuditS3Prefix, nil)
		if err != nil {
			return nil, fmt.Errorf("init s3 worm audit archiver: %w", err)
		}
		acts.Auditor = s3Archiver
	}
	return nil, nil
}

func initEgressListener(
	cfg WorkerConfig,
	metricsReg *metrics.Registry,
	budgetStore *egress.NonceBudgetStore,
	signingKey string,
	startHTTP func(label, addr string, handler http.Handler),
) error {
	if strings.TrimSpace(cfg.EgressAddr) == "" {
		return nil
	}
	upURL, _ := url.Parse(strings.TrimSpace(cfg.EgressUpstream))
	upstreamKey := os.Getenv("CONVERGE_UPSTREAM_API_KEY")
	allowedPrefixes := []string{"/proxy/google/", "/proxy/anthropic/", "/v1beta/", "/v1/"}

	if signingKey != "" {
		handler, err := egress.NewStatelessProxy(egress.StatelessProxyConfig{
			UpstreamURL:         upURL,
			UpstreamAPIKey:      upstreamKey,
			SigningKey:          signingKey,
			AllowedPathPrefixes: allowedPrefixes,
			OnRequest:           metricsReg.IncEgressRequest,
		})
		if err != nil {
			return fmt.Errorf("init stateless egress proxy: %w", err)
		}
		startHTTP("egress", cfg.EgressAddr, handler)
		return nil
	}

	proxy, err := egress.NewProxy(egress.ProxyConfig{
		UpstreamURL:         upURL,
		UpstreamAPIKey:      upstreamKey,
		AllowedPathPrefixes: allowedPrefixes,
		Store:               budgetStore,
		OnRequest:           metricsReg.IncEgressRequest,
	})
	if err != nil {
		return fmt.Errorf("init egress proxy: %w", err)
	}
	startHTTP("egress", cfg.EgressAddr, proxy)
	return nil
}

func composeJanitorSweeps(fns ...janitor.SweepFunc) janitor.SweepFunc {
	return func(ctx context.Context, req activities.JanitorSweepRequest) (activities.JanitorSweepResult, error) {
		var combined activities.JanitorSweepResult
		for _, fn := range fns {
			if fn == nil {
				continue
			}
			res, err := fn(ctx, req)
			combined.Scanned += res.Scanned
			combined.Cleaned += res.Cleaned
			combined.Skipped += res.Skipped
			combined.Targets = append(combined.Targets, res.Targets...)
			if err != nil {
				return combined, err
			}
		}
		return combined, nil
	}
}

func healthOKHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func registerHealthAndMetrics(mux *http.ServeMux, metricsHandler http.Handler) {
	mux.Handle("/metrics", metricsHandler)
	mux.HandleFunc("/healthz", healthOKHandler)
	mux.HandleFunc("/readyz", healthOKHandler)
	mux.HandleFunc("/livez", healthOKHandler)
}

func resolveGitHTTPAuthHeader(vcsProvider, explicitHeader, gitlabToken, githubToken string) string {
	if trimmed := strings.TrimSpace(explicitHeader); trimmed != "" {
		return trimmed
	}
	switch strings.ToLower(strings.TrimSpace(vcsProvider)) {
	case "gitlab":
		if tok := strings.TrimSpace(gitlabToken); tok != "" {
			return "Basic " + base64.StdEncoding.EncodeToString([]byte("oauth2:"+tok))
		}
	case "github":
		if tok := strings.TrimSpace(githubToken); tok != "" {
			return "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+tok))
		}
	}
	return ""
}

func parseCSVList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func buildStaticTokenAuthenticator(token string, residencyCfg *residency.Config, regionsEnv string) *auth.StaticTokenAuthenticator {
	staticAuth := auth.NewStaticTokenAuthenticator(token)
	regions := parseCSVList(regionsEnv)
	if len(regions) == 0 && residencyCfg != nil && residencyCfg.Mode == residency.ModeSovereignCell {
		for _, r := range residencyCfg.Auth.AllowedPrincipalRegions {
			if trimmed := strings.TrimSpace(r); trimmed != "" {
				regions = append(regions, trimmed)
			}
		}
		if len(regions) == 0 {
			if cell := strings.TrimSpace(residencyCfg.CellRegion); cell != "" {
				regions = []string{cell}
			}
		}
	}
	if len(regions) > 0 {
		staticAuth.Template = &auth.Principal{
			ID:             "static-service",
			Kind:           auth.PrincipalService,
			Channel:        auth.ChannelService,
			AuthMode:       "static-token",
			GlobalRoles:    []string{"platform-admin"},
			AllowedRegions: regions,
		}
	}
	return staticAuth
}

func firstEnv(names ...string) string {
	for _, name := range names {
		if v := strings.TrimSpace(os.Getenv(name)); v != "" {
			return v
		}
	}
	return ""
}

func parseEnvDuration(name string) (time.Duration, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid %s %q: %w", name, raw, err)
	}
	return d, nil
}

func parseEnvInt(name string) (int, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid %s %q: %w", name, raw, err)
	}
	return n, nil
}

func parseEnvBool(name string) (bool, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return false, nil
	}
	b, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("invalid %s %q: %w", name, raw, err)
	}
	return b, nil
}

func parseScopesEnv(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n'
	})
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if trimmed := strings.TrimSpace(f); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func loadWebBFFServerConfigFromEnv(flagHMACSecret string) (auth.WebBFFServerConfig, error) {
	sessionMaxTTL, err := parseEnvDuration("WEB_BFF_SESSION_MAX_TTL")
	if err != nil {
		return auth.WebBFFServerConfig{}, err
	}
	sessionIdleTTL, err := parseEnvDuration("WEB_BFF_SESSION_IDLE_TTL")
	if err != nil {
		return auth.WebBFFServerConfig{}, err
	}
	valkeyDialTimeout, err := parseEnvDuration("VALKEY_DIAL_TIMEOUT")
	if err != nil {
		return auth.WebBFFServerConfig{}, err
	}
	valkeyIOTimeout, err := parseEnvDuration("VALKEY_IO_TIMEOUT")
	if err != nil {
		return auth.WebBFFServerConfig{}, err
	}
	valkeyMaxIdle, err := parseEnvInt("VALKEY_MAX_IDLE_CONNS")
	if err != nil {
		return auth.WebBFFServerConfig{}, err
	}
	valkeyTLS, err := parseEnvBool("VALKEY_TLS_ENABLED")
	if err != nil {
		return auth.WebBFFServerConfig{}, err
	}

	hmacSecret := strings.TrimSpace(flagHMACSecret)
	if hmacSecret == "" {
		hmacSecret = firstEnv("GATEWAY_HMAC_SECRET", "CONVERGE_GATEWAY_HMAC_SECRET")
	}

	return auth.WebBFFServerConfig{
		ListenAddr:               firstEnv("WEB_BFF_LISTEN_ADDR"),
		HealthAddr:               firstEnv("WEB_BFF_HEALTH_ADDR"),
		PublicOrigin:             firstEnv("WEB_BFF_PUBLIC_ORIGIN"),
		Issuer:                   firstEnv("WEB_BFF_OIDC_ISSUER", "WEB_BFF_ISSUER"),
		AuthorizationURL:         firstEnv("WEB_BFF_OIDC_AUTHORIZATION_URL", "WEB_BFF_AUTHORIZATION_URL"),
		TokenURL:                 firstEnv("WEB_BFF_OIDC_TOKEN_URL", "WEB_BFF_TOKEN_URL"),
		UserInfoURL:              firstEnv("WEB_BFF_OIDC_USERINFO_URL", "WEB_BFF_USERINFO_URL"),
		JWKSURL:                  firstEnv("WEB_BFF_OIDC_JWKS_URL", "WEB_BFF_JWKS_URL"),
		ClientID:                 firstEnv("WEB_BFF_OIDC_CLIENT_ID", "WEB_BFF_CLIENT_ID"),
		ClientSecret:             firstEnv("WEB_BFF_OIDC_CLIENT_SECRET", "WEB_BFF_CLIENT_SECRET"),
		ClientSecretFile:         firstEnv("WEB_BFF_OIDC_CLIENT_SECRET_FILE", "WEB_BFF_CLIENT_SECRET_FILE"),
		Scopes:                   parseScopesEnv(firstEnv("WEB_BFF_OIDC_SCOPES", "WEB_BFF_SCOPES")),
		PasskeyACRValues:         firstEnv("WEB_BFF_PASSKEY_ACR_VALUES"),
		RolesClaim:               firstEnv("WEB_BFF_ROLES_CLAIM"),
		RegionsClaim:             firstEnv("WEB_BFF_REGIONS_CLAIM"),
		DefaultRegions:           parseCSV(firstEnv("WEB_BFF_DEFAULT_REGIONS")),
		SessionMaxTTL:            sessionMaxTTL,
		SessionIdleTTL:           sessionIdleTTL,
		UIUpstreamURL:            firstEnv("WEB_BFF_UI_UPSTREAM_URL"),
		APIUpstreamURL:           firstEnv("WEB_BFF_API_UPSTREAM_URL"),
		HMACSecret:               hmacSecret,
		HMACSecretFile:           firstEnv("GATEWAY_HMAC_SECRET_FILE"),
		TokenEncKey:              firstEnv("WEB_BFF_TOKEN_ENC_KEY"),
		TokenEncKeyFile:          firstEnv("WEB_BFF_TOKEN_ENC_KEY_FILE"),
		ExtraStripHeaderPrefixes: parseCSV(firstEnv("WEB_BFF_STRIP_HEADER_PREFIXES")),
		Valkey: auth.ValkeyConfig{
			Addr:              firstEnv("VALKEY_ADDR"),
			Username:          firstEnv("VALKEY_USERNAME"),
			Password:          os.Getenv("VALKEY_PASSWORD"),
			PasswordFile:      firstEnv("VALKEY_PASSWORD_FILE"),
			TLSEnabled:        valkeyTLS,
			TLSCAFile:         firstEnv("VALKEY_TLS_CA_FILE"),
			TLSClientCertFile: firstEnv("VALKEY_TLS_CLIENT_CERT_FILE"),
			TLSClientKeyFile:  firstEnv("VALKEY_TLS_CLIENT_KEY_FILE"),
			TLSServerName:     firstEnv("VALKEY_TLS_SERVER_NAME"),
			DialTimeout:       valkeyDialTimeout,
			IOTimeout:         valkeyIOTimeout,
			MaxIdleConns:      valkeyMaxIdle,
		},
	}, nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "converge-worker: %v\n", err)
		os.Exit(1)
	}
}
