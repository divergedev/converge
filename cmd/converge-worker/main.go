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
	"strings"
	"syscall"
	"time"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/audit"
	convergeclient "github.com/divergedev/converge/pkg/client"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/egress"
	"github.com/divergedev/converge/pkg/inspector"
	"github.com/divergedev/converge/pkg/janitor"
	"github.com/divergedev/converge/pkg/metrics"
	"github.com/divergedev/converge/pkg/policy"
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
	TemporalAddress   string
	TemporalNamespace string
	TaskQueue         string
	PolicyFile        string
	ControlFlagsFile  string
	WebhookAddr       string
	AuditFile         string
	StorageDir        string
	StorageAddr       string
	StoragePublicURL  string
	EgressAddr        string
	EgressPublicURL   string
	EgressUpstream    string
	VCSProvider       string
	VCSBaseURL        string
	GitBaseURL        string
	SandboxEndpoint   string
	MetricsAddr       string
	DivergeAPIServer  string
	DivergeNamespace  string
	DivergePoolRef    string
	DivergeRuntime    string
	DivergeImage      string
	S3Endpoint        string
	S3Bucket          string
	S3Region          string
	S3Prefix          string
	JanitorInterval   time.Duration
	JanitorMaxAge     time.Duration
	JanitorScheduleID string
	ValidateOnly      bool
}

// ParseFlags parses worker CLI flags into a WorkerConfig.
func ParseFlags(args []string) (WorkerConfig, error) {
	cfg := WorkerConfig{
		TemporalAddress:   client.DefaultHostPort,
		TemporalNamespace: client.DefaultNamespace,
		TaskQueue:         "converge-control-plane",
	}
	fs := flag.NewFlagSet("converge-worker", flag.ContinueOnError)
	fs.StringVar(&cfg.TemporalAddress, "temporal-address", cfg.TemporalAddress, "Temporal frontend host:port")
	fs.StringVar(&cfg.TemporalNamespace, "temporal-namespace", cfg.TemporalNamespace, "Temporal namespace")
	fs.StringVar(&cfg.TaskQueue, "task-queue", cfg.TaskQueue, "Temporal task queue name")
	fs.StringVar(&cfg.PolicyFile, "policy-file", "", "Path to JSON repository policy file")
	fs.StringVar(&cfg.ControlFlagsFile, "control-flags-file", "", "Path to JSON control flags file")
	fs.StringVar(&cfg.WebhookAddr, "webhook-addr", "", "Optional HTTP listen address for webhook router and /healthz")
	fs.StringVar(&cfg.AuditFile, "audit-file", "", "Optional NDJSON path for hash-chained audit archive")
	fs.StringVar(&cfg.StorageDir, "storage-dir", "", "Root directory for HMAC-signed artifact storage")
	fs.StringVar(&cfg.StorageAddr, "storage-addr", "", "Optional HTTP listen address for signed artifact storage")
	fs.StringVar(&cfg.StoragePublicURL, "storage-public-url", "", "Optional externally reachable base URL for local storage listener (defaults to http://<storage-addr>)")
	fs.StringVar(&cfg.EgressAddr, "egress-addr", "", "Optional HTTP listen address for opaque-nonce LLM egress proxy")
	fs.StringVar(&cfg.EgressPublicURL, "egress-public-url", "", "Optional externally reachable base URL for LLM egress proxy (defaults to http://<egress-addr>)")
	fs.StringVar(&cfg.EgressUpstream, "egress-upstream", "", "Upstream HTTP(S) base URL for LLM egress proxy")
	fs.StringVar(&cfg.VCSProvider, "vcs-provider", "", "Optional VCS adapter (gitlab|github)")
	fs.StringVar(&cfg.VCSBaseURL, "vcs-base-url", "", "VCS API base URL (required for gitlab)")
	fs.StringVar(&cfg.GitBaseURL, "git-base-url", "", "Optional Git clone/push HTTP(S) base URL (defaults to vcs-base-url)")
	fs.StringVar(&cfg.SandboxEndpoint, "sandbox-endpoint", "", "Optional remote zero-credential sandbox executor HTTP(S) URL")
	fs.StringVar(&cfg.MetricsAddr, "metrics-addr", "", "Optional HTTP listen address for Prometheus /metrics and /healthz")
	fs.StringVar(&cfg.DivergeAPIServer, "diverge-api-server", "", "Optional Kubernetes API base URL for Diverge AgentTask sandboxes")
	fs.StringVar(&cfg.DivergeNamespace, "diverge-namespace", "factory-sandboxes", "Kubernetes namespace for Diverge AgentTask sandboxes")
	fs.StringVar(&cfg.DivergePoolRef, "diverge-pool-ref", "", "Optional SandboxWarmPool name for Diverge AgentTask")
	fs.StringVar(&cfg.DivergeRuntime, "diverge-runtime-class", "", "Optional Kubernetes RuntimeClassName for Diverge AgentTask (e.g. gvisor)")
	fs.StringVar(&cfg.DivergeImage, "diverge-image", "", "Optional sandbox container image override for Diverge AgentTask")
	fs.StringVar(&cfg.S3Endpoint, "s3-endpoint", "", "Optional S3-compatible or GCS XML Interop endpoint URL for artifact storage")
	fs.StringVar(&cfg.S3Bucket, "s3-bucket", "", "Optional bucket name for S3-compatible artifact storage")
	fs.StringVar(&cfg.S3Region, "s3-region", "us-east-1", "Region for S3 SigV4 presigned URLs")
	fs.StringVar(&cfg.S3Prefix, "s3-prefix", "", "Optional object key prefix for S3-compatible artifact storage")
	fs.DurationVar(&cfg.JanitorInterval, "janitor-interval", 0, "Optional recurring interval to auto-bootstrap JanitorWorkflow Temporal schedule (e.g. 6h)")
	fs.DurationVar(&cfg.JanitorMaxAge, "janitor-max-age", 24*time.Hour, "Maximum artifact/CR age used by auto-bootstrapped JanitorWorkflow schedule")
	fs.StringVar(&cfg.JanitorScheduleID, "janitor-schedule-id", "converge-janitor", "Temporal schedule ID for auto-bootstrapped JanitorWorkflow")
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
	if strings.TrimSpace(c.EgressAddr) != "" {
		if !isValidHTTPURL(c.EgressUpstream) {
			return errors.New("valid HTTP(S) egress-upstream is required when egress-addr is set")
		}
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
	if strings.TrimSpace(c.SandboxEndpoint) != "" && !isValidHTTPURL(c.SandboxEndpoint) {
		return errors.New("sandbox-endpoint must be a valid HTTP(S) URL")
	}
	if strings.TrimSpace(c.GitBaseURL) != "" && !isValidHTTPURL(c.GitBaseURL) {
		return errors.New("git-base-url must be a valid HTTP(S) URL")
	}
	if strings.TrimSpace(c.DivergeAPIServer) != "" && !isValidHTTPURL(c.DivergeAPIServer) {
		return errors.New("diverge-api-server must be a valid HTTP(S) URL")
	}
	if strings.TrimSpace(c.StoragePublicURL) != "" && !isValidHTTPURL(c.StoragePublicURL) {
		return errors.New("storage-public-url must be a valid HTTP(S) URL")
	}
	if strings.TrimSpace(c.EgressPublicURL) != "" && !isValidHTTPURL(c.EgressPublicURL) {
		return errors.New("egress-public-url must be a valid HTTP(S) URL")
	}
	if strings.TrimSpace(c.S3Endpoint) != "" || strings.TrimSpace(c.S3Bucket) != "" {
		if !isValidHTTPURL(c.S3Endpoint) {
			return errors.New("s3-endpoint must be a valid HTTP(S) URL")
		}
		if strings.TrimSpace(c.S3Bucket) == "" {
			return errors.New("s3-bucket must not be empty when s3-endpoint is set")
		}
	}
	if c.JanitorInterval < 0 {
		return errors.New("janitor-interval must not be negative")
	}
	if c.JanitorInterval > 0 && c.JanitorMaxAge <= 0 {
		return errors.New("janitor-max-age must be positive when janitor-interval is set")
	}
	return nil
}

func isValidHTTPURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

func run(ctx context.Context, args []string) error {
	cfg, err := ParseFlags(args)
	if err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	var policyStore *policy.Store
	if strings.TrimSpace(cfg.PolicyFile) != "" {
		policyStore, err = policy.LoadFromFile(cfg.PolicyFile)
		if err != nil {
			return fmt.Errorf("load policy file: %w", err)
		}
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

	metricsReg := metrics.NewRegistry()
	budgetStore := egress.NewNonceBudgetStore()
	webhookResolver := webhook.NewTemporalWorkflowResolver(c, cfg.TemporalNamespace)
	janitorSweeper := &janitor.CompositeSweeper{
		StorageRootDir: cfg.StorageDir,
	}
	acts := &activities.Activities{
		Budget: budgetStore,
		Control: policy.FileControlFlagsProvider{
			Path:                cfg.ControlFlagsFile,
			FailClosedOnMissing: cfg.ControlFlagsFile != "",
		},
		Janitor: janitorSweeper,
		OnAudit: func(rec activities.AuditRecord) {
			metricsReg.IncRunOutcome(rec.Outcome)
		},
		OnDraftOpened: webhookResolver.Bind,
	}
	if policyStore != nil {
		acts.Policy = policyStore
	}

	switch strings.ToLower(strings.TrimSpace(cfg.VCSProvider)) {
	case "gitlab":
		gl, err := vcs.NewGitLabProvider(vcs.GitLabConfig{
			BaseURL: cfg.VCSBaseURL,
			Token:   os.Getenv("CONVERGE_GITLAB_TOKEN"),
		})
		if err != nil {
			return fmt.Errorf("init gitlab provider: %w", err)
		}
		acts.VCS = vcs.NewRateLimitedVCSProvider(gl, vcs.RateLimitConfig{
			ProviderName:      "gitlab",
			RequestsPerSecond: 10,
			Burst:             20,
			MaxRetries:        3,
			OnRequest:         metricsReg.IncVCSRequest,
		})
		acts.Poller = gl
		acts.Digest = gl
	case "github":
		gh, err := vcs.NewGitHubProvider(vcs.GitHubConfig{
			BaseURL: cfg.VCSBaseURL,
			Token:   os.Getenv("CONVERGE_GITHUB_TOKEN"),
		})
		if err != nil {
			return fmt.Errorf("init github provider: %w", err)
		}
		acts.VCS = vcs.NewRateLimitedVCSProvider(gh, vcs.RateLimitConfig{
			ProviderName:      "github",
			RequestsPerSecond: 10,
			Burst:             20,
			MaxRetries:        3,
			OnRequest:         metricsReg.IncVCSRequest,
		})
		acts.Poller = gh
		acts.Digest = gh
	}

	switch {
	case strings.TrimSpace(cfg.DivergeAPIServer) != "":
		egressBase := strings.TrimRight(strings.TrimSpace(cfg.EgressPublicURL), "/")
		if egressBase == "" && strings.TrimSpace(cfg.EgressAddr) != "" {
			egressBase = "http://" + cfg.EgressAddr
		}
		var tokenFile, caCertFile string
		if _, statErr := os.Stat("/var/run/secrets/kubernetes.io/serviceaccount/token"); statErr == nil {
			tokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
		}
		if _, statErr := os.Stat("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"); statErr == nil {
			caCertFile = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
		}
		exec, err := sandbox.NewDivergeAgentTaskExecutor(sandbox.DivergeAgentTaskConfig{
			APIServerURL:     cfg.DivergeAPIServer,
			Namespace:        cfg.DivergeNamespace,
			BearerToken:      os.Getenv("CONVERGE_K8S_TOKEN"),
			TokenFile:        tokenFile,
			CACertFile:       caCertFile,
			PoolRef:          cfg.DivergePoolRef,
			RuntimeClassName: cfg.DivergeRuntime,
			Image:            cfg.DivergeImage,
			EgressBaseURL:    egressBase,
			NonceLookup:      budgetStore.NonceForRun,
		})
		if err != nil {
			return fmt.Errorf("init diverge AgentTask executor: %w", err)
		}
		acts.Sandbox = exec
		janitorSweeper.SandboxesFn = exec.SweepOrphanAgentTasks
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
		var sb converge.SandboxExecutor = sandbox.NewCommandSandboxExecutor(sandbox.CommandSandboxConfig{
			NonceLookup: budgetStore.NonceForRun,
		})
		acts.Sandbox = sb
	}

	if strings.TrimSpace(cfg.AuditFile) != "" {
		archiver, closer, err := audit.NewFileArchiver(cfg.AuditFile)
		if err != nil {
			return fmt.Errorf("open audit archive: %w", err)
		}
		defer func() { _ = closer.Close() }()
		acts.Auditor = archiver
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

	gitBase := strings.TrimRight(strings.TrimSpace(cfg.GitBaseURL), "/")
	var (
		repoURLFor   func(string) string
		stageTarball storage.TarballStager
		branchPusher inspector.BranchPusher
	)
	if gitBase != "" {
		repoURLFor = func(repoPath string) string {
			return gitBase + "/" + strings.TrimPrefix(strings.TrimSuffix(repoPath, ".git"), "/") + ".git"
		}
		gitAuth := resolveGitHTTPAuthHeader(
			cfg.VCSProvider,
			os.Getenv("CONVERGE_GIT_AUTH_HEADER"),
			os.Getenv("CONVERGE_GITLAB_TOKEN"),
			os.Getenv("CONVERGE_GITHUB_TOKEN"),
		)
		stageTarball = storage.GitArchiveTarballStagerWithAuth(repoURLFor, gitAuth)
		branchPusher = &inspector.LocalGitBranchPusher{
			RepoURLFor:     repoURLFor,
			HTTPAuthHeader: gitAuth,
		}
	} else {
		switch strings.ToLower(strings.TrimSpace(cfg.VCSProvider)) {
		case "gitlab":
			if tok := strings.TrimSpace(os.Getenv("CONVERGE_GITLAB_TOKEN")); tok != "" {
				glCfg := vcs.GitLabConfig{BaseURL: cfg.VCSBaseURL, Token: tok}
				stageTarball, err = vcs.NewGitLabArchiveStager(glCfg)
				if err != nil {
					return fmt.Errorf("init gitlab http stager: %w", err)
				}
				branchPusher, err = vcs.NewGitLabCommitPusher(glCfg)
				if err != nil {
					return fmt.Errorf("init gitlab http pusher: %w", err)
				}
			}
		case "github":
			if tok := strings.TrimSpace(os.Getenv("CONVERGE_GITHUB_TOKEN")); tok != "" {
				ghCfg := vcs.GitHubConfig{BaseURL: cfg.VCSBaseURL, Token: tok}
				stageTarball, err = vcs.NewGitHubArchiveStager(ghCfg)
				if err != nil {
					return fmt.Errorf("init github http stager: %w", err)
				}
				branchPusher, err = vcs.NewGitHubCommitPusher(ghCfg)
				if err != nil {
					return fmt.Errorf("init github http pusher: %w", err)
				}
			}
		}
	}

	if strings.TrimSpace(cfg.S3Endpoint) != "" {
		s3Store, err := storage.NewS3Store(storage.S3Config{
			Endpoint:        cfg.S3Endpoint,
			Bucket:          cfg.S3Bucket,
			Region:          cfg.S3Region,
			Prefix:          cfg.S3Prefix,
			AccessKeyID:     os.Getenv("CONVERGE_S3_ACCESS_KEY_ID"),
			SecretAccessKey: os.Getenv("CONVERGE_S3_SECRET_ACCESS_KEY"),
			StageTarball:    stageTarball,
		})
		if err != nil {
			return fmt.Errorf("init s3 artifact storage: %w", err)
		}
		acts.Store = s3Store
		janitorSweeper.DraftsFn = s3Store.SweepExpiredObjects
		acts.Inspector = &inspector.PatchInspector{
			Fetcher:             s3Store,
			Pusher:              branchPusher,
			DiffRules:           inspector.DefaultDiffContentRules(),
			BlockOnDiffRuleHits: true,
		}
	} else if strings.TrimSpace(cfg.StorageDir) != "" {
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
			return fmt.Errorf("init artifact storage: %w", err)
		}
		acts.Store = store
		acts.Inspector = &inspector.PatchInspector{
			Fetcher:             store,
			Pusher:              branchPusher,
			DiffRules:           inspector.DefaultDiffContentRules(),
			BlockOnDiffRuleHits: true,
		}
		if strings.TrimSpace(cfg.StorageAddr) != "" {
			startHTTP("storage", cfg.StorageAddr, store)
		}
	}

	if strings.TrimSpace(cfg.EgressAddr) != "" {
		upURL, _ := url.Parse(strings.TrimSpace(cfg.EgressUpstream))
		proxy, err := egress.NewProxy(egress.ProxyConfig{
			UpstreamURL:         upURL,
			UpstreamAPIKey:      os.Getenv("CONVERGE_UPSTREAM_API_KEY"),
			AllowedPathPrefixes: []string{"/v1/"},
			Store:               budgetStore,
			OnRequest:           metricsReg.IncEgressRequest,
		})
		if err != nil {
			return fmt.Errorf("init egress proxy: %w", err)
		}
		startHTTP("egress", cfg.EgressAddr, proxy)
	}

	if strings.TrimSpace(cfg.WebhookAddr) != "" {
		router := webhook.NewRouter(webhook.RouterConfig{
			GitHubSecret:   os.Getenv("CONVERGE_GITHUB_WEBHOOK_SECRET"),
			GitLabSecret:   os.Getenv("CONVERGE_GITLAB_WEBHOOK_SECRET"),
			ConvergeSecret: os.Getenv("CONVERGE_WEBHOOK_SECRET"),
			Signaler:       c,
			Resolver:       webhookResolver,
		})
		startHTTP("webhook", cfg.WebhookAddr, router)
	}

	if strings.TrimSpace(cfg.MetricsAddr) != "" {
		metricsMux := http.NewServeMux()
		metricsMux.Handle("/metrics", metricsReg)
		metricsMux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		})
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
			},
		})
		cancelSched()
		if err != nil {
			return fmt.Errorf("ensure janitor schedule: %w", err)
		}
	}

	w := sdkworker.New(c, cfg.TaskQueue, sdkworker.Options{})
	worker.Register(w, acts)
	if err := w.Start(); err != nil {
		return fmt.Errorf("start worker: %w", err)
	}
	<-ctx.Done()
	w.Stop()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, srv := range servers {
		_ = srv.Shutdown(shutdownCtx)
	}
	return nil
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

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "converge-worker: %v\n", err)
		os.Exit(1)
	}
}
