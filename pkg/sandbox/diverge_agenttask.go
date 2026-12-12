package sandbox

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
)

const (
	defaultAgentTaskNamespace              = "factory-sandboxes"
	defaultAgentTaskProvider               = "agent-sandbox"
	defaultAgentTaskTimeoutSeconds   int32 = 1800
	defaultAgentTaskTTLSeconds       int32 = 300
	defaultAgentTaskPollInterval           = 3 * time.Second
)

// DivergeAgentTaskConfig configures Kubernetes API dispatch for Diverge AgentTask CRs
// (divergedev.com/v1alpha1) running in external pushMode: "none" isolation.
type DivergeAgentTaskConfig struct {
	APIServerURL            string
	Namespace               string
	BearerToken             string
	TokenFile               string
	CACertFile              string
	HTTPClient              *http.Client
	Provider                string
	PoolRef                 string
	TemplateRef             string
	Image                   string
	RuntimeClassName        string
	TimeoutSeconds          int32
	TTLSecondsAfterFinished int32
	PollInterval            time.Duration
	EgressBaseURL           string
	NonceLookup             func(runID string) (string, bool)
	UseSecretEnv            bool
	EnableNetworkProfile    bool
	EgressProxyNamespace    string
	EgressProxyPodSelector  map[string]string
	AllowedEgressCIDRs      []string
	OnHeartbeat             func(phase string)
	Now                     func() time.Time
}

// DivergeAgentTaskExecutor submits, monitors, and reaps divergedev.com/v1alpha1 AgentTask CRs
// over the Kubernetes REST API using pure Go stdlib with zero controller/VCS secrets.
type DivergeAgentTaskExecutor struct {
	apiServer              string
	namespace              string
	bearerToken            string
	tokenFile              string
	client                 *http.Client
	provider               string
	poolRef                string
	templateRef            string
	image                  string
	runtimeClass           string
	timeoutSec             int32
	ttlSec                 int32
	pollInterval           time.Duration
	egressBase             string
	nonceLookup            func(runID string) (string, bool)
	useSecretEnv           bool
	enableNetworkProfile   bool
	egressProxyNamespace   string
	egressProxyPodSelector map[string]string
	allowedEgressCIDRs     []string
	onHeartbeat            func(phase string)
	now                    func() time.Time
}

// NewDivergeAgentTaskExecutor validates cfg and builds a DivergeAgentTaskExecutor.
func NewDivergeAgentTaskExecutor(cfg DivergeAgentTaskConfig) (*DivergeAgentTaskExecutor, error) {
	rawURL := strings.TrimRight(strings.TrimSpace(cfg.APIServerURL), "/")
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("diverge APIServerURL must be a valid HTTP(S) URL")
	}

	hc := cfg.HTTPClient
	if hc == nil {
		tr := &http.Transport{}
		if strings.TrimSpace(cfg.CACertFile) != "" {
			pemBytes, err := os.ReadFile(cfg.CACertFile)
			if err != nil {
				return nil, fmt.Errorf("read CACertFile %q: %w", cfg.CACertFile, err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pemBytes) {
				return nil, fmt.Errorf("parse PEM certificates in %q", cfg.CACertFile)
			}
			tr.TLSClientConfig = &tls.Config{
				RootCAs:    pool,
				MinVersion: tls.VersionTLS12,
			}
		}
		hc = &http.Client{
			Timeout:   30 * time.Second,
			Transport: tr,
		}
	}

	ns := strings.TrimSpace(cfg.Namespace)
	if ns == "" {
		ns = defaultAgentTaskNamespace
	}
	prov := strings.TrimSpace(cfg.Provider)
	if prov == "" {
		prov = defaultAgentTaskProvider
	}
	timeout := cfg.TimeoutSeconds
	if timeout <= 0 {
		timeout = defaultAgentTaskTimeoutSeconds
	}
	ttl := cfg.TTLSecondsAfterFinished
	if ttl <= 0 {
		ttl = defaultAgentTaskTTLSeconds
	}
	poll := cfg.PollInterval
	if poll <= 0 {
		poll = defaultAgentTaskPollInterval
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	var selectorCopy map[string]string
	if len(cfg.EgressProxyPodSelector) > 0 {
		selectorCopy = make(map[string]string, len(cfg.EgressProxyPodSelector))
		for k, v := range cfg.EgressProxyPodSelector {
			selectorCopy[k] = v
		}
	}
	var cidrsCopy []string
	if len(cfg.AllowedEgressCIDRs) > 0 {
		cidrsCopy = append([]string(nil), cfg.AllowedEgressCIDRs...)
	}

	return &DivergeAgentTaskExecutor{
		apiServer:              rawURL,
		namespace:              ns,
		bearerToken:            strings.TrimSpace(cfg.BearerToken),
		tokenFile:              strings.TrimSpace(cfg.TokenFile),
		client:                 hc,
		provider:               prov,
		poolRef:                strings.TrimSpace(cfg.PoolRef),
		templateRef:            strings.TrimSpace(cfg.TemplateRef),
		image:                  strings.TrimSpace(cfg.Image),
		runtimeClass:           strings.TrimSpace(cfg.RuntimeClassName),
		timeoutSec:             timeout,
		ttlSec:                 ttl,
		pollInterval:           poll,
		egressBase:             strings.TrimRight(strings.TrimSpace(cfg.EgressBaseURL), "/"),
		nonceLookup:            cfg.NonceLookup,
		useSecretEnv:           cfg.UseSecretEnv,
		enableNetworkProfile:   cfg.EnableNetworkProfile,
		egressProxyNamespace:   strings.TrimSpace(cfg.EgressProxyNamespace),
		egressProxyPodSelector: selectorCopy,
		allowedEgressCIDRs:     cidrsCopy,
		onHeartbeat:            cfg.OnHeartbeat,
		now:                    nowFn,
	}, nil
}

type envVarJSON struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type agentTaskManifest struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Name              string            `json:"name"`
		Namespace         string            `json:"namespace,omitempty"`
		Labels            map[string]string `json:"labels,omitempty"`
		CreationTimestamp string            `json:"creationTimestamp,omitempty"`
	} `json:"metadata"`
	Spec struct {
		Objective               string `json:"objective"`
		OrchestrationMode       string `json:"orchestrationMode"`
		TTLSecondsAfterFinished *int32 `json:"ttlSecondsAfterFinished,omitempty"`
		Repository              struct {
			PushMode       string `json:"pushMode"`
			TarballURL     string `json:"tarballURL,omitempty"`
			BaseSHA        string `json:"baseSHA,omitempty"`
			UploadPatchURL string `json:"uploadPatchURL,omitempty"`
			UploadMetaURL  string `json:"uploadMetaURL,omitempty"`
		} `json:"repository"`
		Sandbox struct {
			Provider               string            `json:"provider,omitempty"`
			PoolRef                string            `json:"poolRef,omitempty"`
			TemplateRef            string            `json:"templateRef,omitempty"`
			Image                  string            `json:"image,omitempty"`
			RuntimeClassName       string            `json:"runtimeClassName,omitempty"`
			EphemeralWorkspace     bool              `json:"ephemeralWorkspace,omitempty"`
			TimeoutSeconds         int32             `json:"timeoutSeconds,omitempty"`
			Env                    []envVarJSON      `json:"env,omitempty"`
			SecretEnv              map[string]string `json:"secretEnv,omitempty"`
			NetworkProfile         string            `json:"networkProfile,omitempty"`
			EgressProxyNamespace   string            `json:"egressProxyNamespace,omitempty"`
			EgressProxyPodSelector map[string]string `json:"egressProxyPodSelector,omitempty"`
			AllowedEgressCIDRs     []string          `json:"allowedEgressCIDRs,omitempty"`
		} `json:"sandbox"`
	} `json:"spec"`
	Status struct {
		Phase             string `json:"phase,omitempty"`
		Message           string `json:"message,omitempty"`
		ExitCode          *int32 `json:"exitCode,omitempty"`
		TerminationReason string `json:"terminationReason,omitempty"`
		Artifacts         *struct {
			PatchSHA256 string `json:"patchSha256,omitempty"`
			MetaSHA256  string `json:"metaSha256,omitempty"`
		} `json:"artifacts,omitempty"`
	} `json:"status,omitempty"`
}

type agentTaskList struct {
	Items []agentTaskManifest `json:"items"`
}

// Execute creates an isolated external AgentTask CR (pushMode: "none", ephemeralWorkspace: true),
// polls until Completed or Failed, and deletes the CR cleanly if ctx is cancelled.
func (e *DivergeAgentTaskExecutor) Execute(ctx context.Context, req converge.SandboxRequest) (converge.SandboxResult, error) {
	if strings.TrimSpace(req.RunID) == "" {
		return converge.SandboxResult{}, errors.New("sandbox request requires RunID")
	}

	name := agentTaskName(req.RunID)
	cr := e.buildManifest(name, req)
	started := e.now()

	statusCode, _, err := e.doK8sJSON(ctx, http.MethodPost, e.collectionURL(), cr, nil)
	if err != nil && statusCode != http.StatusConflict {
		return converge.SandboxResult{}, fmt.Errorf("create AgentTask %s: %w", name, err)
	}

	objectURL := e.itemURL(name)
	for {
		var cur agentTaskManifest
		if _, _, err := e.doK8sJSON(ctx, http.MethodGet, objectURL, nil, &cur); err != nil {
			if ctx.Err() != nil {
				e.bestEffortDelete(objectURL)
				return converge.SandboxResult{DurationMS: e.now().Sub(started).Milliseconds()}, ctx.Err()
			}
			return converge.SandboxResult{DurationMS: e.now().Sub(started).Milliseconds()}, fmt.Errorf("poll AgentTask %s: %w", name, err)
		}

		if e.onHeartbeat != nil && cur.Status.Phase != "" {
			e.onHeartbeat(cur.Status.Phase)
		}

		durationMS := e.now().Sub(started).Milliseconds()
		var patchSHA string
		if cur.Status.Artifacts != nil {
			patchSHA = cur.Status.Artifacts.PatchSHA256
		}
		switch cur.Status.Phase {
		case "Completed":
			exitCode := 0
			if cur.Status.ExitCode != nil {
				exitCode = int(*cur.Status.ExitCode)
			}
			return converge.SandboxResult{
				ExitCode:          exitCode,
				TerminationReason: cur.Status.TerminationReason,
				PatchSHA256:       patchSHA,
				PatchURI:          relativeObjectKey(req.UploadPatchURL),
				MetaURI:           relativeObjectKey(req.UploadMetaURL),
				DurationMS:        durationMS,
			}, nil
		case "Failed":
			msg := strings.TrimSpace(cur.Status.Message)
			if msg == "" {
				msg = "execution failed"
			}
			exitCode := 1
			if cur.Status.ExitCode != nil && *cur.Status.ExitCode != 0 {
				exitCode = int(*cur.Status.ExitCode)
			}
			return converge.SandboxResult{
				ExitCode:          exitCode,
				TerminationReason: cur.Status.TerminationReason,
				PatchSHA256:       patchSHA,
				DurationMS:        durationMS,
			}, fmt.Errorf("diverge AgentTask %s failed: %s", name, msg)
		}

		timer := time.NewTimer(e.pollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			e.bestEffortDelete(objectURL)
			return converge.SandboxResult{DurationMS: e.now().Sub(started).Milliseconds()}, ctx.Err()
		case <-timer.C:
		}
	}
}

// SweepOrphanAgentTasks implements janitor.SweepFunc by listing Converge-managed AgentTask CRs
// and deleting instances older than req.MaxAge when req.DryRun is false.
func (e *DivergeAgentTaskExecutor) SweepOrphanAgentTasks(ctx context.Context, req activities.JanitorSweepRequest) (activities.JanitorSweepResult, error) {
	listURL := e.collectionURL() + "?labelSelector=" + url.QueryEscape("converge.divergedev.io/managed=true")
	var list agentTaskList
	if _, _, err := e.doK8sJSON(ctx, http.MethodGet, listURL, nil, &list); err != nil {
		return activities.JanitorSweepResult{}, fmt.Errorf("list AgentTasks: %w", err)
	}

	maxAge := req.MaxAge
	if maxAge <= 0 {
		maxAge = 2 * time.Hour
	}
	cutoff := e.now().Add(-maxAge)

	var out activities.JanitorSweepResult
	for _, item := range list.Items {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		out.Scanned++
		createdAt, err := time.Parse(time.RFC3339, item.Metadata.CreationTimestamp)
		if err != nil || !createdAt.Before(cutoff) {
			out.Skipped++
			continue
		}
		out.Cleaned++
		out.Targets = append(out.Targets, e.namespace+"/"+item.Metadata.Name)
		if !req.DryRun {
			if status, _, delErr := e.doK8sJSON(ctx, http.MethodDelete, e.itemURL(item.Metadata.Name), nil, nil); delErr != nil && status != http.StatusNotFound {
				return out, fmt.Errorf("delete orphan AgentTask %s: %w", item.Metadata.Name, delErr)
			}
		}
	}
	return out, nil
}

func (e *DivergeAgentTaskExecutor) buildManifest(name string, req converge.SandboxRequest) agentTaskManifest {
	var cr agentTaskManifest
	cr.APIVersion = "divergedev.com/v1alpha1"
	cr.Kind = "AgentTask"
	cr.Metadata.Name = name
	cr.Metadata.Namespace = e.namespace
	cr.Metadata.Labels = map[string]string{
		"converge.divergedev.io/managed": "true",
		"converge.divergedev.io/role":    "sandbox",
	}

	obj := strings.TrimSpace(req.Command)
	if obj == "" {
		obj = "execute converge sandbox task"
	}
	ttl := e.ttlSec
	cr.Spec.Objective = obj
	cr.Spec.OrchestrationMode = "external"
	cr.Spec.TTLSecondsAfterFinished = &ttl

	cr.Spec.Repository.PushMode = "none"
	cr.Spec.Repository.TarballURL = req.TarballURL
	cr.Spec.Repository.BaseSHA = req.BaseSHA
	cr.Spec.Repository.UploadPatchURL = req.UploadPatchURL
	cr.Spec.Repository.UploadMetaURL = req.UploadMetaURL

	usesTemplate := e.poolRef != "" || e.templateRef != ""
	cr.Spec.Sandbox.Provider = e.provider
	cr.Spec.Sandbox.PoolRef = e.poolRef
	cr.Spec.Sandbox.TemplateRef = e.templateRef
	if !usesTemplate {
		cr.Spec.Sandbox.Image = e.image
		cr.Spec.Sandbox.RuntimeClassName = e.runtimeClass
		cr.Spec.Sandbox.EphemeralWorkspace = true
	}
	cr.Spec.Sandbox.TimeoutSeconds = e.timeoutSec
	if e.enableNetworkProfile {
		if req.CodemodOnly {
			cr.Spec.Sandbox.NetworkProfile = "airgapped-codemod"
		} else {
			cr.Spec.Sandbox.NetworkProfile = "egress-proxy-only"
		}
		cr.Spec.Sandbox.EgressProxyNamespace = e.egressProxyNamespace
		cr.Spec.Sandbox.EgressProxyPodSelector = e.egressProxyPodSelector
		cr.Spec.Sandbox.AllowedEgressCIDRs = e.allowedEgressCIDRs
	}

	envs := []envVarJSON{
		{Name: "CONVERGE_RUN_ID", Value: req.RunID},
		{Name: "CONVERGE_CODEMOD_ONLY", Value: fmt.Sprintf("%t", req.CodemodOnly)},
	}
	if req.Driver != "" {
		envs = append(envs, envVarJSON{Name: "CONVERGE_DRIVER", Value: req.Driver})
	}
	if req.Model != "" {
		envs = append(envs, envVarJSON{Name: "CONVERGE_MODEL", Value: req.Model})
	}
	if strings.TrimSpace(req.Command) != "" {
		envs = append(envs, envVarJSON{Name: "CONVERGE_COMMAND", Value: req.Command})
	}
	if e.egressBase != "" && e.nonceLookup != nil {
		if nonce, ok := e.nonceLookup(req.RunID); ok && nonce != "" {
			envs = append(envs, envVarJSON{Name: "CONVERGE_EGRESS_URL", Value: e.egressBase})
			if e.useSecretEnv && !usesTemplate {
				cr.Spec.Sandbox.SecretEnv = map[string]string{
					"CONVERGE_EGRESS_TOKEN": nonce,
				}
			} else {
				envs = append(envs, envVarJSON{Name: "CONVERGE_EGRESS_TOKEN", Value: nonce})
			}
		}
	}
	cr.Spec.Sandbox.Env = envs
	return cr
}

func (e *DivergeAgentTaskExecutor) collectionURL() string {
	return fmt.Sprintf("%s/apis/divergedev.com/v1alpha1/namespaces/%s/agenttasks", e.apiServer, url.PathEscape(e.namespace))
}

func (e *DivergeAgentTaskExecutor) itemURL(name string) string {
	return e.collectionURL() + "/" + url.PathEscape(name)
}

func (e *DivergeAgentTaskExecutor) bestEffortDelete(objectURL string) {
	delCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _, _ = e.doK8sJSON(delCtx, http.MethodDelete, objectURL, nil, nil)
}

func (e *DivergeAgentTaskExecutor) authToken() (string, error) {
	if e.bearerToken != "" {
		return e.bearerToken, nil
	}
	if e.tokenFile != "" {
		raw, err := os.ReadFile(e.tokenFile)
		if err != nil {
			return "", fmt.Errorf("read token file %q: %w", e.tokenFile, err)
		}
		return strings.TrimSpace(string(raw)), nil
	}
	return "", nil
}

func (e *DivergeAgentTaskExecutor) doK8sJSON(ctx context.Context, method, endpoint string, body interface{}, out interface{}) (int, []byte, error) {
	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if tok, err := e.authToken(); err != nil {
		return 0, nil, err
	} else if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	resp, err := e.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, respBytes, fmt.Errorf("kubernetes API HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	if out != nil && len(bytes.TrimSpace(respBytes)) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return resp.StatusCode, respBytes, err
		}
	}
	return resp.StatusCode, respBytes, nil
}

func agentTaskName(runID string) string {
	var b strings.Builder
	b.WriteString("converge-")
	lastDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(runID)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > len("converge-") {
			b.WriteByte('-')
			lastDash = true
		}
		if b.Len() >= 63 {
			break
		}
	}
	s := strings.TrimRight(b.String(), "-")
	if s == "converge" {
		return "converge-task"
	}
	return s
}
