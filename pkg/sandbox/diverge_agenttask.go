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
	defaultAgentTaskNamespace            = "factory-sandboxes"
	defaultAgentTaskProvider             = "agent-sandbox"
	defaultAgentTaskTimeoutSeconds int32 = 1800
	defaultAgentTaskTTLSeconds     int32 = 300
	defaultAgentTaskPollInterval         = 3 * time.Second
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
	ProgressSinkBaseURL     string
	NonceLookup             func(runID string) (string, bool)
	DispatchNonceLookup     func(runID string, dispatchSeq int) (string, bool)
	UseSecretEnv            bool
	EnableNetworkProfile    bool
	RequirePatchSHA256      bool
	EgressProxyNamespace    string
	EgressProxyPodSelector  map[string]string
	AllowedEgressCIDRs      []string
	CacheVolumes            []CacheVolumeConfig
	Preview                 *PreviewConfig
	PriorityClasses         map[converge.Priority]string
	UseWatch                bool
	OnHeartbeat             func(phase string)
	Now                     func() time.Time
}

// CacheVolumeConfig configures a PVC cache mount on an inline AgentTask sandbox.
type CacheVolumeConfig struct {
	Name      string
	ClaimName string
	MountPath string
	SubPath   string
	ReadOnly  *bool
}

// PreviewConfig enables an ephemeral Diverge preview Environment for holdout verification.
type PreviewConfig struct {
	Enabled bool
	Service string
	Image   string
	Port    int32
	Branch  string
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
	progressSinkBase       string
	nonceLookup            func(runID string) (string, bool)
	dispatchNonceLookup    func(runID string, dispatchSeq int) (string, bool)
	useSecretEnv           bool
	enableNetworkProfile   bool
	egressProxyNamespace   string
	egressProxyPodSelector map[string]string
	allowedEgressCIDRs     []string
	cacheVolumes           []CacheVolumeConfig
	preview                *PreviewConfig
	priorityClasses        map[converge.Priority]string
	useWatch               bool
	requirePatchSHA256     bool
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
	var cacheCopy []CacheVolumeConfig
	if len(cfg.CacheVolumes) > 0 {
		cacheCopy = append([]CacheVolumeConfig(nil), cfg.CacheVolumes...)
	}
	var previewCopy *PreviewConfig
	if cfg.Preview != nil {
		cp := *cfg.Preview
		previewCopy = &cp
	}
	var priorityClassesCopy map[converge.Priority]string
	if len(cfg.PriorityClasses) > 0 {
		priorityClassesCopy = make(map[converge.Priority]string, len(cfg.PriorityClasses))
		for k, v := range cfg.PriorityClasses {
			if trimmed := strings.TrimSpace(v); trimmed != "" {
				priorityClassesCopy[k] = trimmed
			}
		}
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
		progressSinkBase:       strings.TrimRight(strings.TrimSpace(cfg.ProgressSinkBaseURL), "/"),
		nonceLookup:            cfg.NonceLookup,
		dispatchNonceLookup:    cfg.DispatchNonceLookup,
		useSecretEnv:           cfg.UseSecretEnv,
		enableNetworkProfile:   cfg.EnableNetworkProfile,
		egressProxyNamespace:   strings.TrimSpace(cfg.EgressProxyNamespace),
		egressProxyPodSelector: selectorCopy,
		allowedEgressCIDRs:     cidrsCopy,
		cacheVolumes:           cacheCopy,
		preview:                previewCopy,
		priorityClasses:        priorityClassesCopy,
		useWatch:               cfg.UseWatch,
		requirePatchSHA256:     cfg.RequirePatchSHA256,
		onHeartbeat:            cfg.OnHeartbeat,
		now:                    nowFn,
	}, nil
}

type envVarJSON struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cacheVolumeJSON struct {
	Name      string `json:"name"`
	ClaimName string `json:"claimName"`
	MountPath string `json:"mountPath"`
	SubPath   string `json:"subPath,omitempty"`
	ReadOnly  *bool  `json:"readOnly,omitempty"`
}

type previewSpecJSON struct {
	Enabled bool   `json:"enabled"`
	Service string `json:"service,omitempty"`
	Image   string `json:"image,omitempty"`
	Port    int32  `json:"port,omitempty"`
	Branch  string `json:"branch,omitempty"`
}

type agentTaskManifest struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Name              string            `json:"name"`
		Namespace         string            `json:"namespace,omitempty"`
		ResourceVersion   string            `json:"resourceVersion,omitempty"`
		Labels            map[string]string `json:"labels,omitempty"`
		CreationTimestamp string            `json:"creationTimestamp,omitempty"`
	} `json:"metadata"`
	Spec struct {
		Objective               string `json:"objective"`
		OrchestrationMode       string `json:"orchestrationMode"`
		MaxIterations           int32  `json:"maxIterations,omitempty"`
		Interrupt               string `json:"interrupt,omitempty"`
		TTLSecondsAfterFinished *int32 `json:"ttlSecondsAfterFinished,omitempty"`
		Repository              struct {
			PushMode            string `json:"pushMode"`
			TarballURL          string `json:"tarballURL,omitempty"`
			BaseSHA             string `json:"baseSHA,omitempty"`
			UploadPatchURL      string `json:"uploadPatchURL,omitempty"`
			UploadMetaURL       string `json:"uploadMetaURL,omitempty"`
			UploadCheckpointURL string `json:"uploadCheckpointURL,omitempty"`
		} `json:"repository"`
		Preview *previewSpecJSON `json:"preview,omitempty"`
		Sandbox struct {
			Provider               string            `json:"provider,omitempty"`
			PoolRef                string            `json:"poolRef,omitempty"`
			TemplateRef            string            `json:"templateRef,omitempty"`
			Image                  string            `json:"image,omitempty"`
			RuntimeClassName       string            `json:"runtimeClassName,omitempty"`
			PriorityClassName      string            `json:"priorityClassName,omitempty"`
			EphemeralWorkspace           bool              `json:"ephemeralWorkspace,omitempty"`
			AutomountServiceAccountToken *bool             `json:"automountServiceAccountToken,omitempty"`
			ReadOnlyRootFilesystem       *bool             `json:"readOnlyRootFilesystem,omitempty"`
			TimeoutSeconds               int32             `json:"timeoutSeconds,omitempty"`
			Env                    []envVarJSON      `json:"env,omitempty"`
			SecretEnv              map[string]string `json:"secretEnv,omitempty"`
			NetworkProfile         string            `json:"networkProfile,omitempty"`
			EgressProxyNamespace   string            `json:"egressProxyNamespace,omitempty"`
			EgressProxyPodSelector map[string]string `json:"egressProxyPodSelector,omitempty"`
			AllowedEgressCIDRs     []string          `json:"allowedEgressCIDRs,omitempty"`
			CacheVolumes           []cacheVolumeJSON `json:"cacheVolumes,omitempty"`
		} `json:"sandbox"`
	} `json:"spec"`
	Status struct {
		Phase                  string `json:"phase,omitempty"`
		Message                string `json:"message,omitempty"`
		ExitCode               *int32 `json:"exitCode,omitempty"`
		TerminationReason      string `json:"terminationReason,omitempty"`
		PreviewEnvironmentName string `json:"previewEnvironmentName,omitempty"`
		PreviewURL             string `json:"previewURL,omitempty"`
		Artifacts              *struct {
			PatchSHA256      string `json:"patchSha256,omitempty"`
			MetaSHA256       string `json:"metaSha256,omitempty"`
			CheckpointSHA256 string `json:"checkpointSha256,omitempty"`
		} `json:"artifacts,omitempty"`
	} `json:"status,omitempty"`
}

type agentTaskList struct {
	Items []agentTaskManifest `json:"items"`
}

var errWatchUnsupported = errors.New("kubernetes watch stream unsupported")

type agentTaskWatchEvent struct {
	Type   string            `json:"type"`
	Object agentTaskManifest `json:"object"`
}

var _ converge.SandboxInterrupter = (*DivergeAgentTaskExecutor)(nil)

// Interrupt patches spec.interrupt on an active AgentTask CR ("checkpoint" or "terminate")
// using a merge-patch request so the sandbox can flush wip.patch without losing /dev/termination-log.
func (e *DivergeAgentTaskExecutor) Interrupt(ctx context.Context, runID string, attempt, dispatchSeq int, mode string) error {
	if strings.TrimSpace(runID) == "" {
		return errors.New("interrupt requires RunID")
	}
	trimmedMode := strings.ToLower(strings.TrimSpace(mode))
	if trimmedMode != "checkpoint" && trimmedMode != "terminate" {
		return fmt.Errorf("unsupported interrupt mode %q (want checkpoint or terminate)", mode)
	}
	name := agentTaskNameForDispatch(runID, attempt, dispatchSeq)
	payload := map[string]any{
		"spec": map[string]any{
			"interrupt": trimmedMode,
		},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, e.itemURL(name), strings.NewReader(string(raw)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/merge-patch+json")
	req.Header.Set("Accept", "application/json")
	if tok, err := e.authToken(); err != nil {
		return err
	} else if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return fmt.Errorf("patch AgentTask %s interrupt=%s: %w", name, trimmedMode, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("patch AgentTask %s interrupt=%s HTTP %d: %s", name, trimmedMode, resp.StatusCode, strings.TrimSpace(string(bodyBytes)))
	}
	return nil
}

// Execute creates an isolated external AgentTask CR (pushMode: "none", ephemeralWorkspace: true),
// observes completion via Watch (with automatic poll fallback) or polling, and deletes the CR cleanly
// if ctx is cancelled.
func (e *DivergeAgentTaskExecutor) Execute(ctx context.Context, req converge.SandboxRequest) (converge.SandboxResult, error) {
	if strings.TrimSpace(req.RunID) == "" {
		return converge.SandboxResult{}, errors.New("sandbox request requires RunID")
	}

	name := agentTaskNameForDispatch(req.RunID, req.Attempt, req.DispatchSeq)
	cr, err := e.buildManifestChecked(name, req)
	if err != nil {
		return converge.SandboxResult{}, fmt.Errorf("build AgentTask %s: %w", name, err)
	}
	started := e.now()

	statusCode, _, err := e.doK8sJSON(ctx, http.MethodPost, e.collectionURL(), cr, nil)
	if err != nil && statusCode != http.StatusConflict {
		if ctx.Err() != nil {
			e.bestEffortDelete(e.itemURL(name))
		}
		return converge.SandboxResult{}, fmt.Errorf("create AgentTask %s: %w", name, err)
	}

	if e.useWatch {
		return e.watchLoop(ctx, name, req, started)
	}
	return e.pollLoop(ctx, name, req, started)
}

func (e *DivergeAgentTaskExecutor) watchLoop(ctx context.Context, name string, req converge.SandboxRequest, started time.Time) (converge.SandboxResult, error) {
	objectURL := e.itemURL(name)
	var resourceVersion string
	for {
		res, nextRV, done, err := e.watchOnce(ctx, name, resourceVersion, req, started)
		if nextRV != "" {
			resourceVersion = nextRV
		}
		if done {
			return res, err
		}
		if err == nil {
			if ctx.Err() != nil {
				e.bestEffortDelete(objectURL)
				return converge.SandboxResult{DurationMS: e.now().Sub(started).Milliseconds()}, ctx.Err()
			}
			converge.RecordSandboxPhase(ctx, "Watching")
			if e.onHeartbeat != nil {
				e.onHeartbeat("Watching")
			}
			continue
		}
		if ctx.Err() != nil {
			e.bestEffortDelete(objectURL)
			return converge.SandboxResult{DurationMS: e.now().Sub(started).Milliseconds()}, ctx.Err()
		}
		// Fall back seamlessly to polling if watch is unsupported or a transient proxy drop occurs.
		return e.pollLoop(ctx, name, req, started)
	}
}

func (e *DivergeAgentTaskExecutor) watchOnce(ctx context.Context, name, resourceVersion string, req converge.SandboxRequest, started time.Time) (converge.SandboxResult, string, bool, error) {
	watchURL := e.collectionURL() + "?watch=true&timeoutSeconds=60&fieldSelector=" + url.QueryEscape("metadata.name="+name)
	if resourceVersion != "" {
		watchURL += "&resourceVersion=" + url.QueryEscape(resourceVersion)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, watchURL, nil)
	if err != nil {
		return converge.SandboxResult{}, resourceVersion, false, err
	}
	httpReq.Header.Set("Accept", "application/json")
	if tok, err := e.authToken(); err != nil {
		return converge.SandboxResult{}, resourceVersion, false, err
	} else if tok != "" {
		httpReq.Header.Set("Authorization", "Bearer "+tok)
	}

	var transport http.RoundTripper
	if e.client != nil {
		transport = e.client.Transport
	}
	streamClient := &http.Client{Transport: transport}
	resp, err := streamClient.Do(httpReq)
	if err != nil {
		return converge.SandboxResult{}, resourceVersion, false, err
	}
	defer func() { _ = resp.Body.Close() }()

	switch resp.StatusCode {
	case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented:
		return converge.SandboxResult{}, resourceVersion, false, errWatchUnsupported
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return converge.SandboxResult{}, resourceVersion, false, fmt.Errorf("kubernetes watch HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(bodyBytes)))
	}

	dec := json.NewDecoder(resp.Body)
	lastRV := resourceVersion
	for {
		var ev agentTaskWatchEvent
		if err := dec.Decode(&ev); err != nil {
			if errors.Is(err, io.EOF) {
				return converge.SandboxResult{}, lastRV, false, nil
			}
			return converge.SandboxResult{}, lastRV, false, err
		}
		if rv := strings.TrimSpace(ev.Object.Metadata.ResourceVersion); rv != "" {
			lastRV = rv
		}
		if ev.Type == "ERROR" {
			return converge.SandboxResult{}, lastRV, false, errWatchUnsupported
		}
		if ev.Object.Status.Phase != "" {
			converge.RecordSandboxPhase(ctx, ev.Object.Status.Phase)
			if e.onHeartbeat != nil {
				e.onHeartbeat(ev.Object.Status.Phase)
			}
		}
		if res, done, termErr := e.evaluateTerminalState(name, &ev.Object, req, started); done {
			return res, lastRV, true, termErr
		}
	}
}

func (e *DivergeAgentTaskExecutor) pollLoop(ctx context.Context, name string, req converge.SandboxRequest, started time.Time) (converge.SandboxResult, error) {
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

		if cur.Status.Phase != "" {
			converge.RecordSandboxPhase(ctx, cur.Status.Phase)
			if e.onHeartbeat != nil {
				e.onHeartbeat(cur.Status.Phase)
			}
		}
		if res, done, termErr := e.evaluateTerminalState(name, &cur, req, started); done {
			return res, termErr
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

func (e *DivergeAgentTaskExecutor) evaluateTerminalState(name string, cur *agentTaskManifest, req converge.SandboxRequest, started time.Time) (converge.SandboxResult, bool, error) {
	durationMS := e.now().Sub(started).Milliseconds()
	var patchSHA, checkpointSHA string
	if cur.Status.Artifacts != nil {
		patchSHA = cur.Status.Artifacts.PatchSHA256
		checkpointSHA = cur.Status.Artifacts.CheckpointSHA256
	}
	switch cur.Status.Phase {
	case "Checkpointed":
		exitCode := 143
		if cur.Status.ExitCode != nil {
			exitCode = int(*cur.Status.ExitCode)
		}
		return converge.SandboxResult{
			ExitCode:          exitCode,
			TerminationReason: cur.Status.TerminationReason,
			Checkpointed:      true,
			CheckpointURI:     artifactRefOrURLKey(req.UploadCheckpointRef, req.UploadCheckpointURL),
			CheckpointSHA256:  checkpointSHA,
			PatchSHA256:       patchSHA,
			PreviewURL:        cur.Status.PreviewURL,
			PatchURI:          artifactRefOrURLKey(req.UploadPatchRef, req.UploadPatchURL),
			MetaURI:           artifactRefOrURLKey(req.UploadMetaRef, req.UploadMetaURL),
			DurationMS:        durationMS,
		}, true, nil
	case "Completed":
		exitCode := 0
		if cur.Status.ExitCode != nil {
			exitCode = int(*cur.Status.ExitCode)
		}
		if e.requirePatchSHA256 && exitCode == 0 && strings.TrimSpace(req.UploadPatchURL) != "" && strings.TrimSpace(patchSHA) == "" {
			return converge.SandboxResult{
				ExitCode:          exitCode,
				TerminationReason: cur.Status.TerminationReason,
				DurationMS:        durationMS,
			}, true, fmt.Errorf("diverge AgentTask %s completed without status.artifacts.patchSha256", name)
		}
		return converge.SandboxResult{
			ExitCode:          exitCode,
			TerminationReason: cur.Status.TerminationReason,
			PatchSHA256:       patchSHA,
			PreviewURL:        cur.Status.PreviewURL,
			PatchURI:          artifactRefOrURLKey(req.UploadPatchRef, req.UploadPatchURL),
			MetaURI:           artifactRefOrURLKey(req.UploadMetaRef, req.UploadMetaURL),
			DurationMS:        durationMS,
		}, true, nil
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
			PreviewURL:        cur.Status.PreviewURL,
			DurationMS:        durationMS,
		}, true, fmt.Errorf("diverge AgentTask %s failed: %s", name, msg)
	default:
		return converge.SandboxResult{}, false, nil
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

func (e *DivergeAgentTaskExecutor) buildManifestChecked(name string, req converge.SandboxRequest) (agentTaskManifest, error) {
	if !req.CodemodOnly && strings.TrimSpace(req.PreverifyCmd) != "" {
		if err := converge.ValidateSandboxPreverifyCmd(req.PreverifyCmd); err != nil {
			return agentTaskManifest{}, err
		}
	}
	return e.buildManifest(name, req), nil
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
	if req.CodemodOnly {
		cr.Spec.MaxIterations = 1
	}
	cr.Spec.TTLSecondsAfterFinished = &ttl

	cr.Spec.Repository.PushMode = "none"
	cr.Spec.Repository.TarballURL = req.TarballURL
	cr.Spec.Repository.BaseSHA = req.BaseSHA
	cr.Spec.Repository.UploadPatchURL = req.UploadPatchURL
	cr.Spec.Repository.UploadMetaURL = req.UploadMetaURL
	cr.Spec.Repository.UploadCheckpointURL = req.UploadCheckpointURL

	poolRef := strings.TrimSpace(req.PoolRef)
	if poolRef == "" {
		poolRef = e.poolRef
	}
	usesTemplate := poolRef != "" || e.templateRef != ""
	cr.Spec.Sandbox.Provider = e.provider
	cr.Spec.Sandbox.PoolRef = poolRef
	cr.Spec.Sandbox.TemplateRef = e.templateRef
	automountSA := false
	readOnlyRoot := true
	cr.Spec.Sandbox.AutomountServiceAccountToken = &automountSA
	cr.Spec.Sandbox.ReadOnlyRootFilesystem = &readOnlyRoot
	if !usesTemplate {
		cr.Spec.Sandbox.Image = e.image
		cr.Spec.Sandbox.RuntimeClassName = e.runtimeClass
		cr.Spec.Sandbox.EphemeralWorkspace = true
		if len(e.cacheVolumes) > 0 {
			vols := make([]cacheVolumeJSON, 0, len(e.cacheVolumes))
			for _, cv := range e.cacheVolumes {
				v := cacheVolumeJSON(cv)
				if v.ReadOnly == nil {
					ro := true
					v.ReadOnly = &ro
				}
				vols = append(vols, v)
			}
			cr.Spec.Sandbox.CacheVolumes = vols
		}
	}
	if e.preview != nil {
		p := previewSpecJSON(*e.preview)
		cr.Spec.Preview = &p
	} else {
		cr.Spec.Preview = &previewSpecJSON{Enabled: false}
	}
	cr.Spec.Sandbox.TimeoutSeconds = e.timeoutSec
	if req.Priority != converge.PriorityUnspecified {
		if pc := strings.TrimSpace(e.priorityClasses[req.Priority]); pc != "" {
			cr.Spec.Sandbox.PriorityClassName = pc
		}
	}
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
		{Name: "DIVERGE_CODEMOD_ONLY", Value: fmt.Sprintf("%t", req.CodemodOnly)},
		{Name: "GOTOOLCHAIN", Value: "local"},
	}
	if req.DispatchSeq > 0 {
		envs = append(envs, envVarJSON{Name: "CONVERGE_DISPATCH_SEQ", Value: fmt.Sprintf("%d", req.DispatchSeq)})
	}
	progressSinkURL := strings.TrimSpace(req.ProgressSinkURL)
	if progressSinkURL == "" && e.progressSinkBase != "" {
		progressSinkURL = e.progressSinkBase + "/internal/v1/sandbox-progress/" + url.PathEscape(req.RunID)
	}
	if progressSinkURL != "" {
		envs = append(envs, envVarJSON{Name: "CONVERGE_PROGRESS_SINK_URL", Value: progressSinkURL})
	}
	if req.Driver != "" {
		envs = append(envs,
			envVarJSON{Name: "CONVERGE_DRIVER", Value: req.Driver},
			envVarJSON{Name: "DIVERGE_AGENT_DRIVER", Value: req.Driver},
		)
	}
	if req.Model != "" {
		envs = append(envs,
			envVarJSON{Name: "CONVERGE_MODEL", Value: req.Model},
			envVarJSON{Name: "DIVERGE_MODEL", Value: req.Model},
		)
	}
	if cmd := strings.TrimSpace(req.Command); cmd != "" {
		envs = append(envs,
			envVarJSON{Name: "CONVERGE_COMMAND", Value: cmd},
			envVarJSON{Name: "DIVERGE_AGENT_CMD", Value: cmd},
		)
	}
	if !req.CodemodOnly && strings.TrimSpace(req.PreverifyCmd) != "" {
		preverifyTimeout := req.PreverifyTimeoutSeconds
		if preverifyTimeout <= 0 || preverifyTimeout > 180 {
			preverifyTimeout = 180
		}
		maxIter := req.PreverifyMaxIterations
		if maxIter <= 0 || maxIter > 2 {
			maxIter = 2
		}
		cr.Spec.MaxIterations = int32(maxIter)
		envs = append(envs,
			envVarJSON{Name: "DIVERGE_VERIFY_CMD", Value: strings.TrimSpace(req.PreverifyCmd)},
			envVarJSON{Name: "DIVERGE_VERIFY_TIMEOUT_SECONDS", Value: fmt.Sprintf("%d", preverifyTimeout)},
		)
	}
	if !req.CodemodOnly && e.egressBase != "" && (e.dispatchNonceLookup != nil || e.nonceLookup != nil) {
		var (
			nonce string
			ok    bool
		)
		if e.dispatchNonceLookup != nil && req.DispatchSeq > 0 {
			nonce, ok = e.dispatchNonceLookup(req.RunID, req.DispatchSeq)
		} else if e.nonceLookup != nil {
			nonce, ok = e.nonceLookup(req.RunID)
		}
		if ok && nonce != "" {
			envs = append(envs,
				envVarJSON{Name: "CONVERGE_EGRESS_URL", Value: e.egressBase},
				envVarJSON{Name: "DIVERGE_EGRESS_URL", Value: e.egressBase},
			)
			secretEnv := map[string]string{}
			setSecretOrPlainEnv := func(name, val string) {
				if e.useSecretEnv {
					secretEnv[name] = val
					return
				}
				envs = append(envs, envVarJSON{Name: name, Value: val})
			}
			setSecretOrPlainEnv("CONVERGE_EGRESS_TOKEN", nonce)
			setSecretOrPlainEnv("DIVERGE_EGRESS_TOKEN", nonce)
			if strings.EqualFold(strings.TrimSpace(req.Driver), "claude") {
				envs = append(envs, envVarJSON{Name: "ANTHROPIC_BASE_URL", Value: e.egressBase + "/proxy/anthropic"})
				setSecretOrPlainEnv("ANTHROPIC_API_KEY", nonce)
			} else {
				envs = append(envs, envVarJSON{Name: "GOOGLE_GEMINI_BASE_URL", Value: e.egressBase + "/proxy/google"})
				setSecretOrPlainEnv("GEMINI_API_KEY", nonce)
			}
			if len(secretEnv) > 0 {
				cr.Spec.Sandbox.SecretEnv = secretEnv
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

func agentTaskName(runID string, attempt int) string {
	return agentTaskNameForDispatch(runID, attempt, 0)
}

func agentTaskNameForDispatch(runID string, attempt, dispatchSeq int) string {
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
	}
	s := strings.TrimRight(b.String(), "-")
	if s == "converge" {
		s = "converge-task"
	}
	suffix := ""
	if attempt > 1 {
		suffix = fmt.Sprintf("-a%d", attempt)
	}
	if dispatchSeq > 1 {
		suffix += fmt.Sprintf("-g%d", dispatchSeq)
	}
	maxStem := 63 - len(suffix)
	if len(s) > maxStem {
		s = strings.TrimRight(s[:maxStem], "-")
	}
	if s == "" || s == "converge" {
		s = "converge-task"
		if len(s) > maxStem && maxStem > 0 {
			s = strings.TrimRight(s[:maxStem], "-")
		}
	}
	return s + suffix
}
