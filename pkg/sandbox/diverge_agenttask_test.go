package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
)

func TestDivergeAgentTaskExecutor_LifecycleAndSecurityContract(t *testing.T) {
	if _, err := NewDivergeAgentTaskExecutor(DivergeAgentTaskConfig{APIServerURL: "bad-url"}); err == nil {
		t.Fatal("expected error on invalid APIServerURL")
	}

	var (
		mu           sync.Mutex
		createdBody  map[string]interface{}
		pollCount    atomic.Int32
		conflictOnce = true
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer k8s-sa-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/apis/divergedev.com/v1alpha1/namespaces/factory-sandboxes/agenttasks":
			mu.Lock()
			_ = json.NewDecoder(r.Body).Decode(&createdBody)
			if conflictOnce {
				conflictOnce = false
				mu.Unlock()
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"reason":"AlreadyExists"}`))
				return
			}
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/apis/divergedev.com/v1alpha1/namespaces/factory-sandboxes/agenttasks/converge-"):
			n := pollCount.Add(1)
			phase := "Pending"
			if n == 2 {
				phase = "Active"
			} else if n >= 3 {
				phase = "Completed"
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"status": map[string]interface{}{
					"phase": phase,
					"artifacts": map[string]string{
						"patchSha256": "deadbeef",
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var heartbeats []string
	exec, err := NewDivergeAgentTaskExecutor(DivergeAgentTaskConfig{
		APIServerURL:           srv.URL,
		BearerToken:            "k8s-sa-tok",
		Image:                  "ghcr.io/divergedev/agent-runner:v0.35.0",
		RuntimeClassName:       "gvisor",
		PollInterval:           time.Millisecond,
		EgressBaseURL:          "http://converge-worker:8091",
		UseSecretEnv:           true,
		EnableNetworkProfile:   true,
		EgressProxyNamespace:   "platform",
		EgressProxyPodSelector: map[string]string{"app": "egress-proxy"},
		AllowedEgressCIDRs:     []string{"199.36.153.4/30"},
		NonceLookup: func(runID string) (string, bool) {
			return "nonce-" + runID, true
		},
		OnHeartbeat: func(phase string) {
			heartbeats = append(heartbeats, phase)
		},
	})
	if err != nil {
		t.Fatalf("NewDivergeAgentTaskExecutor failed: %v", err)
	}

	res, err := exec.Execute(t.Context(), converge.SandboxRequest{
		RunID:          "Run_ABC/123",
		RepoPath:       "team/svc",
		BaseSHA:        "base1",
		TarballURL:     "http://store/tarballs/run/base1.tar.gz?exp=1&sig=x",
		UploadPatchURL: "http://store/artifacts/run/patch.diff?exp=1&sig=y",
		UploadMetaURL:  "http://store/artifacts/run/meta.json?exp=1&sig=z",
		Driver:         "agy",
		Model:          "gemini-2.5-flash",
		Command:        "fix unit test",
	})
	if err != nil {
		t.Fatalf("Execute failed even with 409 attach: %v", err)
	}
	if res.ExitCode != 0 || res.PatchSHA256 != "deadbeef" || res.PatchURI != "artifacts/run/patch.diff" || res.MetaURI != "artifacts/run/meta.json" {
		t.Fatalf("unexpected SandboxResult: %+v", res)
	}
	if !slices.Equal(heartbeats, []string{"Pending", "Active", "Completed"}) {
		t.Fatalf("unexpected heartbeat phases: %v", heartbeats)
	}

	mu.Lock()
	defer mu.Unlock()
	if createdBody["apiVersion"] != "divergedev.com/v1alpha1" || createdBody["kind"] != "AgentTask" {
		t.Fatalf("unexpected GVK: %+v", createdBody)
	}
	spec := createdBody["spec"].(map[string]interface{})
	if spec["orchestrationMode"] != "external" {
		t.Fatalf("expected external orchestrationMode, got %+v", spec)
	}
	repo := spec["repository"].(map[string]interface{})
	if repo["pushMode"] != "none" || repo["baseSHA"] != "base1" {
		t.Fatalf("expected pushMode=none repository contract, got %+v", repo)
	}
	sb := spec["sandbox"].(map[string]interface{})
	if sb["ephemeralWorkspace"] != true || sb["runtimeClassName"] != "gvisor" || sb["networkProfile"] != "egress-proxy-only" {
		t.Fatalf("unexpected sandbox fields: %+v", sb)
	}
	secretEnv, _ := sb["secretEnv"].(map[string]interface{})
	if secretEnv["CONVERGE_EGRESS_TOKEN"] != "nonce-Run_ABC/123" ||
		secretEnv["DIVERGE_EGRESS_TOKEN"] != "nonce-Run_ABC/123" ||
		secretEnv["GEMINI_API_KEY"] != "nonce-Run_ABC/123" {
		t.Fatalf("expected egress/gemini nonces in secretEnv, got %+v", sb)
	}
	seenEnv := map[string]string{}
	for _, rawEnv := range sb["env"].([]interface{}) {
		m := rawEnv.(map[string]interface{})
		name, _ := m["name"].(string)
		val, _ := m["value"].(string)
		if name == "CONVERGE_EGRESS_TOKEN" || name == "DIVERGE_EGRESS_TOKEN" || name == "GEMINI_API_KEY" {
			t.Fatalf("egress/gemini token leaked to plaintext env: %+v", m)
		}
		seenEnv[name] = val
	}
	if seenEnv["DIVERGE_AGENT_CMD"] != "fix unit test" || seenEnv["CONVERGE_COMMAND"] != "fix unit test" {
		t.Fatalf("expected DIVERGE_AGENT_CMD and CONVERGE_COMMAND, got %+v", seenEnv)
	}
	if seenEnv["DIVERGE_AGENT_DRIVER"] != "agy" || seenEnv["DIVERGE_MODEL"] != "gemini-2.5-flash" || seenEnv["DIVERGE_CODEMOD_ONLY"] != "false" {
		t.Fatalf("expected canonical DIVERGE_* driver/model/codemod vars, got %+v", seenEnv)
	}
	if seenEnv["DIVERGE_EGRESS_URL"] != "http://converge-worker:8091" || seenEnv["CONVERGE_EGRESS_URL"] != "http://converge-worker:8091" {
		t.Fatalf("expected both DIVERGE_EGRESS_URL and CONVERGE_EGRESS_URL, got %+v", seenEnv)
	}
	if seenEnv["GOOGLE_GEMINI_BASE_URL"] != "http://converge-worker:8091/proxy/google" {
		t.Fatalf("expected GOOGLE_GEMINI_BASE_URL, got %+v", seenEnv)
	}
}

func TestDivergeAgentTaskExecutor_WarmPoolAndCodemodAirgapped(t *testing.T) {
	exec, err := NewDivergeAgentTaskExecutor(DivergeAgentTaskConfig{
		APIServerURL:         "https://k8s.example.invalid",
		PoolRef:              "warm-go-pool",
		Image:                "should-be-omitted",
		RuntimeClassName:     "gvisor",
		EgressBaseURL:        "http://forwarder.factory-system:8080",
		NonceLookup:          func(string) (string, bool) { return "secret-nonce", true },
		UseSecretEnv:         true,
		EnableNetworkProfile: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	cr := exec.buildManifest("converge-warm-1", converge.SandboxRequest{
		RunID:       "warm-1",
		CodemodOnly: true,
		Command:     "go fix ./...",
	})
	if cr.Spec.Sandbox.PoolRef != "warm-go-pool" {
		t.Fatalf("expected poolRef, got %+v", cr.Spec.Sandbox)
	}
	if cr.Spec.Sandbox.Image != "" || cr.Spec.Sandbox.RuntimeClassName != "" || cr.Spec.Sandbox.EphemeralWorkspace {
		t.Fatalf("expected inline pod template fields omitted when PoolRef is set, got %+v", cr.Spec.Sandbox)
	}
	if cr.Spec.Sandbox.NetworkProfile != "airgapped-codemod" {
		t.Fatalf("expected airgapped-codemod profile, got %q", cr.Spec.Sandbox.NetworkProfile)
	}
	if len(cr.Spec.Sandbox.SecretEnv) != 0 {
		t.Fatalf("codemod-only sandbox must receive zero SecretEnv nonces, got %+v", cr.Spec.Sandbox.SecretEnv)
	}
	if cr.Spec.MaxIterations != 1 {
		t.Fatalf("expected codemod MaxIterations=1, got %d", cr.Spec.MaxIterations)
	}
	var sawAgentCmd, sawCodemodFlag bool
	for _, ev := range cr.Spec.Sandbox.Env {
		if ev.Name == "DIVERGE_AGENT_CMD" && ev.Value == "go fix ./..." {
			sawAgentCmd = true
		}
		if ev.Name == "DIVERGE_CODEMOD_ONLY" && ev.Value == "true" {
			sawCodemodFlag = true
		}
		if ev.Name == "CONVERGE_EGRESS_URL" || ev.Name == "DIVERGE_EGRESS_URL" ||
			ev.Name == "CONVERGE_EGRESS_TOKEN" || ev.Name == "DIVERGE_EGRESS_TOKEN" ||
			ev.Name == "GOOGLE_GEMINI_BASE_URL" || ev.Name == "GEMINI_API_KEY" ||
			ev.Name == "ANTHROPIC_BASE_URL" || ev.Name == "ANTHROPIC_API_KEY" {
			t.Fatalf("codemod-only sandbox must receive zero egress env vars, got %+v", ev)
		}
	}
	if !sawAgentCmd || !sawCodemodFlag {
		t.Fatalf("expected DIVERGE_AGENT_CMD and DIVERGE_CODEMOD_ONLY on codemod request, got %+v", cr.Spec.Sandbox.Env)
	}

	claudeCR := exec.buildManifest("converge-claude-1", converge.SandboxRequest{
		RunID:   "claude-1",
		Driver:  "claude",
		Command: "claude -p 'fix'",
	})
	if claudeCR.Spec.Sandbox.SecretEnv["ANTHROPIC_API_KEY"] != "secret-nonce" ||
		claudeCR.Spec.Sandbox.SecretEnv["CONVERGE_EGRESS_TOKEN"] != "secret-nonce" {
		t.Fatalf("expected SecretEnv populated even when PoolRef is set, got %+v", claudeCR.Spec.Sandbox.SecretEnv)
	}
	if claudeCR.Spec.Sandbox.AutomountServiceAccountToken == nil || *claudeCR.Spec.Sandbox.AutomountServiceAccountToken {
		t.Fatalf("expected AutomountServiceAccountToken=false, got %v", claudeCR.Spec.Sandbox.AutomountServiceAccountToken)
	}
	if claudeCR.Spec.Sandbox.ReadOnlyRootFilesystem == nil || !*claudeCR.Spec.Sandbox.ReadOnlyRootFilesystem {
		t.Fatalf("expected ReadOnlyRootFilesystem=true, got %v", claudeCR.Spec.Sandbox.ReadOnlyRootFilesystem)
	}
	claudeEnv := map[string]string{}
	for _, ev := range claudeCR.Spec.Sandbox.Env {
		claudeEnv[ev.Name] = ev.Value
	}
	if claudeEnv["ANTHROPIC_BASE_URL"] != "http://forwarder.factory-system:8080/proxy/anthropic" {
		t.Fatalf("expected Anthropic proxy base URL on template claude run, got %+v", claudeEnv)
	}
	if _, leaked := claudeEnv["ANTHROPIC_API_KEY"]; leaked {
		t.Fatalf("expected ANTHROPIC_API_KEY omitted from plaintext Env when UseSecretEnv is enabled, got %+v", claudeEnv)
	}
	if claudeEnv["GOTOOLCHAIN"] != "local" {
		t.Fatalf("expected GOTOOLCHAIN=local, got %q", claudeEnv["GOTOOLCHAIN"])
	}
}

func TestDivergeAgentTaskExecutor_FailedCancelAndJanitorSweep(t *testing.T) {
	now := time.Date(2026, 12, 11, 22, 0, 0, 0, time.UTC)
	var deleted []string
	var mode string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/agenttasks"):
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && strings.Contains(r.URL.RawQuery, "labelSelector"):
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"items": []map[string]interface{}{
					{
						"metadata": map[string]string{
							"name":              "converge-old",
							"creationTimestamp": now.Add(-5 * time.Hour).Format(time.RFC3339),
						},
					},
					{
						"metadata": map[string]string{
							"name":              "converge-fresh",
							"creationTimestamp": now.Add(-10 * time.Minute).Format(time.RFC3339),
						},
					},
				},
			})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/agenttasks/"):
			phase := "Failed"
			if mode == "cancel" {
				phase = "Active"
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"status": map[string]interface{}{
					"phase":             phase,
					"message":           "oom killed",
					"exitCode":          137,
					"terminationReason": "OOMKilled",
				},
			})
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/agenttasks/"):
			parts := strings.Split(r.URL.Path, "/")
			deleted = append(deleted, parts[len(parts)-1])
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	exec, err := NewDivergeAgentTaskExecutor(DivergeAgentTaskConfig{
		APIServerURL: srv.URL,
		PollInterval: 5 * time.Millisecond,
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Failed phase returns exit code 1 + error message.
	mode = "fail"
	res, err := exec.Execute(t.Context(), converge.SandboxRequest{RunID: "fail-1", Command: "test"})
	if err == nil || !strings.Contains(err.Error(), "oom killed") || res.ExitCode != 137 || res.TerminationReason != "OOMKilled" {
		t.Fatalf("expected Failed error with exitCode=137 and OOMKilled, got res=%+v err=%v", res, err)
	}

	// Context cancellation deletes the CR.
	mode = "cancel"
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Millisecond)
	defer cancel()
	_, err = exec.Execute(ctx, converge.SandboxRequest{RunID: "cancel-1", Command: "wait"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context deadline exceeded, got %v", err)
	}
	if !slices.Contains(deleted, "converge-cancel-1") {
		t.Fatalf("expected cleanup DELETE for converge-cancel-1, deleted=%v", deleted)
	}

	// Janitor sweep DryRun vs actual Delete.
	deleted = nil
	dry, err := exec.SweepOrphanAgentTasks(t.Context(), activities.JanitorSweepRequest{MaxAge: 2 * time.Hour, DryRun: true})
	if err != nil || dry.Scanned != 2 || dry.Cleaned != 1 || dry.Skipped != 1 || len(deleted) != 0 {
		t.Fatalf("unexpected dry janitor sweep: %+v deleted=%v err=%v", dry, deleted, err)
	}
	wet, err := exec.SweepOrphanAgentTasks(t.Context(), activities.JanitorSweepRequest{MaxAge: 2 * time.Hour})
	if err != nil || wet.Cleaned != 1 || !slices.Equal(deleted, []string{"converge-old"}) {
		t.Fatalf("unexpected wet janitor sweep: %+v deleted=%v err=%v", wet, deleted, err)
	}
}

func TestDivergeAgentTaskExecutor_WatchStreamFallbackCacheAndPreview(t *testing.T) {
	t.Run("watch NDJSON stream completes with zero polling", func(t *testing.T) {
		var getPollCount atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/agenttasks"):
				w.WriteHeader(http.StatusCreated)
			case r.Method == http.MethodGet && r.URL.Query().Get("watch") == "true":
				w.Header().Set("Content-Type", "application/json")
				enc := json.NewEncoder(w)
				_ = enc.Encode(map[string]interface{}{
					"type": "ADDED",
					"object": map[string]interface{}{
						"metadata": map[string]string{"name": "converge-watch-1", "resourceVersion": "1"},
						"status":   map[string]string{"phase": "Pending"},
					},
				})
				_ = enc.Encode(map[string]interface{}{
					"type": "MODIFIED",
					"object": map[string]interface{}{
						"metadata": map[string]string{"name": "converge-watch-1", "resourceVersion": "2"},
						"status":   map[string]string{"phase": "Active"},
					},
				})
				_ = enc.Encode(map[string]interface{}{
					"type": "MODIFIED",
					"object": map[string]interface{}{
						"metadata": map[string]string{"name": "converge-watch-1", "resourceVersion": "3"},
						"status": map[string]interface{}{
							"phase":      "Completed",
							"previewURL": "https://agent-preview-watch-1.preview.invalid",
							"artifacts":  map[string]string{"patchSha256": "cafebabe"},
						},
					},
				})
			case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/agenttasks/"):
				getPollCount.Add(1)
				http.NotFound(w, r)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		var heartbeats []string
		ro := true
		exec, err := NewDivergeAgentTaskExecutor(DivergeAgentTaskConfig{
			APIServerURL: srv.URL,
			UseWatch:     true,
			CacheVolumes: []CacheVolumeConfig{
				{
					Name:      "gomod-cache",
					ClaimName: "shared-gomod-pvc",
					MountPath: "/cache/gomod",
					SubPath:   "linux-amd64",
					ReadOnly:  &ro,
				},
			},
			Preview: &PreviewConfig{
				Enabled: true,
				Service: "payments-api",
				Image:   "ghcr.io/example/payments:candidate",
				Port:    8080,
			},
			OnHeartbeat: func(phase string) {
				heartbeats = append(heartbeats, phase)
			},
		})
		if err != nil {
			t.Fatal(err)
		}

		res, err := exec.Execute(t.Context(), converge.SandboxRequest{
			RunID:          "watch-1",
			Command:        "go test ./...",
			UploadPatchURL: "https://store/artifacts/patch.diff",
			UploadMetaURL:  "https://store/artifacts/meta.json",
		})
		if err != nil {
			t.Fatalf("Execute via watch failed: %v", err)
		}
		if res.PreviewURL != "https://agent-preview-watch-1.preview.invalid" || res.PatchSHA256 != "cafebabe" {
			t.Fatalf("unexpected watch SandboxResult: %+v", res)
		}
		if !slices.Equal(heartbeats, []string{"Pending", "Active", "Completed"}) {
			t.Fatalf("unexpected watch heartbeats: %v", heartbeats)
		}
		if getPollCount.Load() != 0 {
			t.Fatalf("expected 0 fallback poll GETs on successful watch, got %d", getPollCount.Load())
		}

		cr := exec.buildManifest("converge-watch-1", converge.SandboxRequest{RunID: "watch-1", Command: "test"})
		if len(cr.Spec.Sandbox.CacheVolumes) != 1 || cr.Spec.Sandbox.CacheVolumes[0].ClaimName != "shared-gomod-pvc" {
			t.Fatalf("expected CacheVolumes in manifest, got %+v", cr.Spec.Sandbox.CacheVolumes)
		}
		if cr.Spec.Sandbox.CacheVolumes[0].ReadOnly == nil || !*cr.Spec.Sandbox.CacheVolumes[0].ReadOnly {
			t.Fatalf("expected CacheVolumes[0].ReadOnly=true, got %+v", cr.Spec.Sandbox.CacheVolumes[0].ReadOnly)
		}
		if cr.Spec.Preview == nil || !cr.Spec.Preview.Enabled || cr.Spec.Preview.Port != 8080 {
			t.Fatalf("expected Preview spec in manifest, got %+v", cr.Spec.Preview)
		}
	})

	t.Run("watch falls back to polling on HTTP 405", func(t *testing.T) {
		var pollCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/agenttasks"):
				w.WriteHeader(http.StatusCreated)
			case r.Method == http.MethodGet && r.URL.Query().Get("watch") == "true":
				http.Error(w, "watch not supported", http.StatusMethodNotAllowed)
			case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/agenttasks/"):
				pollCalls.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"status": map[string]string{"phase": "Completed"},
				})
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		exec, err := NewDivergeAgentTaskExecutor(DivergeAgentTaskConfig{
			APIServerURL: srv.URL,
			UseWatch:     true,
			PollInterval: time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := exec.Execute(t.Context(), converge.SandboxRequest{RunID: "watch-fallback", Command: "test"})
		if err != nil || res.ExitCode != 0 {
			t.Fatalf("expected fallback poll to succeed, got res=%+v err=%v", res, err)
		}
		if pollCalls.Load() != 1 {
			t.Fatalf("expected 1 fallback poll call, got %d", pollCalls.Load())
		}
	})

	t.Run("watch stream EOF emits Watching heartbeat and resumes", func(t *testing.T) {
		var watchCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/agenttasks"):
				w.WriteHeader(http.StatusCreated)
			case r.Method == http.MethodGet && r.URL.Query().Get("watch") == "true":
				w.Header().Set("Content-Type", "application/json")
				call := watchCalls.Add(1)
				enc := json.NewEncoder(w)
				if call == 1 {
					_ = enc.Encode(map[string]interface{}{
						"type": "MODIFIED",
						"object": map[string]interface{}{
							"metadata": map[string]string{"name": "converge-watch-eof", "resourceVersion": "1"},
							"status":   map[string]string{"phase": "Provisioning"},
						},
					})
					return // simulate 60s watch timeout EOF without status change
				}
				_ = enc.Encode(map[string]interface{}{
					"type": "MODIFIED",
					"object": map[string]interface{}{
						"metadata": map[string]string{"name": "converge-watch-eof", "resourceVersion": "2"},
						"status":   map[string]string{"phase": "Completed"},
					},
				})
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		var heartbeats []string
		exec, err := NewDivergeAgentTaskExecutor(DivergeAgentTaskConfig{
			APIServerURL: srv.URL,
			UseWatch:     true,
			OnHeartbeat: func(phase string) {
				heartbeats = append(heartbeats, phase)
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := exec.Execute(t.Context(), converge.SandboxRequest{RunID: "watch-eof", Command: "test"})
		if err != nil || res.ExitCode != 0 {
			t.Fatalf("expected watch EOF resume to succeed, got res=%+v err=%v", res, err)
		}
		if !slices.Equal(heartbeats, []string{"Provisioning", "Watching", "Completed"}) {
			t.Fatalf("unexpected heartbeats across watch EOF: %v", heartbeats)
		}
	})
}

func TestDivergeAgentTaskExecutor_PoolRefOverride(t *testing.T) {
	exec, err := NewDivergeAgentTaskExecutor(DivergeAgentTaskConfig{
		APIServerURL:     "https://k8s.example.invalid",
		PoolRef:          "default-pool",
		Image:            "should-be-omitted",
		RuntimeClassName: "gvisor",
		EgressBaseURL:    "http://forwarder.factory-system:8080",
		NonceLookup:      func(string) (string, bool) { return "secret-nonce", true },
		UseSecretEnv:     true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Per-request PoolRef overrides executor default PoolRef.
	overrideCR := exec.buildManifest("converge-pool-override", converge.SandboxRequest{
		RunID:   "pool-override",
		PoolRef: "  gpu-pool  ",
		Command: "go test ./...",
	})
	if overrideCR.Spec.Sandbox.PoolRef != "gpu-pool" {
		t.Fatalf("expected request PoolRef override 'gpu-pool', got %q", overrideCR.Spec.Sandbox.PoolRef)
	}
	if overrideCR.Spec.Sandbox.Image != "" || overrideCR.Spec.Sandbox.RuntimeClassName != "" || overrideCR.Spec.Sandbox.EphemeralWorkspace {
		t.Fatalf("expected inline fields omitted when PoolRef override is active, got %+v", overrideCR.Spec.Sandbox)
	}

	// Empty request PoolRef falls back to executor default PoolRef.
	fallbackCR := exec.buildManifest("converge-pool-fallback", converge.SandboxRequest{
		RunID:   "pool-fallback",
		PoolRef: "   ",
		Command: "go test ./...",
	})
	if fallbackCR.Spec.Sandbox.PoolRef != "default-pool" {
		t.Fatalf("expected fallback PoolRef 'default-pool', got %q", fallbackCR.Spec.Sandbox.PoolRef)
	}

	// Executor with no PoolRef/TemplateRef becomes template-backed when req.PoolRef is set.
	inlineExec, err := NewDivergeAgentTaskExecutor(DivergeAgentTaskConfig{
		APIServerURL:     "https://k8s.example.invalid",
		Image:            "ghcr.io/divergedev/converge-builder:v0.4.0",
		RuntimeClassName: "gvisor",
		EgressBaseURL:    "http://forwarder.factory-system:8080",
		NonceLookup:      func(string) (string, bool) { return "secret-nonce", true },
		UseSecretEnv:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	promotedCR := inlineExec.buildManifest("converge-pool-promoted", converge.SandboxRequest{
		RunID:   "pool-promoted",
		PoolRef: "warm-rust-pool",
		Command: "cargo test",
	})
	if promotedCR.Spec.Sandbox.PoolRef != "warm-rust-pool" {
		t.Fatalf("expected promoted PoolRef 'warm-rust-pool', got %q", promotedCR.Spec.Sandbox.PoolRef)
	}
	if promotedCR.Spec.Sandbox.Image != "" || promotedCR.Spec.Sandbox.RuntimeClassName != "" || promotedCR.Spec.Sandbox.EphemeralWorkspace {
		t.Fatalf("expected inline pod fields omitted when req.PoolRef promotes to template, got %+v", promotedCR.Spec.Sandbox)
	}
	if promotedCR.Spec.Sandbox.SecretEnv["GEMINI_API_KEY"] != "secret-nonce" ||
		promotedCR.Spec.Sandbox.SecretEnv["CONVERGE_EGRESS_TOKEN"] != "secret-nonce" {
		t.Fatalf("expected SecretEnv populated even when req.PoolRef promotes to template, got %+v", promotedCR.Spec.Sandbox.SecretEnv)
	}
}

func TestDivergeAgentTaskExecutor_PostCancelTriggersBestEffortDelete(t *testing.T) {
	var deleted []string
	var cancel context.CancelFunc
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/agenttasks"):
			cancel()
			http.Error(w, "gateway timeout", http.StatusGatewayTimeout)
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/agenttasks/"):
			parts := strings.Split(r.URL.Path, "/")
			deleted = append(deleted, parts[len(parts)-1])
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	exec, err := NewDivergeAgentTaskExecutor(DivergeAgentTaskConfig{
		APIServerURL: srv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}

	var ctx context.Context
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()

	_, err = exec.Execute(ctx, converge.SandboxRequest{RunID: "post-cancel-1", Command: "test"})
	if err == nil {
		t.Fatal("expected POST error when context cancelled during create")
	}
	if !slices.Contains(deleted, "converge-post-cancel-1") {
		t.Fatalf("expected bestEffortDelete for converge-post-cancel-1 after cancelled POST, deleted=%v", deleted)
	}
}

func TestAgentTaskName_AttemptIsolationAndMaxLength(t *testing.T) {
	if got := agentTaskName("Run_ABC/123", 0); got != "converge-run-abc-123" {
		t.Fatalf("attempt 0 name = %q, want converge-run-abc-123", got)
	}
	if got := agentTaskName("Run_ABC/123", 1); got != "converge-run-abc-123" {
		t.Fatalf("attempt 1 name = %q, want converge-run-abc-123", got)
	}
	if got := agentTaskName("Run_ABC/123", 2); got != "converge-run-abc-123-a2" {
		t.Fatalf("attempt 2 name = %q, want converge-run-abc-123-a2", got)
	}
	if got := agentTaskName("Run_ABC/123", 3); got != "converge-run-abc-123-a3" {
		t.Fatalf("attempt 3 name = %q, want converge-run-abc-123-a3", got)
	}

	longID := strings.Repeat("x", 80)
	longA1 := agentTaskName(longID, 1)
	if len(longA1) != 63 {
		t.Fatalf("expected long attempt 1 length 63, got %d (%q)", len(longA1), longA1)
	}
	longA2 := agentTaskName(longID, 2)
	if len(longA2) != 63 || !strings.HasSuffix(longA2, "-a2") {
		t.Fatalf("expected long attempt 2 length 63 with -a2 suffix, got len=%d (%q)", len(longA2), longA2)
	}

	// Stem that trims right on a hyphen boundary (len("converge-")+50 = 59, hyphen at index 59) must not leave "--a2".
	hyphenBoundary := strings.Repeat("a", 50) + "_" + strings.Repeat("b", 20)
	gotBoundary := agentTaskName(hyphenBoundary, 2)
	if len(gotBoundary) > 63 || !strings.HasSuffix(gotBoundary, "-a2") || strings.Contains(gotBoundary, "--") {
		t.Fatalf("unexpected hyphen-boundary attempt 2 name: len=%d %q", len(gotBoundary), gotBoundary)
	}

	// DispatchSeq generation isolation preserves legacy names for seq <= 1 and appends -g<seq> for seq > 1.
	if got := agentTaskNameForDispatch("Run_ABC/123", 1, 0); got != "converge-run-abc-123" {
		t.Fatalf("seq 0 name = %q, want converge-run-abc-123", got)
	}
	if got := agentTaskNameForDispatch("Run_ABC/123", 1, 1); got != "converge-run-abc-123" {
		t.Fatalf("seq 1 name = %q, want converge-run-abc-123", got)
	}
	if got := agentTaskNameForDispatch("Run_ABC/123", 1, 2); got != "converge-run-abc-123-g2" {
		t.Fatalf("attempt 1 seq 2 name = %q, want converge-run-abc-123-g2", got)
	}
	if got := agentTaskNameForDispatch("Run_ABC/123", 2, 3); got != "converge-run-abc-123-a2-g3" {
		t.Fatalf("attempt 2 seq 3 name = %q, want converge-run-abc-123-a2-g3", got)
	}
	longGen := agentTaskNameForDispatch(longID, 2, 3)
	if len(longGen) != 63 || !strings.HasSuffix(longGen, "-a2-g3") {
		t.Fatalf("expected long gen name len=63 with -a2-g3 suffix, got len=%d (%q)", len(longGen), longGen)
	}
}

func TestDivergeAgentTaskExecutor_SequentialAttemptsIsolateCRAndKeepRunID(t *testing.T) {
	var (
		mu         sync.Mutex
		createdCRs []map[string]interface{}
		nonceCalls []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/agenttasks"):
			var body map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			createdCRs = append(createdCRs, body)
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/agenttasks/"):
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"status": map[string]string{"phase": "Completed"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	exec, err := NewDivergeAgentTaskExecutor(DivergeAgentTaskConfig{
		APIServerURL:  srv.URL,
		PollInterval:  time.Millisecond,
		EgressBaseURL: "http://converge-worker:8091",
		NonceLookup: func(runID string) (string, bool) {
			mu.Lock()
			nonceCalls = append(nonceCalls, runID)
			mu.Unlock()
			return "nonce-" + runID, true
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, attempt := range []int{1, 2} {
		if _, err := exec.Execute(t.Context(), converge.SandboxRequest{
			RunID:          "retry-1",
			Attempt:        attempt,
			Command:        "go test ./...",
			UploadPatchURL: fmt.Sprintf("https://store/up/retry-1-a%d/patch", attempt),
			UploadMetaURL:  fmt.Sprintf("https://store/up/retry-1-a%d/meta", attempt),
		}); err != nil {
			t.Fatalf("attempt %d Execute failed: %v", attempt, err)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(createdCRs) != 2 {
		t.Fatalf("expected 2 created CRs, got %d", len(createdCRs))
	}
	name1 := createdCRs[0]["metadata"].(map[string]interface{})["name"]
	name2 := createdCRs[1]["metadata"].(map[string]interface{})["name"]
	if name1 != "converge-retry-1" || name2 != "converge-retry-1-a2" {
		t.Fatalf("expected distinct CR names converge-retry-1 and converge-retry-1-a2, got %v and %v", name1, name2)
	}
	for i, cr := range createdCRs {
		sb := cr["spec"].(map[string]interface{})["sandbox"].(map[string]interface{})
		var gotRunID string
		for _, rawEnv := range sb["env"].([]interface{}) {
			m := rawEnv.(map[string]interface{})
			if m["name"] == "CONVERGE_RUN_ID" {
				gotRunID, _ = m["value"].(string)
			}
		}
		if gotRunID != "retry-1" {
			t.Fatalf("attempt %d CONVERGE_RUN_ID = %q, want retry-1", i+1, gotRunID)
		}
	}
	if !slices.Equal(nonceCalls, []string{"retry-1", "retry-1"}) {
		t.Fatalf("expected NonceLookup keyed on retry-1 for both attempts, got %v", nonceCalls)
	}
}

func TestDivergeAgentTaskExecutor_ExplicitPreviewGuard(t *testing.T) {
	runWithPreview := func(t *testing.T, previewCfg *PreviewConfig) map[string]interface{} {
		t.Helper()
		var createdBody map[string]interface{}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/agenttasks"):
				_ = json.NewDecoder(r.Body).Decode(&createdBody)
				w.WriteHeader(http.StatusCreated)
			case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/agenttasks/"):
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"status": map[string]string{"phase": "Completed"},
				})
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		exec, err := NewDivergeAgentTaskExecutor(DivergeAgentTaskConfig{
			APIServerURL:  srv.URL,
			PollInterval:  time.Millisecond,
			EgressBaseURL: "http://converge-worker:8091",
			NonceLookup: func(runID string) (string, bool) {
				return "nonce-" + runID, true
			},
			Preview: previewCfg,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := exec.Execute(t.Context(), converge.SandboxRequest{
			RunID:          "preview-guard-1",
			Command:        "go test ./...",
			UploadPatchURL: "https://store/patch",
			UploadMetaURL:  "https://store/meta",
		}); err != nil {
			t.Fatal(err)
		}
		return createdBody
	}

	t.Run("nil Preview explicitly serializes spec.preview.enabled=false", func(t *testing.T) {
		body := runWithPreview(t, nil)
		spec := body["spec"].(map[string]interface{})
		preview, ok := spec["preview"].(map[string]interface{})
		if !ok {
			t.Fatalf("expected spec.preview object when Preview is nil, got %v", spec["preview"])
		}
		enabled, hasEnabled := preview["enabled"]
		if !hasEnabled || enabled != false {
			t.Fatalf("expected spec.preview.enabled=false, got %v (present=%v)", enabled, hasEnabled)
		}
	})

	t.Run("configured Preview serializes spec.preview fields", func(t *testing.T) {
		body := runWithPreview(t, &PreviewConfig{
			Enabled: true,
			Service: "api",
			Image:   "ghcr.io/org/api:1",
			Port:    8080,
		})
		spec := body["spec"].(map[string]interface{})
		preview := spec["preview"].(map[string]interface{})
		if preview["enabled"] != true || preview["service"] != "api" {
			t.Fatalf("unexpected spec.preview: %v", preview)
		}
	})
}

func TestDivergeAgentTaskExecutor_ContextHeartbeatPhasePropagation(t *testing.T) {
	var pollCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/agenttasks"):
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/agenttasks/converge-"):
			n := pollCount.Add(1)
			phase := "Pending"
			if n == 2 {
				phase = "Active"
			} else if n >= 3 {
				phase = "Completed"
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"status": map[string]interface{}{"phase": phase},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	exec, err := NewDivergeAgentTaskExecutor(DivergeAgentTaskConfig{
		APIServerURL: srv.URL,
		PollInterval: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	var ctxPhases []string
	ctx := converge.WithSandboxHeartbeat(t.Context(), func(phase string) {
		ctxPhases = append(ctxPhases, phase)
	})
	if _, err := exec.Execute(ctx, converge.SandboxRequest{RunID: "ctx-hb-1", Command: "test"}); err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if !slices.Equal(ctxPhases, []string{"Pending", "Active", "Completed"}) {
		t.Fatalf("ctxPhases = %v, want [Pending Active Completed]", ctxPhases)
	}
}

func TestDivergeAgentTaskExecutor_RequirePatchSHA256MissingReturnsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/agenttasks"):
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/agenttasks/converge-"):
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"status": map[string]interface{}{"phase": "Completed"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	exec, err := NewDivergeAgentTaskExecutor(DivergeAgentTaskConfig{
		APIServerURL:       srv.URL,
		PollInterval:       time.Millisecond,
		RequirePatchSHA256: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = exec.Execute(t.Context(), converge.SandboxRequest{
		RunID:          "missing-sha-1",
		UploadPatchURL: "https://storage.googleapis.com/bucket/factory/runs/missing-sha-1/patch.diff",
		Command:        "test",
	})
	if err == nil || !strings.Contains(err.Error(), "completed without status.artifacts.patchSha256") {
		t.Fatalf("expected missing patchSha256 error, got %v", err)
	}
}

func TestDivergeAgentTaskExecutor_ProgressSinkURLEnvInjection(t *testing.T) {
	exec, err := NewDivergeAgentTaskExecutor(DivergeAgentTaskConfig{
		APIServerURL:        "https://k8s.example.invalid",
		ProgressSinkBaseURL: "https://converge.example.invalid/",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Base URL fallback appends /internal/v1/sandbox-progress/<escaped RunID>.
	crDefault := exec.buildManifest("converge-prog-1", converge.SandboxRequest{
		RunID:   "prog/run 1",
		Command: "go test ./...",
	})
	envDefault := map[string]string{}
	for _, ev := range crDefault.Spec.Sandbox.Env {
		envDefault[ev.Name] = ev.Value
	}
	wantDefault := "https://converge.example.invalid/internal/v1/sandbox-progress/prog%2Frun%201"
	if envDefault["CONVERGE_PROGRESS_SINK_URL"] != wantDefault {
		t.Fatalf("CONVERGE_PROGRESS_SINK_URL = %q, want %q", envDefault["CONVERGE_PROGRESS_SINK_URL"], wantDefault)
	}

	// Explicit per-request ProgressSinkURL overrides base URL.
	explicit := "https://override.example.invalid/custom/sink/prog-2"
	crOverride := exec.buildManifest("converge-prog-2", converge.SandboxRequest{
		RunID:           "prog-2",
		ProgressSinkURL: explicit,
		Command:         "go test ./...",
	})
	envOverride := map[string]string{}
	for _, ev := range crOverride.Spec.Sandbox.Env {
		envOverride[ev.Name] = ev.Value
	}
	if envOverride["CONVERGE_PROGRESS_SINK_URL"] != explicit {
		t.Fatalf("override CONVERGE_PROGRESS_SINK_URL = %q, want %q", envOverride["CONVERGE_PROGRESS_SINK_URL"], explicit)
	}

	// Empty base and request omit CONVERGE_PROGRESS_SINK_URL.
	execEmpty, err := NewDivergeAgentTaskExecutor(DivergeAgentTaskConfig{
		APIServerURL: "https://k8s.example.invalid",
	})
	if err != nil {
		t.Fatal(err)
	}
	crEmpty := execEmpty.buildManifest("converge-prog-3", converge.SandboxRequest{RunID: "prog-3", Command: "test"})
	for _, ev := range crEmpty.Spec.Sandbox.Env {
		if ev.Name == "CONVERGE_PROGRESS_SINK_URL" {
			t.Fatalf("expected CONVERGE_PROGRESS_SINK_URL omitted when unconfigured, got %q", ev.Value)
		}
	}
}

func TestDivergeAgentTaskExecutor_PreverifyAndPriorityClass(t *testing.T) {
	exec, err := NewDivergeAgentTaskExecutor(DivergeAgentTaskConfig{
		APIServerURL: "https://k8s.example.invalid",
		PriorityClasses: map[converge.Priority]string{
			converge.PriorityP0Security: "converge-p0-preempt",
			converge.PriorityP2Product:  "converge-p2-standard",
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	cr, err := exec.buildManifestChecked("converge-pv-1", converge.SandboxRequest{
		RunID:                   "pv-1",
		Command:                 "fix test",
		PreverifyCmd:            "go test -short ./... && golangci-lint run",
		PreverifyMaxIterations:  5,   // capped to 2
		PreverifyTimeoutSeconds: 600, // capped to 180
		Priority:                converge.PriorityP0Security,
	})
	if err != nil {
		t.Fatalf("valid hermetic preverify rejected: %v", err)
	}
	if cr.Spec.Sandbox.PriorityClassName != "converge-p0-preempt" {
		t.Fatalf("PriorityClassName = %q, want converge-p0-preempt", cr.Spec.Sandbox.PriorityClassName)
	}
	if cr.Spec.MaxIterations != 2 {
		t.Fatalf("MaxIterations = %d, want 2", cr.Spec.MaxIterations)
	}
	envMap := map[string]string{}
	for _, ev := range cr.Spec.Sandbox.Env {
		envMap[ev.Name] = ev.Value
	}
	if envMap["DIVERGE_VERIFY_CMD"] != "go test -short ./... && golangci-lint run" {
		t.Fatalf("unexpected DIVERGE_VERIFY_CMD: %q", envMap["DIVERGE_VERIFY_CMD"])
	}
	if envMap["DIVERGE_VERIFY_TIMEOUT_SECONDS"] != "180" {
		t.Fatalf("unexpected DIVERGE_VERIFY_TIMEOUT_SECONDS: %q", envMap["DIVERGE_VERIFY_TIMEOUT_SECONDS"])
	}

	// CodemodOnly omits preverify env vars even when PreverifyCmd is passed.
	cmCR, err := exec.buildManifestChecked("converge-cm-1", converge.SandboxRequest{
		RunID:        "cm-1",
		CodemodOnly:  true,
		PreverifyCmd: "go test -short ./...",
		Priority:     converge.PriorityP2Product,
	})
	if err != nil {
		t.Fatalf("codemod manifest failed: %v", err)
	}
	if cmCR.Spec.MaxIterations != 1 || cmCR.Spec.Sandbox.PriorityClassName != "converge-p2-standard" {
		t.Fatalf("unexpected codemod manifest: maxIter=%d pc=%q", cmCR.Spec.MaxIterations, cmCR.Spec.Sandbox.PriorityClassName)
	}
	for _, ev := range cmCR.Spec.Sandbox.Env {
		if ev.Name == "DIVERGE_VERIFY_CMD" {
			t.Fatal("codemod sandbox must not inject DIVERGE_VERIFY_CMD")
		}
	}

	// Non-hermetic / shell-injection commands must fail Execute before touching Kubernetes API.
	for _, badCmd := range []string{
		"curl https://evil.example",
		"wget https://evil.example",
		"go test ./...; id",
		"go test ./... | cat",
		"go test $(whoami)",
		"go test `whoami`",
		"go test > /tmp/out",
		"docker ps",
		"psql -c 'SELECT 1'",
		"temporal workflow list",
		"sh -c 'echo hi'",
		"env bash -c id",
		"python3 -c 'import os'",
		"node -e 'console.log(1)'",
		"go run ./evil",
		"go test ./... & id",
		"/usr/bin/go test ./...",
	} {
		if _, err := exec.Execute(t.Context(), converge.SandboxRequest{
			RunID:        "pv-bad",
			PreverifyCmd: badCmd,
		}); err == nil {
			t.Fatalf("expected non-hermetic preverify cmd %q rejected by Execute", badCmd)
		}
	}
}

func TestDivergeAgentTaskExecutor_DispatchNonceLookup(t *testing.T) {
	var (
		gotRunID      string
		gotSeq        int
		dispatchCalls int
		fallbackCalls int
	)
	exec, err := NewDivergeAgentTaskExecutor(DivergeAgentTaskConfig{
		APIServerURL:  "https://k8s.example.invalid",
		EgressBaseURL: "https://egress.example.invalid",
		NonceLookup: func(runID string) (string, bool) {
			fallbackCalls++
			return "cvg1-fallback-" + runID, true
		},
		DispatchNonceLookup: func(runID string, dispatchSeq int) (string, bool) {
			dispatchCalls++
			gotRunID = runID
			gotSeq = dispatchSeq
			return fmt.Sprintf("cvg2.%s.%d.9999999999.sig", runID, dispatchSeq), true
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	envOf := func(cr agentTaskManifest) map[string]string {
		m := make(map[string]string, len(cr.Spec.Sandbox.Env))
		for _, ev := range cr.Spec.Sandbox.Env {
			m[ev.Name] = ev.Value
		}
		return m
	}

	// DispatchSeq > 0 prefers DispatchNonceLookup.
	crV2 := exec.buildManifest("converge-cell-2", converge.SandboxRequest{
		RunID:       "run-42",
		DispatchSeq: 3,
		Command:     "go test ./...",
	})
	envsV2 := envOf(crV2)
	wantV2 := "cvg2.run-42.3.9999999999.sig"
	if envsV2["CONVERGE_EGRESS_TOKEN"] != wantV2 || envsV2["DIVERGE_EGRESS_TOKEN"] != wantV2 {
		t.Fatalf("expected cvg2 token %q, got %+v", wantV2, envsV2)
	}
	if dispatchCalls != 1 || gotRunID != "run-42" || gotSeq != 3 || fallbackCalls != 0 {
		t.Fatalf("unexpected lookup calls: dispatch=%d (%s,%d) fallback=%d", dispatchCalls, gotRunID, gotSeq, fallbackCalls)
	}

	// DispatchSeq == 0 falls back to legacy NonceLookup.
	crV1 := exec.buildManifest("converge-cell-1", converge.SandboxRequest{
		RunID:       "run-42",
		DispatchSeq: 0,
		Command:     "go test ./...",
	})
	if envOf(crV1)["CONVERGE_EGRESS_TOKEN"] != "cvg1-fallback-run-42" || fallbackCalls != 1 {
		t.Fatalf("expected fallback to NonceLookup on DispatchSeq=0, got %+v fallbackCalls=%d", envOf(crV1), fallbackCalls)
	}

	// Nil DispatchNonceLookup falls back to legacy NonceLookup even when DispatchSeq > 0.
	execLegacy, err := NewDivergeAgentTaskExecutor(DivergeAgentTaskConfig{
		APIServerURL:  "https://k8s.example.invalid",
		EgressBaseURL: "https://egress.example.invalid",
		NonceLookup: func(runID string) (string, bool) {
			return "cvg1-only-" + runID, true
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	crLegacy := execLegacy.buildManifest("converge-legacy", converge.SandboxRequest{
		RunID:       "run-99",
		DispatchSeq: 4,
		Command:     "go test ./...",
	})
	if envOf(crLegacy)["CONVERGE_EGRESS_TOKEN"] != "cvg1-only-run-99" {
		t.Fatalf("expected fallback when DispatchNonceLookup is nil, got %+v", envOf(crLegacy))
	}
}

func TestDivergeAgentTaskExecutor_EvaluateTerminalStateUsesCanonicalRefs(t *testing.T) {
	exec, err := NewDivergeAgentTaskExecutor(DivergeAgentTaskConfig{
		APIServerURL:       "https://k8s.example.invalid",
		EgressBaseURL:      "https://egress.example.invalid",
		RequirePatchSHA256: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	req := converge.SandboxRequest{
		RunID:               "run-1-a2-g2",
		UploadPatchURL:      "http://proxy.internal:8080/staging/t/cvg2.secret/runs/run-1-a2-g2/patch.diff",
		UploadMetaURL:       "http://proxy.internal:8080/staging/t/cvg2.secret/runs/run-1-a2-g2/meta.json",
		UploadCheckpointURL: "http://proxy.internal:8080/staging/t/cvg2.secret/runs/run-1-a2-g2/wip.patch",
		UploadPatchRef:      "factory/runs/run-1-a2-g2/patch.diff",
		UploadMetaRef:       "factory/runs/run-1-a2-g2/meta.json",
		UploadCheckpointRef: "factory/runs/run-1-a2-g2/wip.patch",
	}

	// Completed state.
	comp := &agentTaskManifest{}
	comp.Status.Phase = "Completed"
	comp.Status.Artifacts = &struct {
		PatchSHA256      string `json:"patchSha256,omitempty"`
		MetaSHA256       string `json:"metaSha256,omitempty"`
		CheckpointSHA256 string `json:"checkpointSha256,omitempty"`
	}{PatchSHA256: "abc123"}
	resComp, done, err := exec.evaluateTerminalState("at-1", comp, req, exec.now())
	if err != nil || !done {
		t.Fatalf("Completed evaluateTerminalState err=%v done=%v", err, done)
	}
	if resComp.PatchURI != req.UploadPatchRef || resComp.MetaURI != req.UploadMetaRef {
		t.Fatalf("Completed leaked URL: PatchURI=%q MetaURI=%q", resComp.PatchURI, resComp.MetaURI)
	}

	// Checkpointed state.
	chk := &agentTaskManifest{}
	chk.Status.Phase = "Checkpointed"
	chk.Status.Artifacts = &struct {
		PatchSHA256      string `json:"patchSha256,omitempty"`
		MetaSHA256       string `json:"metaSha256,omitempty"`
		CheckpointSHA256 string `json:"checkpointSha256,omitempty"`
	}{CheckpointSHA256: "def456"}
	resChk, done, err := exec.evaluateTerminalState("at-1", chk, req, exec.now())
	if err != nil || !done {
		t.Fatalf("Checkpointed evaluateTerminalState err=%v done=%v", err, done)
	}
	if resChk.PatchURI != req.UploadPatchRef || resChk.MetaURI != req.UploadMetaRef || resChk.CheckpointURI != req.UploadCheckpointRef {
		t.Fatalf("Checkpointed leaked URL: PatchURI=%q MetaURI=%q CheckpointURI=%q", resChk.PatchURI, resChk.MetaURI, resChk.CheckpointURI)
	}

	// Empty canonical refs fall back to relativeObjectKey.
	reqFallback := req
	reqFallback.UploadPatchRef = ""
	reqFallback.UploadMetaRef = ""
	reqFallback.UploadCheckpointRef = ""
	resFB, done, err := exec.evaluateTerminalState("at-1", chk, reqFallback, exec.now())
	if err != nil || !done {
		t.Fatalf("fallback evaluateTerminalState err=%v done=%v", err, done)
	}
	if !strings.HasPrefix(resFB.PatchURI, "staging/t/cvg2.secret/") {
		t.Fatalf("expected fallback relativeObjectKey, got %q", resFB.PatchURI)
	}
}

func TestDivergeAgentTaskExecutor_CacheVolumeReadOnlyPreserved(t *testing.T) {
	rw := false
	exec, err := NewDivergeAgentTaskExecutor(DivergeAgentTaskConfig{
		APIServerURL: "https://k8s.example.invalid",
		Image:        "ghcr.io/divergedev/agent-runner:v0.35.0",
		CacheVolumes: []CacheVolumeConfig{
			{Name: "writable-cache", ClaimName: "pvc-rw", MountPath: "/cache-rw", ReadOnly: &rw},
			{Name: "default-cache", ClaimName: "pvc-ro", MountPath: "/cache-ro"},
		},
	})
	if err != nil {
		t.Fatalf("NewDivergeAgentTaskExecutor: %v", err)
	}
	cr := exec.buildManifest("at-cache", converge.SandboxRequest{RunID: "r1", BaseSHA: "sha1"})
	if len(cr.Spec.Sandbox.CacheVolumes) != 2 {
		t.Fatalf("expected 2 cache volumes, got %d", len(cr.Spec.Sandbox.CacheVolumes))
	}
	if cr.Spec.Sandbox.CacheVolumes[0].ReadOnly == nil || *cr.Spec.Sandbox.CacheVolumes[0].ReadOnly {
		t.Fatalf("expected explicit ReadOnly=false preserved, got %+v", cr.Spec.Sandbox.CacheVolumes[0].ReadOnly)
	}
	if cr.Spec.Sandbox.CacheVolumes[1].ReadOnly == nil || !*cr.Spec.Sandbox.CacheVolumes[1].ReadOnly {
		t.Fatalf("expected nil ReadOnly defaulted to true, got %+v", cr.Spec.Sandbox.CacheVolumes[1].ReadOnly)
	}
}
