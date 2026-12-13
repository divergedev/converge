package integration_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/audit"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/egress"
	"github.com/divergedev/converge/pkg/inspector"
	"github.com/divergedev/converge/pkg/policy"
	"github.com/divergedev/converge/pkg/sandbox"
	"github.com/divergedev/converge/pkg/storage"
	"github.com/divergedev/converge/pkg/vcs"
	"github.com/divergedev/converge/pkg/webhook"
	"github.com/divergedev/converge/pkg/workflows"
	"github.com/stretchr/testify/mock"
	"go.temporal.io/sdk/testsuite"
)

func mustGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=seed",
		"GIT_COMMITTER_NAME=seed",
		"GIT_AUTHOR_EMAIL=seed@example.invalid",
		"GIT_COMMITTER_EMAIL=seed@example.invalid",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func makeRepoTarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		hdr := &tar.Header{
			Name: name,
			Mode: 0o644,
			Size: int64(len(body)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type e2eHarness struct {
	tmp           string
	bareDir       string
	runID         string
	env           *testsuite.TestWorkflowEnvironment
	auditBuf      bytes.Buffer
	traceBuf      bytes.Buffer
	mu            sync.Mutex
	pushedHeadSHA string
	mergedWithSHA string
	openedBranch  string
	markedReady   bool
	mergeCalls    int
	cleanup       func()
}

func setupE2EHarness(t *testing.T, runID string) *e2eHarness {
	return setupE2EHarnessOpts(t, runID, false, nil)
}

func setupE2EHarnessOpts(t *testing.T, runID string, autoStage bool, resolver *webhook.MemoryWorkflowResolver) *e2eHarness {
	t.Helper()

	tmp := t.TempDir()
	bareDir := filepath.Join(tmp, "origin.git")
	seedDir := filepath.Join(tmp, "seed")
	mustGit(t, tmp, "init", "--bare", bareDir)
	mustGit(t, tmp, "clone", bareDir, seedDir)
	seedFiles := map[string]string{
		"hello.txt":      "before\n",
		".gitlab-ci.yml": "stages:\n  - test\n",
	}
	for name, body := range seedFiles {
		if err := os.WriteFile(filepath.Join(seedDir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustGit(t, seedDir, "add", ".")
	mustGit(t, seedDir, "commit", "-m", "initial commit")
	mainSHA := mustGit(t, seedDir, "rev-parse", "HEAD")
	mustGit(t, seedDir, "push", "origin", "HEAD:refs/heads/main")

	var stager storage.TarballStager
	if autoStage {
		stager = storage.GitArchiveTarballStager(func(repoPath string) string { return bareDir })
	}

	store, err := storage.NewSignedLocalStore(storage.Config{
		RootDir:       filepath.Join(tmp, "store"),
		SigningSecret: "integration-store-secret",
		StageTarball:  stager,
	})
	if err != nil {
		t.Fatal(err)
	}
	storageSrv := httptest.NewServer(store)
	store.SetBaseURL(storageSrv.URL)

	if !autoStage {
		if err := store.PutTarball(runID, "team/svc", mainSHA, makeRepoTarGz(t, seedFiles)); err != nil {
			storageSrv.Close()
			t.Fatal(err)
		}
	}

	h := &e2eHarness{
		tmp:     tmp,
		bareDir: bareDir,
		runID:   runID,
	}

	gitlabSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v4/projects/team/svc/repository/branches/main":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"commit": map[string]string{"id": mainSHA},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v4/projects/team/svc/merge_requests":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			branch := body["source_branch"]
			headSHA := mustGit(t, bareDir, "rev-parse", "refs/heads/"+branch)
			h.mu.Lock()
			h.openedBranch = branch
			h.pushedHeadSHA = headSHA
			h.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"iid": 101})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v4/projects/team/svc/merge_requests/101":
			h.mu.Lock()
			headSHA := h.pushedHeadSHA
			h.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"iid":   101,
				"title": "Draft: update greeting",
				"sha":   headSHA,
				"author": map[string]string{
					"username": "converge-bot",
				},
				"head_pipeline": map[string]string{
					"status": "success",
					"sha":    headSHA,
				},
			})
		case r.Method == http.MethodPut && r.URL.Path == "/api/v4/projects/team/svc/merge_requests/101":
			h.mu.Lock()
			h.markedReady = true
			h.mu.Unlock()
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPut && r.URL.Path == "/api/v4/projects/team/svc/merge_requests/101/merge":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			h.mu.Lock()
			wantSHA := h.pushedHeadSHA
			h.mergeCalls++
			h.mergedWithSHA = body["sha"]
			h.mu.Unlock()
			if body["sha"] != wantSHA {
				http.Error(w, "sha mismatch", http.StatusConflict)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))

	h.cleanup = func() {
		gitlabSrv.Close()
		storageSrv.Close()
	}

	gl, err := vcs.NewGitLabProvider(vcs.GitLabConfig{
		BaseURL: gitlabSrv.URL,
		Token:   "integration-gl-token",
	})
	if err != nil {
		h.cleanup()
		t.Fatal(err)
	}
	rateVCS := vcs.NewRateLimitedVCSProvider(gl, vcs.RateLimitConfig{
		ProviderName:      "gitlab",
		RequestsPerSecond: 1000,
		Burst:             20,
		MaxRetries:        2,
		InitialBackoff:    time.Millisecond,
	})

	polStore, err := policy.LoadFromReader(strings.NewReader(`{
		"highAssurancePatterns": [],
		"teams": {"team": ["team/svc"]},
		"repos": {
			"team/svc": {
				"RepoPath": "team/svc",
				"AllowAutoMerge": true,
				"AllowLLMAutoMerge": false,
				"MinConfidence": 4
			}
		}
	}`))
	if err != nil {
		h.cleanup()
		t.Fatal(err)
	}

	var draftCallback func(repoPath, changeID, workflowID string)
	if resolver != nil {
		draftCallback = resolver.Bind
	}

	budgetStore := egress.NewNonceBudgetStore()
	acts := &activities.Activities{
		VCS: rateVCS,
		Sandbox: sandbox.NewCommandSandboxExecutor(sandbox.CommandSandboxConfig{
			NonceLookup: budgetStore.NonceForRun,
		}),
		Policy:  polStore,
		Store:   store,
		Budget:  budgetStore,
		Control: policy.FileControlFlagsProvider{},
		Inspector: &inspector.PatchInspector{
			Fetcher: store,
			Pusher: &inspector.LocalGitBranchPusher{
				RepoURLFor: func(repoPath string) string { return bareDir },
			},
			DiffRules:           inspector.DefaultDiffContentRules(),
			BlockOnDiffRuleHits: true,
		},
		Poller:        gl,
		Auditor:       audit.NewNDJSONArchiver(&h.auditBuf),
		TraceSink:     converge.NewNDJSONTraceSink(&h.traceBuf),
		OnDraftOpened: draftCallback,
	}

	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	env.RegisterActivity(acts)

	var epoch atomic.Uint64
	env.OnSignalExternalWorkflow(
		mock.Anything, mock.Anything, mock.Anything, workflows.SignalAcquireLease, mock.Anything,
	).Return(func(namespace, wfID, runIDArg, signalName string, arg interface{}) error {
		sig := arg.(workflows.LeaseAcquireSignal)
		env.SignalWorkflow(workflows.SignalLeaseGranted, workflows.LeaseGrant{
			RepoPath: "team/svc",
			Epoch:    epoch.Add(1),
			Purpose:  sig.Purpose,
		})
		return nil
	})
	env.OnSignalExternalWorkflow(
		mock.Anything, mock.Anything, mock.Anything, workflows.SignalReleaseLease, mock.Anything,
	).Return(nil)

	h.env = env
	return h
}

func (h *e2eHarness) sendCIAndApprovedSignals(t *testing.T) {
	t.Helper()
	h.env.RegisterDelayedCallback(func() {
		h.mu.Lock()
		headSHA := h.pushedHeadSHA
		h.mu.Unlock()
		if headSHA == "" {
			t.Fatal("expected pushedHeadSHA before CI/review callback")
		}
		h.env.SignalWorkflow(workflows.SignalCIResult, workflows.CIResultSignal{
			HeadSHA:   headSHA,
			SourceSHA: headSHA,
			Passed:    true,
		})
		h.env.SignalWorkflow(workflows.SignalReviewVerdict, workflows.ReviewVerdictSignal{
			Decision: converge.ReviewDecision{
				Verdict:         converge.VerdictApproved,
				ApprovedSHA:     headSHA,
				AuthorActor:     "converge-bot",
				ApproverActor:   "independent-judge",
				MergeConfidence: 5,
			},
		})
	}, 25*time.Second)
}

func (h *e2eHarness) taskInput(command string) workflows.RepoTaskInput {
	return workflows.RepoTaskInput{
		Order: converge.WorkOrder{
			RunID:          h.runID,
			Tier:           converge.AutonomyTier0Automated,
			Priority:       converge.PriorityP1Fleet,
			Team:           "team",
			Driver:         "codemod",
			IntentSummary:  "update repository",
			BudgetCentsUSD: 100,
			AllowAutoMerge: true,
		},
		RepoPath:         "team/svc",
		EffectiveTier:    converge.AutonomyTier0Automated,
		CodemodOnly:      true,
		Command:          command,
		LeaseWaitTimeout: 10 * time.Second,
		PollInterval:     30 * time.Second,
		VerifyTimeout:    2 * time.Minute,
	}
}

func TestIntegration_FiveRoleRepoTaskEndToEnd(t *testing.T) {
	h := setupE2EHarness(t, "e2e-run-1")
	defer h.cleanup()
	h.sendCIAndApprovedSignals(t)

	h.env.ExecuteWorkflow(workflows.RepoTaskWorkflow, h.taskInput(`printf 'after\n' > hello.txt`))
	if !h.env.IsWorkflowCompleted() || h.env.GetWorkflowError() != nil {
		t.Fatalf("workflow completed=%v err=%v", h.env.IsWorkflowCompleted(), h.env.GetWorkflowError())
	}

	var res workflows.RepoTaskResult
	if err := h.env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}

	h.mu.Lock()
	gotPushed := h.pushedHeadSHA
	gotMerged := h.mergedWithSHA
	gotBranch := h.openedBranch
	h.mu.Unlock()

	if res.Outcome != "MERGED" || res.MergedBy != "bot" {
		t.Fatalf("unexpected outcome: %+v", res)
	}
	if res.HeadSHA == "" || res.HeadSHA != gotPushed || gotMerged != res.HeadSHA {
		t.Fatalf("SHA mismatch: res.HeadSHA=%q pushed=%q merged=%q", res.HeadSHA, gotPushed, gotMerged)
	}
	if gotBranch != "converge/"+h.runID {
		t.Fatalf("expected branch converge/%s, got %q", h.runID, gotBranch)
	}

	verifyDir := filepath.Join(h.tmp, "verify")
	mustGit(t, h.tmp, "clone", "--branch", "converge/"+h.runID, h.bareDir, verifyDir)
	content, err := os.ReadFile(filepath.Join(verifyDir, "hello.txt"))
	if err != nil || string(content) != "after\n" {
		t.Fatalf("unexpected pushed hello.txt: %q err=%v", string(content), err)
	}

	events, err := converge.ParseNDJSONTrace(&h.traceBuf)
	if err != nil {
		t.Fatalf("ParseNDJSONTrace failed: %v", err)
	}
	if err := converge.ValidateControlPlaneTrace(events); err != nil {
		t.Fatalf("ValidateControlPlaneTrace failed: %v", err)
	}
	auditCount, err := audit.VerifyChain(&h.auditBuf)
	if err != nil || auditCount != 1 {
		t.Fatalf("expected 1 verified audit record, got count=%d err=%v", auditCount, err)
	}
}

func TestIntegration_SuppressionCommentBlockedOutOfBand(t *testing.T) {
	h := setupE2EHarness(t, "e2e-suppression-1")
	defer h.cleanup()

	h.env.ExecuteWorkflow(workflows.RepoTaskWorkflow, h.taskInput(`printf 'package p\nfunc f() {} //nolint:errcheck\n' > hello.go`))
	if !h.env.IsWorkflowCompleted() {
		t.Fatal("expected workflow to complete")
	}
	err := h.env.GetWorkflowError()
	if err == nil || !strings.Contains(err.Error(), "ERR_POLICY") {
		t.Fatalf("expected ERR_POLICY rejection from out-of-band inspector, got %v", err)
	}

	// Verify no branch was ever pushed to the remote repository.
	checkCmd := exec.Command("git", "rev-parse", "--verify", "refs/heads/converge/"+h.runID)
	checkCmd.Dir = h.bareDir
	if out, gitErr := checkCmd.CombinedOutput(); gitErr == nil {
		t.Fatalf("expected no pushed branch when blocked by inspector, but ref resolved: %s", out)
	}
}

func TestIntegration_ProtectedPathForcesHumanReview(t *testing.T) {
	h := setupE2EHarness(t, "e2e-protected-1")
	defer h.cleanup()
	h.sendCIAndApprovedSignals(t)

	h.env.ExecuteWorkflow(workflows.RepoTaskWorkflow, h.taskInput(`printf 'stages:\n  - build\n' > .gitlab-ci.yml`))
	if !h.env.IsWorkflowCompleted() || h.env.GetWorkflowError() != nil {
		t.Fatalf("workflow completed=%v err=%v", h.env.IsWorkflowCompleted(), h.env.GetWorkflowError())
	}

	var res workflows.RepoTaskResult
	if err := h.env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	ready := h.markedReady
	merges := h.mergeCalls
	h.mu.Unlock()

	if res.Outcome != "ESCALATED" || res.Reason != "touched_protected_paths" {
		t.Fatalf("expected ESCALATED/touched_protected_paths, got %+v", res)
	}
	if !ready || merges != 0 {
		t.Fatalf("expected MarkChangeReady=true and zero AtomicMerge calls, got ready=%v merges=%d", ready, merges)
	}

	events, err := converge.ParseNDJSONTrace(&h.traceBuf)
	if err != nil {
		t.Fatalf("ParseNDJSONTrace failed: %v", err)
	}
	if err := converge.ValidateControlPlaneTrace(events); err != nil {
		t.Fatalf("ValidateControlPlaneTrace failed: %v", err)
	}
	auditCount, err := audit.VerifyChain(&h.auditBuf)
	if err != nil || auditCount != 1 {
		t.Fatalf("expected 1 verified audit record, got count=%d err=%v", auditCount, err)
	}
}

type envWebhookSignaler struct {
	env *testsuite.TestWorkflowEnvironment
}

func (s envWebhookSignaler) SignalWorkflow(ctx context.Context, wfID, runID, signalName string, arg interface{}) error {
	if wfID == "" {
		return fmt.Errorf("empty workflowID")
	}
	s.env.SignalWorkflow(signalName, arg)
	return nil
}

func signWebhookBody(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func TestIntegration_AutoStagedTarballAndWebhookRouterE2E(t *testing.T) {
	resolver := webhook.NewMemoryWorkflowResolver()
	h := setupE2EHarnessOpts(t, "e2e-webhook-1", true, resolver)
	defer h.cleanup()

	const (
		gitlabSecret   = "gl-webhook-secret"
		convergeSecret = "cv-webhook-secret"
	)
	router := webhook.NewRouter(webhook.RouterConfig{
		GitLabSecret:   gitlabSecret,
		ConvergeSecret: convergeSecret,
		Signaler:       envWebhookSignaler{env: h.env},
		Resolver:       resolver,
	})

	h.env.RegisterDelayedCallback(func() {
		h.mu.Lock()
		headSHA := h.pushedHeadSHA
		h.mu.Unlock()
		if headSHA == "" {
			t.Fatal("expected pushedHeadSHA before webhook callback")
		}

		// Deliver CI result via signed GitLab Pipeline webhook resolved by MemoryWorkflowResolver.
		ciBody, _ := json.Marshal(map[string]interface{}{
			"object_kind": "pipeline",
			"project":     map[string]string{"path_with_namespace": "team/svc"},
			"object_attributes": map[string]string{
				"status": "success",
				"sha":    headSHA,
			},
			"merge_request": map[string]int64{"iid": 101},
		})
		ciReq := httptest.NewRequest(http.MethodPost, "/webhooks/gitlab", bytes.NewReader(ciBody))
		ciReq.Header.Set("X-Gitlab-Token", gitlabSecret)
		ciRec := httptest.NewRecorder()
		router.ServeHTTP(ciRec, ciReq)
		if ciRec.Code != http.StatusAccepted {
			t.Fatalf("expected 202 from gitlab pipeline webhook, got %d (%s)", ciRec.Code, ciRec.Body.String())
		}

		// Resolve bound workflow ID directly and deliver independent judge approval via /webhooks/converge.
		wfID, err := resolver.ResolveWorkflowID(t.Context(), "team/svc", "101")
		if err != nil {
			t.Fatalf("ResolveWorkflowID failed: %v", err)
		}
		reviewBody, _ := json.Marshal(map[string]interface{}{
			"workflowId": wfID,
			"signalType": workflows.SignalReviewVerdict,
			"reviewVerdict": workflows.ReviewVerdictSignal{
				Decision: converge.ReviewDecision{
					Verdict:         converge.VerdictApproved,
					ApprovedSHA:     headSHA,
					AuthorActor:     "converge-bot",
					ApproverActor:   "independent-judge",
					MergeConfidence: 5,
				},
			},
		})
		revReq := httptest.NewRequest(http.MethodPost, "/webhooks/converge", bytes.NewReader(reviewBody))
		revReq.Header.Set("X-Converge-Signature-256", signWebhookBody(convergeSecret, reviewBody))
		revRec := httptest.NewRecorder()
		router.ServeHTTP(revRec, revReq)
		if revRec.Code != http.StatusAccepted {
			t.Fatalf("expected 202 from converge webhook, got %d (%s)", revRec.Code, revRec.Body.String())
		}
	}, 25*time.Second)

	h.env.ExecuteWorkflow(workflows.RepoTaskWorkflow, h.taskInput(`printf 'via-webhook\n' > hello.txt`))
	if !h.env.IsWorkflowCompleted() || h.env.GetWorkflowError() != nil {
		t.Fatalf("workflow completed=%v err=%v", h.env.IsWorkflowCompleted(), h.env.GetWorkflowError())
	}

	var res workflows.RepoTaskResult
	if err := h.env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Outcome != "MERGED" || res.MergedBy != "bot" {
		t.Fatalf("unexpected outcome: %+v", res)
	}

	events, err := converge.ParseNDJSONTrace(&h.traceBuf)
	if err != nil {
		t.Fatalf("ParseNDJSONTrace failed: %v", err)
	}
	if err := converge.ValidateControlPlaneTrace(events); err != nil {
		t.Fatalf("ValidateControlPlaneTrace failed: %v", err)
	}
	auditCount, err := audit.VerifyChain(&h.auditBuf)
	if err != nil || auditCount != 1 {
		t.Fatalf("expected 1 verified audit record, got count=%d err=%v", auditCount, err)
	}
}

func TestIntegration_DivergeAgentTaskAndS3StoreE2E(t *testing.T) {
	tmp := t.TempDir()
	bareDir := filepath.Join(tmp, "origin.git")
	seedDir := filepath.Join(tmp, "seed")
	mustGit(t, tmp, "init", "--bare", bareDir)
	mustGit(t, tmp, "clone", bareDir, seedDir)
	for name, body := range map[string]string{
		"hello.txt":      "before\n",
		".gitlab-ci.yml": "stages:\n  - test\n",
	} {
		if err := os.WriteFile(filepath.Join(seedDir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustGit(t, seedDir, "add", ".")
	mustGit(t, seedDir, "commit", "-m", "initial commit")
	mainSHA := mustGit(t, seedDir, "rev-parse", "HEAD")
	mustGit(t, seedDir, "push", "origin", "HEAD:refs/heads/main")

	var (
		s3Mu      sync.Mutex
		s3Objects = make(map[string][]byte)
	)
	s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("X-Amz-Signature") == "" {
			http.Error(w, "missing signature", http.StatusForbidden)
			return
		}
		switch r.Method {
		case http.MethodHead:
			s3Mu.Lock()
			_, ok := s3Objects[r.URL.Path]
			s3Mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
		case http.MethodPut:
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			s3Mu.Lock()
			s3Objects[r.URL.Path] = body
			s3Mu.Unlock()
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			s3Mu.Lock()
			data, ok := s3Objects[r.URL.Path]
			s3Mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(data)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer s3Srv.Close()

	repoURLFor := func(string) string { return bareDir }
	s3Store, err := storage.NewS3Store(storage.S3Config{
		Endpoint:        s3Srv.URL,
		Bucket:          "converge-artifacts",
		Region:          "us-east-1",
		Prefix:          "e2e",
		AccessKeyID:     "test-access-key",
		SecretAccessKey: "test-secret-key",
		StageTarball:    storage.GitArchiveTarballStager(repoURLFor),
	})
	if err != nil {
		t.Fatalf("NewS3Store: %v", err)
	}

	var (
		k8sMu sync.Mutex
		tasks = make(map[string]string)
	)
	const tasksPrefix = "/apis/divergedev.com/v1alpha1/namespaces/factory-sandboxes/agenttasks"
	k8sSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-k8s-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == tasksPrefix:
			var cr struct {
				Metadata struct {
					Name string `json:"name"`
				} `json:"metadata"`
				Spec struct {
					Repository struct {
						PushMode       string `json:"pushMode"`
						TarballURL     string `json:"tarballURL"`
						UploadPatchURL string `json:"uploadPatchURL"`
						UploadMetaURL  string `json:"uploadMetaURL"`
					} `json:"repository"`
					Sandbox struct {
						EphemeralWorkspace bool `json:"ephemeralWorkspace"`
					} `json:"sandbox"`
				} `json:"spec"`
			}
			if err := json.NewDecoder(r.Body).Decode(&cr); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if cr.Spec.Repository.PushMode != "none" || !cr.Spec.Sandbox.EphemeralWorkspace {
				http.Error(w, "expected pushMode=none and ephemeralWorkspace=true", http.StatusBadRequest)
				return
			}
			tarResp, err := http.Get(cr.Spec.Repository.TarballURL)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			tarBytes, _ := io.ReadAll(tarResp.Body)
			_ = tarResp.Body.Close()
			if tarResp.StatusCode != http.StatusOK || len(tarBytes) == 0 {
				http.Error(w, "tarball download failed", http.StatusBadGateway)
				return
			}

			patchDiff := "diff --git a/hello.txt b/hello.txt\n--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1 @@\n-before\n+after-diverge-s3\n"
			putPatch, _ := http.NewRequest(http.MethodPut, cr.Spec.Repository.UploadPatchURL, strings.NewReader(patchDiff))
			patchResp, err := http.DefaultClient.Do(putPatch)
			if err != nil || patchResp.StatusCode != http.StatusOK {
				http.Error(w, "patch upload failed", http.StatusBadGateway)
				return
			}
			_ = patchResp.Body.Close()

			putMeta, _ := http.NewRequest(http.MethodPut, cr.Spec.Repository.UploadMetaURL, strings.NewReader(`{"exitCode":0}`))
			metaResp, err := http.DefaultClient.Do(putMeta)
			if err != nil || metaResp.StatusCode != http.StatusOK {
				http.Error(w, "meta upload failed", http.StatusBadGateway)
				return
			}
			_ = metaResp.Body.Close()

			k8sMu.Lock()
			tasks[cr.Metadata.Name] = "Completed"
			k8sMu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"metadata": map[string]string{"name": cr.Metadata.Name},
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, tasksPrefix+"/"):
			name := strings.TrimPrefix(r.URL.Path, tasksPrefix+"/")
			k8sMu.Lock()
			phase := tasks[name]
			k8sMu.Unlock()
			if phase == "" {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"metadata": map[string]string{"name": name},
				"status":   map[string]string{"phase": phase},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer k8sSrv.Close()

	divergeExec, err := sandbox.NewDivergeAgentTaskExecutor(sandbox.DivergeAgentTaskConfig{
		APIServerURL: k8sSrv.URL,
		Namespace:    "factory-sandboxes",
		BearerToken:  "test-k8s-token",
		PollInterval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewDivergeAgentTaskExecutor: %v", err)
	}

	var (
		vcsMu         sync.Mutex
		pushedHeadSHA string
	)
	gitlabSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v4/projects/team/svc/repository/branches/main":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"commit": map[string]string{"id": mainSHA},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v4/projects/team/svc/merge_requests":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			headSHA := mustGit(t, bareDir, "rev-parse", "refs/heads/"+body["source_branch"])
			vcsMu.Lock()
			pushedHeadSHA = headSHA
			vcsMu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"iid": 101})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v4/projects/team/svc/merge_requests/101":
			vcsMu.Lock()
			headSHA := pushedHeadSHA
			vcsMu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"iid":   101,
				"title": "Draft: update via diverge and s3",
				"sha":   headSHA,
				"author": map[string]string{
					"username": "converge-bot",
				},
				"head_pipeline": map[string]string{
					"status": "success",
					"sha":    headSHA,
				},
			})
		case r.Method == http.MethodPut && r.URL.Path == "/api/v4/projects/team/svc/merge_requests/101":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPut && r.URL.Path == "/api/v4/projects/team/svc/merge_requests/101/merge":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			vcsMu.Lock()
			wantSHA := pushedHeadSHA
			vcsMu.Unlock()
			if body["sha"] != wantSHA {
				http.Error(w, "sha mismatch", http.StatusConflict)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer gitlabSrv.Close()

	gl, err := vcs.NewGitLabProvider(vcs.GitLabConfig{
		BaseURL: gitlabSrv.URL,
		Token:   "integration-gl-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	polStore, err := policy.LoadFromReader(strings.NewReader(`{
		"highAssurancePatterns": [],
		"teams": {"team": ["team/svc"]},
		"repos": {
			"team/svc": {
				"RepoPath": "team/svc",
				"AllowAutoMerge": true,
				"AllowLLMAutoMerge": false,
				"MinConfidence": 4
			}
		}
	}`))
	if err != nil {
		t.Fatal(err)
	}

	var auditBuf, traceBuf bytes.Buffer
	budgetStore := egress.NewNonceBudgetStore()
	acts := &activities.Activities{
		VCS:     gl,
		Sandbox: divergeExec,
		Policy:  polStore,
		Store:   s3Store,
		Budget:  budgetStore,
		Control: policy.FileControlFlagsProvider{},
		Inspector: &inspector.PatchInspector{
			Fetcher:             s3Store,
			Pusher:              &inspector.LocalGitBranchPusher{RepoURLFor: repoURLFor},
			DiffRules:           inspector.DefaultDiffContentRules(),
			BlockOnDiffRuleHits: true,
		},
		Poller:    gl,
		Auditor:   audit.NewNDJSONArchiver(&auditBuf),
		TraceSink: converge.NewNDJSONTraceSink(&traceBuf),
	}

	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	env.RegisterActivity(acts)

	var epoch atomic.Uint64
	env.OnSignalExternalWorkflow(
		mock.Anything, mock.Anything, mock.Anything, workflows.SignalAcquireLease, mock.Anything,
	).Return(func(namespace, wfID, runIDArg, signalName string, arg interface{}) error {
		sig := arg.(workflows.LeaseAcquireSignal)
		env.SignalWorkflow(workflows.SignalLeaseGranted, workflows.LeaseGrant{
			RepoPath: "team/svc",
			Epoch:    epoch.Add(1),
			Purpose:  sig.Purpose,
		})
		return nil
	})
	env.OnSignalExternalWorkflow(
		mock.Anything, mock.Anything, mock.Anything, workflows.SignalReleaseLease, mock.Anything,
	).Return(nil)

	env.RegisterDelayedCallback(func() {
		vcsMu.Lock()
		headSHA := pushedHeadSHA
		vcsMu.Unlock()
		if headSHA == "" {
			t.Fatal("expected pushedHeadSHA before CI/review callback")
		}
		env.SignalWorkflow(workflows.SignalCIResult, workflows.CIResultSignal{
			HeadSHA:   headSHA,
			SourceSHA: headSHA,
			Passed:    true,
		})
		env.SignalWorkflow(workflows.SignalReviewVerdict, workflows.ReviewVerdictSignal{
			Decision: converge.ReviewDecision{
				Verdict:         converge.VerdictApproved,
				ApprovedSHA:     headSHA,
				AuthorActor:     "converge-bot",
				ApproverActor:   "independent-judge",
				MergeConfidence: 5,
			},
		})
	}, 25*time.Second)

	env.ExecuteWorkflow(workflows.RepoTaskWorkflow, workflows.RepoTaskInput{
		Order: converge.WorkOrder{
			RunID:          "e2e-diverge-s3-1",
			Tier:           converge.AutonomyTier0Automated,
			Priority:       converge.PriorityP1Fleet,
			Team:           "team",
			Driver:         "codemod",
			IntentSummary:  "update via diverge agenttask and s3",
			BudgetCentsUSD: 100,
			AllowAutoMerge: true,
		},
		RepoPath:         "team/svc",
		EffectiveTier:    converge.AutonomyTier0Automated,
		CodemodOnly:      true,
		LeaseWaitTimeout: 10 * time.Second,
		PollInterval:     30 * time.Second,
		VerifyTimeout:    2 * time.Minute,
	})
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("workflow completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}

	var res workflows.RepoTaskResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Outcome != "MERGED" || res.MergedBy != "bot" {
		t.Fatalf("unexpected outcome: %+v", res)
	}

	events, err := converge.ParseNDJSONTrace(&traceBuf)
	if err != nil {
		t.Fatalf("ParseNDJSONTrace failed: %v", err)
	}
	if err := converge.ValidateControlPlaneTrace(events); err != nil {
		t.Fatalf("ValidateControlPlaneTrace failed: %v", err)
	}
	auditCount, err := audit.VerifyChain(&auditBuf)
	if err != nil || auditCount != 1 {
		t.Fatalf("expected 1 verified audit record, got count=%d err=%v", auditCount, err)
	}
}
