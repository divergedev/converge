package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	commonpb "go.temporal.io/api/common/v1"
	workflowpb "go.temporal.io/api/workflow/v1"
	"go.temporal.io/api/workflowservice/v1"
	"go.temporal.io/sdk/converter"

	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/workflows"
)

type recordedSignal struct {
	wfID   string
	signal string
	arg    interface{}
}

type stubSignaler struct {
	signals []recordedSignal
}

func (s *stubSignaler) SignalWorkflow(ctx context.Context, workflowID, runID, signalName string, arg interface{}) error {
	s.signals = append(s.signals, recordedSignal{wfID: workflowID, signal: signalName, arg: arg})
	return nil
}

type stubResolver struct {
	wfID string
}

func (r stubResolver) ResolveWorkflowID(ctx context.Context, repoPath, changeID string) (string, error) {
	return r.wfID, nil
}

func signBody(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func TestRouter_Healthz(t *testing.T) {
	r := NewRouter(RouterConfig{})
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok"`) {
		t.Fatalf("unexpected healthz response: code=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestRouter_GitHubAuthAndDispatch(t *testing.T) {
	sig := &stubSignaler{}
	r := NewRouter(RouterConfig{
		GitHubSecret: "gh-secret",
		Signaler:     sig,
		Resolver:     stubResolver{wfID: "wf-gh-1"},
	})

	payload := []byte(`{"action":"completed","repository":{"full_name":"org/app"},"check_suite":{"conclusion":"success","head_sha":"sha123","pull_requests":[{"number":42}]}}`)

	// Unauthenticated request fails closed.
	reqBad := httptest.NewRequest(http.MethodPost, "/webhooks/github", bytes.NewReader(payload))
	reqBad.Header.Set("X-GitHub-Event", "check_suite")
	recBad := httptest.NewRecorder()
	r.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without signature, got %d", recBad.Code)
	}

	// Valid HMAC dispatches SignalCIResult.
	reqOK := httptest.NewRequest(http.MethodPost, "/webhooks/github", bytes.NewReader(payload))
	reqOK.Header.Set("X-GitHub-Event", "check_suite")
	reqOK.Header.Set("X-Hub-Signature-256", signBody("gh-secret", payload))
	recOK := httptest.NewRecorder()
	r.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d (%s)", recOK.Code, recOK.Body.String())
	}
	if len(sig.signals) != 1 || sig.signals[0].signal != workflows.SignalCIResult || sig.signals[0].wfID != "wf-gh-1" {
		t.Fatalf("unexpected dispatched signals: %+v", sig.signals)
	}
	ciSig, ok := sig.signals[0].arg.(workflows.CIResultSignal)
	if !ok || !ciSig.Passed || ciSig.HeadSHA != "sha123" {
		t.Fatalf("unexpected CI signal payload: %+v", sig.signals[0].arg)
	}

	// Empty secret must fail closed.
	rNoSecret := NewRouter(RouterConfig{Signaler: sig, Resolver: stubResolver{wfID: "wf-1"}})
	recNoSec := httptest.NewRecorder()
	rNoSecret.ServeHTTP(recNoSec, httptest.NewRequest(http.MethodPost, "/webhooks/github", bytes.NewReader(payload)))
	if recNoSec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when secret unconfigured, got %d", recNoSec.Code)
	}
}

func TestRouter_GitLabAndConvergeAndMaxBody(t *testing.T) {
	sig := &stubSignaler{}
	r := NewRouter(RouterConfig{
		GitLabSecret:   "gl-token",
		ConvergeSecret: "cv-secret",
		MaxBodyBytes:   512,
		Signaler:       sig,
		Resolver:       stubResolver{wfID: "wf-gl-7"},
	})

	// GitLab Merge Request close -> SignalAbort
	glClose := []byte(`{"object_kind":"merge_request","project":{"path_with_namespace":"org/svc"},"user":{"username":"alice"},"object_attributes":{"iid":7,"action":"close","author_id":1,"last_commit":{"id":"abc"}}}`)
	reqGL := httptest.NewRequest(http.MethodPost, "/webhooks/gitlab", bytes.NewReader(glClose))
	reqGL.Header.Set("X-Gitlab-Token", "gl-token")
	recGL := httptest.NewRecorder()
	r.ServeHTTP(recGL, reqGL)
	if recGL.Code != http.StatusAccepted {
		t.Fatalf("expected 202 from gitlab close, got %d (%s)", recGL.Code, recGL.Body.String())
	}

	// Converge review verdict
	cvBody := []byte(`{"workflowId":"wf-cv-9","signalType":"converge.task.review_verdict","reviewVerdict":{"decision":{"Verdict":"APPROVED","ApprovedSHA":"head9","AuthorActor":"bot","ApproverActor":"judge","MergeConfidence":5}}}`)
	reqCV := httptest.NewRequest(http.MethodPost, "/webhooks/converge", bytes.NewReader(cvBody))
	reqCV.Header.Set("X-Converge-Signature-256", signBody("cv-secret", cvBody))
	recCV := httptest.NewRecorder()
	r.ServeHTTP(recCV, reqCV)
	if recCV.Code != http.StatusAccepted {
		t.Fatalf("expected 202 from converge webhook, got %d (%s)", recCV.Code, recCV.Body.String())
	}

	if len(sig.signals) != 2 {
		t.Fatalf("expected 2 dispatched signals, got %d", len(sig.signals))
	}
	if sig.signals[0].signal != workflows.SignalAbort {
		t.Fatalf("expected SignalAbort first, got %+v", sig.signals[0])
	}
	rv, ok := sig.signals[1].arg.(workflows.ReviewVerdictSignal)
	if !ok || rv.Decision.Verdict != converge.VerdictApproved || rv.Decision.MergeConfidence != 5 {
		t.Fatalf("unexpected review verdict signal: %+v", sig.signals[1].arg)
	}

	// Oversized request returns 413 Request Entity Too Large.
	bigBody := bytes.Repeat([]byte("a"), 1024)
	reqBig := httptest.NewRequest(http.MethodPost, "/webhooks/gitlab", bytes.NewReader(bigBody))
	reqBig.Header.Set("X-Gitlab-Token", "gl-token")
	recBig := httptest.NewRecorder()
	r.ServeHTTP(recBig, reqBig)
	if recBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized body, got %d", recBig.Code)
	}
}

func TestRouter_GitLabApprovedParsesAuthorUsernameAndZeroConfidence(t *testing.T) {
	sig := &stubSignaler{}
	r := NewRouter(RouterConfig{
		GitLabSecret: "gl-token",
		Signaler:     sig,
		Resolver:     stubResolver{wfID: "wf-gl-9"},
	})
	payload := []byte(`{"object_kind":"merge_request","project":{"path_with_namespace":"org/svc"},"user":{"username":"reviewer"},"object_attributes":{"iid":9,"action":"approved","author_id":42,"author":{"username":"dep-bot"},"last_commit":{"id":"head-9"}}}`)
	req := httptest.NewRequest(http.MethodPost, "/webhooks/gitlab", bytes.NewReader(payload))
	req.Header.Set("X-Gitlab-Token", "gl-token")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d (%s)", rec.Code, rec.Body.String())
	}
	if len(sig.signals) != 1 {
		t.Fatalf("expected 1 signal, got %d", len(sig.signals))
	}
	rv, ok := sig.signals[0].arg.(workflows.ReviewVerdictSignal)
	if !ok {
		t.Fatalf("expected ReviewVerdictSignal, got %T", sig.signals[0].arg)
	}
	if rv.Decision.AuthorActor != "dep-bot" || rv.Decision.ApproverActor != "reviewer" || rv.Decision.MergeConfidence != 0 {
		t.Fatalf("unexpected ReviewDecision: %+v", rv.Decision)
	}
	if !rv.PreserveConfidence {
		t.Fatalf("expected PreserveConfidence=true for GitLab approved webhook, got %+v", rv)
	}

	unapprovedPayload := []byte(`{"object_kind":"merge_request","project":{"path_with_namespace":"org/svc"},"user":{"username":"reviewer"},"object_attributes":{"iid":9,"action":"unapproved","author_id":42,"author":{"username":"dep-bot"},"last_commit":{"id":"head-9"}}}`)
	reqUn := httptest.NewRequest(http.MethodPost, "/webhooks/gitlab", bytes.NewReader(unapprovedPayload))
	reqUn.Header.Set("X-Gitlab-Token", "gl-token")
	recUn := httptest.NewRecorder()
	r.ServeHTTP(recUn, reqUn)
	if recUn.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for unapproved, got %d (%s)", recUn.Code, recUn.Body.String())
	}
	rvUn, ok := sig.signals[1].arg.(workflows.ReviewVerdictSignal)
	if !ok || rvUn.Decision.Verdict != converge.VerdictChangesRequested || rvUn.Decision.MergeConfidence != 0 || !rvUn.PreserveConfidence {
		t.Fatalf("unexpected unapproved signal: %+v", sig.signals[1].arg)
	}
}

func TestRouter_GitLabMergeAndCloseInvokeOnChangeTerminated(t *testing.T) {
	sig := &stubSignaler{}
	var events []string
	r := NewRouter(RouterConfig{
		GitLabSecret: "gl-token",
		Signaler:     sig,
		Resolver:     stubResolver{},
		OnChangeTerminated: func(_ context.Context, repoPath, changeID, action string) error {
			events = append(events, repoPath+"!"+changeID+":"+action)
			return nil
		},
	})

	for _, action := range []string{"merge", "close"} {
		payload := []byte(`{"object_kind":"merge_request","project":{"path_with_namespace":"org/infra"},"user":{"username":"alice"},"object_attributes":{"iid":42,"action":"` + action + `","author_id":1,"last_commit":{"id":"abc"}}}`)
		req := httptest.NewRequest(http.MethodPost, "/webhooks/gitlab", bytes.NewReader(payload))
		req.Header.Set("X-Gitlab-Token", "gl-token")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("expected 202 for gitlab %s without active workflow, got %d (%s)", action, rec.Code, rec.Body.String())
		}
	}
	if len(events) != 2 || events[0] != "org/infra!42:merge" || events[1] != "org/infra!42:close" {
		t.Fatalf("unexpected OnChangeTerminated events: %+v", events)
	}
	if len(sig.signals) != 0 {
		t.Fatalf("expected 0 workflow signals when resolver returned error, got %+v", sig.signals)
	}
}

func TestRouter_GitHubPullRequestReviewPreservesConfidence(t *testing.T) {
	sig := &stubSignaler{}
	r := NewRouter(RouterConfig{
		GitHubSecret: "gh-secret",
		Signaler:     sig,
		Resolver:     stubResolver{wfID: "wf-gh-rev"},
	})

	cases := []struct {
		state       string
		wantVerdict converge.ReviewVerdict
	}{
		{state: "approved", wantVerdict: converge.VerdictApproved},
		{state: "changes_requested", wantVerdict: converge.VerdictChangesRequested},
	}

	for i, tc := range cases {
		payload := []byte(`{"action":"submitted","repository":{"full_name":"org/app"},"pull_request":{"number":42,"user":{"login":"dep-bot"}},"review":{"state":"` + tc.state + `","commit_id":"sha-rev-1","user":{"login":"human-reviewer"}}}`)
		req := httptest.NewRequest(http.MethodPost, "/webhooks/github", bytes.NewReader(payload))
		req.Header.Set("X-GitHub-Event", "pull_request_review")
		req.Header.Set("X-Hub-Signature-256", signBody("gh-secret", payload))
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("state=%s: expected 202, got %d (%s)", tc.state, rec.Code, rec.Body.String())
		}
		if len(sig.signals) != i+1 {
			t.Fatalf("state=%s: expected %d signals, got %d", tc.state, i+1, len(sig.signals))
		}
		if sig.signals[i].signal != workflows.SignalReviewVerdict || sig.signals[i].wfID != "wf-gh-rev" {
			t.Fatalf("state=%s: unexpected signal envelope: %+v", tc.state, sig.signals[i])
		}
		rv, ok := sig.signals[i].arg.(workflows.ReviewVerdictSignal)
		if !ok {
			t.Fatalf("state=%s: expected ReviewVerdictSignal, got %T", tc.state, sig.signals[i].arg)
		}
		if rv.Decision.Verdict != tc.wantVerdict ||
			rv.Decision.ApprovedSHA != "sha-rev-1" ||
			rv.Decision.AuthorActor != "dep-bot" ||
			rv.Decision.ApproverActor != "human-reviewer" ||
			rv.Decision.MergeConfidence != 0 {
			t.Fatalf("state=%s: unexpected ReviewDecision: %+v", tc.state, rv.Decision)
		}
		if !rv.PreserveConfidence {
			t.Fatalf("state=%s: expected PreserveConfidence=true, got %+v", tc.state, rv)
		}
	}
}

func TestMemoryWorkflowResolver_BindResolveUnbindAndRace(t *testing.T) {
	res := NewMemoryWorkflowResolver()
	ctx := t.Context()

	if _, err := res.ResolveWorkflowID(ctx, "org/app", "12"); err == nil {
		t.Fatal("expected error for unbound key")
	}

	res.Bind("org/app", "12", "wf-12")
	got, err := res.ResolveWorkflowID(ctx, "org/app", "12")
	if err != nil || got != "wf-12" {
		t.Fatalf("expected wf-12, got %q err=%v", got, err)
	}

	res.Unbind("org/app", "12")
	if _, err := res.ResolveWorkflowID(ctx, "org/app", "12"); err == nil {
		t.Fatal("expected error after Unbind")
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			res.Bind("org/app", "99", "wf-99")
			_, _ = res.ResolveWorkflowID(ctx, "org/app", "99")
		}(i)
	}
	wg.Wait()
}

type fakeEncodedValue struct {
	raw []byte
}

func (f fakeEncodedValue) HasValue() bool { return len(f.raw) > 0 }
func (f fakeEncodedValue) Get(valuePtr interface{}) error {
	return json.Unmarshal(f.raw, valuePtr)
}

type stubWorkflowLister struct {
	listCalls  int
	executions []*workflowpb.WorkflowExecutionInfo
	snapshots  map[string]workflows.TaskStateSnapshot
}

func (s *stubWorkflowLister) ListWorkflow(_ context.Context, _ *workflowservice.ListWorkflowExecutionsRequest) (*workflowservice.ListWorkflowExecutionsResponse, error) {
	s.listCalls++
	return &workflowservice.ListWorkflowExecutionsResponse{Executions: s.executions}, nil
}

func (s *stubWorkflowLister) QueryWorkflow(_ context.Context, workflowID, _, _ string, _ ...interface{}) (converter.EncodedValue, error) {
	snap := s.snapshots[workflowID]
	raw, err := json.Marshal(snap)
	if err != nil {
		return nil, err
	}
	return fakeEncodedValue{raw: raw}, nil
}

func TestTemporalWorkflowResolver_CacheMissFallbackAndWarm(t *testing.T) {
	lister := &stubWorkflowLister{
		executions: []*workflowpb.WorkflowExecutionInfo{
			{Execution: &commonpb.WorkflowExecution{WorkflowId: "converge-task-other"}},
			{Execution: &commonpb.WorkflowExecution{WorkflowId: "converge-task-42"}},
		},
		snapshots: map[string]workflows.TaskStateSnapshot{
			"converge-task-other": {RepoPath: "org/other", ChangeID: "7"},
			"converge-task-42":    {RepoPath: "org/svc", ChangeID: "42"},
		},
	}
	res := NewTemporalWorkflowResolver(lister, "default")
	ctx := t.Context()

	wfID, err := res.ResolveWorkflowID(ctx, "org/svc", "42")
	if err != nil || wfID != "converge-task-42" {
		t.Fatalf("expected converge-task-42, got %q err=%v", wfID, err)
	}
	if lister.listCalls != 1 {
		t.Fatalf("expected 1 ListWorkflow call on cold cache, got %d", lister.listCalls)
	}

	// Second call hits the warm local cache with zero ListWorkflow RPCs.
	wfID, err = res.ResolveWorkflowID(ctx, "org/svc", "42")
	if err != nil || wfID != "converge-task-42" || lister.listCalls != 1 {
		t.Fatalf("expected cache hit without listing, got wfID=%q calls=%d err=%v", wfID, lister.listCalls, err)
	}

	if _, err := res.ResolveWorkflowID(ctx, "org/missing", "999"); err == nil {
		t.Fatal("expected error for unmatched repo/change")
	}
}

func TestRouter_TerminationErrorsReturn502AndCIFailedInvalidates(t *testing.T) {
	sig := &stubSignaler{}
	var ciFailed []string
	boom := context.DeadlineExceeded
	r := NewRouter(RouterConfig{
		GitLabSecret: "gl-token",
		Signaler:     sig,
		Resolver:     stubResolver{wfID: "wf-active"},
		OnChangeTerminated: func(_ context.Context, _, _, _ string) error {
			return boom
		},
		OnCIFailed: func(_ context.Context, repoPath, changeID, headSHA, diagnostic string) error {
			ciFailed = append(ciFailed, repoPath+"!"+changeID+":"+headSHA+":"+diagnostic)
			return nil
		},
	})

	// Merge failure returns 502 instead of 202.
	mergePayload := []byte(`{"object_kind":"merge_request","project":{"path_with_namespace":"org/infra"},"user":{"username":"alice"},"object_attributes":{"iid":42,"action":"merge","author_id":1,"last_commit":{"id":"abc"}}}`)
	reqMerge := httptest.NewRequest(http.MethodPost, "/webhooks/gitlab", bytes.NewReader(mergePayload))
	reqMerge.Header.Set("X-Gitlab-Token", "gl-token")
	recMerge := httptest.NewRecorder()
	r.ServeHTTP(recMerge, reqMerge)
	if recMerge.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 when merge termination callback fails, got %d", recMerge.Code)
	}

	// Close failure with active workflow still dispatches SignalAbort AND returns 502.
	closePayload := []byte(`{"object_kind":"merge_request","project":{"path_with_namespace":"org/infra"},"user":{"username":"alice"},"object_attributes":{"iid":42,"action":"close","author_id":1,"last_commit":{"id":"abc"}}}`)
	reqClose := httptest.NewRequest(http.MethodPost, "/webhooks/gitlab", bytes.NewReader(closePayload))
	reqClose.Header.Set("X-Gitlab-Token", "gl-token")
	recClose := httptest.NewRecorder()
	r.ServeHTTP(recClose, reqClose)
	if recClose.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 when close termination callback fails, got %d", recClose.Code)
	}
	if len(sig.signals) != 1 || sig.signals[0].signal != workflows.SignalAbort {
		t.Fatalf("expected SignalAbort dispatched even when OnChangeTerminated fails, got %+v", sig.signals)
	}

	// Failed pipeline when no workflow resolves invokes OnCIFailed and returns 202.
	rNoWf := NewRouter(RouterConfig{
		GitLabSecret: "gl-token",
		Signaler:     sig,
		Resolver:     stubResolver{},
		OnCIFailed: func(_ context.Context, repoPath, changeID, headSHA, diagnostic string) error {
			ciFailed = append(ciFailed, repoPath+"!"+changeID+":"+headSHA+":"+diagnostic)
			return nil
		},
	})
	pipePayload := []byte(`{"object_kind":"pipeline","project":{"path_with_namespace":"org/infra"},"object_attributes":{"status":"failed","sha":"sha-9"},"merge_request":{"iid":42}}`)
	reqPipe := httptest.NewRequest(http.MethodPost, "/webhooks/gitlab", bytes.NewReader(pipePayload))
	reqPipe.Header.Set("X-Gitlab-Token", "gl-token")
	recPipe := httptest.NewRecorder()
	rNoWf.ServeHTTP(recPipe, reqPipe)
	if recPipe.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for OnCIFailed invalidation, got %d (%s)", recPipe.Code, recPipe.Body.String())
	}
	if len(ciFailed) != 1 || ciFailed[0] != "org/infra!42:sha-9:failed" {
		t.Fatalf("unexpected OnCIFailed calls: %+v", ciFailed)
	}
}
