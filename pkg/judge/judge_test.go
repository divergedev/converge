package judge

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/webhook"
	"github.com/divergedev/converge/pkg/workflows"
)

func TestRuleBasedEvaluator(t *testing.T) {
	eval := &RuleBasedEvaluator{DefaultMaxDiffBytes: 256}

	t.Run("approves clean diff", func(t *testing.T) {
		res, err := eval.Evaluate(context.Background(), Request{
			RepoPath:      "team/svc",
			HeadSHA:       "abc123",
			AuthorActor:   "converge-bot",
			ApproverActor: "independent-judge",
			Diff:          []byte("diff --git a/hello.txt b/hello.txt\n--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1 @@\n-old\n+new\n"),
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Decision.Verdict != converge.VerdictApproved || res.Decision.MergeConfidence != 5 {
			t.Fatalf("expected clean approval confidence 5, got %+v", res.Decision)
		}
	})

	t.Run("blocks self approval", func(t *testing.T) {
		res, err := eval.Evaluate(context.Background(), Request{
			HeadSHA:       "abc123",
			AuthorActor:   "converge-bot",
			ApproverActor: "CONVERGE-BOT",
			Diff:          []byte("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-1\n+2\n"),
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision.Verdict != converge.VerdictChangesRequested || !slices.Contains(res.Reasons, "self_approval_blocked") {
			t.Fatalf("expected self approval rejection, got %+v", res)
		}
	})

	t.Run("blocks empty diff", func(t *testing.T) {
		res, err := eval.Evaluate(context.Background(), Request{
			HeadSHA: "abc123",
			Diff:    []byte("   \n"),
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision.Verdict != converge.VerdictChangesRequested || !slices.Contains(res.Reasons, "empty_diff") {
			t.Fatalf("expected empty_diff rejection, got %+v", res)
		}
	})

	t.Run("clamps truncated diff and still catches hidden violations", func(t *testing.T) {
		padding := strings.Repeat("+line\n", 60)
		diff := "diff --git a/.gitlab-ci.yml b/.gitlab-ci.yml\n--- /dev/null\n+++ b/.gitlab-ci.yml\n@@ -0,0 +1,61 @@\n" +
			padding +
			"+func f() {} //nolint:errcheck\n"
		res, err := eval.Evaluate(context.Background(), Request{
			HeadSHA: "abc123",
			Diff:    []byte(diff),
		})
		if err != nil {
			t.Fatal(err)
		}
		if !res.Decision.TruncatedDiff || res.Decision.MergeConfidence > 2 || res.Decision.Verdict != converge.VerdictChangesRequested {
			t.Fatalf("expected truncated clamp and rejection, got %+v", res.Decision)
		}
		if len(res.ProtectedHits) == 0 || len(res.DiffRuleHits) == 0 {
			t.Fatalf("expected protected and suppression hits across oversized diff, got %+v", res)
		}
	})
}

func TestHTTPModelEvaluator(t *testing.T) {
	t.Run("short-circuits before calling model on prefilter rejection", func(t *testing.T) {
		called := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			called = true
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		eval, err := NewHTTPModelEvaluator(HTTPModelConfig{
			Endpoint: srv.URL,
			Model:    "judge-model",
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := eval.Evaluate(context.Background(), Request{
			HeadSHA:      "sha-1",
			MaxDiffBytes: 10,
			Diff:         []byte("diff --git a/a.go b/a.go\n+too long for limit\n"),
		})
		if err != nil {
			t.Fatal(err)
		}
		if called {
			t.Fatal("expected prefilter rejection to avoid calling LLM endpoint")
		}
		if !res.Decision.TruncatedDiff || res.Decision.Verdict != converge.VerdictChangesRequested {
			t.Fatalf("unexpected prefilter result: %+v", res)
		}
	})

	t.Run("parses fenced JSON verdict and enforces auth header", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer test-judge-key" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"choices": []map[string]interface{}{
					{
						"message": map[string]string{
							"content": "```json\n{\"verdict\":\"APPROVED\",\"mergeConfidence\":4,\"reasons\":[\"clean change\"]}\n```",
						},
					},
				},
			})
		}))
		defer srv.Close()

		eval, err := NewHTTPModelEvaluator(HTTPModelConfig{
			Endpoint: srv.URL,
			Model:    "judge-model",
			APIKey:   "test-judge-key",
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := eval.Evaluate(context.Background(), Request{
			RepoPath:      "org/repo",
			HeadSHA:       "deadbeef",
			AuthorActor:   "converge-bot",
			ApproverActor: "independent-judge",
			Diff:          []byte("diff --git a/hello.txt b/hello.txt\n--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1 @@\n-old\n+new\n"),
		})
		if err != nil {
			t.Fatalf("Evaluate failed: %v", err)
		}
		if res.Decision.Verdict != converge.VerdictApproved ||
			res.Decision.MergeConfidence != 4 ||
			res.Decision.ApprovedSHA != "deadbeef" ||
			res.Decision.ApproverActor != "independent-judge" {
			t.Fatalf("unexpected model decision: %+v", res.Decision)
		}
	})

	t.Run("fails closed on out-of-range confidence or bad JSON", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"choices": []map[string]interface{}{
					{"message": map[string]string{"content": `{"verdict":"APPROVED","mergeConfidence":9}`}},
				},
			})
		}))
		defer srv.Close()

		eval, err := NewHTTPModelEvaluator(HTTPModelConfig{
			Endpoint: srv.URL,
			Model:    "judge-model",
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := eval.Evaluate(context.Background(), Request{
			HeadSHA: "sha-1",
			Diff:    []byte("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-1\n+2\n"),
		}); err == nil {
			t.Fatal("expected error for invalid mergeConfidence")
		}
	})
}

type recordingSignaler struct {
	mu      sync.Mutex
	signals []recordedSignal
}

type recordedSignal struct {
	wfID string
	name string
	arg  interface{}
}

func (r *recordingSignaler) SignalWorkflow(_ context.Context, workflowID, _, signalName string, arg interface{}) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.signals = append(r.signals, recordedSignal{wfID: workflowID, name: signalName, arg: arg})
	return nil
}

func TestPostVerdict_IntegratesWithWebhookRouter(t *testing.T) {
	sig := &recordingSignaler{}
	router := webhook.NewRouter(webhook.RouterConfig{
		ConvergeSecret: "test-judge-secret",
		Signaler:       sig,
	})
	srv := httptest.NewServer(router)
	defer srv.Close()

	decision := converge.ReviewDecision{
		Verdict:         converge.VerdictApproved,
		ApprovedSHA:     "head-9",
		AuthorActor:     "converge-bot",
		ApproverActor:   "independent-judge",
		MergeConfidence: 5,
	}
	if err := PostVerdict(context.Background(), srv.Client(), srv.URL+"/webhooks/converge", "test-judge-secret", "wf-judge-1", decision); err != nil {
		t.Fatalf("PostVerdict failed: %v", err)
	}

	sig.mu.Lock()
	defer sig.mu.Unlock()
	if len(sig.signals) != 1 || sig.signals[0].wfID != "wf-judge-1" || sig.signals[0].name != workflows.SignalReviewVerdict {
		t.Fatalf("unexpected dispatched signals: %+v", sig.signals)
	}
}

func TestRuleBasedEvaluator_RejectsMalformedDiff(t *testing.T) {
	eval := &RuleBasedEvaluator{}
	malformed := []byte(strings.Join([]string{
		"diff --git a/README.md b/README.md",
		"--- a/README.md",
		"+++ b/README.md",
		"@@ -1,20 +1,20 @@",
		" line1",
		"diff --git a/.gitlab-ci.yml b/.gitlab-ci.yml",
		"--- a/.gitlab-ci.yml",
		"+++ b/.gitlab-ci.yml",
	}, "\n"))
	res, err := eval.Evaluate(context.Background(), Request{
		RepoPath:      "org/repo",
		HeadSHA:       "abc123",
		AuthorActor:   "converge-bot",
		ApproverActor: "independent-judge",
		Diff:          malformed,
	})
	if err != nil {
		t.Fatalf("Evaluate returned unexpected error: %v", err)
	}
	if res.Decision.Verdict != converge.VerdictChangesRequested || res.Decision.MergeConfidence != 1 {
		t.Fatalf("expected CHANGES_REQUESTED/1, got %+v", res.Decision)
	}
	found := false
	for _, r := range res.Reasons {
		if r == "malformed_diff" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected malformed_diff reason, got %v", res.Reasons)
	}
}
