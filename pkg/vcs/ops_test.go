package vcs

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/activities"
)

func TestGitLabOps_RebaseRevertStickyAndSweep(t *testing.T) {
	var (
		updatedNoteID  int64
		closedMR       bool
		revertedCommit string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/merge_requests/12/rebase"):
			w.WriteHeader(http.StatusAccepted)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/merge_requests/12"):
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"sha": "rebased-sha", "has_conflicts": false})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/merge_requests/12/notes"):
			_ = json.NewEncoder(w).Encode([]map[string]interface{}{
				{"id": 99, "body": DefaultReceiptMarker + "\nold receipt"},
			})
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/merge_requests/12/notes/99"):
			updatedNoteID = 99
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/repository/branches"):
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/repository/commits/badsha1234/revert"):
			revertedCommit = "badsha1234"
			_ = json.NewEncoder(w).Encode(map[string]string{"id": "rev-1"})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/merge_requests"):
			_ = json.NewEncoder(w).Encode(map[string]int64{"iid": 45})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/merge_requests"):
			_ = json.NewEncoder(w).Encode([]map[string]interface{}{
				{"iid": 12, "source_branch": "converge/old", "updated_at": "2026-12-01T00:00:00Z"},
				{"iid": 13, "source_branch": "converge/fresh", "updated_at": "2026-12-11T23:00:00Z"},
			})
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/merge_requests/12"):
			closedMR = true
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/repository/branches/"):
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	gl, err := NewGitLabProvider(GitLabConfig{BaseURL: srv.URL, Token: "gl-tok"})
	if err != nil {
		t.Fatal(err)
	}

	reb, err := gl.RebaseChange(t.Context(), "org/repo", "12")
	if err != nil || !reb.Rebased || reb.NewHeadSHA != "rebased-sha" {
		t.Fatalf("unexpected rebase result: %+v err=%v", reb, err)
	}

	receipt := FormatProofReceipt(ProofReceiptInput{
		RunID:     "run-1",
		Outcome:   "ESCALATED",
		HeadSHA:   "abc",
		Intent:    "bump deps",
		Proven:    []string{"go test passed"},
		NotProven: []string{"live e2e"},
		Reason:    "manual_review_required",
	})
	if err := gl.UpsertStickyComment(t.Context(), "org/repo", "12", DefaultReceiptMarker, receipt); err != nil {
		t.Fatal(err)
	}
	if updatedNoteID != 99 {
		t.Fatalf("expected existing sticky note 99 updated, got %d", updatedNoteID)
	}

	revIID, err := gl.CreateRevertChange(t.Context(), "org/repo", "badsha1234", "main", "canary_5xx")
	if err != nil || revIID != "45" || revertedCommit != "badsha1234" {
		t.Fatalf("unexpected revert outcome iid=%q rev=%q err=%v", revIID, revertedCommit, err)
	}

	now := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	sweepRes, err := gl.SweepStaleChanges(t.Context(), "converge-bot", []string{"org/repo"}, now, activities.JanitorSweepRequest{
		MaxAge: 48 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	if sweepRes.Cleaned != 1 || sweepRes.Skipped != 1 || !closedMR {
		t.Fatalf("expected 1 stale MR closed and 1 skipped, got %+v closedMR=%v", sweepRes, closedMR)
	}
}

func TestGitHubOps_RebaseRevertStickyAndSweep(t *testing.T) {
	var (
		conflictDetected bool
		closedPR         bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/pulls/5/update-branch"):
			w.WriteHeader(http.StatusConflict)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/git/commits/bad1"):
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"parents": []map[string]string{{"sha": "parent1"}}})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/git/commits/parent1"):
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"tree": map[string]string{"sha": "good-tree"}})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/git/ref/heads/main"):
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"object": map[string]string{"sha": "main-head"}})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/commits"):
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "rev-commit"})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/refs"):
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pulls"):
			_ = json.NewEncoder(w).Encode(map[string]int64{"number": 88})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/issues/5/comments"):
			_ = json.NewEncoder(w).Encode([]interface{}{})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/issues/5/comments"):
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/pulls"):
			_ = json.NewEncoder(w).Encode([]map[string]interface{}{
				{"number": 5, "user": map[string]string{"login": "converge-bot"}, "head": map[string]string{"ref": "converge/r1"}, "updated_at": "2026-12-01T00:00:00Z"},
			})
		case r.Method == http.MethodPatch && strings.HasSuffix(r.URL.Path, "/pulls/5"):
			closedPR = true
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/git/refs/heads/"):
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	gh, err := NewGitHubProvider(GitHubConfig{BaseURL: srv.URL, Token: "gh-tok"})
	if err != nil {
		t.Fatal(err)
	}

	reb, err := gh.RebaseChange(t.Context(), "org/repo", "5")
	if err != nil {
		t.Fatal(err)
	}
	conflictDetected = reb.Conflict
	if !conflictDetected {
		t.Fatalf("expected conflict=true on 409, got %+v", reb)
	}

	if err := gh.UpsertStickyComment(t.Context(), "org/repo", "5", DefaultReceiptMarker, "receipt"); err != nil {
		t.Fatal(err)
	}

	revNum, err := gh.CreateRevertChange(t.Context(), "org/repo", "bad1", "main", "regression")
	if err != nil || revNum != "88" {
		t.Fatalf("unexpected GitHub revert PR %q err=%v", revNum, err)
	}

	now := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	sweepRes, err := gh.SweepStaleChanges(t.Context(), "converge-bot", []string{"org/repo"}, now, activities.JanitorSweepRequest{
		MaxAge: 48 * time.Hour,
	})
	if err != nil || sweepRes.Cleaned != 1 || !closedPR {
		t.Fatalf("unexpected sweep result %+v closedPR=%v err=%v", sweepRes, closedPR, err)
	}
}

func TestPostChangeComment_GitLabAndGitHub(t *testing.T) {
	var glPath, glBody string
	glSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		glPath = r.URL.Path
		var payload map[string]string
		_ = json.NewDecoder(r.Body).Decode(&payload)
		glBody = payload["body"]
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":1}`))
	}))
	defer glSrv.Close()

	gl, err := NewGitLabProvider(GitLabConfig{BaseURL: glSrv.URL, Token: "tok", HTTPClient: glSrv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err := gl.PostChangeComment(t.Context(), "org/svc", "17", "  review note  "); err != nil {
		t.Fatalf("GitLab PostChangeComment failed: %v", err)
	}
	if !strings.HasSuffix(glPath, "/merge_requests/17/notes") || glBody != "review note" {
		t.Fatalf("unexpected GitLab comment request path=%q body=%q", glPath, glBody)
	}
	if err := gl.PostChangeComment(t.Context(), "org/svc", "17", "   "); err == nil {
		t.Fatal("expected empty body rejected on GitLab")
	}
	if err := gl.PostChangeComment(t.Context(), "../bad", "17", "ok"); err == nil {
		t.Fatal("expected invalid repo rejected on GitLab")
	}

	var ghPath, ghBody string
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ghPath = r.URL.Path
		var payload map[string]string
		_ = json.NewDecoder(r.Body).Decode(&payload)
		ghBody = payload["body"]
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":2}`))
	}))
	defer ghSrv.Close()

	gh, err := NewGitHubProvider(GitHubConfig{BaseURL: ghSrv.URL, Token: "tok", HTTPClient: ghSrv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err := gh.PostChangeComment(t.Context(), "org/svc", "42", "please adjust error check"); err != nil {
		t.Fatalf("GitHub PostChangeComment failed: %v", err)
	}
	if ghPath != "/repos/org/svc/issues/42/comments" || ghBody != "please adjust error check" {
		t.Fatalf("unexpected GitHub comment request path=%q body=%q", ghPath, ghBody)
	}
	if err := gh.PostChangeComment(t.Context(), "org/svc", "42", ""); err == nil {
		t.Fatal("expected empty body rejected on GitHub")
	}
}
