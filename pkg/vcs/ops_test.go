package vcs

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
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

func TestUpsertStickyComment_PreventsThirdPartyHijack(t *testing.T) {
	t.Run("gitlab skips attacker note and posts new note", func(t *testing.T) {
		var putCalled, postCalled bool
		var gotQuery string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/api/v4/user":
				_ = json.NewEncoder(w).Encode(map[string]string{"username": "converge-bot"})
			case r.Method == http.MethodGet && r.URL.Path == "/api/v4/projects/org/svc/merge_requests/10/notes":
				gotQuery = r.URL.RawQuery
				_ = json.NewEncoder(w).Encode([]map[string]interface{}{
					{"id": 501, "body": "quoting " + DefaultReceiptMarker, "author": map[string]string{"username": "attacker"}},
				})
			case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/notes/"):
				putCalled = true
				w.WriteHeader(http.StatusForbidden)
			case r.Method == http.MethodPost && r.URL.Path == "/api/v4/projects/org/svc/merge_requests/10/notes":
				postCalled = true
				w.WriteHeader(http.StatusCreated)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		gl, err := NewGitLabProvider(GitLabConfig{BaseURL: srv.URL, Token: "tok"})
		if err != nil {
			t.Fatal(err)
		}
		if err := gl.UpsertStickyComment(t.Context(), "org/svc", "10", DefaultReceiptMarker, "fresh receipt"); err != nil {
			t.Fatalf("UpsertStickyComment failed: %v", err)
		}
		if !strings.Contains(gotQuery, "sort=desc") {
			t.Fatalf("expected sort=desc in notes query, got %q", gotQuery)
		}
		if putCalled || !postCalled {
			t.Fatalf("expected attacker note skipped (put=%v post=%v)", putCalled, postCalled)
		}
	})

	t.Run("github skips attacker comment and posts new comment", func(t *testing.T) {
		var patchCalled, postCalled bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/user":
				_ = json.NewEncoder(w).Encode(map[string]string{"login": "converge-bot"})
			case r.Method == http.MethodGet && r.URL.Path == "/repos/org/svc/issues/10/comments":
				_ = json.NewEncoder(w).Encode([]map[string]interface{}{
					{"id": 601, "body": "quoting " + DefaultReceiptMarker, "user": map[string]string{"login": "attacker"}},
				})
			case r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/issues/comments/"):
				patchCalled = true
				w.WriteHeader(http.StatusForbidden)
			case r.Method == http.MethodPost && r.URL.Path == "/repos/org/svc/issues/10/comments":
				postCalled = true
				w.WriteHeader(http.StatusCreated)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		gh, err := NewGitHubProvider(GitHubConfig{BaseURL: srv.URL, Token: "tok"})
		if err != nil {
			t.Fatal(err)
		}
		if err := gh.UpsertStickyComment(t.Context(), "org/svc", "10", DefaultReceiptMarker, "fresh receipt"); err != nil {
			t.Fatalf("UpsertStickyComment failed: %v", err)
		}
		if patchCalled || !postCalled {
			t.Fatalf("expected attacker comment skipped (patch=%v post=%v)", patchCalled, postCalled)
		}
	})
}

func TestGitLabOps_AsyncRebaseRevertNormalizerAndExtensions(t *testing.T) {
	var (
		polls        int
		revertBranch string
		approvedSHA  string
		addedLabels  string
		waitPolls    int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v4/projects/org/svc/merge_requests/12":
			if r.URL.Query().Get("include_rebase_in_progress") == "true" {
				polls++
				if polls == 1 {
					_ = json.NewEncoder(w).Encode(map[string]interface{}{
						"iid":                12,
						"sha":                "head-old",
						"rebase_in_progress": true,
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"iid":                12,
					"sha":                "head-new",
					"rebase_in_progress": false,
					"diff_refs":          map[string]string{"base_sha": "main-new"},
				})
				return
			}
			waitPolls++
			status := "checking"
			if waitPolls >= 2 {
				status = "mergeable"
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"iid":                   12,
				"sha":                   "head-old",
				"detailed_merge_status": status,
				"diff_refs":             map[string]string{"base_sha": "base-1"},
			})
		case r.Method == http.MethodPut && r.URL.Path == "/api/v4/projects/org/svc/merge_requests/12/rebase":
			w.WriteHeader(http.StatusAccepted)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v4/projects/org/svc/repository/branches":
			revertBranch = r.URL.Query().Get("branch")
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v4/projects/org/svc/repository/commits/badsha1234/revert":
			_ = json.NewEncoder(w).Encode(map[string]string{"id": "rev-1"})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v4/projects/org/svc/merge_requests":
			_ = json.NewEncoder(w).Encode(map[string]int64{"iid": 99})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v4/projects/org/svc/repository/files/go.mod/raw":
			_, _ = w.Write([]byte("module example.com/svc\n"))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v4/projects/org/svc/merge_requests/12/approve":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			approvedSHA = body["sha"]
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPut && r.URL.Path == "/api/v4/projects/org/svc/merge_requests/12":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			addedLabels = body["add_labels"]
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v4/groups/org/merge_requests":
			_ = json.NewEncoder(w).Encode([]map[string]interface{}{
				{
					"iid":           12,
					"title":         "chore(deps): bump foo",
					"source_branch": "deps/foo",
					"target_branch": "main",
					"sha":           "head-old",
					"author":        map[string]string{"username": "dep-bot"},
					"references":    map[string]string{"full": "org/svc!12"},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v4/projects/org/svc/merge_requests/12/commits":
			_ = json.NewEncoder(w).Encode([]map[string]string{
				{"author_email": "dep-bot@example.com", "author_name": "Dep Bot"},
				{"author_email": "dep-bot@example.com", "author_name": "Dep Bot"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	gl, err := NewGitLabProvider(GitLabConfig{
		BaseURL:            srv.URL,
		Token:              "gl-tok",
		RebasePollInterval: time.Millisecond,
		RebaseMaxPolls:     5,
		BranchNormalizer: func(b string) string {
			return "factory/" + strings.TrimPrefix(b, "converge/")
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	reb, err := gl.RebaseChangeWithCAS(t.Context(), "org/svc", "12", "head-old")
	if err != nil || !reb.Rebased || reb.NewHeadSHA != "head-new" || reb.NewMainSHA != "main-new" || polls != 2 {
		t.Fatalf("unexpected RebaseChangeWithCAS: %+v polls=%d err=%v", reb, polls, err)
	}

	if _, err := gl.CreateRevertChange(t.Context(), "org/svc", "badsha1234", "main", "canary"); err != nil {
		t.Fatal(err)
	}
	if revertBranch != "factory/revert-badsha1234" {
		t.Fatalf("expected normalized revert branch, got %q", revertBranch)
	}

	data, err := gl.GetFileAtRef(t.Context(), "org/svc", "head-old", "go.mod")
	if err != nil || string(data) != "module example.com/svc\n" {
		t.Fatalf("unexpected GetFileAtRef: %q err=%v", string(data), err)
	}
	if _, err := gl.GetFileAtRef(t.Context(), "org/svc", "head-old", "../secret"); err == nil {
		t.Fatal("expected traversal filePath rejected")
	}

	if err := gl.ApproveChange(t.Context(), "org/svc", "12", "head-old"); err != nil || approvedSHA != "head-old" {
		t.Fatalf("unexpected ApproveChange: sha=%q err=%v", approvedSHA, err)
	}
	if err := gl.AddLabels(t.Context(), "org/svc", "12", []string{"converge-managed", "auto"}); err != nil || addedLabels != "converge-managed,auto" {
		t.Fatalf("unexpected AddLabels: %q err=%v", addedLabels, err)
	}
	waitPolls = 0
	ready, status, err := gl.WaitMergeable(t.Context(), "org/svc", "12", "head-old", 500*time.Millisecond)
	if err != nil || !ready || status != "mergeable" {
		t.Fatalf("unexpected WaitMergeable: ready=%v status=%q err=%v", ready, status, err)
	}

	ext, err := gl.ListOpenExternalChanges(t.Context(), []string{"org"}, []string{"dep-bot"})
	if err != nil || len(ext) != 1 || ext[0].ChangeID != "12" || ext[0].HeadSHA != "head-old" || len(ext[0].CommitAuthors) != 0 {
		t.Fatalf("unexpected ListOpenExternalChanges: %+v err=%v", ext, err)
	}
}

func TestGitLabListOpenExternalChanges_Pagination(t *testing.T) {
	t.Run("follows X-Next-Page, deduplicates, avoids N+1 calls, and truncates description", func(t *testing.T) {
		var requestedPages []string
		var detailOrCommitCalls int
		bigDesc := strings.Repeat("é", 3000) // 6000 UTF-8 bytes
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/api/v4/groups/org/merge_requests":
				if got := r.URL.Query().Get("per_page"); got != "100" {
					t.Errorf("expected per_page=100, got %q", got)
				}
				page := r.URL.Query().Get("page")
				requestedPages = append(requestedPages, page)
				switch page {
				case "1":
					w.Header().Set("X-Next-Page", "2")
					_ = json.NewEncoder(w).Encode([]map[string]interface{}{
						{
							"iid":           1,
							"title":         "mr-1",
							"description":   bigDesc,
							"source_branch": "deps/1",
							"target_branch": "main",
							"sha":           "sha-1",
							"diff_refs":     map[string]string{"base_sha": "base-1"},
							"author":        map[string]string{"username": "dep-bot"},
							"references":    map[string]string{"full": "org/svc!1"},
						},
						{
							"iid":           2,
							"title":         "mr-2",
							"source_branch": "deps/2",
							"target_branch": "main",
							"sha":           "sha-2",
							"diff_refs":     map[string]string{"base_sha": "base-2"},
							"author":        map[string]string{"username": "dep-bot"},
							"references":    map[string]string{"full": "org/svc!2"},
						},
					})
				case "2":
					w.Header().Set("X-Next-Page", "")
					_ = json.NewEncoder(w).Encode([]map[string]interface{}{
						{
							"iid":           2,
							"title":         "mr-2-dup",
							"source_branch": "deps/2",
							"target_branch": "main",
							"sha":           "sha-2",
							"diff_refs":     map[string]string{"base_sha": "base-2"},
							"author":        map[string]string{"username": "dep-bot"},
							"references":    map[string]string{"full": "org/svc!2"},
						},
						{
							"iid":           3,
							"title":         "mr-3",
							"source_branch": "deps/3",
							"target_branch": "main",
							"sha":           "sha-3",
							"diff_refs":     map[string]string{"base_sha": "base-3"},
							"author":        map[string]string{"username": "dep-bot"},
							"references":    map[string]string{"full": "org/svc!3"},
						},
					})
				default:
					t.Errorf("unexpected page %q", page)
					http.NotFound(w, r)
				}
			default:
				detailOrCommitCalls++
				t.Errorf("unexpected per-MR API call: %s %s", r.Method, r.URL.Path)
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		gl, err := NewGitLabProvider(GitLabConfig{BaseURL: srv.URL, Token: "gl-tok"})
		if err != nil {
			t.Fatal(err)
		}
		got, err := gl.ListOpenExternalChanges(t.Context(), []string{"org"}, []string{"dep-bot"})
		if err != nil {
			t.Fatalf("ListOpenExternalChanges failed: %v", err)
		}
		if detailOrCommitCalls != 0 {
			t.Fatalf("expected 0 per-MR calls, got %d", detailOrCommitCalls)
		}
		if len(requestedPages) != 2 || requestedPages[0] != "1" || requestedPages[1] != "2" {
			t.Fatalf("expected pages [1 2], got %v", requestedPages)
		}
		if len(got) != 3 || got[0].ChangeID != "1" || got[1].ChangeID != "2" || got[2].ChangeID != "3" {
			t.Fatalf("expected deduplicated MRs [1 2 3], got %+v", got)
		}
		if len(got[0].Description) > maxExternalDescriptionBytes {
			t.Fatalf("expected truncated description <= %d bytes, got %d", maxExternalDescriptionBytes, len(got[0].Description))
		}
	})

	t.Run("stops at 10-page safety cap", func(t *testing.T) {
		var pages int
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && r.URL.Path == "/api/v4/groups/org/merge_requests" {
				pages++
				w.Header().Set("X-Next-Page", strconv.Itoa(pages+1))
				_ = json.NewEncoder(w).Encode([]map[string]interface{}{})
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()

		gl, err := NewGitLabProvider(GitLabConfig{BaseURL: srv.URL, Token: "gl-tok"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := gl.ListOpenExternalChanges(t.Context(), []string{"org"}, []string{"dep-bot"}); err != nil {
			t.Fatalf("ListOpenExternalChanges failed: %v", err)
		}
		if pages != 10 {
			t.Fatalf("expected pagination cap at 10 pages, got %d", pages)
		}
	})
}

func TestGitLabHydrateExternalChange(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/merge_requests/12/changes"):
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"sha":       "head-12",
				"diff_refs": map[string]string{"base_sha": "base-12"},
				"changes": []map[string]string{
					{"old_path": "go.mod", "new_path": "go.mod", "diff": "huge diff"},
					{"old_path": "old.sum", "new_path": ""},
					{"old_path": "go.mod", "new_path": "go.mod"},
				},
			})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/merge_requests/12/commits"):
			_ = json.NewEncoder(w).Encode([]map[string]string{
				{"author_email": "dep-bot@example.com"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	gl, err := NewGitLabProvider(GitLabConfig{BaseURL: srv.URL, Token: "gl-tok"})
	if err != nil {
		t.Fatal(err)
	}
	details, err := gl.HydrateExternalChange(t.Context(), "org/svc", "12")
	if err != nil {
		t.Fatalf("HydrateExternalChange failed: %v", err)
	}
	if details.HeadSHA != "head-12" || details.BaseSHA != "base-12" {
		t.Fatalf("unexpected SHAs: %+v", details)
	}
	if len(details.ChangedFiles) != 2 || details.ChangedFiles[0] != "go.mod" || details.ChangedFiles[1] != "old.sum" {
		t.Fatalf("unexpected ChangedFiles: %v", details.ChangedFiles)
	}
	if len(details.CommitAuthors) != 1 || details.CommitAuthors[0] != "dep-bot@example.com" {
		t.Fatalf("unexpected CommitAuthors: %v", details.CommitAuthors)
	}
}

func TestGitHubHydrateExternalChange(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/org/svc/pulls/7":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"head": map[string]string{"sha": "gh-head-7"},
				"base": map[string]string{"sha": "gh-base-7"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/org/svc/pulls/7/files":
			_ = json.NewEncoder(w).Encode([]map[string]string{
				{"filename": "package.json"},
				{"filename": "pnpm-lock.yaml"},
				{"filename": "package.json"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/org/svc/pulls/7/commits":
			_ = json.NewEncoder(w).Encode([]map[string]interface{}{
				{"author": map[string]string{"login": "dependabot[bot]"}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	gh, err := NewGitHubProvider(GitHubConfig{BaseURL: srv.URL, Token: "gh-tok"})
	if err != nil {
		t.Fatal(err)
	}
	details, err := gh.HydrateExternalChange(t.Context(), "org/svc", "7")
	if err != nil {
		t.Fatalf("GitHub HydrateExternalChange failed: %v", err)
	}
	if details.HeadSHA != "gh-head-7" || details.BaseSHA != "gh-base-7" {
		t.Fatalf("unexpected SHAs: %+v", details)
	}
	if len(details.ChangedFiles) != 2 || details.ChangedFiles[0] != "package.json" || details.ChangedFiles[1] != "pnpm-lock.yaml" {
		t.Fatalf("unexpected ChangedFiles: %v", details.ChangedFiles)
	}
	if len(details.CommitAuthors) != 1 || details.CommitAuthors[0] != "dependabot[bot]" {
		t.Fatalf("unexpected CommitAuthors: %v", details.CommitAuthors)
	}
}

func TestGetFileAtRef_WrapsNotFoundOnly(t *testing.T) {
	t.Run("gitlab", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/api/v4/projects/org/svc/repository/files/missing.mod/raw":
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"message":"404 File Not Found"}`))
			case r.Method == http.MethodGet && r.URL.Path == "/api/v4/projects/org/svc/repository/files/boom.mod/raw":
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"message":"boom"}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		gl, err := NewGitLabProvider(GitLabConfig{BaseURL: srv.URL, Token: "gl-tok"})
		if err != nil {
			t.Fatal(err)
		}

		_, err = gl.GetFileAtRef(t.Context(), "org/svc", "main", "missing.mod")
		if !errors.Is(err, converge.ErrBlobNotFound) {
			t.Fatalf("expected 404 to wrap converge.ErrBlobNotFound, got %v", err)
		}
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
			t.Fatalf("expected APIError 404 preserved, got %v", err)
		}

		_, err = gl.GetFileAtRef(t.Context(), "org/svc", "main", "boom.mod")
		if err == nil || errors.Is(err, converge.ErrBlobNotFound) {
			t.Fatalf("expected 500 not to wrap converge.ErrBlobNotFound, got %v", err)
		}
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusInternalServerError {
			t.Fatalf("expected APIError 500, got %v", err)
		}
	})

	t.Run("github", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/repos/org/svc/contents/go.mod":
				_, _ = w.Write([]byte("module example.com/gh\n"))
			case r.Method == http.MethodGet && r.URL.Path == "/repos/org/svc/contents/missing.mod":
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"message":"Not Found"}`))
			case r.Method == http.MethodGet && r.URL.Path == "/repos/org/svc/contents/boom.mod":
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"message":"boom"}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		gh, err := NewGitHubProvider(GitHubConfig{BaseURL: srv.URL, Token: "gh-tok"})
		if err != nil {
			t.Fatal(err)
		}

		data, err := gh.GetFileAtRef(t.Context(), "org/svc", "main", "go.mod")
		if err != nil || string(data) != "module example.com/gh\n" {
			t.Fatalf("unexpected 200 body=%q err=%v", string(data), err)
		}

		_, err = gh.GetFileAtRef(t.Context(), "org/svc", "main", "missing.mod")
		if !errors.Is(err, converge.ErrBlobNotFound) {
			t.Fatalf("expected 404 to wrap converge.ErrBlobNotFound, got %v", err)
		}
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
			t.Fatalf("expected APIError 404 preserved, got %v", err)
		}

		_, err = gh.GetFileAtRef(t.Context(), "org/svc", "main", "boom.mod")
		if err == nil || errors.Is(err, converge.ErrBlobNotFound) {
			t.Fatalf("expected 500 not to wrap converge.ErrBlobNotFound, got %v", err)
		}
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusInternalServerError {
			t.Fatalf("expected APIError 500, got %v", err)
		}
	})
}

func TestGetChangeStateAndGitHubPagination(t *testing.T) {
	t.Run("gitlab GetChangeState", func(t *testing.T) {
		states := map[string]string{"1": "opened", "2": "merged", "3": "closed"}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			parts := strings.Split(r.URL.Path, "/")
			id := parts[len(parts)-1]
			_ = json.NewEncoder(w).Encode(map[string]string{"state": states[id]})
		}))
		defer srv.Close()
		gl, err := NewGitLabProvider(GitLabConfig{BaseURL: srv.URL, Token: "tok"})
		if err != nil {
			t.Fatal(err)
		}
		for id, want := range map[string]string{"1": "open", "2": "merged", "3": "closed"} {
			got, err := gl.GetChangeState(t.Context(), "org/svc", id)
			if err != nil || got != want {
				t.Fatalf("GetChangeState(%s) = (%q, %v), want %q", id, got, err, want)
			}
		}
	})

	t.Run("github GetChangeState and paginated ListOpenExternalChanges", func(t *testing.T) {
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/search/issues":
				page := r.URL.Query().Get("page")
				if page == "1" {
					w.Header().Set("Link", `<`+srv.URL+`/search/issues?page=2>; rel="next"`)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"items": []map[string]any{
							{"number": 10, "title": "PR 10", "repository_url": srv.URL + "/repos/org/svc", "user": map[string]string{"login": "renovate"}},
						},
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"items": []map[string]any{
						{"number": 11, "title": "PR 11", "repository_url": srv.URL + "/repos/org/svc", "user": map[string]string{"login": "renovate"}},
					},
				})
			case r.URL.Path == "/repos/org/svc/pulls/1":
				_ = json.NewEncoder(w).Encode(map[string]any{"state": "open", "merged": false})
			case r.URL.Path == "/repos/org/svc/pulls/2":
				_ = json.NewEncoder(w).Encode(map[string]any{"state": "closed", "merged": true})
			case r.URL.Path == "/repos/org/svc/pulls/3":
				_ = json.NewEncoder(w).Encode(map[string]any{"state": "closed", "merged": false})
			case strings.HasPrefix(r.URL.Path, "/repos/org/svc/pulls/") && strings.HasSuffix(r.URL.Path, "/commits"):
				_ = json.NewEncoder(w).Encode([]map[string]any{{"commit": map[string]any{"author": map[string]string{"email": "bot@example.com"}}}})
			case strings.HasPrefix(r.URL.Path, "/repos/org/svc/pulls/"):
				_ = json.NewEncoder(w).Encode(map[string]any{"head": map[string]string{"ref": "b", "sha": "s"}, "base": map[string]string{"ref": "main", "sha": "m"}})
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()
		gh, err := NewGitHubProvider(GitHubConfig{BaseURL: srv.URL, Token: "tok"})
		if err != nil {
			t.Fatal(err)
		}
		for id, want := range map[string]string{"1": "open", "2": "merged", "3": "closed"} {
			got, err := gh.GetChangeState(t.Context(), "org/svc", id)
			if err != nil || got != want {
				t.Fatalf("GetChangeState(%s) = (%q, %v), want %q", id, got, err, want)
			}
		}
		changes, err := gh.ListOpenExternalChanges(t.Context(), []string{"org"}, []string{"renovate"})
		if err != nil || len(changes) != 2 {
			t.Fatalf("expected 2 PRs across 2 pages, got len=%d err=%v", len(changes), err)
		}
	})
}
