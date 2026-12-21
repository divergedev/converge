package vcs

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/activities"
)

func TestGitLabJanitor_SweepsAndHealthAudit(t *testing.T) {
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	var closedMRs []string
	var deletedBranches []string
	var postedNotes []string
	var closedIssues []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v4/groups/platform/merge_requests":
			label := r.URL.Query().Get("labels")
			switch label {
			case "factory-verifying":
				_ = json.NewEncoder(w).Encode([]map[string]interface{}{
					{
						"iid":           101,
						"source_branch": "factory/factory-orphan-1",
						"created_at":    now.Add(-30 * time.Hour).Format(time.RFC3339),
						"references":    map[string]string{"full": "platform/svc-a!101"},
					},
					{
						"iid":           102,
						"source_branch": "factory/factory-active-2",
						"created_at":    now.Add(-30 * time.Hour).Format(time.RFC3339),
						"references":    map[string]string{"full": "platform/svc-b!102"},
					},
				})
			case "converge-review":
				_ = json.NewEncoder(w).Encode([]map[string]interface{}{
					{
						"iid":           201,
						"source_branch": "factory/factory-stale-14d",
						"updated_at":    now.Add(-15 * 24 * time.Hour).Format(time.RFC3339),
						"references":    map[string]string{"full": "platform/svc-c!201"},
					},
					{
						"iid":           202,
						"source_branch": "factory/factory-abandoned-21d",
						"updated_at":    now.Add(-22 * 24 * time.Hour).Format(time.RFC3339),
						"references":    map[string]string{"full": "platform/svc-d!202"},
					},
				})
			}
		case r.Method == http.MethodGet && r.URL.Path == "/api/v4/projects/platform/svc-c/merge_requests/201/notes":
			_ = json.NewEncoder(w).Encode([]map[string]string{})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v4/projects/platform/svc-c/merge_requests/201/notes":
			postedNotes = append(postedNotes, r.URL.Path)
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/merge_requests/"):
			closedMRs = append(closedMRs, r.URL.Path)
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/repository/branches/"):
			deletedBranches = append(deletedBranches, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v4/projects/platform/ops/issues":
			_ = json.NewEncoder(w).Encode([]map[string]interface{}{
				{
					"iid":         77,
					"created_at":  now.Add(-2 * 24 * time.Hour).Format(time.RFC3339),
					"description": "- `platform/svc-resolved` (run `r1`): failed",
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v4/projects/platform/svc-resolved/merge_requests":
			_ = json.NewEncoder(w).Encode([]map[string]interface{}{})
		case r.Method == http.MethodPut && r.URL.Path == "/api/v4/projects/platform/ops/issues/77":
			closedIssues = append(closedIssues, r.URL.Path)
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v4/groups/platform/hooks":
			_ = json.NewEncoder(w).Encode([]map[string]interface{}{
				{"id": 9, "url": "https://hooks.example/gitlab", "alert_status": "disabled"},
				{"id": 10, "url": "https://hooks.example/ok", "alert_status": "executable"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v4/personal_access_tokens/self":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":         1,
				"name":       "converge-bot-publisher",
				"expires_at": now.Add(5 * 24 * time.Hour).Format("2006-01-02"),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	gl, err := NewGitLabProvider(GitLabConfig{
		BaseURL:       srv.URL,
		Token:         "gl-tok",
		DigestProject: "platform/ops",
		Groups:        []string{"platform"},
		Now:           func() time.Time { return now },
		IsRunActive: func(_ context.Context, runID string) (bool, error) {
			return runID == "active-2", nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := t.Context()
	drafts, err := gl.SweepOrphanDrafts(ctx, activities.JanitorSweepRequest{MaxAge: 24 * time.Hour})
	if err != nil || drafts.Scanned != 2 || drafts.Cleaned != 1 || !slices.Equal(drafts.Targets, []string{"platform/svc-a!101"}) {
		t.Fatalf("unexpected orphan draft sweep: %+v err=%v", drafts, err)
	}

	abandoned, err := gl.SweepAbandonedChanges(ctx, activities.JanitorSweepRequest{})
	if err != nil || abandoned.Scanned != 2 || abandoned.Cleaned != 2 || len(postedNotes) != 1 {
		t.Fatalf("unexpected abandoned sweep: %+v notes=%v err=%v", abandoned, postedNotes, err)
	}
	if len(closedMRs) != 2 || len(deletedBranches) != 2 {
		t.Fatalf("expected 2 closed MRs and 2 deleted branches, got mrs=%v branches=%v", closedMRs, deletedBranches)
	}

	digests, err := gl.SweepResolvedDigests(ctx, activities.JanitorSweepRequest{})
	if err != nil || digests.Cleaned != 1 || len(closedIssues) != 1 {
		t.Fatalf("unexpected digest sweep: %+v closedIssues=%v err=%v", digests, closedIssues, err)
	}

	health, err := gl.AuditHealth(ctx, activities.JanitorSweepRequest{})
	if err != nil || health.Scanned != 3 || health.Cleaned != 2 || len(health.Targets) != 2 {
		t.Fatalf("unexpected health audit: %+v err=%v", health, err)
	}
}

func TestGitLabJanitor_AuditHealth_SkipsForbiddenHooksAndFailsOnUnauthorized(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	newServer := func(statusByGroup map[string]int) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v4/groups/grp-forbidden/hooks":
				w.WriteHeader(statusByGroup["grp-forbidden"])
			case "/api/v4/groups/grp-missing/hooks":
				w.WriteHeader(statusByGroup["grp-missing"])
			case "/api/v4/personal_access_tokens/self":
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"id":         1,
					"name":       "bot-publisher",
					"expires_at": now.Add(5 * 24 * time.Hour).Format("2006-01-02"),
				})
			default:
				http.NotFound(w, r)
			}
		}))
	}

	// 403 and 404 on group hooks are skipped so bot-token expiration check still runs.
	srv := newServer(map[string]int{"grp-forbidden": http.StatusForbidden, "grp-missing": http.StatusNotFound})
	defer srv.Close()
	gl, err := NewGitLabProvider(GitLabConfig{
		BaseURL: srv.URL,
		Token:   "gl-tok",
		Groups:  []string{"grp-forbidden", "grp-missing"},
		Now:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := gl.AuditHealth(t.Context(), activities.JanitorSweepRequest{})
	if err != nil {
		t.Fatalf("expected 403/404 group hooks skipped cleanly, got err=%v", err)
	}
	if res.Skipped < 2 || res.Cleaned != 1 || len(res.Targets) != 1 || !strings.HasPrefix(res.Targets[0], "token:bot-publisher:") {
		t.Fatalf("unexpected least-privilege AuditHealth result: %+v", res)
	}

	// 401 and 500 on group hooks still fail closed.
	for _, code := range []int{http.StatusUnauthorized, http.StatusInternalServerError} {
		errSrv := newServer(map[string]int{"grp-forbidden": code, "grp-missing": http.StatusNotFound})
		glErr, err := NewGitLabProvider(GitLabConfig{
			BaseURL: errSrv.URL,
			Token:   "gl-tok",
			Groups:  []string{"grp-forbidden"},
			Now:     func() time.Time { return now },
		})
		if err != nil {
			errSrv.Close()
			t.Fatal(err)
		}
		_, auditErr := glErr.AuditHealth(t.Context(), activities.JanitorSweepRequest{})
		errSrv.Close()
		if auditErr == nil {
			t.Fatalf("expected AuditHealth to fail closed on HTTP %d", code)
		}
	}
}

func TestGitLabJanitor_SkipsExternalManagedMRs(t *testing.T) {
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	var closedMRs []string
	var postedNotes []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v4/groups/platform/merge_requests":
			label := r.URL.Query().Get("labels")
			switch label {
			case "factory-verifying":
				_ = json.NewEncoder(w).Encode([]map[string]interface{}{
					{
						"iid":           301,
						"source_branch": "deps/bump-foo",
						"created_at":    now.Add(-48 * time.Hour).Format(time.RFC3339),
						"author":        map[string]string{"username": "dep-bot"},
						"references":    map[string]string{"full": "platform/svc-a!301"},
					},
					{
						"iid":           302,
						"source_branch": "deps/bump-bar",
						"created_at":    now.Add(-48 * time.Hour).Format(time.RFC3339),
						"author":        map[string]string{"username": "someone"},
						"labels":        []string{"converge-dep-managed"},
						"references":    map[string]string{"full": "platform/svc-b!302"},
					},
				})
			case "converge-review":
				_ = json.NewEncoder(w).Encode([]map[string]interface{}{
					{
						"iid":           401,
						"source_branch": "deps/stale-foo",
						"updated_at":    now.Add(-30 * 24 * time.Hour).Format(time.RFC3339),
						"author":        map[string]string{"username": "dep-bot"},
						"references":    map[string]string{"full": "platform/svc-c!401"},
					},
					{
						"iid":           402,
						"source_branch": "deps/stale-bar",
						"updated_at":    now.Add(-30 * 24 * time.Hour).Format(time.RFC3339),
						"author":        map[string]string{"username": "someone"},
						"labels":        []string{"converge-dep-managed"},
						"references":    map[string]string{"full": "platform/svc-d!402"},
					},
				})
			}
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/merge_requests/"):
			closedMRs = append(closedMRs, r.URL.Path)
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/notes"):
			postedNotes = append(postedNotes, r.URL.Path)
			w.WriteHeader(http.StatusCreated)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	gl, err := NewGitLabProvider(GitLabConfig{
		BaseURL:     srv.URL,
		Token:       "gl-tok",
		Groups:      []string{"platform"},
		SkipAuthors: []string{"dep-bot"},
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	drafts, err := gl.SweepOrphanDrafts(t.Context(), activities.JanitorSweepRequest{MaxAge: 24 * time.Hour})
	if err != nil || drafts.Scanned != 2 || drafts.Skipped != 2 || drafts.Cleaned != 0 {
		t.Fatalf("expected all external drafts skipped, got %+v err=%v", drafts, err)
	}
	abandoned, err := gl.SweepAbandonedChanges(t.Context(), activities.JanitorSweepRequest{})
	if err != nil || abandoned.Scanned != 2 || abandoned.Skipped != 2 || abandoned.Cleaned != 0 {
		t.Fatalf("expected all external abandoned MRs skipped, got %+v err=%v", abandoned, err)
	}
	if len(closedMRs) != 0 || len(postedNotes) != 0 {
		t.Fatalf("external MRs must never be touched: closed=%v notes=%v", closedMRs, postedNotes)
	}
}
