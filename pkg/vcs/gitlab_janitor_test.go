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
