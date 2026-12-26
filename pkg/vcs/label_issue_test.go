package vcs

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGitLabProvider_RemoveLabelsAndUpsertIssue(t *testing.T) {
	var (
		removedLabels string
		issueMethod   string
		issueBody     map[string]any
		existing      []map[string]any
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/merge_requests/42"):
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			removedLabels = body["remove_labels"]
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/issues"):
			_ = json.NewEncoder(w).Encode(existing)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/issues"):
			issueMethod = r.Method
			_ = json.NewDecoder(r.Body).Decode(&issueBody)
			_ = json.NewEncoder(w).Encode(map[string]any{"iid": 7, "web_url": "https://gitlab.example/org/repo/-/issues/7"})
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/issues/7"):
			issueMethod = r.Method
			_ = json.NewDecoder(r.Body).Decode(&issueBody)
			_ = json.NewEncoder(w).Encode(map[string]any{"iid": 7, "web_url": "https://gitlab.example/org/repo/-/issues/7"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	gl, err := NewGitLabProvider(GitLabConfig{BaseURL: srv.URL, Token: "tok"})
	if err != nil {
		t.Fatal(err)
	}
	if err := gl.RemoveLabels(t.Context(), "org/repo", "42", []string{"converge::ci-failed", " converge::paused "}); err != nil {
		t.Fatalf("RemoveLabels: %v", err)
	}
	if removedLabels != "converge::ci-failed,converge::paused" {
		t.Fatalf("unexpected remove_labels: %q", removedLabels)
	}

	// Create path.
	urlCreated, err := gl.UpsertIssue(t.Context(), "org/repo", "<!-- digest:platform -->", "Digest", "hello", []string{"converge-digest"})
	if err != nil {
		t.Fatalf("UpsertIssue create: %v", err)
	}
	if issueMethod != http.MethodPost || urlCreated != "https://gitlab.example/org/repo/-/issues/7" {
		t.Fatalf("expected POST create, got method=%s url=%s", issueMethod, urlCreated)
	}

	// Update path.
	existing = []map[string]any{
		{"iid": 7, "description": "<!-- digest:platform -->\nold", "web_url": "https://gitlab.example/org/repo/-/issues/7"},
	}
	urlUpdated, err := gl.UpsertIssue(t.Context(), "org/repo", "<!-- digest:platform -->", "Digest v2", "updated", []string{"converge-digest"})
	if err != nil {
		t.Fatalf("UpsertIssue update: %v", err)
	}
	if issueMethod != http.MethodPut || urlUpdated != "https://gitlab.example/org/repo/-/issues/7" {
		t.Fatalf("expected PUT update, got method=%s url=%s", issueMethod, urlUpdated)
	}
	if !strings.Contains(issueBody["description"].(string), "<!-- digest:platform -->") {
		t.Fatalf("expected marker preserved in description: %v", issueBody)
	}
}

func TestGitHubProvider_RemoveLabelsAndUpsertIssue(t *testing.T) {
	var (
		deletedLabels []string
		issueMethod   string
		existing      []map[string]any
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/issues/10/labels/"):
			label := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
			deletedLabels = append(deletedLabels, label)
			if label == "missing" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/issues"):
			_ = json.NewEncoder(w).Encode(existing)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/issues"):
			issueMethod = r.Method
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 9, "html_url": "https://github.example/org/repo/issues/9"})
		case r.Method == http.MethodPatch && strings.HasSuffix(r.URL.Path, "/issues/9"):
			issueMethod = r.Method
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 9, "html_url": "https://github.example/org/repo/issues/9"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	gh, err := NewGitHubProvider(GitHubConfig{BaseURL: srv.URL, Token: "tok"})
	if err != nil {
		t.Fatal(err)
	}
	if err := gh.RemoveLabels(t.Context(), "org/repo", "10", []string{"converge::ci-failed", "missing"}); err != nil {
		t.Fatalf("RemoveLabels (with 404 ignore): %v", err)
	}
	if len(deletedLabels) != 2 {
		t.Fatalf("expected 2 delete attempts, got %v", deletedLabels)
	}

	// Create path skips pull requests even if marker matches.
	existing = []map[string]any{
		{"number": 5, "body": "<!-- digest:a -->", "pull_request": map[string]any{}},
	}
	if _, err := gh.UpsertIssue(t.Context(), "org/repo", "<!-- digest:a -->", "Digest", "body", []string{"converge-digest"}); err != nil {
		t.Fatalf("UpsertIssue create: %v", err)
	}
	if issueMethod != http.MethodPost {
		t.Fatalf("expected POST create when only PR matched, got %s", issueMethod)
	}

	// Update path.
	existing = []map[string]any{
		{"number": 9, "body": "<!-- digest:a -->\nold", "html_url": "https://github.example/org/repo/issues/9"},
	}
	if _, err := gh.UpsertIssue(t.Context(), "org/repo", "<!-- digest:a -->", "Digest", "body2", []string{"converge-digest"}); err != nil {
		t.Fatalf("UpsertIssue update: %v", err)
	}
	if issueMethod != http.MethodPatch {
		t.Fatalf("expected PATCH update, got %s", issueMethod)
	}
}
