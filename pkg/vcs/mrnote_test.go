package vcs

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
)

func TestGitLabNotePoster_PostsEscalatedAndFailedOnlyZeroSnippet(t *testing.T) {
	var (
		postedPaths  []string
		postedBodies []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("PRIVATE-TOKEN") != "gl-pub-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var payload struct {
			Body string `json:"body"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		postedPaths = append(postedPaths, r.URL.Path)
		postedBodies = append(postedBodies, payload.Body)
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	poster, err := NewGitLabNotePoster(srv.URL, "gl-pub-tok", "", nil)
	if err != nil {
		t.Fatal(err)
	}

	ctx := t.Context()

	// MERGED must not post.
	if err := poster.PostAuditReceipt(ctx, activities.AuditRecord{
		Order:    converge.WorkOrder{RunID: "r-merged", IntentSummary: "SECRET_PROMPT_DO_NOT_LEAK"},
		Proof:    converge.ProofBundle{RepoPath: "acme/platform/directory-service", HeadSHA: "sha1"},
		Outcome:  "MERGED",
		ChangeID: "12",
	}); err != nil {
		t.Fatal(err)
	}

	// Empty ChangeID must not post.
	if err := poster.PostAuditReceipt(ctx, activities.AuditRecord{
		Order:   converge.WorkOrder{RunID: "r-no-mr"},
		Proof:   converge.ProofBundle{RepoPath: "acme/platform/directory-service", HeadSHA: "sha2"},
		Outcome: "FAILED",
	}); err != nil {
		t.Fatal(err)
	}

	// ESCALATED posts receipt without leaking IntentSummary/diff/prompts.
	if err := poster.PostAuditReceipt(ctx, activities.AuditRecord{
		Order:    converge.WorkOrder{RunID: "r-esc", IntentSummary: "SECRET_PROMPT_DO_NOT_LEAK"},
		Proof:    converge.ProofBundle{RepoPath: "acme/platform/directory-service", HeadSHA: "sha3", CodemodOnly: false},
		Outcome:  "ESCALATED",
		ChangeID: "77",
		Reason:   "high_assurance_excluded",
	}); err != nil {
		t.Fatal(err)
	}

	// FAILED with MR IID also posts receipt.
	if err := poster.PostAuditReceipt(ctx, activities.AuditRecord{
		Order:    converge.WorkOrder{RunID: "r-fail"},
		Proof:    converge.ProofBundle{RepoPath: "acme/platform/directory-service", HeadSHA: "sha4", CodemodOnly: true},
		Outcome:  "FAILED",
		ChangeID: "78",
		Reason:   "ci_failed",
	}); err != nil {
		t.Fatal(err)
	}

	if len(postedPaths) != 2 {
		t.Fatalf("expected 2 MR notes posted (ESCALATED + FAILED), got %d (%v)", len(postedPaths), postedPaths)
	}
	if !strings.HasSuffix(postedPaths[0], "/merge_requests/77/notes") || !strings.HasSuffix(postedPaths[1], "/merge_requests/78/notes") {
		t.Fatalf("unexpected posted paths %v", postedPaths)
	}
	if !strings.Contains(postedBodies[0], "ESCALATED") || !strings.Contains(postedBodies[0], "high_assurance_excluded") || strings.Contains(postedBodies[0], "SECRET_PROMPT_DO_NOT_LEAK") {
		t.Fatalf("unexpected MR note body %q", postedBodies[0])
	}
	if !strings.Contains(postedBodies[0], defaultNoteHeaderTitle) {
		t.Fatalf("expected default header title in body %q", postedBodies[0])
	}
}
