package vcs

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/divergedev/converge/pkg/converge"
)

type stubCodeownersPolicyLoader struct {
	pol converge.RepoPolicy
}

func (s stubCodeownersPolicyLoader) ResolveRepoPolicy(context.Context, string) (converge.RepoPolicy, error) {
	return s.pol, nil
}

func (s stubCodeownersPolicyLoader) ListTargetRepos(context.Context, string) ([]string, error) {
	return []string{s.pol.RepoPath}, nil
}

func TestAuditingPolicyLoader_DowngradesCodeownersAndApprovalRules(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodHead && strings.Contains(r.URL.Path, "/projects/org/locked/repository/files/CODEOWNERS"):
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodHead && strings.Contains(r.URL.Path, "/repository/files/"):
			w.WriteHeader(http.StatusNotFound)
		case r.URL.Path == "/api/v4/projects/org/locked/protected_branches":
			_ = json.NewEncoder(w).Encode([]map[string]interface{}{{"name": "main", "code_owner_approval_required": true}})
		case r.URL.Path == "/api/v4/projects/org/locked/approval_rules":
			_ = json.NewEncoder(w).Encode([]map[string]interface{}{{"name": "default", "approvals_required": 1}})
		case r.URL.Path == "/api/v4/projects/org/unlocked/protected_branches":
			_ = json.NewEncoder(w).Encode([]map[string]interface{}{{"name": "main", "code_owner_approval_required": false}})
		case r.URL.Path == "/api/v4/projects/org/unlocked/approval_rules":
			_ = json.NewEncoder(w).Encode([]map[string]interface{}{})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	auditor, err := NewGitLabCodeownersAuditor(GitLabCodeownersConfig{BaseURL: srv.URL, Token: "pub-tok"})
	if err != nil {
		t.Fatal(err)
	}

	lockedLoader := &AuditingPolicyLoader{
		Inner:   stubCodeownersPolicyLoader{pol: converge.RepoPolicy{RepoPath: "org/locked", AllowAutoMerge: true, AllowLLMAutoMerge: true, MinConfidence: 5}},
		Auditor: auditor,
	}
	lockedPol, err := lockedLoader.ResolveRepoPolicy(t.Context(), "org/locked")
	if err != nil || lockedPol.AllowAutoMerge || lockedPol.AllowLLMAutoMerge {
		t.Fatalf("expected CODEOWNERS-locked repo downgraded to human review, got %+v err=%v", lockedPol, err)
	}

	unlockedLoader := &AuditingPolicyLoader{
		Inner:   stubCodeownersPolicyLoader{pol: converge.RepoPolicy{RepoPath: "org/unlocked", AllowAutoMerge: true, MinConfidence: 5}},
		Auditor: auditor,
	}
	unlockedPol, err := unlockedLoader.ResolveRepoPolicy(t.Context(), "org/unlocked")
	if err != nil || !unlockedPol.AllowAutoMerge {
		t.Fatalf("expected unlocked repo to retain AllowAutoMerge=true, got %+v err=%v", unlockedPol, err)
	}
}
