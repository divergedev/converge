package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/gen/converge/v1/convergev1connect"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/index"
	"github.com/divergedev/converge/pkg/vcs"
)

func TestGitHubDiffReader(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/repos/acme/web/pulls/42":
			if r.Header.Get("Authorization") != "Bearer gh-tok" || r.Header.Get("X-GitHub-Api-Version") != "2022-11-28" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"base": map[string]string{"sha": "base-42"},
				"head": map[string]string{"sha": "head-42"},
			})
		case "/repos/acme/web/pulls/42/files":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"filename": "src/new.ts", "status": "added", "additions": 3, "deletions": 0, "patch": "+héllo\n+world\n+!"},
				{"filename": "src/old.ts", "status": "removed", "additions": 0, "deletions": 2, "patch": "-a\n-b"},
				{"filename": "src/moved.ts", "previous_filename": "src/orig.ts", "status": "renamed", "additions": 1, "deletions": 1, "patch": "-x\n+y"},
			})
		case "/repos/acme/web/pulls/404":
			w.WriteHeader(http.StatusNotFound)
		case "/repos/acme/web/pulls/302":
			http.Redirect(w, r, "https://evil.example.com/steal", http.StatusFound)
		default:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("secret-upstream-detail"))
		}
	}))
	defer srv.Close()

	reader, err := NewGitHubDiffReader(GitHubDiffReaderConfig{
		BaseURL:    srv.URL,
		Token:      "gh-tok",
		HTTPClient: srv.Client(),
		MaxFiles:   2,
	})
	if err != nil {
		t.Fatal(err)
	}

	// ContentRedacted short-circuits with zero HTTP calls.
	redacted, err := reader.ReadRunDiff(context.Background(), index.RunRecord{
		WorkflowID:      "wf-red",
		RepoPath:        "github.com/acme/web",
		ChangeID:        "#42",
		HeadSHA:         "head-red",
		ContentRedacted: true,
	}, "", 0)
	if err != nil || len(redacted.Files) != 0 || hits.Load() != 0 || redacted.ChangeID != "42" {
		t.Fatalf("expected zero-HTTP redacted diff, got diff=%+v hits=%d err=%v", redacted, hits.Load(), err)
	}

	// Reads PR diff, respects MaxFiles=2, strips github.com/ prefix and leading #.
	diff, err := reader.ReadRunDiff(context.Background(), index.RunRecord{
		WorkflowID: "wf-42",
		RepoPath:   "github.com/acme/web",
		ChangeID:   "#42",
	}, "", 0)
	if err != nil {
		t.Fatalf("ReadRunDiff github: %v", err)
	}
	if diff.BaseSHA != "base-42" || diff.HeadSHA != "head-42" || diff.TotalFiles != 3 || !diff.Truncated || len(diff.Files) != 2 {
		t.Fatalf("unexpected github diff summary: %+v", diff)
	}
	if diff.Files[0].Status != "added" || diff.Files[1].Status != "deleted" {
		t.Fatalf("unexpected github statuses: %+v", diff.Files)
	}

	// pathFilter matches previous_filename for renamed files.
	filtered, err := reader.ReadRunDiff(context.Background(), index.RunRecord{
		WorkflowID: "wf-42",
		RepoPath:   "acme/web",
		ChangeID:   "42",
	}, "src/orig.ts", 0)
	if err != nil || len(filtered.Files) != 1 || filtered.Files[0].Status != "renamed" || filtered.Files[0].Path != "src/moved.ts" {
		t.Fatalf("expected renamed file match via previous_filename, got %+v err=%v", filtered, err)
	}

	// UTF-8 safe byte truncation.
	trunc, err := reader.ReadRunDiff(context.Background(), index.RunRecord{
		WorkflowID: "wf-42",
		RepoPath:   "acme/web",
		ChangeID:   "42",
	}, "src/new.ts", 3) // "+hé" is 4 bytes, so cut at 3 keeps "+h" without splitting é.
	if err != nil || !trunc.Truncated || len(trunc.Files) != 1 || trunc.Files[0].Patch != "+h" {
		t.Fatalf("expected UTF-8 safe truncation to '+h', got %+v err=%v", trunc, err)
	}

	// 404 -> index.ErrNotFound, redirect refused, invalid repo/changeID rejected.
	if _, err := reader.ReadRunDiff(context.Background(), index.RunRecord{RepoPath: "acme/web", ChangeID: "404"}, "", 0); !errors.Is(err, index.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if _, err := reader.ReadRunDiff(context.Background(), index.RunRecord{RepoPath: "acme/web", ChangeID: "302"}, "", 0); err == nil || !strings.Contains(err.Error(), "302") {
		t.Fatalf("expected HTTP 302 redirect refusal, got %v", err)
	}
	if _, err := reader.ReadRunDiff(context.Background(), index.RunRecord{RepoPath: "acme/sub/repo", ChangeID: "42"}, "", 0); err == nil {
		t.Fatal("expected error for non-owner/repo path")
	}
	if _, err := reader.ReadRunDiff(context.Background(), index.RunRecord{RepoPath: "acme/web", ChangeID: "42abc"}, "", 0); err == nil {
		t.Fatal("expected error for non-numeric change ID")
	}
	if _, err := reader.ReadRunDiff(context.Background(), index.RunRecord{RepoPath: "acme/web", ChangeID: "500"}, "", 0); err == nil || strings.Contains(err.Error(), "secret-upstream-detail") {
		t.Fatalf("expected non-leaking 500 error, got %v", err)
	}
}

func TestGitLabDiffReader(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.EscapedPath() {
		case "/api/v4/projects/acme%2Fgroup%2Fsvc/merge_requests/19":
			if r.Header.Get("PRIVATE-TOKEN") != "gl-tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sha":       "head-19",
				"diff_refs": map[string]string{"base_sha": "base-19", "head_sha": "head-19"},
			})
		case "/api/v4/projects/acme%2Fgroup%2Fsvc/merge_requests/19/diffs":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"old_path": "a.go", "new_path": "a.go", "diff": "@@ -1 +1,2 @@\n-old\n+new\n+two"},
				{"old_path": "b.go", "new_path": "b.go", "new_file": true, "diff": "+added"},
			})
		case "/api/v4/projects/acme%2Fgroup%2Fsvc/merge_requests/404":
			w.WriteHeader(http.StatusNotFound)
		case "/api/v4/projects/acme%2Fgroup%2Fsvc/merge_requests/302":
			http.Redirect(w, r, "https://evil.example.com/steal", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	reader, err := NewGitLabDiffReader(GitLabDiffReaderConfig{
		BaseURL:    srv.URL,
		Token:      "gl-tok",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}

	redacted, err := reader.ReadRunDiff(context.Background(), index.RunRecord{
		WorkflowID:      "wf-gl-red",
		RepoPath:        "gitlab.com/acme/group/svc",
		ChangeID:        "!19",
		ContentRedacted: true,
	}, "", 0)
	if err != nil || hits.Load() != 0 || redacted.ChangeID != "19" {
		t.Fatalf("expected zero-HTTP redacted gitlab diff, got diff=%+v hits=%d err=%v", redacted, hits.Load(), err)
	}

	diff, err := reader.ReadRunDiff(context.Background(), index.RunRecord{
		WorkflowID: "wf-19",
		RepoPath:   "gitlab.com/acme/group/svc",
		ChangeID:   "!19",
	}, "", 0)
	if err != nil {
		t.Fatalf("ReadRunDiff gitlab: %v", err)
	}
	if diff.BaseSHA != "base-19" || diff.HeadSHA != "head-19" || len(diff.Files) != 2 {
		t.Fatalf("unexpected gitlab diff: %+v", diff)
	}
	if diff.Files[0].Additions != 2 || diff.Files[0].Deletions != 1 || diff.Files[1].Status != "added" {
		t.Fatalf("unexpected gitlab diff file stats: %+v", diff.Files)
	}
	if _, err := reader.ReadRunDiff(context.Background(), index.RunRecord{RepoPath: "acme/group/svc", ChangeID: "404"}, "", 0); !errors.Is(err, index.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if _, err := reader.ReadRunDiff(context.Background(), index.RunRecord{RepoPath: "acme/group/svc", ChangeID: "302"}, "", 0); err == nil || !strings.Contains(err.Error(), "302") {
		t.Fatalf("expected HTTP 302 redirect refusal, got %v", err)
	}
}

func TestRoutingDiffReader_AndMultiForgeReviewEndToEnd(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var ghComments, glComments []string

	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/web/pulls/12":
			_ = json.NewEncoder(w).Encode(map[string]any{"base": map[string]string{"sha": "gh-b"}, "head": map[string]string{"sha": "gh-h"}})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/web/pulls/12/files":
			_ = json.NewEncoder(w).Encode([]map[string]any{{"filename": "app.tsx", "status": "modified", "additions": 1, "deletions": 1, "patch": "-a\n+b"}})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/web/issues/12/comments":
			raw, _ := io.ReadAll(r.Body)
			var p struct{ Body string `json:"body"` }
			_ = json.Unmarshal(raw, &p)
			mu.Lock()
			ghComments = append(ghComments, p.Body)
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ghSrv.Close()

	glSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.EscapedPath() == "/api/v4/projects/acme%2Fbackend/merge_requests/34":
			_ = json.NewEncoder(w).Encode(map[string]any{"sha": "gl-h", "diff_refs": map[string]string{"base_sha": "gl-b", "head_sha": "gl-h"}})
		case r.Method == http.MethodGet && r.URL.EscapedPath() == "/api/v4/projects/acme%2Fbackend/merge_requests/34/diffs":
			_ = json.NewEncoder(w).Encode([]map[string]any{{"old_path": "main.go", "new_path": "main.go", "diff": "-old\n+new"}})
		case r.Method == http.MethodPost && r.URL.EscapedPath() == "/api/v4/projects/acme%2Fbackend/merge_requests/34/notes":
			raw, _ := io.ReadAll(r.Body)
			var p struct{ Body string `json:"body"` }
			_ = json.Unmarshal(raw, &p)
			mu.Lock()
			glComments = append(glComments, p.Body)
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer glSrv.Close()

	ghDiff, err := NewGitHubDiffReader(GitHubDiffReaderConfig{BaseURL: ghSrv.URL, Token: "gh", HTTPClient: ghSrv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	glDiff, err := NewGitLabDiffReader(GitLabDiffReaderConfig{BaseURL: glSrv.URL, Token: "gl", HTTPClient: glSrv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	routerDiff := NewRoutingDiffReader([]DiffRoute{
		{Prefix: "github.com/acme", Reader: ghDiff},
		{Prefix: "gitlab.com/acme", Reader: glDiff},
	}, nil)

	if _, err := routerDiff.ReadRunDiff(context.Background(), index.RunRecord{RepoPath: "bitbucket.org/acme/x", ChangeID: "1"}, "", 0); err == nil {
		t.Fatal("expected error for unmatched repository prefix")
	}

	ghVCS, err := vcs.NewGitHubProvider(vcs.GitHubConfig{BaseURL: ghSrv.URL, Token: "gh", HTTPClient: ghSrv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	glVCS, err := vcs.NewGitLabProvider(vcs.GitLabConfig{BaseURL: glSrv.URL, Token: "gl", HTTPClient: glSrv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	routingVCS := vcs.NewRoutingVCSProvider([]vcs.Route[converge.VCSProvider]{
		{Prefix: "github.com/acme", Target: ghVCS},
		{Prefix: "gitlab.com/acme", Target: glVCS},
	}, nil)

	store := index.NewMemoryStore()
	defer func() { _ = store.Close() }()
	now := time.Now().UTC()
	_ = store.UpsertRun(context.Background(), index.RunRecord{
		WorkflowID: "wf-gh", RunID: "r-gh", Kind: "repo_task", Team: "core", DataRegion: "us",
		RepoPath: "github.com/acme/web", Visibility: "org_wide", ChangeID: "#12", HeadSHA: "gh-h", CreatedAt: now, UpdatedAt: now,
	})
	_ = store.UpsertRun(context.Background(), index.RunRecord{
		WorkflowID: "wf-gl", RunID: "r-gl", Kind: "repo_task", Team: "core", DataRegion: "us",
		RepoPath: "gitlab.com/acme/backend", Visibility: "org_wide", ChangeID: "!34", HeadSHA: "gl-h", CreatedAt: now, UpdatedAt: now,
	})

	gwAuth, err := auth.NewGatewayHeaderAuthenticator(auth.GatewayHeaderConfig{
		TrustedCIDRs:          []string{"127.0.0.1/32"},
		FallbackAuthTimeToNow: true,
		DefaultRegions:        []string{"us"},
		Now:                   func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	eng, err := auth.NewPolicyEngine(auth.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(Config{
		Authenticator:   gwAuth,
		Directory:       multiForgeDir{},
		Authorizer:      eng,
		AllowedOrigins:  []string{"https://studio.example.com"},
		RunIndex:        store,
		Stream:          index.NewMemoryBroker(store),
		DiffReader:      routerDiff,
		ChangeCommenter: routingVCS,
	})
	mux := http.NewServeMux()
	srv.Register(mux)
	httpSrv := httptest.NewServer(mux)
	defer httpSrv.Close()

	client := convergev1connect.NewConvergeServiceClient(httpSrv.Client(), httpSrv.URL)
	authHdr := func(h http.Header) {
		h.Set("X-Auth-Request-Email", "reviewer@example.com")
		h.Set("Origin", "https://studio.example.com")
	}

	// GitHub PR diff + comment.
	ghDiffReq := connect.NewRequest(&convergev1.GetRunDiffRequest{WorkflowId: "wf-gh"})
	authHdr(ghDiffReq.Header())
	ghDiffResp, err := client.GetRunDiff(context.Background(), ghDiffReq)
	if err != nil || ghDiffResp.Msg.GetDiff().GetHeadSha() != "gh-h" || ghDiffResp.Msg.GetDiff().GetFiles()[0].GetPath() != "app.tsx" {
		t.Fatalf("unexpected GitHub GetRunDiff: resp=%+v err=%v", ghDiffResp, err)
	}
	ghCmtReq := connect.NewRequest(&convergev1.CommentOnChangeRequest{WorkflowId: "wf-gh", FilePath: "app.tsx", Line: 1, Body: "LGTM with nit"})
	authHdr(ghCmtReq.Header())
	ghCmtResp, err := client.CommentOnChange(context.Background(), ghCmtReq)
	if err != nil || !ghCmtResp.Msg.GetPostedToVcs() {
		t.Fatalf("unexpected GitHub CommentOnChange: resp=%+v err=%v", ghCmtResp, err)
	}

	// GitLab MR diff + comment.
	glDiffReq := connect.NewRequest(&convergev1.GetRunDiffRequest{WorkflowId: "wf-gl"})
	authHdr(glDiffReq.Header())
	glDiffResp, err := client.GetRunDiff(context.Background(), glDiffReq)
	if err != nil || glDiffResp.Msg.GetDiff().GetHeadSha() != "gl-h" || glDiffResp.Msg.GetDiff().GetFiles()[0].GetPath() != "main.go" {
		t.Fatalf("unexpected GitLab GetRunDiff: resp=%+v err=%v", glDiffResp, err)
	}
	glCmtReq := connect.NewRequest(&convergev1.CommentOnChangeRequest{WorkflowId: "wf-gl", FilePath: "main.go", Line: 1, Body: "Check error return"})
	authHdr(glCmtReq.Header())
	glCmtResp, err := client.CommentOnChange(context.Background(), glCmtReq)
	if err != nil || !glCmtResp.Msg.GetPostedToVcs() {
		t.Fatalf("unexpected GitLab CommentOnChange: resp=%+v err=%v", glCmtResp, err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(ghComments) != 1 || !strings.Contains(ghComments[0], "LGTM with nit") {
		t.Fatalf("expected 1 GitHub comment, got %v", ghComments)
	}
	if len(glComments) != 1 || !strings.Contains(glComments[0], "Check error return") {
		t.Fatalf("expected 1 GitLab comment, got %v", glComments)
	}
}

type multiForgeDir struct{}

func (multiForgeDir) Enrich(_ context.Context, p auth.Principal) (auth.Principal, error) {
	p.ScopedRoles = map[string]string{"team:core": "lead"}
	p.AllowedRegions = []string{"us"}
	return p, nil
}

func (multiForgeDir) ResolveRepoScope(_ context.Context, repoPath string) (auth.RepoScope, error) {
	return auth.RepoScope{RepoPath: repoPath, Team: "core", DataRegion: "us"}, nil
}
