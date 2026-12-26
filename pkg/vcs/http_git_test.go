package vcs

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/dlp"
	"github.com/divergedev/converge/pkg/inspector"
)

func TestHTTPArchiveStagers_GitLabAndGitHub(t *testing.T) {
	var rawBuf bytes.Buffer
	gw := gzip.NewWriter(&rawBuf)
	tw := tar.NewWriter(gw)
	_ = tw.WriteHeader(&tar.Header{Name: "repo-abc123/", Typeflag: tar.TypeDir, Mode: 0o755})
	_ = tw.WriteHeader(&tar.Header{Name: "repo-abc123/go.mod", Mode: 0o644, Size: int64(len("module ex\n"))})
	_, _ = tw.Write([]byte("module ex\n"))
	_ = tw.WriteHeader(&tar.Header{Name: "repo-abc123/docs/ref.md", Typeflag: tar.TypeSymlink, Mode: 0o777, Linkname: "../go.mod"})
	_ = tw.Close()
	_ = gw.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("PRIVATE-TOKEN") != "gl-tok" && r.Header.Get("Authorization") != "Bearer gh-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write(rawBuf.Bytes())
	}))
	defer srv.Close()

	glStager, err := NewGitLabArchiveStager(GitLabConfig{BaseURL: srv.URL, Token: "gl-tok"})
	if err != nil {
		t.Fatal(err)
	}
	strippedGL, err := glStager(t.Context(), "r1", "org/repo", "abc123")
	if err != nil {
		t.Fatal(err)
	}

	ghStager, err := NewGitHubArchiveStager(GitHubConfig{BaseURL: srv.URL, Token: "gh-tok"})
	if err != nil {
		t.Fatal(err)
	}
	strippedGH, err := ghStager(t.Context(), "r1", "org/repo", "abc123")
	if err != nil {
		t.Fatal(err)
	}

	for _, archive := range [][]byte{strippedGL, strippedGH} {
		gr, err := gzip.NewReader(bytes.NewReader(archive))
		if err != nil {
			t.Fatal(err)
		}
		tr := tar.NewReader(gr)
		hdr, err := tr.Next()
		if err != nil || hdr.Name != "go.mod" {
			t.Fatalf("expected stripped go.mod, got %v err=%v", hdr, err)
		}
		body, _ := io.ReadAll(tr)
		if string(body) != "module ex\n" {
			t.Fatalf("unexpected body %q", string(body))
		}
		_ = gr.Close()
	}
}

func TestGitLabCommitPusher_RetryMoveExecAndNoNewline(t *testing.T) {
	branchExists := false
	var posted struct {
		Branch   string               `json:"branch"`
		StartSHA string               `json:"start_sha"`
		Actions  []gitlabCommitAction `json:"actions"`
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/repository/branches/"):
			if !branchExists {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"commit": map[string]string{"id": "head99"}})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/repository/files/hello.txt/raw"):
			_, _ = w.Write([]byte("line1\nold\nline3"))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/repository/commits"):
			posted = struct {
				Branch   string               `json:"branch"`
				StartSHA string               `json:"start_sha"`
				Actions  []gitlabCommitAction `json:"actions"`
			}{}
			_ = json.NewDecoder(r.Body).Decode(&posted)
			_ = json.NewEncoder(w).Encode(map[string]string{"id": "commit-1"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	pusher, err := NewGitLabCommitPusher(GitLabConfig{BaseURL: srv.URL, Token: "gl-tok"})
	if err != nil {
		t.Fatal(err)
	}

	patch := strings.Join([]string{
		"diff --git a/hello.txt b/hello.txt",
		"--- a/hello.txt",
		"+++ b/hello.txt",
		"@@ -1,3 +1,3 @@",
		" line1",
		"-old",
		"+new",
		" line3",
		"\\ No newline at end of file",
		"diff --git a/run.sh b/run.sh",
		"new file mode 100755",
		"--- /dev/null",
		"+++ b/run.sh",
		"@@ -0,0 +1 @@",
		"+#!/bin/sh",
		"diff --git a/a.txt b/b.txt",
		"similarity index 100%",
		"rename from a.txt",
		"rename to b.txt",
	}, "\n")

	sha, err := pusher.ApplyAndPush(t.Context(), inspector.ApplyAndPushRequest{
		RepoPath:      "org/repo",
		BaseSHA:       "base1",
		WorkingBranch: "converge/r1",
		Patch:         []byte(patch),
		CommitTitle:   "fix: update",
	})
	if err != nil || sha != "commit-1" {
		t.Fatalf("got sha=%q err=%v", sha, err)
	}
	if posted.StartSHA != "base1" || len(posted.Actions) != 3 {
		t.Fatalf("unexpected posted payload: %+v", posted)
	}
	if posted.Actions[0].Content != "line1\nnew\nline3" {
		t.Fatalf("expected no-newline preserved, got %q", posted.Actions[0].Content)
	}
	if posted.Actions[1].ExecuteFileMode == nil || !*posted.Actions[1].ExecuteFileMode {
		t.Fatalf("expected execute_filemode=true, got %+v", posted.Actions[1])
	}
	if posted.Actions[2].Action != "move" || posted.Actions[2].PreviousPath != "a.txt" {
		t.Fatalf("expected pure move action, got %+v", posted.Actions[2])
	}

	branchExists = true
	if _, err := pusher.ApplyAndPush(t.Context(), inspector.ApplyAndPushRequest{
		RepoPath:      "org/repo",
		WorkingBranch: "converge/r1",
		Patch:         []byte("diff --git a/hello.txt b/hello.txt\n--- a/hello.txt\n+++ b/hello.txt\n@@ -1,3 +1,3 @@\n line1\n-old\n+retry\n line3\n"),
		CommitTitle:   "fix: retry",
	}); err != nil {
		t.Fatal(err)
	}
	if posted.StartSHA != "" {
		t.Fatalf("expected start_sha omitted on retry, got %q", posted.StartSHA)
	}
}

func TestGitLabCommitPusher_HumanCommitMismatchAndCustomAuthor(t *testing.T) {
	var seenBranch, seenAuthorName, seenAuthorEmail string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/repository/branches/"):
			seenBranch = r.RequestURI
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"commit": map[string]string{"id": "human-moved-sha"}})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/repository/files/hello.txt/raw"):
			_, _ = w.Write([]byte("old\n"))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/repository/commits"):
			var body struct {
				AuthorName  string `json:"author_name"`
				AuthorEmail string `json:"author_email"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			seenAuthorName = body.AuthorName
			seenAuthorEmail = body.AuthorEmail
			_ = json.NewEncoder(w).Encode(map[string]string{"id": "commit-2"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	pusher, err := NewGitLabCommitPusher(GitLabConfig{
		BaseURL:     srv.URL,
		Token:       "gl-tok",
		AuthorName:  "custom-bot",
		AuthorEmail: "custom-bot@example.invalid",
		BranchNormalizer: func(b string) string {
			return "custom/" + strings.TrimPrefix(b, "converge/")
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	patch := []byte("diff --git a/hello.txt b/hello.txt\n--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1 @@\n-old\n+new\n")
	if _, err := pusher.ApplyAndPush(t.Context(), inspector.ApplyAndPushRequest{
		RepoPath:        "org/repo",
		WorkingBranch:   "converge/r1",
		ExpectedHeadSHA: "bot-sha-1",
		Patch:           patch,
		CommitTitle:     "fix: update",
	}); !errors.Is(err, ErrHumanCommitDetected) {
		t.Fatalf("expected ErrHumanCommitDetected, got %v", err)
	}
	if !strings.HasSuffix(seenBranch, "/custom%2Fr1") {
		t.Fatalf("expected normalized branch path, got %q", seenBranch)
	}

	sha, err := pusher.ApplyAndPush(t.Context(), inspector.ApplyAndPushRequest{
		RepoPath:        "org/repo",
		WorkingBranch:   "converge/r1",
		ExpectedHeadSHA: "human-moved-sha",
		Patch:           patch,
		CommitTitle:     "fix: update",
	})
	if err != nil || sha != "commit-2" {
		t.Fatalf("expected matching ExpectedHeadSHA push to succeed, got sha=%q err=%v", sha, err)
	}
	if seenAuthorName != "custom-bot" || seenAuthorEmail != "custom-bot@example.invalid" {
		t.Fatalf("expected custom author metadata, got %q <%q>", seenAuthorName, seenAuthorEmail)
	}
}

func TestGitHubCommitPusher_CreatesAndUpdatesBranchViaGitDataAPI(t *testing.T) {
	refExists := false
	var (
		createdRef string
		patchedRef bool
		treeCount  int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/git/ref/heads/"):
			if !refExists {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"object": map[string]string{"sha": "branch-head-1"}})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/git/commits/"):
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"tree": map[string]string{"sha": "base-tree-1"}})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/contents/"):
			_, _ = w.Write([]byte("before\n"))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/blobs"):
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "blob-sha-1"})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/trees"):
			var body struct {
				Tree []githubTreeEntry `json:"tree"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			treeCount = len(body.Tree)
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "new-tree-1"})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/commits"):
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "gh-commit-1"})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/refs"):
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			createdRef = body["ref"]
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/git/refs/heads/"):
			patchedRef = true
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	pusher, err := NewGitHubCommitPusher(GitHubConfig{BaseURL: srv.URL, Token: "gh-tok"})
	if err != nil {
		t.Fatal(err)
	}

	patch := "diff --git a/app.go b/app.go\n--- a/app.go\n+++ b/app.go\n@@ -1 +1 @@\n-before\n+after\n"
	sha, err := pusher.ApplyAndPush(t.Context(), inspector.ApplyAndPushRequest{
		RepoPath:      "org/repo",
		BaseSHA:       "base-1",
		WorkingBranch: "converge/r1",
		Patch:         []byte(patch),
		CommitTitle:   "fix: gh",
	})
	if err != nil || sha != "gh-commit-1" {
		t.Fatalf("got sha=%q err=%v", sha, err)
	}
	if createdRef != "refs/heads/converge/r1" || treeCount != 1 {
		t.Fatalf("unexpected GitHub ref=%q treeCount=%d", createdRef, treeCount)
	}

	refExists = true
	if _, err := pusher.ApplyAndPush(t.Context(), inspector.ApplyAndPushRequest{
		RepoPath:      "org/repo",
		WorkingBranch: "converge/r1",
		Patch:         []byte(patch),
		CommitTitle:   "fix: gh retry",
	}); err != nil {
		t.Fatal(err)
	}
	if !patchedRef {
		t.Fatal("expected PATCH /git/refs/heads/... on retry branch update")
	}
}

func TestGitLabCommitPusher_ReplaceBranchAndCumulativeComposition(t *testing.T) {
	var seenPayload map[string]interface{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/repository/branches/"):
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"commit": map[string]string{"id": "bot-head-1"}})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/repository/files/"):
			_, _ = w.Write([]byte("line1\n"))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/repository/commits"):
			_ = json.NewDecoder(r.Body).Decode(&seenPayload)
			_ = json.NewEncoder(w).Encode(map[string]string{"id": "replaced-sha-2"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	pusher, err := NewGitLabCommitPusher(GitLabConfig{BaseURL: srv.URL, Token: "tok"})
	if err != nil {
		t.Fatal(err)
	}
	parentPatch := []byte("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-line1\n+line1-parent\n")
	childPatch := []byte("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-line1-parent\n+line1-fork\n")

	// Reject stale head on ReplaceBranch.
	if _, _, err := pusher.ApplyAndPushCumulative(t.Context(), inspector.ApplyAndPushRequest{
		RepoPath:        "org/repo",
		BaseSHA:         "base-1",
		ExpectedHeadSHA: "wrong-head",
		WorkingBranch:   "converge/r1",
		ParentPatch:     parentPatch,
		Patch:           childPatch,
		ReplaceBranch:   true,
		CommitTitle:     "fork",
	}); !errors.Is(err, ErrHumanCommitDetected) {
		t.Fatalf("expected ErrHumanCommitDetected, got %v", err)
	}

	// Reject non-bot branch on ReplaceBranch.
	if _, _, err := pusher.ApplyAndPushCumulative(t.Context(), inspector.ApplyAndPushRequest{
		RepoPath:        "org/repo",
		BaseSHA:         "base-1",
		ExpectedHeadSHA: "bot-head-1",
		WorkingBranch:   "main",
		ParentPatch:     parentPatch,
		Patch:           childPatch,
		ReplaceBranch:   true,
		CommitTitle:     "fork",
	}); err == nil {
		t.Fatal("expected non-bot branch replacement to fail")
	}

	sha, cumDiff, err := pusher.ApplyAndPushCumulative(t.Context(), inspector.ApplyAndPushRequest{
		RepoPath:        "org/repo",
		BaseSHA:         "base-1",
		ExpectedHeadSHA: "bot-head-1",
		WorkingBranch:   "converge/r1",
		ParentPatch:     parentPatch,
		Patch:           childPatch,
		ReplaceBranch:   true,
		CommitTitle:     "fork",
	})
	if err != nil || sha != "replaced-sha-2" {
		t.Fatalf("got sha=%q err=%v", sha, err)
	}
	if seenPayload["start_sha"] != "base-1" || seenPayload["force"] != true {
		t.Fatalf("expected start_sha=base-1 and force=true, got %#v", seenPayload)
	}
	if !strings.Contains(string(cumDiff), "+line1-fork") || !strings.Contains(string(cumDiff), "-line1") {
		t.Fatalf("expected cumulative diff from base-1 to fork, got %q", string(cumDiff))
	}
}

func runTestGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=tester",
		"GIT_AUTHOR_EMAIL=tester@example.invalid",
		"GIT_COMMITTER_NAME=tester",
		"GIT_COMMITTER_EMAIL=tester@example.invalid",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestHTTPGitClient_TryCleanRebase(t *testing.T) {
	tmp := t.TempDir()
	bare := filepath.Join(tmp, "repo.git")
	work := filepath.Join(tmp, "work")
	runTestGit(t, tmp, "init", "--bare", "-b", "main", bare)
	runTestGit(t, tmp, "clone", bare, work)

	// Base commit on main.
	if err := os.WriteFile(filepath.Join(work, "a.txt"), []byte("base-a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "b.txt"), []byte("base-b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, work, "add", ".")
	runTestGit(t, work, "commit", "-m", "base")
	runTestGit(t, work, "push", "origin", "main")

	// Branch converge/clean touches a.txt; main advances on b.txt -> clean rebase.
	runTestGit(t, work, "checkout", "-b", "converge/clean")
	if err := os.WriteFile(filepath.Join(work, "a.txt"), []byte("branch-a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, work, "commit", "-am", "branch change")
	cleanHead := runTestGit(t, work, "rev-parse", "HEAD")
	runTestGit(t, work, "push", "origin", "converge/clean")

	// Branch converge/conflict touches b.txt -> conflicts with main.
	runTestGit(t, work, "checkout", "-b", "converge/conflict", "main")
	if err := os.WriteFile(filepath.Join(work, "b.txt"), []byte("branch-b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, work, "commit", "-am", "conflict change")
	conflictHead := runTestGit(t, work, "rev-parse", "HEAD")
	runTestGit(t, work, "push", "origin", "converge/conflict")

	// Advance main on b.txt.
	runTestGit(t, work, "checkout", "main")
	if err := os.WriteFile(filepath.Join(work, "b.txt"), []byte("main-b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, work, "commit", "-am", "main advance")
	mainHead := runTestGit(t, work, "rev-parse", "HEAD")
	runTestGit(t, work, "push", "origin", "main")

	client := NewHTTPGitClient(HTTPGitConfig{BaseURL: tmp, DefaultBranch: "main"})

	// Stale expectedHeadSHA refused without mutating remote.
	staleRes, err := client.TryCleanRebase(t.Context(), "repo.git", "converge/clean", "deadbeef", mainHead)
	if err != nil || staleRes.Rebased || staleRes.Reason != "head_sha_stale" {
		t.Fatalf("expected head_sha_stale, got res=%+v err=%v", staleRes, err)
	}

	// Clean rebase succeeds and advances branch SHA.
	res, err := client.TryCleanRebase(t.Context(), "repo.git", "converge/clean", cleanHead, mainHead)
	if err != nil || !res.Rebased || res.HasConflict || res.NewMainSHA != mainHead || res.NewHeadSHA == "" || res.NewHeadSHA == cleanHead {
		t.Fatalf("expected clean rebase success, got res=%+v err=%v", res, err)
	}
	remoteCleanHead := runTestGit(t, bare, "rev-parse", "refs/heads/converge/clean")
	if remoteCleanHead != res.NewHeadSHA {
		t.Fatalf("remote branch HEAD = %q, want %q", remoteCleanHead, res.NewHeadSHA)
	}

	// Conflicting rebase aborts cleanly and reports HasConflict.
	confRes, err := client.TryCleanRebase(t.Context(), "repo.git", "converge/conflict", conflictHead, mainHead)
	if err != nil || confRes.Rebased || !confRes.HasConflict || confRes.Reason != "rebase_conflict" {
		t.Fatalf("expected rebase_conflict, got res=%+v err=%v", confRes, err)
	}
	if got := runTestGit(t, bare, "rev-parse", "refs/heads/converge/conflict"); got != conflictHead {
		t.Fatalf("conflicting remote branch should stay untouched at %q, got %q", conflictHead, got)
	}

	// Protected branch rejected.
	if _, err := client.TryCleanRebase(t.Context(), "repo.git", "main", mainHead, mainHead); err == nil {
		t.Fatal("expected error rebasing protected branch")
	}
}

type staticPatchFetcher struct {
	data map[string][]byte
}

func (f staticPatchFetcher) FetchPatch(_ context.Context, uri string, _ int64) ([]byte, error) {
	b, ok := f.data[uri]
	if !ok {
		return nil, errors.New("patch not found")
	}
	return b, nil
}

func TestGitLabCommitPusher_ReplaceBranchWithLease(t *testing.T) {
	goodPatch := []byte("diff --git a/hello.txt b/hello.txt\n--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1 @@\n-old\n+new\n")
	sum := sha256.Sum256(goodPatch)
	goodDigest := hex.EncodeToString(sum[:])

	var gotPayload map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/repository/branches/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"commit": map[string]any{"id": "head-live"},
			})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/repository/files/"):
			_, _ = w.Write([]byte("old\n"))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/repository/commits"):
			_ = json.NewDecoder(r.Body).Decode(&gotPayload)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "head-replaced"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	pusher, err := NewGitLabCommitPusher(GitLabConfig{BaseURL: srv.URL, Token: "tok"})
	if err != nil {
		t.Fatal(err)
	}
	pusher.WithPatchFetcher(staticPatchFetcher{
		data: map[string][]byte{"gs://bkt/p1.diff": goodPatch},
	})

	newSHA, err := pusher.ReplaceBranchWithLease(t.Context(), "grp/svc", "factory/run-1", "head-live", "base-1", "gs://bkt/p1.diff", goodDigest)
	if err != nil || newSHA != "head-replaced" {
		t.Fatalf("ReplaceBranchWithLease = (%q, %v), want (head-replaced, nil)", newSHA, err)
	}
	if gotPayload["start_sha"] != "base-1" || gotPayload["force"] != true {
		t.Fatalf("expected start_sha=base-1 and force=true, got %+v", gotPayload)
	}

	// Stale expectedHeadSHA fails closed.
	if _, err := pusher.ReplaceBranchWithLease(t.Context(), "grp/svc", "factory/run-1", "head-stale", "base-1", "gs://bkt/p1.diff", goodDigest); !errors.Is(err, ErrHumanCommitDetected) {
		t.Fatalf("expected ErrHumanCommitDetected on stale head, got %v", err)
	}
	// Protected branch fails closed.
	if _, err := pusher.ReplaceBranchWithLease(t.Context(), "grp/svc", "main", "head-live", "base-1", "gs://bkt/p1.diff", goodDigest); err == nil {
		t.Fatal("expected protected branch rejected")
	}
	// SHA-256 mismatch fails closed.
	if _, err := pusher.ReplaceBranchWithLease(t.Context(), "grp/svc", "factory/run-1", "head-live", "base-1", "gs://bkt/p1.diff", strings.Repeat("0", 64)); err == nil {
		t.Fatal("expected SHA mismatch rejected")
	}
}

func TestParseUnifiedDiff_AndReplaceBranchWithLease_Hardening(t *testing.T) {
	for _, tc := range []struct {
		name string
		diff string
	}{
		{name: "symlink", diff: "diff --git a/l b/l\nnew file mode 120000\n--- /dev/null\n+++ b/l\n@@ -0,0 +1 @@\n+/etc/passwd\n"},
		{name: "gitlink", diff: "diff --git a/s b/s\nnew file mode 160000\n--- /dev/null\n+++ b/s\n@@ -0,0 +1 @@\n+Subproject commit abc\n"},
		{name: "binary", diff: "diff --git a/b.bin b/b.bin\nGIT binary patch\nliteral 1\n"},
		{name: "quoted_escape", diff: "diff --git \"a/\\056gitlab-ci.yml\" \"b/\\056gitlab-ci.yml\"\n--- \"a/\\056gitlab-ci.yml\"\n+++ \"b/\\056gitlab-ci.yml\"\n"},
		{name: "traversal", diff: "diff --git a/dir/../secret b/dir/../secret\n--- a/dir/../secret\n+++ b/dir/../secret\n"},
	} {
		if _, err := parseUnifiedDiff([]byte(tc.diff)); err == nil {
			t.Fatalf("expected parseUnifiedDiff to reject %s", tc.name)
		}
	}

	digestOf := func(b []byte) string {
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:])
	}
	immPatch := []byte("diff --git a/infra/main.tf b/infra/main.tf\n--- a/infra/main.tf\n+++ b/infra/main.tf\n@@ -1 +1 @@\n-a\n+b\n")
	cleanPatch := []byte("diff --git a/app.go b/app.go\n--- a/app.go\n+++ b/app.go\n@@ -1 +1 @@\n-a\n+SECRET_TOKEN\n")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/repository/branches/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"commit": map[string]any{"id": "head-live"}})
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()

	pusher, err := NewGitLabCommitPusher(GitLabConfig{BaseURL: srv.URL, Token: "tok"})
	if err != nil {
		t.Fatal(err)
	}
	pusher.WithPatchFetcher(staticPatchFetcher{
		data: map[string][]byte{
			"gs://bkt/imm.diff":   immPatch,
			"gs://bkt/clean.diff": cleanPatch,
		},
	}).WithPatchPolicy(
		[]string{"extra.conf"},
		[]string{"infra"},
		[]converge.DiffContentRule{{Name: "no-secret", FileGlob: "*", AddedLinePrefix: "SECRET_"}},
		dlp.InspectorFunc(func(_ context.Context, text string) ([]string, error) {
			if strings.Contains(text, "SECRET_TOKEN") {
				return []string{"custom_dlp"}, nil
			}
			return nil, nil
		}),
	)

	if _, err := pusher.ReplaceBranchWithLease(t.Context(), "grp/svc", "factory/run-1", "head-live", "base-1", "gs://bkt/imm.diff", digestOf(immPatch)); err == nil || !strings.Contains(err.Error(), "protected paths") {
		t.Fatalf("expected immutable prefix rejection, got %v", err)
	}
	if _, err := pusher.ReplaceBranchWithLease(t.Context(), "grp/svc", "factory/run-1", "head-live", "base-1", "gs://bkt/clean.diff", digestOf(cleanPatch)); err == nil || !strings.Contains(err.Error(), "diff guard rules") {
		t.Fatalf("expected custom diff rule rejection, got %v", err)
	}

	// Verify custom DLP inspector is wired when diff rules pass.
	pusher.WithPatchPolicy(nil, nil, nil, dlp.InspectorFunc(func(_ context.Context, text string) ([]string, error) {
		if strings.Contains(text, "SECRET_TOKEN") {
			return []string{"custom_dlp"}, nil
		}
		return nil, nil
	}))
	if _, err := pusher.ReplaceBranchWithLease(t.Context(), "grp/svc", "factory/run-1", "head-live", "base-1", "gs://bkt/clean.diff", digestOf(cleanPatch)); err == nil || !strings.Contains(err.Error(), "DLP") {
		t.Fatalf("expected custom DLP rejection, got %v", err)
	}
}

func TestParseUnifiedDiff_MatchesInspectorHunkRules(t *testing.T) {
	// Hunk exceeding header counts with spoofed --- / +++ headers must be rejected.
	spoof := []byte("diff --git a/a.txt b/a.txt\n--- /dev/null\n+++ b/a.txt\n@@ -0,0 +1,2 @@\n+a\n--- /dev/null\n+++ b/../x\n")
	if _, err := parseUnifiedDiff(spoof); err == nil {
		t.Fatal("expected parseUnifiedDiff to reject hunk exceeding header counts")
	}

	// Bare empty line inside unfinished hunk must be rejected.
	bareBlank := []byte("diff --git a/doc.md b/doc.md\n--- a/doc.md\n+++ b/doc.md\n@@ -1,2 +1,2 @@\n-old\n+new\n\n\\ No newline at end of file\n")
	if _, err := parseUnifiedDiff(bareBlank); err == nil {
		t.Fatal("expected parseUnifiedDiff to reject bare empty line inside hunk")
	}

	// Added line starting with "+++ " inside hunk header counts must remain content, never newPath.
	contentHeader := []byte("diff --git a/doc.txt b/doc.txt\n--- a/doc.txt\n+++ b/doc.txt\n@@ -1 +1,2 @@\n-old\n+++ b/../x\n+y\n")
	patches, err := parseUnifiedDiff(contentHeader)
	if err != nil {
		t.Fatalf("expected parseUnifiedDiff to accept '+++ ' added line inside hunk, got %v", err)
	}
	if len(patches) != 1 || patches[0].newPath != "doc.txt" || patches[0].oldPath != "doc.txt" {
		t.Fatalf("expected doc.txt paths unaffected by hunk content, got %+v", patches)
	}
	if len(patches[0].hunks) != 1 || len(patches[0].hunks[0].lines) != 3 || patches[0].hunks[0].lines[1] != "+++ b/../x" {
		t.Fatalf("expected '+++ b/../x' preserved as hunk line, got %+v", patches[0].hunks)
	}
}
