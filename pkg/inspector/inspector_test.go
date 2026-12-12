package inspector

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/divergedev/converge/pkg/activities"
	"go.temporal.io/sdk/temporal"
)

type stubFetcher struct {
	data []byte
	err  error
}

func (f stubFetcher) FetchPatch(ctx context.Context, uri string, maxBytes int64) ([]byte, error) {
	return f.data, f.err
}

type stubPusher struct {
	calls int
	last  ApplyAndPushRequest
	sha   string
	err   error
}

func (p *stubPusher) ApplyAndPush(ctx context.Context, req ApplyAndPushRequest) (string, error) {
	p.calls++
	p.last = req
	return p.sha, p.err
}

func TestExtractChangedFiles_AddModifyDeleteRename(t *testing.T) {
	diff := strings.Join([]string{
		"diff --git a/pkg/app.go b/pkg/app.go",
		"--- a/pkg/app.go",
		"+++ b/pkg/app.go",
		"@@ -1 +1 @@",
		"-old",
		"+new",
		"diff --git a/.gitlab-ci.yml b/.gitlab-ci.yml",
		"deleted file mode 100644",
		"--- a/.gitlab-ci.yml",
		"+++ /dev/null",
		"diff --git a/new.txt b/new.txt",
		"new file mode 100644",
		"--- /dev/null",
		"+++ b/new.txt",
		"diff --git a/oldname.go b/renamed.go",
		"similarity index 100%",
		"rename from oldname.go",
		"rename to renamed.go",
	}, "\n")

	got := ExtractChangedFiles([]byte(diff))
	want := []string{".gitlab-ci.yml", "new.txt", "oldname.go", "pkg/app.go", "renamed.go"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestPatchInspector_InspectAndPush(t *testing.T) {
	ctx := t.Context()

	t.Run("missing config fails closed", func(t *testing.T) {
		insp := &PatchInspector{}
		_, err := insp.InspectAndPush(ctx, activities.DiffInspectAndPushRequest{RunID: "r1"})
		var appErr *temporal.ApplicationError
		if !errors.As(err, &appErr) || appErr.Type() != "ERR_CONFIG" || !appErr.NonRetryable() {
			t.Fatalf("expected non-retryable ERR_CONFIG, got %v", err)
		}
	})

	t.Run("empty diff skips push", func(t *testing.T) {
		pusher := &stubPusher{sha: "unused"}
		insp := &PatchInspector{Fetcher: stubFetcher{data: []byte("   \n")}, Pusher: pusher}
		res, err := insp.InspectAndPush(ctx, activities.DiffInspectAndPushRequest{RunID: "r1"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !res.EmptyDiff || pusher.calls != 0 {
			t.Fatalf("expected empty diff without push, got res=%+v calls=%d", res, pusher.calls)
		}
	})

	t.Run("oversized patch returns ErrPatchTooLarge", func(t *testing.T) {
		pusher := &stubPusher{}
		insp := &PatchInspector{
			Fetcher:       stubFetcher{data: []byte(strings.Repeat("x", 64))},
			Pusher:        pusher,
			MaxPatchBytes: 32,
		}
		_, err := insp.InspectAndPush(ctx, activities.DiffInspectAndPushRequest{RunID: "r1"})
		if !errors.Is(err, ErrPatchTooLarge) || pusher.calls != 0 {
			t.Fatalf("expected ErrPatchTooLarge without push, got err=%v calls=%d", err, pusher.calls)
		}
	})

	t.Run("protected path deletion flagged and recorded", func(t *testing.T) {
		diff := "diff --git a/CODEOWNERS b/CODEOWNERS\n--- a/CODEOWNERS\n+++ /dev/null\n@@ -1 +0,0 @@\n-* @owner\n"
		pusher := &stubPusher{sha: "sha-prot"}
		insp := &PatchInspector{
			Fetcher: stubFetcher{data: []byte(diff)},
			Pusher:  pusher,
		}
		res, err := insp.InspectAndPush(ctx, activities.DiffInspectAndPushRequest{RunID: "r1", RepoPath: "org/app"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !res.TouchedProtectedPaths || !slices.Equal(res.ProtectedHits, []string{"CODEOWNERS"}) {
			t.Fatalf("expected CODEOWNERS protected hit, got %+v", res)
		}
	})

	t.Run("diff content rule blocks push when configured", func(t *testing.T) {
		diff := "diff --git a/a.go b/a.go\n--- a/a.go\n+++ b/a.go\n@@ -1 +1 @@\n-return nil\n+return nil //nolint:errcheck\n"
		pusher := &stubPusher{sha: "sha-never"}
		insp := &PatchInspector{
			Fetcher:             stubFetcher{data: []byte(diff)},
			Pusher:              pusher,
			DiffRules:           DefaultDiffContentRules(),
			BlockOnDiffRuleHits: true,
		}
		res, err := insp.InspectAndPush(ctx, activities.DiffInspectAndPushRequest{RunID: "r1", RepoPath: "org/app"})
		var appErr *temporal.ApplicationError
		if !errors.As(err, &appErr) || appErr.Type() != "ERR_POLICY" || !appErr.NonRetryable() {
			t.Fatalf("expected non-retryable ERR_POLICY, got %v", err)
		}
		if pusher.calls != 0 || len(res.DiffRuleHits) == 0 || res.DiffRuleHits[0] != "go_nolint:a.go" {
			t.Fatalf("unexpected result or push calls=%d res=%+v", pusher.calls, res)
		}
	})

	t.Run("clean diff pushes successfully", func(t *testing.T) {
		diff := "diff --git a/pkg/main.go b/pkg/main.go\n--- a/pkg/main.go\n+++ b/pkg/main.go\n@@ -1 +1 @@\n-a\n+b\n"
		pusher := &stubPusher{sha: "sha-clean-2"}
		insp := &PatchInspector{
			Fetcher:             stubFetcher{data: []byte(diff)},
			Pusher:              pusher,
			DiffRules:           DefaultDiffContentRules(),
			BlockOnDiffRuleHits: true,
		}
		res, err := insp.InspectAndPush(ctx, activities.DiffInspectAndPushRequest{
			RunID:         "r1",
			RepoPath:      "org/app",
			BaseSHA:       "base-1",
			WorkingBranch: "converge/r1",
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.HeadSHA != "sha-clean-2" || res.TouchedProtectedPaths || res.ChangedFilesCount != 1 || pusher.calls != 1 {
			t.Fatalf("unexpected clean result: %+v calls=%d", res, pusher.calls)
		}
	})
}

func TestLocalGitBranchPusher_EndToEnd(t *testing.T) {
	tmp := t.TempDir()
	bareDir := filepath.Join(tmp, "origin.git")
	seedDir := filepath.Join(tmp, "seed")
	verifyDir := filepath.Join(tmp, "verify")

	mustGit := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_TERMINAL_PROMPT=0",
			"GIT_AUTHOR_NAME=tester",
			"GIT_COMMITTER_NAME=tester",
			"GIT_AUTHOR_EMAIL=tester@example.invalid",
			"GIT_COMMITTER_EMAIL=tester@example.invalid",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}

	mustGit(tmp, "init", "--bare", bareDir)
	mustGit(tmp, "clone", bareDir, seedDir)
	if err := os.WriteFile(filepath.Join(seedDir, "hello.txt"), []byte("hello world\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit(seedDir, "add", "hello.txt")
	mustGit(seedDir, "commit", "-m", "initial commit")
	baseSHA := mustGit(seedDir, "rev-parse", "HEAD")
	mustGit(seedDir, "push", "origin", "HEAD:refs/heads/main")

	patch := strings.Join([]string{
		"diff --git a/hello.txt b/hello.txt",
		"index 3b18e51..2e8d95b 100644",
		"--- a/hello.txt",
		"+++ b/hello.txt",
		"@@ -1 +1 @@",
		"-hello world",
		"+hello converge",
		"",
	}, "\n")

	pusher := &LocalGitBranchPusher{
		RepoURLFor: func(repoPath string) string { return bareDir },
	}
	headSHA, err := pusher.ApplyAndPush(t.Context(), ApplyAndPushRequest{
		RepoPath:      "team/demo",
		BaseSHA:       baseSHA,
		WorkingBranch: "converge/run-123",
		Patch:         []byte(patch),
		CommitTitle:   "feat: update greeting",
	})
	if err != nil {
		t.Fatalf("ApplyAndPush failed: %v", err)
	}
	if headSHA == "" || headSHA == baseSHA {
		t.Fatalf("expected new commit SHA, got %q (base=%q)", headSHA, baseSHA)
	}

	mustGit(tmp, "clone", "--branch", "converge/run-123", bareDir, verifyDir)
	gotHead := mustGit(verifyDir, "rev-parse", "HEAD")
	if gotHead != headSHA {
		t.Fatalf("remote branch HEAD=%q, want %q", gotHead, headSHA)
	}
	data, err := os.ReadFile(filepath.Join(verifyDir, "hello.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "hello converge\n" {
		t.Fatalf("unexpected file content: %q", string(data))
	}
}

func TestGitEnv_HTTPAuthHeader(t *testing.T) {
	emptyEnv := gitEnv("bot", "bot@example.invalid", "")
	if slices.ContainsFunc(emptyEnv, func(s string) bool { return strings.HasPrefix(s, "GIT_CONFIG_") }) {
		t.Fatalf("expected no GIT_CONFIG_* entries when httpAuthHeader is empty: %v", emptyEnv)
	}

	authEnv := gitEnv("bot", "bot@example.invalid", "Basic dGVzdA==")
	for _, want := range []string{
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=http.extraheader",
		"GIT_CONFIG_VALUE_0=Authorization: Basic dGVzdA==",
	} {
		if !slices.Contains(authEnv, want) {
			t.Fatalf("expected %q in gitEnv: %v", want, authEnv)
		}
	}
}

func TestPatchInspector_ExpandedSuppressionAndGoModReplaceRules(t *testing.T) {
	diff := strings.Join([]string{
		"diff --git a/go.mod b/go.mod",
		"+++ b/go.mod",
		"+replace example.com/foo => ../foo",
		"diff --git a/pkg/svc_test.go b/pkg/svc_test.go",
		"+++ b/pkg/svc_test.go",
		"+t.Skip(\"flaky\")",
		"diff --git a/src/app.spec.ts b/src/app.spec.ts",
		"+++ b/src/app.spec.ts",
		"+it.skip('works', () => {})",
	}, "\n")
	pusher := &stubPusher{sha: "never"}
	insp := &PatchInspector{
		Fetcher:             stubFetcher{data: []byte(diff)},
		Pusher:              pusher,
		DiffRules:           DefaultDiffContentRules(),
		BlockOnDiffRuleHits: true,
	}
	res, err := insp.InspectAndPush(t.Context(), activities.DiffInspectAndPushRequest{RunID: "r1", RepoPath: "org/app"})
	if err == nil || pusher.calls != 0 {
		t.Fatalf("expected policy block without push, got err=%v calls=%d", err, pusher.calls)
	}
	for _, want := range []string{"go_mod_replace:go.mod", "go_test_skip:pkg/svc_test.go", "js_spec_skip:src/app.spec.ts"} {
		if !slices.Contains(res.DiffRuleHits, want) {
			t.Fatalf("missing expected rule hit %q in %v", want, res.DiffRuleHits)
		}
	}
}
