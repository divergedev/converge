package inspector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/dlp"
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

	// Head-fenced ReplaceBranch on archived base succeeds with matching ExpectedHeadSHA,
	// rejects stale ExpectedHeadSHA, and refuses non-bot branches.
	parentPatch := "diff --git a/hello.txt b/hello.txt\n--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1 @@\n-hello world\n+hello parent\n"
	childPatch := "diff --git a/hello.txt b/hello.txt\n--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1 @@\n-hello parent\n+hello fork\n"
	if _, _, err := pusher.ApplyAndPushCumulative(t.Context(), ApplyAndPushRequest{
		RepoPath:        "team/demo",
		BaseSHA:         baseSHA,
		ExpectedHeadSHA: "0000000000000000000000000000000000000000",
		WorkingBranch:   "converge/run-123",
		ParentPatch:     []byte(parentPatch),
		Patch:           []byte(childPatch),
		ReplaceBranch:   true,
		CommitTitle:     "feat: stale fork",
	}); err == nil {
		t.Fatal("expected stale ExpectedHeadSHA ReplaceBranch to fail")
	}
	if _, _, err := pusher.ApplyAndPushCumulative(t.Context(), ApplyAndPushRequest{
		RepoPath:        "team/demo",
		BaseSHA:         baseSHA,
		ExpectedHeadSHA: headSHA,
		WorkingBranch:   "main",
		Patch:           []byte(childPatch),
		ReplaceBranch:   true,
		CommitTitle:     "feat: non-bot",
	}); err == nil {
		t.Fatal("expected non-bot ReplaceBranch to fail")
	}
	forkSHA, cumDiff, err := pusher.ApplyAndPushCumulative(t.Context(), ApplyAndPushRequest{
		RepoPath:        "team/demo",
		BaseSHA:         baseSHA,
		ExpectedHeadSHA: headSHA,
		WorkingBranch:   "converge/run-123",
		ParentPatch:     []byte(parentPatch),
		Patch:           []byte(childPatch),
		ReplaceBranch:   true,
		CommitTitle:     "feat: valid fork",
	})
	if err != nil {
		t.Fatalf("expected valid ReplaceBranch ApplyAndPushCumulative, got %v", err)
	}
	if forkSHA == "" || forkSHA == headSHA || !strings.Contains(string(cumDiff), "+hello fork") {
		t.Fatalf("unexpected forkSHA=%q cumDiff=%q", forkSHA, string(cumDiff))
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

func TestPatchInspector_VerifyPatchSHA256(t *testing.T) {
	ctx := t.Context()
	diff := []byte("diff --git a/main.go b/main.go\n--- a/main.go\n+++ b/main.go\n@@ -1 +1 @@\n-old\n+new\n")
	sum := sha256.Sum256(diff)
	validHex := hex.EncodeToString(sum[:])
	emptySum := sha256.Sum256(nil)
	emptyHex := hex.EncodeToString(emptySum[:])

	t.Run("valid non-empty digest succeeds", func(t *testing.T) {
		pusher := &stubPusher{sha: "sha-ok"}
		insp := &PatchInspector{Fetcher: stubFetcher{data: diff}, Pusher: pusher, RequirePatchSHA256: true}
		res, err := insp.InspectAndPush(ctx, activities.DiffInspectAndPushRequest{
			RunID:               "r-sha-ok",
			RepoPath:            "org/app",
			ExpectedPatchSHA256: strings.ToUpper(validHex),
		})
		if err != nil || res.HeadSHA != "sha-ok" || pusher.calls != 1 {
			t.Fatalf("expected verified push, got res=%+v err=%v calls=%d", res, err, pusher.calls)
		}
	})

	t.Run("valid empty diff digest succeeds as EmptyDiff", func(t *testing.T) {
		pusher := &stubPusher{sha: "unused"}
		insp := &PatchInspector{Fetcher: stubFetcher{data: nil}, Pusher: pusher, RequirePatchSHA256: true}
		res, err := insp.InspectAndPush(ctx, activities.DiffInspectAndPushRequest{
			RunID:               "r-sha-empty",
			ExpectedPatchSHA256: emptyHex,
		})
		if err != nil || !res.EmptyDiff || pusher.calls != 0 {
			t.Fatalf("expected verified EmptyDiff, got res=%+v err=%v calls=%d", res, err, pusher.calls)
		}
	})

	t.Run("tampered 1-byte patch fails closed with non-retryable ERR_INTEGRITY", func(t *testing.T) {
		tampered := append([]byte(nil), diff...)
		tampered[len(tampered)-2] = 'X'
		pusher := &stubPusher{sha: "never"}
		insp := &PatchInspector{Fetcher: stubFetcher{data: tampered}, Pusher: pusher, RequirePatchSHA256: false}
		_, err := insp.InspectAndPush(ctx, activities.DiffInspectAndPushRequest{
			RunID:               "r-sha-tampered",
			ExpectedPatchSHA256: validHex,
		})
		var appErr *temporal.ApplicationError
		if !errors.As(err, &appErr) || appErr.Type() != "ERR_INTEGRITY" || !appErr.NonRetryable() || pusher.calls != 0 {
			t.Fatalf("expected non-retryable ERR_INTEGRITY without push, got err=%v calls=%d", err, pusher.calls)
		}
	})

	t.Run("patch truncated to empty diff in storage fails closed before EmptyDiff short-circuit", func(t *testing.T) {
		pusher := &stubPusher{sha: "never"}
		insp := &PatchInspector{Fetcher: stubFetcher{data: nil}, Pusher: pusher, RequirePatchSHA256: false}
		_, err := insp.InspectAndPush(ctx, activities.DiffInspectAndPushRequest{
			RunID:               "r-sha-trunc",
			ExpectedPatchSHA256: validHex,
		})
		var appErr *temporal.ApplicationError
		if !errors.As(err, &appErr) || appErr.Type() != "ERR_INTEGRITY" || !appErr.NonRetryable() {
			t.Fatalf("expected non-retryable ERR_INTEGRITY on truncated empty diff, got %v", err)
		}
	})

	t.Run("malformed hex digest fails closed with ERR_INTEGRITY", func(t *testing.T) {
		pusher := &stubPusher{sha: "never"}
		insp := &PatchInspector{Fetcher: stubFetcher{data: diff}, Pusher: pusher}
		_, err := insp.InspectAndPush(ctx, activities.DiffInspectAndPushRequest{
			RunID:               "r-sha-badhex",
			ExpectedPatchSHA256: "not-a-64-char-hex-digest",
		})
		var appErr *temporal.ApplicationError
		if !errors.As(err, &appErr) || appErr.Type() != "ERR_INTEGRITY" || !appErr.NonRetryable() {
			t.Fatalf("expected non-retryable ERR_INTEGRITY on malformed hex, got %v", err)
		}
	})

	t.Run("missing digest fails closed only when RequirePatchSHA256 is true", func(t *testing.T) {
		pusher := &stubPusher{sha: "sha-opt"}
		optInsp := &PatchInspector{Fetcher: stubFetcher{data: diff}, Pusher: pusher, RequirePatchSHA256: false}
		if _, err := optInsp.InspectAndPush(ctx, activities.DiffInspectAndPushRequest{RunID: "r-opt"}); err != nil {
			t.Fatalf("expected optional empty ExpectedPatchSHA256 to pass, got %v", err)
		}

		reqInsp := &PatchInspector{Fetcher: stubFetcher{data: diff}, Pusher: pusher, RequirePatchSHA256: true}
		_, err := reqInsp.InspectAndPush(ctx, activities.DiffInspectAndPushRequest{RunID: "r-req"})
		var appErr *temporal.ApplicationError
		if !errors.As(err, &appErr) || appErr.Type() != "ERR_INTEGRITY" || !appErr.NonRetryable() {
			t.Fatalf("expected non-retryable ERR_INTEGRITY when RequirePatchSHA256=true, got %v", err)
		}
	})
}

func TestPatchInspector_DLPGate(t *testing.T) {
	ctx := t.Context()

	sha256Hex := func(b []byte) string {
		sum := sha256.Sum256(b)
		return hex.EncodeToString(sum[:])
	}

	t.Run("InspectAndPush blocks PHI in added diff lines without calling Pusher", func(t *testing.T) {
		badDiff := []byte("diff --git a/data.txt b/data.txt\n--- /dev/null\n+++ b/data.txt\n@@ -0,0 +1,1 @@\n+ssn=123-45-6789\n")
		pusher := &stubPusher{sha: "never"}
		insp := &PatchInspector{Fetcher: stubFetcher{data: badDiff}, Pusher: pusher}
		_, err := insp.InspectAndPush(ctx, activities.DiffInspectAndPushRequest{RunID: "r-dlp-diff"})
		var appErr *temporal.ApplicationError
		if !errors.As(err, &appErr) || appErr.Type() != "ERR_DLP" || !appErr.NonRetryable() || pusher.calls != 0 {
			t.Fatalf("expected non-retryable ERR_DLP without push, got err=%v calls=%d", err, pusher.calls)
		}
		if strings.Contains(err.Error(), "123-45-6789") {
			t.Fatalf("error leaked raw SSN: %v", err)
		}
	})

	t.Run("InspectAndPush blocks PHI in CommitTitle without calling Pusher", func(t *testing.T) {
		cleanDiff := []byte("diff --git a/ok.go b/ok.go\n--- a/ok.go\n+++ b/ok.go\n@@ -1 +1 @@\n-old\n+new\n")
		pusher := &stubPusher{sha: "never"}
		insp := &PatchInspector{Fetcher: stubFetcher{data: cleanDiff}, Pusher: pusher}
		_, err := insp.InspectAndPush(ctx, activities.DiffInspectAndPushRequest{
			RunID:       "r-dlp-title",
			CommitTitle: "fix lookup for MRN: A12345678",
		})
		var appErr *temporal.ApplicationError
		if !errors.As(err, &appErr) || appErr.Type() != "ERR_DLP" || !appErr.NonRetryable() || pusher.calls != 0 {
			t.Fatalf("expected non-retryable ERR_DLP for PHI commit title, got err=%v calls=%d", err, pusher.calls)
		}
	})

	t.Run("InspectAndPush allows removing PHI lines", func(t *testing.T) {
		removalDiff := []byte("diff --git a/test.txt b/test.txt\n--- a/test.txt\n+++ b/test.txt\n@@ -1 +1 @@\n-123-45-6789\n+redacted\n")
		pusher := &stubPusher{sha: "clean-sha"}
		insp := &PatchInspector{Fetcher: stubFetcher{data: removalDiff}, Pusher: pusher}
		res, err := insp.InspectAndPush(ctx, activities.DiffInspectAndPushRequest{RunID: "r-dlp-rem", CommitTitle: "chore: remove stale fixture"})
		if err != nil || res.HeadSHA != "clean-sha" || pusher.calls != 1 {
			t.Fatalf("expected removal diff to push cleanly, got res=%+v err=%v calls=%d", res, err, pusher.calls)
		}
	})

	t.Run("InspectAndPush fails closed on DLPInspector error", func(t *testing.T) {
		cleanDiff := []byte("diff --git a/ok.go b/ok.go\n--- a/ok.go\n+++ b/ok.go\n@@ -1 +1 @@\n-old\n+new\n")
		pusher := &stubPusher{sha: "never"}
		insp := &PatchInspector{
			Fetcher: stubFetcher{data: cleanDiff},
			Pusher:  pusher,
			DLPInspector: dlp.InspectorFunc(func(_ context.Context, _ string) ([]string, error) {
				return nil, errors.New("ner service unavailable")
			}),
		}
		_, err := insp.InspectAndPush(ctx, activities.DiffInspectAndPushRequest{RunID: "r-dlp-err"})
		var appErr *temporal.ApplicationError
		if !errors.As(err, &appErr) || appErr.Type() != "ERR_DLP" || !appErr.NonRetryable() || pusher.calls != 0 {
			t.Fatalf("expected fail-closed ERR_DLP on inspector error, got err=%v calls=%d", err, pusher.calls)
		}
	})

	t.Run("ValidateCheckpoint rejects checkpoints adding PHI", func(t *testing.T) {
		badDiff := []byte("diff --git a/a.json b/a.json\n--- /dev/null\n+++ b/a.json\n@@ -0,0 +1,1 @@\n+PID|1||99887766^^^HOSP^MR||DOE^JANE\n")
		insp := &PatchInspector{Fetcher: stubFetcher{data: badDiff}}
		res, err := insp.ValidateCheckpoint(ctx, activities.ValidateCheckpointRequest{
			CheckpointURI:  "mem://ckpt",
			ExpectedSHA256: sha256Hex(badDiff),
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Valid || !strings.Contains(res.RejectReason, "DLP") || strings.Contains(res.RejectReason, "DOE^JANE") {
			t.Fatalf("expected rejected checkpoint without leaking raw PHI, got %+v", res)
		}
	})

	t.Run("DLP rejection redacts sensitive filenames in ERR_DLP and RejectReason", func(t *testing.T) {
		secretPath := "records/123-45-6789.txt"
		badDiff := []byte("diff --git a/" + secretPath + " b/" + secretPath + "\n--- /dev/null\n+++ b/" + secretPath + "\n@@ -0,0 +1,1 @@\n+clean content\n")
		pusher := &stubPusher{sha: "never"}
		insp := &PatchInspector{Fetcher: stubFetcher{data: badDiff}, Pusher: pusher}

		_, err := insp.InspectAndPush(ctx, activities.DiffInspectAndPushRequest{RunID: "r-dlp-file"})
		var appErr *temporal.ApplicationError
		if !errors.As(err, &appErr) || appErr.Type() != "ERR_DLP" || pusher.calls != 0 {
			t.Fatalf("expected non-retryable ERR_DLP, got err=%v calls=%d", err, pusher.calls)
		}
		if strings.Contains(err.Error(), "123-45-6789") {
			t.Fatalf("ERR_DLP leaked sensitive filename: %v", err)
		}
		if !strings.Contains(err.Error(), "file_sha256:") {
			t.Fatalf("expected hashed file label in ERR_DLP, got %v", err)
		}

		res, chkErr := insp.ValidateCheckpoint(ctx, activities.ValidateCheckpointRequest{
			CheckpointURI:  "mem://ckpt-file",
			ExpectedSHA256: sha256Hex(badDiff),
		})
		if chkErr != nil || res.Valid {
			t.Fatalf("expected rejected checkpoint, got res=%+v err=%v", res, chkErr)
		}
		if len(res.FilesChanged) != 0 || strings.Contains(res.RejectReason, "123-45-6789") {
			t.Fatalf("checkpoint leaked sensitive filename: %+v", res)
		}
	})

	t.Run("ValidateCheckpoint returns retryable error on transient DLPInspector outage", func(t *testing.T) {
		cleanDiff := []byte("diff --git a/ok.go b/ok.go\n--- a/ok.go\n+++ b/ok.go\n@@ -1 +1 @@\n-old\n+new\n")
		insp := &PatchInspector{
			Fetcher: stubFetcher{data: cleanDiff},
			DLPInspector: dlp.InspectorFunc(func(_ context.Context, _ string) ([]string, error) {
				return nil, errors.New("temporary timeout")
			}),
		}
		_, err := insp.ValidateCheckpoint(ctx, activities.ValidateCheckpointRequest{
			CheckpointURI:  "mem://ckpt-clean",
			ExpectedSHA256: sha256Hex(cleanDiff),
		})
		if !errors.Is(err, dlp.ErrInspectorFailed) {
			t.Fatalf("expected retryable dlp.ErrInspectorFailed on transient outage, got %v", err)
		}
	})
}

func TestValidateUntrustedUnifiedDiff_AndSanitizedGitEnv(t *testing.T) {
	cases := []struct {
		name string
		diff string
	}{
		{
			name: "nul_byte_in_header",
			diff: "diff --git a/foo\x00.go b/foo.go\n--- a/foo.go\n+++ b/foo.go\n",
		},
		{
			name: "quoted_backslash_escape",
			diff: "diff --git \"a/\\056gitlab-ci.yml\" \"b/\\056gitlab-ci.yml\"\n--- \"a/\\056gitlab-ci.yml\"\n+++ \"b/\\056gitlab-ci.yml\"\n",
		},
		{
			name: "path_traversal",
			diff: "diff --git a/foo/../bar.go b/foo/../bar.go\n--- a/foo/../bar.go\n+++ b/foo/../bar.go\n",
		},
		{
			name: "symlink_mode",
			diff: "diff --git a/link b/link\nnew file mode 120000\n--- /dev/null\n+++ b/link\n@@ -0,0 +1 @@\n+/etc/passwd\n",
		},
		{
			name: "gitlink_mode",
			diff: "diff --git a/sub b/sub\nnew file mode 160000\n--- /dev/null\n+++ b/sub\n@@ -0,0 +1 @@\n+Subproject commit deadbeef\n",
		},
		{
			name: "git_binary_patch",
			diff: "diff --git a/a.bin b/a.bin\nGIT binary patch\nliteral 1\n",
		},
		{
			name: "binary_files_marker",
			diff: "Binary files a/a.bin and b/a.bin differ\n",
		},
		{
			name: "quoted_header_after_completed_hunk",
			diff: "diff --git a/ok.txt b/ok.txt\n--- a/ok.txt\n+++ b/ok.txt\n@@ -1 +1 @@\n-old\n+new\n--- \"a/\\056gitlab-ci.yml\"\n+++ \"b/\\056gitlab-ci.yml\"\n@@ -1 +1 @@\n-a\n+b\n",
		},
		{
			name: "copy_to_traversal",
			diff: "diff --git a/src.txt b/src.txt\nsimilarity index 100%\ncopy from src.txt\ncopy to ../evil.txt\n",
		},
		{
			name: "copy_to_quoted_escape",
			diff: "diff --git a/src.txt b/src.txt\nsimilarity index 100%\ncopy from src.txt\ncopy to \"\\056gitlab-ci.yml\"\n",
		},
		{
			name: "index_symlink_mode",
			diff: "diff --git a/link b/link\nindex 1111111..2222222 120000\n--- a/link\n+++ b/link\n@@ -1 +1 @@\n-old\n+/etc/passwd\n",
		},
		{
			name: "index_gitlink_mode",
			diff: "diff --git a/sub b/sub\nindex 1111111..2222222 160000\n--- a/sub\n+++ b/sub\n@@ -1 +1 @@\n-Subproject commit 1111111\n+Subproject commit 2222222\n",
		},
		{
			name: "index_noncanonical_symlink_mode",
			diff: "diff --git a/link b/link\nindex 1111111..2222222 0120000\n--- a/link\n+++ b/link\n@@ -1 +1 @@\n-old\n+/etc/passwd\n",
		},
		{
			name: "new_file_noncanonical_symlink_mode",
			diff: "diff --git a/link b/link\nnew file mode 0120000\n--- /dev/null\n+++ b/link\n@@ -0,0 +1 @@\n+/etc/passwd\n",
		},
		{
			name: "index_trailing_token",
			diff: "diff --git a/link b/link\nindex 1111111..2222222 120000 trailing\n--- a/link\n+++ b/link\n@@ -1 +1 @@\n-old\n+/etc/passwd\n",
		},
		{
			name: "new_file_mode_trailing_token",
			diff: "diff --git a/a.txt b/a.txt\nnew file mode 100644 trailing\n--- /dev/null\n+++ b/a.txt\n@@ -0,0 +1 @@\n+hi\n",
		},
		{
			name: "bare_blank_context_hunk_escape",
			diff: "diff --git a/ok.txt b/ok.txt\n--- a/ok.txt\n+++ b/ok.txt\n@@ -1,2 +1,2 @@\n-old\n+new\n\n--- \"a/\\056gitlab-ci.yml\"\n+++ \"b/\\056gitlab-ci.yml\"\n@@ -1 +1 @@\n-a\n+b\n",
		},
		{
			name: "bare_empty_line_in_hunk",
			diff: "diff --git a/doc.md b/doc.md\n--- a/doc.md\n+++ b/doc.md\n@@ -1,2 +1,2 @@\n-old\n+new\n\n\\ No newline at end of file\n",
		},
		{
			name: "hunk_exceeds_header_counts_header_spoof",
			diff: "diff --git a/a.txt b/a.txt\n--- /dev/null\n+++ b/a.txt\n@@ -0,0 +1,2 @@\n+a\n--- /dev/null\n+++ b/../x\n",
		},
	}

	ctx := t.Context()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(tc.diff)
			if err := ValidateUntrustedUnifiedDiff(raw); err == nil {
				t.Fatalf("expected ValidateUntrustedUnifiedDiff to reject %s", tc.name)
			}
			sum := sha256.Sum256(raw)
			insp := &PatchInspector{Fetcher: stubFetcher{data: raw}, Pusher: &stubPusher{sha: "never"}}
			res, err := insp.ValidateCheckpoint(ctx, activities.ValidateCheckpointRequest{
				CheckpointURI:  "mem://bad",
				ExpectedSHA256: hex.EncodeToString(sum[:]),
			})
			if err != nil || res.Valid {
				t.Fatalf("expected ValidateCheckpoint rejection, got res=%+v err=%v", res, err)
			}
			_, pushErr := insp.InspectAndPush(ctx, activities.DiffInspectAndPushRequest{RunID: "r-bad"})
			var appErr *temporal.ApplicationError
			if !errors.As(pushErr, &appErr) || appErr.Type() != "ERR_POLICY" || !appErr.NonRetryable() {
				t.Fatalf("expected non-retryable ERR_POLICY from InspectAndPush, got %v", pushErr)
			}
		})
	}

	// Valid diff adding a line containing "Binary files " inside hunk body must pass.
	valid := []byte("diff --git a/doc.md b/doc.md\nindex 1111111..2222222 100644\n--- a/doc.md\n+++ b/doc.md\n@@ -1 +1 @@\n-old\n+Binary files are not allowed\n")
	if err := ValidateUntrustedUnifiedDiff(valid); err != nil {
		t.Fatalf("expected valid hunk text containing 'Binary files ' to pass, got %v", err)
	}

	// Valid hunk with space-prefixed blank context line and no-newline marker must pass.
	validBlank := []byte("diff --git a/doc.md b/doc.md\n--- a/doc.md\n+++ b/doc.md\n@@ -1,2 +1,2 @@\n-old\n+new\n \n\\ No newline at end of file\n")
	if err := ValidateUntrustedUnifiedDiff(validBlank); err != nil {
		t.Fatalf("expected valid space-prefixed blank context hunk to pass, got %v", err)
	}

	// Added line starting with "+++ " inside hunk header counts must pass as content.
	validPlusHeaderContent := []byte("diff --git a/doc.txt b/doc.txt\n--- a/doc.txt\n+++ b/doc.txt\n@@ -1 +1,2 @@\n-old\n+++ b/../x\n+y\n")
	if err := ValidateUntrustedUnifiedDiff(validPlusHeaderContent); err != nil {
		t.Fatalf("expected added line starting with '+++ ' inside hunk counts to pass, got %v", err)
	}

	// Copy headers must be reported by ExtractChangedFiles so protected-path checks see the destination.
	copyDiff := []byte("diff --git a/src.txt b/src.txt\nsimilarity index 100%\ncopy from src.txt\ncopy to .gitlab-ci.yml\n")
	if err := ValidateUntrustedUnifiedDiff(copyDiff); err != nil {
		t.Fatalf("expected clean copy diff to pass validator, got %v", err)
	}
	copyFiles := ExtractChangedFiles(copyDiff)
	if !slices.Contains(copyFiles, ".gitlab-ci.yml") {
		t.Fatalf("expected ExtractChangedFiles to include copy destination .gitlab-ci.yml, got %v", copyFiles)
	}

	// Headers injected inside an active hunk must be ignored by ExtractChangedFiles.
	smuggled := strings.Join([]string{
		"diff --git a/pkg/safe.go b/pkg/safe.go",
		"--- a/pkg/safe.go",
		"+++ b/pkg/safe.go",
		"@@ -1,1 +1,4 @@",
		" package safe",
		"+++ /dev/null",
		"+++ b/.gitlab-ci.yml",
		"+// rename to CODEOWNERS",
	}, "\n")
	gotSmuggled := ExtractChangedFiles([]byte(smuggled))
	if !slices.Equal(gotSmuggled, []string{"pkg/safe.go"}) {
		t.Fatalf("expected only [pkg/safe.go], got %v", gotSmuggled)
	}

	// C-quoted paths with spaces and octal escapes must be decoded cleanly.
	quoted := "diff --git \"a/dir name/caf\\303\\251.go\" \"b/dir name/caf\\303\\251.go\"\n" +
		"--- \"a/dir name/caf\\303\\251.go\"\t2026-01-01\n" +
		"+++ \"b/dir name/caf\\303\\251.go\"\t2026-01-01\n"
	gotQuoted := ExtractChangedFiles([]byte(quoted))
	if !slices.Equal(gotQuoted, []string{"dir name/café.go"}) {
		t.Fatalf("expected decoded quoted path, got %v", gotQuoted)
	}

	// Real repo-relative paths starting with "a/" or "b/" must not have their leading segment stripped again.
	leadingADiff := strings.Join([]string{
		"diff --git a/a/locked/run.sh b/a/locked/run.sh",
		"old mode 100644",
		"new mode 100755",
	}, "\n")
	gotLeadingA, err := ExtractChangedFilesStrict([]byte(leadingADiff))
	if err != nil {
		t.Fatalf("unexpected error on leading a/ diff: %v", err)
	}
	if !slices.Equal(gotLeadingA, []string{"a/locked/run.sh"}) {
		t.Fatalf("expected [a/locked/run.sh], got %v", gotLeadingA)
	}
	if hits := checkImmutablePrefixes(gotLeadingA, normalizeImmutablePrefixes([]string{"a/locked/"})); len(hits) != 1 || hits[0] != "a/locked/run.sh" {
		t.Fatalf("expected immutable prefix hit on a/locked/run.sh, got %v", hits)
	}

	// Rename headers with real leading a/ and b/ directories must remain intact.
	leadingRenameDiff := strings.Join([]string{
		"diff --git a/a/locked/old.sh b/b/locked/new.sh",
		"similarity index 100%",
		"rename from a/locked/old.sh",
		"rename to b/locked/new.sh",
	}, "\n")
	gotRename, err := ExtractChangedFilesStrict([]byte(leadingRenameDiff))
	if err != nil {
		t.Fatalf("unexpected error on leading rename diff: %v", err)
	}
	if !slices.Equal(gotRename, []string{"a/locked/old.sh", "b/locked/new.sh"}) {
		t.Fatalf("expected [a/locked/old.sh b/locked/new.sh], got %v", gotRename)
	}

	// Truncated hunk hiding a later file section must fail closed instead of returning partial paths.
	truncatedDiff := strings.Join([]string{
		"diff --git a/README.md b/README.md",
		"--- a/README.md",
		"+++ b/README.md",
		"@@ -1,20 +1,20 @@",
		" line1",
		"diff --git a/.gitlab-ci.yml b/.gitlab-ci.yml",
		"--- a/.gitlab-ci.yml",
		"+++ b/.gitlab-ci.yml",
	}, "\n")
	if files, err := ExtractChangedFilesStrict([]byte(truncatedDiff)); err == nil || len(files) != 0 {
		t.Fatalf("expected ExtractChangedFilesStrict error and nil files on truncated hunk, got files=%v err=%v", files, err)
	}

	// EOF-truncated hunk with unconsumed counts must also fail closed.
	eofTruncatedDiff := strings.Join([]string{
		"diff --git a/README.md b/README.md",
		"--- a/README.md",
		"+++ b/README.md",
		"@@ -1,2 +1,2 @@",
		"-old",
		"+new",
	}, "\n")
	if files, err := ExtractChangedFilesStrict([]byte(eofTruncatedDiff)); err == nil || len(files) != 0 {
		t.Fatalf("expected ExtractChangedFilesStrict error and nil files on EOF-truncated hunk, got files=%v err=%v", files, err)
	}

	// Sanitized gitEnv must not leak unrelated ambient env vars.
	t.Setenv("CONVERGE_TEST_AMBIENT_SECRET", "should-not-leak")
	env := gitEnv("bot", "bot@example.invalid", "")
	for _, entry := range env {
		if strings.HasPrefix(entry, "CONVERGE_TEST_AMBIENT_SECRET=") {
			t.Fatalf("gitEnv leaked ambient env var: %s", entry)
		}
	}
	for _, wantArg := range []string{
		"core.hooksPath=/dev/null",
		"core.symlinks=false",
		"core.fsmonitor=false",
		"protocol.file.allow=never",
	} {
		if !slices.Contains(safeGitArgs(false, "status"), wantArg) {
			t.Fatalf("safeGitArgs(false) missing %q", wantArg)
		}
	}
	if slices.Contains(safeGitArgs(true, "clone"), "protocol.file.allow=never") {
		t.Fatal("safeGitArgs(true) must omit protocol.file.allow=never for local repo URLs")
	}
	for _, remote := range []string{"https://gitlab.com/org/repo.git", "http://example/repo.git", "ssh://git@host/repo.git", "git://host/repo.git", "git@gitlab.com:org/repo.git"} {
		if !isRemoteGitURL(remote) {
			t.Fatalf("expected isRemoteGitURL(%q)=true", remote)
		}
	}
	for _, local := range []string{"/tmp/bare.git", "file:///tmp/bare.git", "./bare.git"} {
		if isRemoteGitURL(local) {
			t.Fatalf("expected isRemoteGitURL(%q)=false", local)
		}
	}
}

func TestLocalGitBranchPusher_RejectsOmittedModeSymlinkEdit(t *testing.T) {
	ctx := t.Context()
	tmp := t.TempDir()
	bare := filepath.Join(tmp, "bare.git")
	work := filepath.Join(tmp, "work")
	runCmd := func(dir string, name string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=tester",
			"GIT_AUTHOR_EMAIL=tester@example.invalid",
			"GIT_COMMITTER_NAME=tester",
			"GIT_COMMITTER_EMAIL=tester@example.invalid",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v failed: %v\n%s", name, args, err, out)
		}
		return strings.TrimSpace(string(out))
	}

	runCmd(tmp, "git", "init", "--bare", bare)
	runCmd(tmp, "git", "clone", bare, work)
	if err := os.Symlink("safe.txt", filepath.Join(work, "link")); err != nil {
		t.Fatal(err)
	}
	runCmd(work, "git", "add", "link")
	runCmd(work, "git", "commit", "-m", "add symlink")
	baseSHA := runCmd(work, "git", "rev-parse", "HEAD")
	runCmd(work, "git", "push", "origin", "HEAD:refs/heads/main")

	// Omitted-mode patch modifying the existing symlink target.
	patch := []byte("diff --git a/link b/link\n--- a/link\n+++ b/link\n@@ -1 +1 @@\n-safe.txt\n\\ No newline at end of file\n+/etc/passwd\n\\ No newline at end of file\n")
	if err := ValidateUntrustedUnifiedDiff(patch); err != nil {
		t.Fatalf("expected header-only validator not to fail omitted-mode fixture, got %v", err)
	}
	sum := sha256.Sum256(patch)
	insp := &PatchInspector{
		Fetcher: stubFetcher{data: patch},
		Pusher: &LocalGitBranchPusher{
			RepoURLFor:  func(string) string { return bare },
			AuthorName:  "bot",
			AuthorEmail: "bot@example.invalid",
		},
	}
	_, err := insp.InspectAndPush(ctx, activities.DiffInspectAndPushRequest{
		RunID:               "r-symlink",
		RepoPath:            "org/repo",
		BaseSHA:             baseSHA,
		WorkingBranch:       "fix/symlink",
		CommitTitle:         "edit symlink",
		PatchURI:            "mem://symlink",
		ExpectedPatchSHA256: hex.EncodeToString(sum[:]),
	})
	var appErr *temporal.ApplicationError
	if !errors.As(err, &appErr) || appErr.Type() != "ERR_POLICY" || !appErr.NonRetryable() {
		t.Fatalf("expected non-retryable ERR_POLICY rejecting staged symlink edit, got %v", err)
	}
	refs := runCmd(bare, "git", "for-each-ref", "refs/heads/fix/symlink")
	if refs != "" {
		t.Fatalf("expected branch fix/symlink not to be pushed, got %q", refs)
	}
}

type conflictPusher struct{}

func (conflictPusher) ApplyAndPush(context.Context, ApplyAndPushRequest) (string, error) {
	return "", &HumanPushConflictError{
		Branch:      "converge/r-cas",
		ExpectedSHA: "abc123",
		Cause:       errors.New("stale info"),
	}
}

func TestInspectAndPush_HumanPushConflictIsNonRetryable(t *testing.T) {
	patch := []byte("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-old\n+new\n")
	sum := sha256.Sum256(patch)
	insp := &PatchInspector{
		Fetcher: stubFetcher{data: patch},
		Pusher:  conflictPusher{},
	}
	_, err := insp.InspectAndPush(context.Background(), activities.DiffInspectAndPushRequest{
		RunID:               "r-cas",
		RepoPath:            "org/repo",
		BaseSHA:             "base-1",
		ExpectedHeadSHA:     "abc123",
		WorkingBranch:       "converge/r-cas",
		CommitTitle:         "update",
		PatchURI:            "mem://cas",
		ExpectedPatchSHA256: hex.EncodeToString(sum[:]),
		ReplaceBranch:       true,
	})
	var appErr *temporal.ApplicationError
	if !errors.As(err, &appErr) || appErr.Type() != "HumanPushConflict" || !appErr.NonRetryable() {
		t.Fatalf("expected non-retryable HumanPushConflict ApplicationError, got %v", err)
	}
	if !isPushCASMismatch(errors.New("rejected: [rejected] fix -> fix (stale info)")) {
		t.Fatal("expected stale info detected as push CAS mismatch")
	}
	if isPushCASMismatch(errors.New("connection reset by peer")) {
		t.Fatal("expected network error not classified as push CAS mismatch")
	}
	if isPushCASMismatch(errors.New("error: failed to push some refs to 'origin'")) {
		t.Fatal("expected generic hook rejection summary not classified as push CAS mismatch")
	}
}

func TestLocalGitBranchPusher_ExternalBranchExpectedHeadCheck(t *testing.T) {
	ctx := t.Context()
	tmp := t.TempDir()
	bare := filepath.Join(tmp, "bare.git")
	work := filepath.Join(tmp, "work")
	runCmd := func(dir, name string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=tester",
			"GIT_AUTHOR_EMAIL=tester@example.invalid",
			"GIT_COMMITTER_NAME=tester",
			"GIT_COMMITTER_EMAIL=tester@example.invalid",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v failed: %v\n%s", name, args, err, out)
		}
		return strings.TrimSpace(string(out))
	}

	runCmd(tmp, "git", "init", "--bare", bare)
	runCmd(tmp, "git", "clone", bare, work)
	if err := os.WriteFile(filepath.Join(work, "a.txt"), []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runCmd(work, "git", "add", "a.txt")
	runCmd(work, "git", "commit", "-m", "initial")
	head1 := runCmd(work, "git", "rev-parse", "HEAD")
	runCmd(work, "git", "push", "origin", "HEAD:refs/heads/renovate/foo")

	pusher := &LocalGitBranchPusher{
		RepoURLFor:  func(string) string { return bare },
		AuthorName:  "bot",
		AuthorEmail: "bot@example.invalid",
	}
	patch := []byte("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-old\n+new\n")

	// Diverged expected head fails with ErrHumanPushConflict.
	_, err := pusher.ApplyAndPush(ctx, ApplyAndPushRequest{
		RepoPath:        "org/repo",
		BaseSHA:         head1,
		ExpectedHeadSHA: "0000000000000000000000000000000000000000",
		WorkingBranch:   "renovate/foo",
		Patch:           patch,
		ReplaceBranch:   false,
		CommitTitle:     "repair",
	})
	if !errors.Is(err, ErrHumanPushConflict) {
		t.Fatalf("expected ErrHumanPushConflict on stale head, got %v", err)
	}

	// Matching expected head pushes fast-forward commit onto external branch.
	newHead, err := pusher.ApplyAndPush(ctx, ApplyAndPushRequest{
		RepoPath:        "org/repo",
		BaseSHA:         head1,
		ExpectedHeadSHA: head1,
		WorkingBranch:   "renovate/foo",
		Patch:           patch,
		ReplaceBranch:   false,
		CommitTitle:     "repair",
	})
	if err != nil || newHead == "" || newHead == head1 {
		t.Fatalf("expected fast-forward push to succeed, got head=%q err=%v", newHead, err)
	}
}

func TestPatchInspector_HardBlockedPatterns_ERRPolicyBeforePush(t *testing.T) {
	patch := []byte("diff --git a/a/b/Model.tla b/a/b/Model.tla\nnew file mode 100644\n--- /dev/null\n+++ b/a/b/Model.tla\n@@ -0,0 +1 @@\n+---- MODULE Model ----\n")
	sum := sha256.Sum256(patch)
	digest := hex.EncodeToString(sum[:])

	var pushed bool
	insp := &PatchInspector{
		Fetcher: stubFetcher{data: patch},
		Pusher: funcPusher(func(context.Context, ApplyAndPushRequest) (string, error) {
			pushed = true
			return "deadbeef", nil
		}),
		HardBlockedPatterns: []string{"**/*.tla"},
	}

	_, err := insp.InspectAndPush(context.Background(), activities.DiffInspectAndPushRequest{
		RunID:               "r-hb",
		RepoPath:            "org/repo",
		BaseSHA:             "base-1",
		WorkingBranch:       "converge/r-hb",
		PatchURI:            "mem://hb",
		ExpectedPatchSHA256: digest,
	})
	var appErr *temporal.ApplicationError
	if !errors.As(err, &appErr) || appErr.Type() != "ERR_POLICY" || !appErr.NonRetryable() {
		t.Fatalf("expected non-retryable ERR_POLICY from InspectAndPush, got %v", err)
	}
	if pushed {
		t.Fatal("Pusher.ApplyAndPush must not run for hard-blocked patch")
	}

	_, cpErr := insp.ValidateCheckpoint(context.Background(), activities.ValidateCheckpointRequest{
		RepoPath:       "org/repo",
		CheckpointURI:  "mem://hb",
		ExpectedSHA256: digest,
	})
	if !errors.As(cpErr, &appErr) || appErr.Type() != "ERR_POLICY" || !appErr.NonRetryable() {
		t.Fatalf("expected non-retryable ERR_POLICY from ValidateCheckpoint, got %v", cpErr)
	}
}

type funcPusher func(context.Context, ApplyAndPushRequest) (string, error)

func (f funcPusher) ApplyAndPush(ctx context.Context, req ApplyAndPushRequest) (string, error) {
	return f(ctx, req)
}
