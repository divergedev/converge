package inspector

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
	"go.temporal.io/sdk/temporal"
)

const defaultMaxPatchBytes int64 = 10 * 1024 * 1024

// ErrPatchTooLarge indicates that a fetched patch exceeded MaxPatchBytes.
var ErrPatchTooLarge = errors.New("patch exceeds maximum allowed size")

// DefaultDiffContentRules returns guard rules that detect newly added linter,
// type-checker, and coverage suppression directives inside untrusted patches.
func DefaultDiffContentRules() []converge.DiffContentRule {
	return []converge.DiffContentRule{
		{
			Name:             "go_nolint",
			FileGlob:         "*",
			AddedLinePattern: regexp.MustCompile(`//\s*nolint\b`),
		},
		{
			Name:             "ts_ignore",
			FileGlob:         "*",
			AddedLinePattern: regexp.MustCompile(`@ts-(ignore|expect-error)\b`),
		},
		{
			Name:             "eslint_disable",
			FileGlob:         "*",
			AddedLinePattern: regexp.MustCompile(`eslint-disable`),
		},
		{
			Name:             "python_noqa",
			FileGlob:         "*",
			AddedLinePattern: regexp.MustCompile(`#\s*noqa\b`),
		},
		{
			Name:             "python_type_ignore",
			FileGlob:         "*",
			AddedLinePattern: regexp.MustCompile(`#\s*type:\s*ignore\b`),
		},
		{
			Name:             "python_no_cover",
			FileGlob:         "*",
			AddedLinePattern: regexp.MustCompile(`#\s*pragma:\s*no\s+cover\b`),
		},
		{
			Name:             "go_mod_replace",
			FileGlob:         "go.mod",
			AddedLinePrefix:  "replace ",
			AddedLinePattern: regexp.MustCompile(`^replace\s*\(`),
		},
		{
			Name:             "go_test_skip",
			FileGlob:         "*_test.go",
			AddedLinePattern: regexp.MustCompile(`\b[tb]\.Skip(?:f|Now)?\s*\(`),
		},
		{
			Name:             "js_test_skip",
			FileGlob:         "*.test.*",
			AddedLinePattern: regexp.MustCompile(`\.(?:skip|only)\s*\(|\bx(?:it|test|describe)\s*\(`),
		},
		{
			Name:             "js_spec_skip",
			FileGlob:         "*.spec.*",
			AddedLinePattern: regexp.MustCompile(`\.(?:skip|only)\s*\(|\bx(?:it|test|describe)\s*\(`),
		},
	}
}

// ExtractChangedFiles parses unified diff headers to collect every created, modified,
// deleted, or renamed repository-relative path in deterministic sorted order.
func ExtractChangedFiles(diff []byte) []string {
	seen := make(map[string]struct{})
	addPath := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || raw == "/dev/null" {
			return
		}
		if idx := strings.IndexByte(raw, '\t'); idx >= 0 {
			raw = raw[:idx]
		}
		raw = strings.Trim(raw, `"`)
		raw = strings.TrimPrefix(raw, "a/")
		raw = strings.TrimPrefix(raw, "b/")
		clean := path.Clean(strings.TrimSpace(raw))
		if clean == "." || clean == "" || clean == "/dev/null" {
			return
		}
		seen[clean] = struct{}{}
	}

	for _, rawLine := range bytes.Split(diff, []byte{'\n'}) {
		line := strings.TrimRight(string(rawLine), "\r")
		switch {
		case strings.HasPrefix(line, "diff --git "):
			fields := strings.Fields(strings.TrimPrefix(line, "diff --git "))
			if len(fields) >= 2 {
				addPath(fields[0])
				addPath(fields[1])
			}
		case strings.HasPrefix(line, "--- "):
			addPath(strings.TrimPrefix(line, "--- "))
		case strings.HasPrefix(line, "+++ "):
			addPath(strings.TrimPrefix(line, "+++ "))
		case strings.HasPrefix(line, "rename from "):
			addPath(strings.TrimPrefix(line, "rename from "))
		case strings.HasPrefix(line, "rename to "):
			addPath(strings.TrimPrefix(line, "rename to "))
		}
	}

	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// PatchFetcher downloads raw unified diff bytes from a signed object URL or store URI.
type PatchFetcher interface {
	FetchPatch(ctx context.Context, uri string, maxBytes int64) ([]byte, error)
}

// ApplyAndPushRequest contains the verified patch to apply against BaseSHA and push.
type ApplyAndPushRequest struct {
	RepoPath        string
	BaseSHA         string
	ExpectedHeadSHA string
	WorkingBranch   string
	Patch           []byte
	CommitTitle     string
}

// BranchPusher applies an inspected patch outside the builder sandbox and pushes it.
type BranchPusher interface {
	ApplyAndPush(ctx context.Context, req ApplyAndPushRequest) (headSHA string, err error)
}

// PatchInspector implements activities.DiffInspector by fetching patches out-of-band,
// checking protected paths and diff content rules, and delegating clean pushes.
type PatchInspector struct {
	Fetcher             PatchFetcher
	Pusher              BranchPusher
	ExtraProtectedPaths []string
	// ImmutablePrefixes blocks any modification, addition, or deletion of files
	// beneath the specified relative directory prefixes at arbitrary nesting depth.
	ImmutablePrefixes   []string
	DiffRules           []converge.DiffContentRule
	BlockOnDiffRuleHits bool
	MaxPatchBytes       int64
	RequirePatchSHA256  bool
}

// VerifyPatchSHA256 checks that patch matches expectedHex (a 64-character hex SHA-256 digest).
// When expectedHex is empty, it fails closed with non-retryable ERR_INTEGRITY if required is true,
// and succeeds otherwise. Any non-empty expectedHex is always strictly verified.
func VerifyPatchSHA256(patch []byte, expectedHex string, required bool) error {
	trimmed := strings.ToLower(strings.TrimSpace(expectedHex))
	if trimmed == "" {
		if required {
			return temporal.NewNonRetryableApplicationError(
				"missing expected patch sha256 digest",
				"ERR_INTEGRITY",
				nil,
			)
		}
		return nil
	}
	expectedBytes, err := hex.DecodeString(trimmed)
	if err != nil || len(expectedBytes) != sha256.Size {
		return temporal.NewNonRetryableApplicationError(
			fmt.Sprintf("malformed expected patch sha256 digest %q", expectedHex),
			"ERR_INTEGRITY",
			nil,
		)
	}
	actual := sha256.Sum256(patch)
	if subtle.ConstantTimeCompare(actual[:], expectedBytes) != 1 {
		return temporal.NewNonRetryableApplicationError(
			fmt.Sprintf("patch sha256 mismatch: got %x, expected %s", actual, trimmed),
			"ERR_INTEGRITY",
			nil,
		)
	}
	return nil
}

// InspectAndPush downloads, checks, applies, and pushes the sandbox's output patch.
func (p *PatchInspector) InspectAndPush(ctx context.Context, req activities.DiffInspectAndPushRequest) (activities.DiffInspectAndPushResult, error) {
	if p.Fetcher == nil || p.Pusher == nil {
		return activities.DiffInspectAndPushResult{}, temporal.NewNonRetryableApplicationError(
			"patch inspector requires both Fetcher and Pusher",
			"ERR_CONFIG",
			nil,
		)
	}
	maxBytes := p.MaxPatchBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxPatchBytes
	}

	patch, err := p.Fetcher.FetchPatch(ctx, req.PatchURI, maxBytes)
	if err != nil {
		return activities.DiffInspectAndPushResult{}, err
	}
	if int64(len(patch)) > maxBytes {
		return activities.DiffInspectAndPushResult{}, fmt.Errorf("%w: %d > %d", ErrPatchTooLarge, len(patch), maxBytes)
	}
	if err := VerifyPatchSHA256(patch, req.ExpectedPatchSHA256, p.RequirePatchSHA256); err != nil {
		return activities.DiffInspectAndPushResult{}, err
	}
	if len(bytes.TrimSpace(patch)) == 0 {
		return activities.DiffInspectAndPushResult{EmptyDiff: true}, nil
	}

	files := ExtractChangedFiles(patch)
	normImmutable := normalizeImmutablePrefixes(p.ImmutablePrefixes)
	extraProtected := append([]string(nil), p.ExtraProtectedPaths...)
	extraProtected = append(extraProtected, normImmutable...)
	protectedHits := converge.CheckProtectedPaths(files, extraProtected)
	diffHits := converge.CheckDiffContent(patch, p.DiffRules)

	ruleHits := make([]string, 0, len(diffHits))
	for _, h := range diffHits {
		ruleHits = append(ruleHits, h.Rule+":"+h.File)
	}
	immutableHits := checkImmutablePrefixes(files, normImmutable)
	for _, hit := range immutableHits {
		ruleHits = append(ruleHits, "immutable_prefix:"+hit)
	}

	res := activities.DiffInspectAndPushResult{
		TouchedProtectedPaths: len(protectedHits) > 0,
		ProtectedHits:         protectedHits,
		DiffRuleHits:          ruleHits,
		ChangedFilesCount:     len(files),
	}

	if len(immutableHits) > 0 || (p.BlockOnDiffRuleHits && len(ruleHits) > 0) {
		return res, temporal.NewNonRetryableApplicationError(
			fmt.Sprintf("patch blocked by diff content policy rules: %s", strings.Join(ruleHits, ", ")),
			"ERR_POLICY",
			nil,
		)
	}

	title := strings.TrimSpace(req.CommitTitle)
	if title == "" {
		title = fmt.Sprintf("converge: apply verified patch for %s", req.RunID)
	}
	headSHA, err := p.Pusher.ApplyAndPush(ctx, ApplyAndPushRequest{
		RepoPath:        req.RepoPath,
		BaseSHA:         req.BaseSHA,
		ExpectedHeadSHA: req.ExpectedHeadSHA,
		WorkingBranch:   req.WorkingBranch,
		Patch:           patch,
		CommitTitle:     title,
	})
	if err != nil {
		return res, err
	}
	res.HeadSHA = headSHA
	return res, nil
}

// LocalGitBranchPusher clones the repository into an isolated temp directory, checks out
// BaseSHA, applies the verified patch, commits with configured bot identity, and pushes.
type LocalGitBranchPusher struct {
	RepoURLFor     func(repoPath string) string
	AuthorName     string
	AuthorEmail    string
	HTTPAuthHeader string
}

// ApplyAndPush applies req.Patch onto req.BaseSHA and pushes to req.WorkingBranch.
func (l *LocalGitBranchPusher) ApplyAndPush(ctx context.Context, req ApplyAndPushRequest) (string, error) {
	if l.RepoURLFor == nil {
		return "", errors.New("RepoURLFor resolver not configured")
	}
	repoURL := strings.TrimSpace(l.RepoURLFor(req.RepoPath))
	if repoURL == "" {
		return "", fmt.Errorf("empty repository URL for %q", req.RepoPath)
	}
	if strings.TrimSpace(req.BaseSHA) == "" || strings.TrimSpace(req.WorkingBranch) == "" {
		return "", errors.New("BaseSHA and WorkingBranch are required")
	}

	authorName := l.AuthorName
	if authorName == "" {
		authorName = "converge-bot"
	}
	authorEmail := l.AuthorEmail
	if authorEmail == "" {
		authorEmail = "converge-bot@example.invalid"
	}

	tmpDir, err := os.MkdirTemp("", "converge-push-*")
	if err != nil {
		return "", fmt.Errorf("create temp clone dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	if err := runGit(ctx, "", nil, authorName, authorEmail, l.HTTPAuthHeader, "clone", "--no-tags", repoURL, tmpDir); err != nil {
		return "", fmt.Errorf("git clone: %w", err)
	}
	if err := runGit(ctx, tmpDir, nil, authorName, authorEmail, "", "checkout", req.BaseSHA); err != nil {
		return "", fmt.Errorf("git checkout %s: %w", req.BaseSHA, err)
	}
	if err := runGit(ctx, tmpDir, req.Patch, authorName, authorEmail, "", "apply", "--index", "-"); err != nil {
		return "", fmt.Errorf("git apply: %w", err)
	}
	if err := runGit(ctx, tmpDir, nil, authorName, authorEmail, "",
		"-c", "user.name="+authorName,
		"-c", "user.email="+authorEmail,
		"commit", "-m", req.CommitTitle,
	); err != nil {
		return "", fmt.Errorf("git commit: %w", err)
	}
	refSpec := "HEAD:refs/heads/" + strings.TrimPrefix(req.WorkingBranch, "refs/heads/")
	if err := runGit(ctx, tmpDir, nil, authorName, authorEmail, l.HTTPAuthHeader, "push", "origin", refSpec); err != nil {
		return "", fmt.Errorf("git push %s: %w", refSpec, err)
	}

	out, err := runGitOutput(ctx, tmpDir, authorName, authorEmail, "", "rev-parse", "HEAD")
	if err != nil {
		return "", fmt.Errorf("git rev-parse HEAD: %w", err)
	}
	return strings.TrimSpace(out), nil
}

func runGit(ctx context.Context, dir string, stdin []byte, authorName, authorEmail, httpAuthHeader string, args ...string) error {
	cmd := exec.CommandContext(ctx, "git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	cmd.Env = gitEnv(authorName, authorEmail, httpAuthHeader)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func runGitOutput(ctx context.Context, dir, authorName, authorEmail, httpAuthHeader string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Env = gitEnv(authorName, authorEmail, httpAuthHeader)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func gitEnv(authorName, authorEmail, httpAuthHeader string) []string {
	env := append(os.Environ(),
		"GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME="+authorName,
		"GIT_COMMITTER_NAME="+authorName,
		"GIT_AUTHOR_EMAIL="+authorEmail,
		"GIT_COMMITTER_EMAIL="+authorEmail,
	)
	if auth := strings.TrimSpace(httpAuthHeader); auth != "" {
		env = append(env,
			"GIT_CONFIG_COUNT=1",
			"GIT_CONFIG_KEY_0=http.extraheader",
			"GIT_CONFIG_VALUE_0=Authorization: "+auth,
		)
	}
	return env
}

func normalizeImmutablePrefixes(prefixes []string) []string {
	var out []string
	for _, raw := range prefixes {
		p := strings.TrimLeft(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/"), "/")
		if p == "" {
			continue
		}
		if !strings.HasSuffix(p, "/") {
			p += "/"
		}
		out = append(out, p)
	}
	return out
}

func checkImmutablePrefixes(changedFiles, prefixes []string) []string {
	if len(changedFiles) == 0 || len(prefixes) == 0 {
		return nil
	}
	var hits []string
	for _, raw := range changedFiles {
		clean := strings.TrimLeft(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/"), "/")
		lower := strings.ToLower(clean)
		for _, pref := range prefixes {
			lowerPref := strings.ToLower(pref)
			if strings.HasPrefix(lower, lowerPref) || lower == strings.TrimSuffix(lowerPref, "/") {
				hits = append(hits, clean)
				break
			}
		}
	}
	return hits
}
