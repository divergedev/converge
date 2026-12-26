package sandbox

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/driver"
)

const defaultMaxTarballBytes int64 = 64 << 20

var (
	// ErrArchiveUnsafe indicates a tarball contained traversal segments, absolute paths,
	// or disallowed special file types such as symlinks or hardlinks.
	ErrArchiveUnsafe = errors.New("unsafe archive entry")
	// ErrArchiveTooLarge indicates an archive exceeded the configured byte ceiling.
	ErrArchiveTooLarge = errors.New("archive exceeds maximum size")
)

var forbiddenEnvPrefixes = []string{
	"GIT_",
	"GITHUB_",
	"GITLAB_",
	"AWS_",
	"GOOGLE_",
	"GCP_",
	"OPENAI_",
	"ANTHROPIC_",
	"GEMINI_",
	"CONVERGE_",
}

var forbiddenEnvSubstrings = []string{
	"TOKEN",
	"SECRET",
	"PASSWORD",
	"API_KEY",
}

// ScrubbedEnv strips host credentials, tokens, cloud keys, and provider variables
// from base and applies extra variables in deterministic key order.
func ScrubbedEnv(base []string, extra map[string]string) []string {
	kept := make(map[string]string)
	for _, entry := range base {
		k, v, ok := strings.Cut(entry, "=")
		if !ok || k == "" {
			continue
		}
		if isSensitiveEnvKey(k) {
			continue
		}
		kept[k] = v
	}
	for k, v := range extra {
		if k != "" {
			kept[k] = v
		}
	}

	keys := make([]string, 0, len(kept))
	for k := range kept {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+kept[k])
	}
	return out
}

func isSensitiveEnvKey(key string) bool {
	upper := strings.ToUpper(key)
	for _, sub := range forbiddenEnvSubstrings {
		if strings.Contains(upper, sub) {
			return true
		}
	}
	for _, pref := range forbiddenEnvPrefixes {
		if strings.HasPrefix(upper, pref) {
			return true
		}
	}
	return false
}

// ExtractTarGzSafe unpacks a gzipped tar stream into dstDir while blocking traversal,
// symlinks/hardlinks/devices, and uncompressed payloads exceeding maxTotalBytes.
func ExtractTarGzSafe(r io.Reader, dstDir string, maxTotalBytes int64) error {
	if maxTotalBytes <= 0 {
		maxTotalBytes = defaultMaxTarballBytes
	}
	absDst, err := filepath.Abs(dstDir)
	if err != nil {
		return fmt.Errorf("resolve target dir: %w", err)
	}
	if err := os.MkdirAll(absDst, 0o755); err != nil {
		return fmt.Errorf("create target dir: %w", err)
	}

	gz, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("open gzip stream: %w", err)
	}
	defer func() { _ = gz.Close() }()

	tr := tar.NewReader(gz)
	var totalBytes int64

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar header: %w", err)
		}
		if hdr.Typeflag == tar.TypeXGlobalHeader || hdr.Typeflag == tar.TypeXHeader {
			continue
		}

		name := strings.ReplaceAll(hdr.Name, `\`, `/`)
		if strings.HasPrefix(name, "/") {
			return fmt.Errorf("%w: absolute path %q", ErrArchiveUnsafe, hdr.Name)
		}
		for _, seg := range strings.Split(name, "/") {
			if seg == ".." {
				return fmt.Errorf("%w: path traversal in %q", ErrArchiveUnsafe, hdr.Name)
			}
		}

		rel := filepath.Clean(filepath.FromSlash(name))
		if rel == "." {
			continue
		}
		target := filepath.Join(absDst, rel)
		relCheck, err := filepath.Rel(absDst, target)
		if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
			return fmt.Errorf("%w: entry escapes destination %q", ErrArchiveUnsafe, hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if hdr.Size < 0 || totalBytes+hdr.Size > maxTotalBytes {
				return ErrArchiveTooLarge
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			mode := os.FileMode(hdr.Mode) & 0o777
			if mode == 0 {
				mode = 0o644
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
			if err != nil {
				return err
			}
			remaining := maxTotalBytes - totalBytes
			n, copyErr := io.Copy(f, io.LimitReader(tr, remaining+1))
			closeErr := f.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
			if n > remaining {
				return ErrArchiveTooLarge
			}
			totalBytes += n
		default:
			return fmt.Errorf("%w: disallowed tar entry type %q for %q", ErrArchiveUnsafe, hdr.Typeflag, hdr.Name)
		}
	}
	return nil
}

// CommandSandboxConfig configures a local zero-credential process sandbox executor.
type CommandSandboxConfig struct {
	Drivers         *driver.Registry
	EgressBaseURL   string
	NonceLookup     func(runID string) (string, bool)
	HTTPClient      *http.Client
	MaxTarballBytes int64
	Shell           string
}

// CommandSandboxExecutor implements converge.SandboxExecutor locally in an isolated temp worktree
// with credential-scrubbed child environments and HTTP signed-URL tarball/patch I/O.
type CommandSandboxExecutor struct {
	drivers         *driver.Registry
	egressBaseURL   string
	nonceLookup     func(runID string) (string, bool)
	client          *http.Client
	maxTarballBytes int64
	shell           string
}

// NewCommandSandboxExecutor constructs a CommandSandboxExecutor with safe defaults.
func NewCommandSandboxExecutor(cfg CommandSandboxConfig) *CommandSandboxExecutor {
	regs := cfg.Drivers
	if regs == nil {
		regs = driver.DefaultRegistry()
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	maxBytes := cfg.MaxTarballBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxTarballBytes
	}
	sh := strings.TrimSpace(cfg.Shell)
	if sh == "" {
		sh = "/bin/sh"
	}
	return &CommandSandboxExecutor{
		drivers:         regs,
		egressBaseURL:   strings.TrimRight(strings.TrimSpace(cfg.EgressBaseURL), "/"),
		nonceLookup:     cfg.NonceLookup,
		client:          hc,
		maxTarballBytes: maxBytes,
		shell:           sh,
	}
}

type sandboxMetaArtifact struct {
	RunID      string              `json:"runId"`
	RepoPath   string              `json:"repoPath"`
	BaseSHA    string              `json:"baseSha"`
	ExitCode   int                 `json:"exitCode"`
	DurationMS int64               `json:"durationMs"`
	Usage      driver.UsageSummary `json:"usage"`
}

// Execute downloads the sanitized source tarball, runs the configured codemod/builder with
// scrubbed environment variables, and uploads only unified patch + metadata artifacts.
func (e *CommandSandboxExecutor) Execute(ctx context.Context, req converge.SandboxRequest) (converge.SandboxResult, error) {
	if strings.TrimSpace(req.TarballURL) == "" {
		return converge.SandboxResult{}, errors.New("sandbox request requires TarballURL")
	}

	tmpDir, err := os.MkdirTemp("", "converge-sb-*")
	if err != nil {
		return converge.SandboxResult{}, fmt.Errorf("create sandbox temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	workDir := filepath.Join(tmpDir, "work")
	if err := e.downloadAndExtractTarball(ctx, req.TarballURL, workDir); err != nil {
		return converge.SandboxResult{}, err
	}
	if err := initBaselineRepo(ctx, workDir); err != nil {
		return converge.SandboxResult{}, fmt.Errorf("init baseline git index: %w", err)
	}

	argv, err := e.buildCommand(req)
	if err != nil {
		return converge.SandboxResult{}, err
	}

	extraEnv := map[string]string{
		"GIT_TERMINAL_PROMPT": "0",
		"CONVERGE_RUN_ID":     req.RunID,
	}
	if e.egressBaseURL != "" && e.nonceLookup != nil {
		if nonce, ok := e.nonceLookup(req.RunID); ok && nonce != "" {
			extraEnv["CONVERGE_EGRESS_URL"] = e.egressBaseURL
			extraEnv["CONVERGE_EGRESS_TOKEN"] = nonce
		}
	}

	started := time.Now()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = workDir
	cmd.Env = ScrubbedEnv(os.Environ(), extraEnv)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	runErr := cmd.Run()
	durationMS := time.Since(started).Milliseconds()
	exitCode := 0
	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			return converge.SandboxResult{DurationMS: durationMS}, fmt.Errorf("execute sandbox command: %w", runErr)
		}
	}

	usage, _ := driver.ParseStreamJSONUsage(&stdout)
	res := converge.SandboxResult{
		ExitCode:   exitCode,
		DurationMS: durationMS,
	}
	if exitCode != 0 {
		return res, nil
	}

	patchBytes, err := captureGitDiff(ctx, workDir)
	if err != nil {
		return res, fmt.Errorf("capture sandbox diff: %w", err)
	}
	patchSum := sha256.Sum256(patchBytes)
	res.PatchSHA256 = hex.EncodeToString(patchSum[:])

	metaBytes, err := json.Marshal(sandboxMetaArtifact{
		RunID:      req.RunID,
		RepoPath:   req.RepoPath,
		BaseSHA:    req.BaseSHA,
		ExitCode:   exitCode,
		DurationMS: durationMS,
		Usage:      usage,
	})
	if err != nil {
		return res, fmt.Errorf("marshal sandbox metadata: %w", err)
	}

	if strings.TrimSpace(req.UploadPatchURL) != "" {
		if err := e.putArtifact(ctx, req.UploadPatchURL, patchBytes); err != nil {
			return res, fmt.Errorf("upload patch artifact: %w", err)
		}
		res.PatchURI = artifactRefOrURLKey(req.UploadPatchRef, req.UploadPatchURL)
	}
	if strings.TrimSpace(req.UploadMetaURL) != "" {
		if err := e.putArtifact(ctx, req.UploadMetaURL, metaBytes); err != nil {
			return res, fmt.Errorf("upload meta artifact: %w", err)
		}
		res.MetaURI = artifactRefOrURLKey(req.UploadMetaRef, req.UploadMetaURL)
	}
	return res, nil
}

func (e *CommandSandboxExecutor) downloadAndExtractTarball(ctx context.Context, rawURL, workDir string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return fmt.Errorf("build tarball request: %w", err)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return fmt.Errorf("download tarball: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download tarball HTTP %d", resp.StatusCode)
	}
	return ExtractTarGzSafe(resp.Body, workDir, e.maxTarballBytes)
}

func (e *CommandSandboxExecutor) buildCommand(req converge.SandboxRequest) ([]string, error) {
	if req.CodemodOnly {
		if strings.TrimSpace(req.Command) == "" {
			return nil, errors.New("codemod sandbox requires non-empty Command")
		}
		return []string{e.shell, "-c", req.Command}, nil
	}
	drv, ok := e.drivers.Get(req.Driver)
	if !ok {
		return nil, fmt.Errorf("unknown builder driver %q", req.Driver)
	}
	if strict, ok := drv.(driver.StrictDriver); ok {
		return strict.BuildArgs(req.Model, req.Command)
	}
	argv := drv.BuildInvocation(req.Model, req.Command)
	if len(argv) == 0 {
		return nil, fmt.Errorf("builder driver %q produced empty invocation", req.Driver)
	}
	return argv, nil
}

func (e *CommandSandboxExecutor) putArtifact(ctx context.Context, uploadURL string, data []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, uploadURL, bytes.NewReader(data))
	if err != nil {
		return err
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func initBaselineRepo(ctx context.Context, workDir string) error {
	for _, args := range [][]string{
		{"init", "-q"},
		{"add", "-A"},
		{"-c", "user.name=baseline", "-c", "user.email=baseline@example.invalid", "commit", "-q", "--allow-empty", "-m", "baseline"},
	} {
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = workDir
		cmd.Env = ScrubbedEnv(os.Environ(), map[string]string{
			"GIT_TERMINAL_PROMPT": "0",
			"GIT_AUTHOR_NAME":     "baseline",
			"GIT_COMMITTER_NAME":  "baseline",
			"GIT_AUTHOR_EMAIL":    "baseline@example.invalid",
			"GIT_COMMITTER_EMAIL": "baseline@example.invalid",
		})
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("git %v: %w (%s)", args, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func captureGitDiff(ctx context.Context, workDir string) ([]byte, error) {
	mark := exec.CommandContext(ctx, "git", "add", "-N", ".")
	mark.Dir = workDir
	mark.Env = ScrubbedEnv(os.Environ(), map[string]string{"GIT_TERMINAL_PROMPT": "0"})
	if out, err := mark.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("git add -N: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	diffCmd := exec.CommandContext(ctx, "git", "diff", "HEAD")
	diffCmd.Dir = workDir
	diffCmd.Env = ScrubbedEnv(os.Environ(), map[string]string{"GIT_TERMINAL_PROMPT": "0"})
	var stdout, stderr bytes.Buffer
	diffCmd.Stdout = &stdout
	diffCmd.Stderr = &stderr
	if err := diffCmd.Run(); err != nil {
		return nil, fmt.Errorf("git diff HEAD: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

func artifactRefOrURLKey(canonicalRef, uploadURL string) string {
	if ref := strings.TrimSpace(canonicalRef); ref != "" {
		return ref
	}
	return relativeObjectKey(uploadURL)
}

func relativeObjectKey(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return strings.TrimPrefix(rawURL, "/")
	}
	return strings.TrimPrefix(u.Path, "/")
}
