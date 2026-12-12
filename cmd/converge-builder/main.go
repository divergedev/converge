// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package main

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
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/driver"
)

const (
	defaultMaxArchiveBytes      int64 = 128 << 20
	defaultMaxUncompressedBytes int64 = 256 << 20
	defaultWorkspaceDir               = "/workspace"
	defaultOutDir                     = "/work/out"
	defaultTerminationLog             = "/dev/termination-log"
)

type builderConfig struct {
	RunID          string
	BaseSHA        string
	WorkspaceDir   string
	OutDir         string
	TerminationLog string
	SecretsDir     string
	TarballURL     string
	UploadPatchURL string
	UploadMetaURL  string
	CodemodOnly    bool
	Driver         string
	Model          string
	Command        string
	EgressURL      string
	EgressToken    string
}

type builderMeta struct {
	RunID       string              `json:"runId"`
	BaseSHA     string              `json:"baseSha,omitempty"`
	Driver      string              `json:"driver,omitempty"`
	Model       string              `json:"model,omitempty"`
	CodemodOnly bool                `json:"codemodOnly"`
	ExitCode    int                 `json:"exitCode"`
	PatchSHA256 string              `json:"patchSha256"`
	PatchBytes  int                 `json:"patchBytes"`
	DurationMS  int64               `json:"durationMs"`
	Usage       driver.UsageSummary `json:"usage,omitempty"`
}

type terminationRecord struct {
	ExitCode    int    `json:"exitCode"`
	PatchSHA256 string `json:"patchSha256,omitempty"`
	MetaSHA256  string `json:"metaSha256,omitempty"`
}

func main() {
	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "converge-builder config error: %v\n", err)
		os.Exit(2)
	}
	exitCode, err := runBuilder(context.Background(), cfg, &http.Client{Timeout: 5 * time.Minute}, driver.DefaultRegistry())
	if err != nil {
		fmt.Fprintf(os.Stderr, "converge-builder failed: %v\n", err)
		if exitCode == 0 {
			exitCode = 1
		}
	}
	if exitCode != 0 {
		os.Exit(exitCode)
	}
}

func loadConfig(getenv func(string) string) (builderConfig, error) {
	secretsDir := strings.TrimSpace(getenv("DIVERGE_SECRETS_DIR"))
	readSecret := func(filename, envKey string) string {
		if secretsDir != "" {
			if root, err := os.OpenRoot(secretsDir); err == nil {
				defer func() { _ = root.Close() }()
				if f, err := root.Open(filename); err == nil {
					raw, readErr := io.ReadAll(io.LimitReader(f, 64<<10))
					_ = f.Close()
					if readErr == nil {
						if val := strings.TrimSpace(string(raw)); val != "" {
							return val
						}
					}
				}
			}
		}
		return strings.TrimSpace(getenv(envKey))
	}

	workspace := strings.TrimSpace(getenv("DIVERGE_WORKSPACE"))
	if workspace == "" {
		workspace = defaultWorkspaceDir
	}
	outDir := strings.TrimSpace(getenv("DIVERGE_OUT_DIR"))
	if outDir == "" {
		outDir = defaultOutDir
	}
	termLog := strings.TrimSpace(getenv("DIVERGE_TERMINATION_LOG"))
	if termLog == "" {
		termLog = defaultTerminationLog
	}

	codemodRaw := strings.ToLower(strings.TrimSpace(getenv("CONVERGE_CODEMOD_ONLY")))
	codemodOnly := codemodRaw == "true" || codemodRaw == "1" || codemodRaw == "yes"

	cfg := builderConfig{
		RunID:          strings.TrimSpace(getenv("CONVERGE_RUN_ID")),
		BaseSHA:        firstNonEmpty(getenv("DIVERGE_BASE_SHA"), getenv("CONVERGE_BASE_SHA")),
		WorkspaceDir:   workspace,
		OutDir:         outDir,
		TerminationLog: termLog,
		SecretsDir:     secretsDir,
		TarballURL:     readSecret("tarball_url", "DIVERGE_TARBALL_URL"),
		UploadPatchURL: readSecret("upload_patch_url", "DIVERGE_UPLOAD_PATCH_URL"),
		UploadMetaURL:  readSecret("upload_meta_url", "DIVERGE_UPLOAD_META_URL"),
		CodemodOnly:    codemodOnly,
		Driver:         strings.TrimSpace(getenv("CONVERGE_DRIVER")),
		Model:          strings.TrimSpace(getenv("CONVERGE_MODEL")),
		Command:        strings.TrimSpace(getenv("CONVERGE_COMMAND")),
		EgressURL:      strings.TrimSpace(getenv("CONVERGE_EGRESS_URL")),
		EgressToken:    readSecret("CONVERGE_EGRESS_TOKEN", "CONVERGE_EGRESS_TOKEN"),
	}

	if err := validateHTTPURL(cfg.TarballURL); err != nil {
		return builderConfig{}, fmt.Errorf("invalid tarball URL: %w", err)
	}
	if err := validateHTTPURL(cfg.UploadPatchURL); err != nil {
		return builderConfig{}, fmt.Errorf("invalid upload patch URL: %w", err)
	}
	if cfg.UploadMetaURL != "" {
		if err := validateHTTPURL(cfg.UploadMetaURL); err != nil {
			return builderConfig{}, fmt.Errorf("invalid upload meta URL: %w", err)
		}
	}
	if cfg.Command == "" {
		return builderConfig{}, errors.New("CONVERGE_COMMAND is required")
	}
	return cfg, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func validateHTTPURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("must be a valid HTTP(S) URL")
	}
	return nil
}

func runBuilder(ctx context.Context, cfg builderConfig, hc *http.Client, reg *driver.Registry) (int, error) {
	if hc == nil {
		hc = &http.Client{Timeout: 5 * time.Minute}
	}
	if reg == nil {
		reg = driver.DefaultRegistry()
	}

	started := time.Now()
	if err := os.MkdirAll(cfg.WorkspaceDir, 0o750); err != nil {
		return 1, fmt.Errorf("create workspace dir: %w", err)
	}
	if err := os.MkdirAll(cfg.OutDir, 0o750); err != nil {
		return 1, fmt.Errorf("create output dir: %w", err)
	}

	archiveBytes, err := downloadBytes(ctx, hc, cfg.TarballURL, defaultMaxArchiveBytes)
	if err != nil {
		return 1, fmt.Errorf("download baseline tarball: %w", err)
	}
	if err := extractTarGz(archiveBytes, cfg.WorkspaceDir); err != nil {
		return 1, fmt.Errorf("extract baseline tarball: %w", err)
	}
	if err := initBaselineGit(ctx, cfg.WorkspaceDir); err != nil {
		return 1, fmt.Errorf("init baseline git: %w", err)
	}

	args, err := buildWorkloadArgs(cfg, reg)
	if err != nil {
		return 2, err
	}

	var stdoutBuf bytes.Buffer
	cmd := exec.CommandContext(ctx, args[0], args[1:]...) //nolint:gosec // args are validated codemod or driver invocation
	cmd.Dir = cfg.WorkspaceDir
	cmd.Env = sanitizedWorkloadEnv(os.Environ(), cfg)
	cmd.Stdout = io.MultiWriter(os.Stdout, &stdoutBuf)
	cmd.Stderr = os.Stderr

	exitCode := 0
	var runErr error
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
			runErr = err
		} else {
			return 1, fmt.Errorf("execute workload: %w", err)
		}
	}

	usage, _ := driver.ParseStreamJSONUsage(&stdoutBuf)

	patchBytes, err := captureGitDiff(ctx, cfg.WorkspaceDir)
	if err != nil {
		return maxInt(exitCode, 1), fmt.Errorf("capture git diff: %w", err)
	}
	patchSum := sha256Hex(patchBytes)
	patchPath := filepath.Join(cfg.OutDir, "patch.diff")
	if err := os.WriteFile(patchPath, patchBytes, 0o600); err != nil {
		return maxInt(exitCode, 1), fmt.Errorf("write patch.diff: %w", err)
	}

	meta := builderMeta{
		RunID:       cfg.RunID,
		BaseSHA:     cfg.BaseSHA,
		Driver:      cfg.Driver,
		Model:       cfg.Model,
		CodemodOnly: cfg.CodemodOnly,
		ExitCode:    exitCode,
		PatchSHA256: patchSum,
		PatchBytes:  len(patchBytes),
		DurationMS:  time.Since(started).Milliseconds(),
		Usage:       usage,
	}
	metaBytes, err := json.Marshal(meta)
	if err != nil {
		return maxInt(exitCode, 1), fmt.Errorf("marshal builder_meta.json: %w", err)
	}
	metaSum := sha256Hex(metaBytes)
	metaPath := filepath.Join(cfg.OutDir, "builder_meta.json")
	if err := os.WriteFile(metaPath, metaBytes, 0o600); err != nil {
		return maxInt(exitCode, 1), fmt.Errorf("write builder_meta.json: %w", err)
	}

	if err := uploadBytes(ctx, hc, cfg.UploadPatchURL, "text/x-diff", patchBytes); err != nil {
		return maxInt(exitCode, 1), fmt.Errorf("upload patch.diff: %w", err)
	}
	if cfg.UploadMetaURL != "" {
		if err := uploadBytes(ctx, hc, cfg.UploadMetaURL, "application/json", metaBytes); err != nil {
			return maxInt(exitCode, 1), fmt.Errorf("upload builder_meta.json: %w", err)
		}
	}

	writeTerminationRecord(cfg.TerminationLog, terminationRecord{
		ExitCode:    exitCode,
		PatchSHA256: patchSum,
		MetaSHA256:  metaSum,
	})

	return exitCode, runErr
}

func buildWorkloadArgs(cfg builderConfig, reg *driver.Registry) ([]string, error) {
	if cfg.CodemodOnly {
		return []string{"/bin/sh", "-c", cfg.Command}, nil
	}
	drv, ok := reg.Get(cfg.Driver)
	if !ok {
		return nil, fmt.Errorf("unknown driver %q", cfg.Driver)
	}
	if strict, ok := drv.(driver.StrictDriver); ok {
		return strict.BuildArgs(cfg.Model, cfg.Command)
	}
	args := drv.BuildInvocation(cfg.Model, cfg.Command)
	if len(args) == 0 {
		return nil, fmt.Errorf("driver %q returned empty invocation", cfg.Driver)
	}
	return args, nil
}

func sanitizedWorkloadEnv(baseEnv []string, cfg builderConfig) []string {
	blockedPrefixes := []string{
		"DIVERGE_",
		"CONVERGE_",
		"GIT_",
		"AWS_",
		"GOOGLE_",
		"GCP_",
		"GITLAB_",
		"GITHUB_",
	}
	blockedExact := map[string]bool{
		"OPENAI_API_KEY":    true,
		"ANTHROPIC_API_KEY": true,
		"GEMINI_API_KEY":    true,
		"GOOGLE_API_KEY":    true,
		"HTTP_PROXY":        true,
		"HTTPS_PROXY":       true,
		"http_proxy":        true,
		"https_proxy":       true,
	}

	out := make([]string, 0, len(baseEnv)+2)
	for _, entry := range baseEnv {
		k, _, ok := strings.Cut(entry, "=")
		if !ok || blockedExact[k] {
			continue
		}
		upper := strings.ToUpper(k)
		blocked := false
		for _, pref := range blockedPrefixes {
			if strings.HasPrefix(upper, pref) {
				blocked = true
				break
			}
		}
		if blocked {
			continue
		}
		out = append(out, entry)
	}
	if !cfg.CodemodOnly {
		egressBase := strings.TrimRight(cfg.EgressURL, "/")
		if egressBase != "" {
			out = append(out, "CONVERGE_EGRESS_URL="+egressBase)
		}
		if cfg.EgressToken != "" {
			out = append(out, "CONVERGE_EGRESS_TOKEN="+cfg.EgressToken)
		}
		switch strings.ToLower(strings.TrimSpace(cfg.Driver)) {
		case "", "agy":
			if egressBase != "" {
				geminiURL := egressBase
				if !strings.HasSuffix(geminiURL, "/proxy/google") {
					geminiURL += "/proxy/google"
				}
				out = append(out, "GOOGLE_GEMINI_BASE_URL="+geminiURL)
			}
			if cfg.EgressToken != "" {
				out = append(out, "GEMINI_API_KEY="+cfg.EgressToken)
			}
		case "claude":
			if egressBase != "" {
				anthropicURL := egressBase
				if !strings.HasSuffix(anthropicURL, "/proxy/anthropic") {
					anthropicURL += "/proxy/anthropic"
				}
				out = append(out, "ANTHROPIC_BASE_URL="+anthropicURL)
			}
			if cfg.EgressToken != "" {
				out = append(out, "ANTHROPIC_API_KEY="+cfg.EgressToken)
			}
		}
	}
	return out
}

func downloadBytes(ctx context.Context, hc *http.Client, rawURL string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("archive exceeds max size %d bytes", maxBytes)
	}
	return data, nil
}

func uploadBytes(ctx context.Context, hc *http.Client, rawURL, contentType string, data []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, rawURL, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", contentType)
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

func extractTarGz(archive []byte, dstDir string) error {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return fmt.Errorf("open gzip stream: %w", err)
	}
	defer func() { _ = gz.Close() }()

	absDst, err := filepath.Abs(dstDir)
	if err != nil {
		return err
	}

	var total int64
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar entry: %w", err)
		}
		clean := path.Clean(strings.TrimPrefix(hdr.Name, "./"))
		if clean == "." || clean == "" || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "..") {
			continue
		}
		target := filepath.Join(absDst, filepath.FromSlash(clean))
		rel, err := filepath.Rel(absDst, target)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("tar path escapes workspace: %s", hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o750); err != nil {
				return err
			}
		case tar.TypeReg:
			if hdr.Size < 0 || total+hdr.Size > defaultMaxUncompressedBytes {
				return fmt.Errorf("extracted payload exceeds limit (%d bytes)", defaultMaxUncompressedBytes)
			}
			total += hdr.Size
			if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
				return err
			}
			mode := os.FileMode(0o644)
			if hdr.Mode&0o111 != 0 {
				mode = 0o755
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode) //nolint:gosec // target verified under absDst
			if err != nil {
				return err
			}
			_, copyErr := io.CopyN(f, tr, hdr.Size)
			closeErr := f.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
		case tar.TypeSymlink:
			linkTarget := strings.TrimSpace(hdr.Linkname)
			if linkTarget == "" || strings.HasPrefix(linkTarget, "/") {
				return fmt.Errorf("unsafe absolute symlink target %q", hdr.Linkname)
			}
			resolved := filepath.Clean(filepath.Join(filepath.Dir(target), filepath.FromSlash(linkTarget)))
			relLink, err := filepath.Rel(absDst, resolved)
			if err != nil || relLink == ".." || strings.HasPrefix(relLink, ".."+string(filepath.Separator)) {
				return fmt.Errorf("symlink escapes workspace: %s -> %s", hdr.Name, hdr.Linkname)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
				return err
			}
			_ = os.Remove(target)
			if err := os.Symlink(linkTarget, target); err != nil {
				return err
			}
		}
	}
	return nil
}

func initBaselineGit(ctx context.Context, dir string) error {
	steps := [][]string{
		{"git", "init", "-q"},
		{"git", "config", "user.name", "converge-builder"},
		{"git", "config", "user.email", "converge-builder@localhost"},
		{"git", "add", "-A"},
		{"git", "commit", "-q", "--allow-empty", "-m", "baseline"},
	}
	for _, argv := range steps {
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) //nolint:gosec // fixed git subcommands on isolated workspace
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%s: %w: %s", strings.Join(argv, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func captureGitDiff(ctx context.Context, dir string) ([]byte, error) {
	addCmd := exec.CommandContext(ctx, "git", "add", "-N", ".") //nolint:gosec // fixed git intent-to-add on isolated workspace
	addCmd.Dir = dir
	if out, err := addCmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("git add -N: %w: %s", err, strings.TrimSpace(string(out)))
	}
	diffCmd := exec.CommandContext(ctx, "git", "diff", "--binary", "HEAD") //nolint:gosec // fixed git diff on isolated workspace
	diffCmd.Dir = dir
	var stderr bytes.Buffer
	diffCmd.Stderr = &stderr
	out, err := diffCmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git diff: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

func writeTerminationRecord(path string, rec terminationRecord) {
	if strings.TrimSpace(path) == "" {
		return
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return
	}
	_ = os.WriteFile(path, raw, 0o600)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
