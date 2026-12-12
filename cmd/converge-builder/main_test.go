// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/divergedev/converge/pkg/driver"
)

func buildTestTarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, content := range files {
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Name: name,
			Mode: 0o644,
			Size: int64(len(content)),
		}))
		_, err := tw.Write([]byte(content))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	return buf.Bytes()
}

func TestLoadConfig_SecretsDirPrecedence(t *testing.T) {
	secDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(secDir, "tarball_url"), []byte("https://store.example/secret-tar.tgz\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(secDir, "upload_patch_url"), []byte("https://store.example/secret-patch.diff\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(secDir, "CONVERGE_EGRESS_TOKEN"), []byte("secret-nonce\n"), 0o600))

	env := map[string]string{
		"DIVERGE_SECRETS_DIR":      secDir,
		"DIVERGE_TARBALL_URL":      "https://env.example/fallback.tgz",
		"DIVERGE_UPLOAD_PATCH_URL": "https://env.example/fallback.diff",
		"CONVERGE_COMMAND":         "gofmt -w .",
		"CONVERGE_CODEMOD_ONLY":    "true",
	}
	cfg, err := loadConfig(func(k string) string { return env[k] })
	require.NoError(t, err)
	require.Equal(t, "https://store.example/secret-tar.tgz", cfg.TarballURL)
	require.Equal(t, "https://store.example/secret-patch.diff", cfg.UploadPatchURL)
	require.Equal(t, "secret-nonce", cfg.EgressToken)
	require.True(t, cfg.CodemodOnly)
}

func TestSanitizedWorkloadEnv_StripsSecrets(t *testing.T) {
	base := []string{
		"PATH=/usr/bin:/bin",
		"DIVERGE_TARBALL_URL=https://secret.example/tar.tgz",
		"CONVERGE_UPLOAD_PATCH_URL=https://secret.example/patch.diff",
		"GITLAB_TOKEN=glpat-leaked",
		"GITHUB_TOKEN=ghp-leaked",
		"OPENAI_API_KEY=sk-leaked",
	}
	codemodEnv := sanitizedWorkloadEnv(base, builderConfig{
		CodemodOnly: true,
		EgressURL:   "http://proxy:8091",
		EgressToken: "nonce-1",
	})
	joined := strings.Join(codemodEnv, "\n")
	require.Contains(t, joined, "PATH=/usr/bin:/bin")
	require.NotContains(t, joined, "DIVERGE_")
	require.NotContains(t, joined, "GITLAB_TOKEN")
	require.NotContains(t, joined, "GITHUB_TOKEN")
	require.NotContains(t, joined, "OPENAI_API_KEY")
	require.NotContains(t, joined, "CONVERGE_EGRESS_TOKEN")

	llmEnv := sanitizedWorkloadEnv(base, builderConfig{
		CodemodOnly: false,
		Driver:      "agy",
		EgressURL:   "http://proxy:8091",
		EgressToken: "nonce-1",
	})
	joinedLLM := strings.Join(llmEnv, "\n")
	require.Contains(t, joinedLLM, "CONVERGE_EGRESS_URL=http://proxy:8091")
	require.Contains(t, joinedLLM, "CONVERGE_EGRESS_TOKEN=nonce-1")
	require.Contains(t, joinedLLM, "GOOGLE_GEMINI_BASE_URL=http://proxy:8091/proxy/google")
	require.Contains(t, joinedLLM, "GEMINI_API_KEY=nonce-1")
	require.NotContains(t, joinedLLM, "DIVERGE_")

	claudeEnv := sanitizedWorkloadEnv(base, builderConfig{
		CodemodOnly: false,
		Driver:      "claude",
		EgressURL:   "http://proxy:8091",
		EgressToken: "nonce-2",
	})
	joinedClaude := strings.Join(claudeEnv, "\n")
	require.Contains(t, joinedClaude, "ANTHROPIC_BASE_URL=http://proxy:8091/proxy/anthropic")
	require.Contains(t, joinedClaude, "ANTHROPIC_API_KEY=nonce-2")
}

func TestRunBuilder_EndToEndCodemodDiffAndUploads(t *testing.T) {
	archive := buildTestTarGz(t, map[string]string{
		"hello.txt": "hello\n",
	})

	var uploadedPatch, uploadedMeta []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/base.tar.gz":
			_, _ = w.Write(archive)
		case r.Method == http.MethodPut && r.URL.Path == "/patch.diff":
			buf := new(bytes.Buffer)
			_, _ = buf.ReadFrom(r.Body)
			uploadedPatch = buf.Bytes()
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPut && r.URL.Path == "/meta.json":
			buf := new(bytes.Buffer)
			_, _ = buf.ReadFrom(r.Body)
			uploadedMeta = buf.Bytes()
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	workDir := filepath.Join(t.TempDir(), "ws")
	outDir := filepath.Join(t.TempDir(), "out")
	termLog := filepath.Join(t.TempDir(), "term.json")

	cfg := builderConfig{
		RunID:          "run-builder-1",
		BaseSHA:        "abc123",
		WorkspaceDir:   workDir,
		OutDir:         outDir,
		TerminationLog: termLog,
		TarballURL:     srv.URL + "/base.tar.gz",
		UploadPatchURL: srv.URL + "/patch.diff",
		UploadMetaURL:  srv.URL + "/meta.json",
		CodemodOnly:    true,
		Command:        "echo world >> hello.txt && echo newfile > added.txt",
	}

	exitCode, err := runBuilder(t.Context(), cfg, srv.Client(), driver.DefaultRegistry())
	require.NoError(t, err)
	require.Equal(t, 0, exitCode)

	diffText := string(uploadedPatch)
	require.Contains(t, diffText, "hello.txt")
	require.Contains(t, diffText, "+world")
	require.Contains(t, diffText, "added.txt")
	require.Contains(t, diffText, "+newfile")

	var meta builderMeta
	require.NoError(t, json.Unmarshal(uploadedMeta, &meta))
	require.Equal(t, "run-builder-1", meta.RunID)
	require.Equal(t, "abc123", meta.BaseSHA)
	require.Equal(t, 0, meta.ExitCode)
	require.Equal(t, sha256Hex(uploadedPatch), meta.PatchSHA256)

	termBytes, err := os.ReadFile(termLog)
	require.NoError(t, err)
	var term terminationRecord
	require.NoError(t, json.Unmarshal(termBytes, &term))
	require.Equal(t, meta.PatchSHA256, term.PatchSHA256)
	require.Equal(t, sha256Hex(uploadedMeta), term.MetaSHA256)
}
