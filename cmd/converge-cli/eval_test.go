// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"time"

	"github.com/divergedev/converge/pkg/eval"
	"github.com/divergedev/converge/pkg/index"
)

func float64PtrCLI(v float64) *float64 { return &v }

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) {
	return 0, errors.New("broken pipe")
}

func TestCLI_EvalBareCompatibility(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"eval"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 for bare eval, got %d err=%q", code, errBuf.String())
	}
	var score eval.Scorecard
	if err := json.Unmarshal(out.Bytes(), &score); err != nil {
		t.Fatalf("decode bare eval scorecard: %v\nout=%s", err, out.String())
	}
	if score.Total == 0 || score.Failed != 0 {
		t.Fatalf("unexpected scorecard: %+v", score)
	}
}

func TestCLI_EvalCorpus(t *testing.T) {
	inputDir := t.TempDir()
	attemptDir := filepath.Join(inputDir, "runs", "run-1", "attempts", "1")
	if err := os.MkdirAll(attemptDir, 0o755); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{
		"runId":    "run-1",
		"repoPath": "org/service",
		"baseSha":  "abc123",
		"prompt":   "fix regression",
		"model":    "model-v1",
		"exitCode": 0,
	})
	if err := os.WriteFile(filepath.Join(attemptDir, "attempt.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if code := run([]string{"eval", "corpus"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on missing --input, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "corpus", "--input", inputDir, "extra-arg"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on trailing positional arg, got %d", code)
	}

	// Stdout mode.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "corpus", "--input", inputDir, "--limit", "10"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 for eval corpus stdout, got %d err=%q", code, errBuf.String())
	}
	var corpus eval.Corpus
	if err := json.Unmarshal(out.Bytes(), &corpus); err != nil {
		t.Fatalf("decode corpus stdout: %v\nout=%s", err, out.String())
	}
	if corpus.Selected != 1 || corpus.Entries[0].RunID != "run-1" {
		t.Fatalf("unexpected corpus: %+v", corpus)
	}

	// File output mode.
	outFile := filepath.Join(t.TempDir(), "corpus.json")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "corpus", "--input", inputDir, "--output", outFile, "--limit", "5"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 for eval corpus --output, got %d err=%q", code, errBuf.String())
	}
	loaded, err := eval.ReadCorpusJSON(outFile)
	if err != nil {
		t.Fatalf("ReadCorpusJSON(%s): %v", outFile, err)
	}
	if loaded.Selected != 1 {
		t.Fatalf("loaded.Selected = %d, want 1", loaded.Selected)
	}
}

func TestCLI_EvalCompare(t *testing.T) {
	tmp := t.TempDir()
	writeCard := func(name string, card eval.ShadowScorecard) string {
		p := filepath.Join(tmp, name)
		data, err := json.Marshal(card)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	basePath := writeCard("base.json", eval.ShadowScorecard{
		Total:                10,
		Passed:               8,
		PassRate:             0.80,
		FirstAttemptPassRate: float64PtrCLI(0.60),
		CostPerGreenCentsUSD: float64PtrCLI(20),
		WallClockP50Ms:       1000,
		WallClockP90Ms:       2000,
		MedianDiffRatio:      1.2,
	})
	goodPath := writeCard("good.json", eval.ShadowScorecard{
		Total:                10,
		Passed:               9,
		PassRate:             0.90,
		FirstAttemptPassRate: float64PtrCLI(0.70),
		CostPerGreenCentsUSD: float64PtrCLI(21),
		WallClockP50Ms:       950,
		WallClockP90Ms:       1900,
		MedianDiffRatio:      1.3,
	})
	badPath := writeCard("bad.json", eval.ShadowScorecard{
		Total:                10,
		Passed:               7,
		PassRate:             0.70,
		FirstAttemptPassRate: float64PtrCLI(0.50),
		CostPerGreenCentsUSD: float64PtrCLI(30),
		WallClockP50Ms:       1500,
		WallClockP90Ms:       3000,
		MedianDiffRatio:      3.0,
	})

	var out, errBuf bytes.Buffer
	if code := run([]string{"eval", "compare", "--baseline", basePath}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on missing --candidate, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "compare", "--baseline", basePath, "--candidate", goodPath, "extra-arg"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on trailing positional arg, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "compare", "--baseline", basePath, "--candidate", goodPath, "--format", "xml"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on invalid --format, got %d", code)
	}

	// JSON format, promotable.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "compare", "--baseline", basePath, "--candidate", goodPath, "--format", "json", "--fail-on-regression"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 on promotable comparison, got %d err=%q", code, errBuf.String())
	}
	var report eval.ComparisonReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("decode comparison JSON: %v\nout=%s", err, out.String())
	}
	if !report.Promotable {
		t.Fatalf("expected promotable=true, got %+v", report)
	}

	// Markdown format, regression without --fail-on-regression exits 0.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "compare", "--baseline", basePath, "--candidate", badPath, "--format", "markdown"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 without --fail-on-regression, got %d err=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "BLOCKED") || !strings.Contains(out.String(), "FLAG") {
		t.Fatalf("expected BLOCKED and FLAG in markdown:\n%s", out.String())
	}

	// Markdown stdout write failure must exit 1 and report to stderr.
	errBuf.Reset()
	if code := run([]string{"eval", "compare", "--baseline", basePath, "--candidate", goodPath, "--format", "markdown"}, errWriter{}, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on markdown write error, got %d err=%q", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "broken pipe") {
		t.Fatalf("expected write error reported to stderr, got %q", errBuf.String())
	}

	// Regression with --fail-on-regression exits 1.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "compare", "--baseline", basePath, "--candidate", badPath, "--format", "json", "--fail-on-regression"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 with --fail-on-regression, got %d out=%s err=%q", code, out.String(), errBuf.String())
	}
}

func TestCLI_EvalTaxonomy(t *testing.T) {
	tmp := t.TempDir()
	samplesPath := filepath.Join(tmp, "samples.json")
	secretToken := "ghp_0123456789abcdefghijklmnopqrstuvwxyz"
	samples := []eval.FailureSample{
		{RunID: "r1", ErrorSignature: "timeout|line1\nline2"},
		{RunID: "r2", ErrorSignature: "timeout|line1\nline2"},
		{RunID: "r3", ErrorSignature: "connection reset by peer"},
		{RunID: "r4", ErrorSignature: "token=" + secretToken},
		{RunID: "r5", ErrorSignature: "assert failed expected 2 got 3"},
	}
	data, err := json.Marshal(samples)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(samplesPath, data, 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if code := run([]string{"eval", "taxonomy"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on missing --input, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "taxonomy", "--input", samplesPath, "extra"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on positional arg, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "taxonomy", "--input", samplesPath, "--top", "-1"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on negative --top, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "taxonomy", "--input", samplesPath, "--format", "xml"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on invalid --format, got %d", code)
	}

	// Markdown happy path with pipe/newline escaping and DLP redaction.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "taxonomy", "--input", samplesPath, "--top", "1"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 for eval taxonomy markdown, got %d err=%q", code, errBuf.String())
	}
	md := out.String()
	if !strings.Contains(md, "| Bucket | Count | Share | Top Signatures | Recommendation |") {
		t.Fatalf("missing markdown table header:\n%s", md)
	}
	if strings.Contains(md, secretToken) {
		t.Fatalf("DLP secret leaked in taxonomy markdown:\n%s", md)
	}
	if !strings.Contains(md, `timeout\|line1 line2`) {
		t.Fatalf("expected escaped pipe and collapsed newline in markdown:\n%s", md)
	}

	// JSON happy path + --top limit.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "taxonomy", "--input", samplesPath, "--top", "1", "--format", "json"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 for eval taxonomy json, got %d err=%q", code, errBuf.String())
	}
	if strings.Contains(out.String(), secretToken) {
		t.Fatalf("DLP secret leaked in taxonomy json:\n%s", out.String())
	}
	var report eval.FailureTaxonomyReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("decode taxonomy JSON: %v\nout=%s", err, out.String())
	}
	if report.TotalSamples != len(samples) {
		t.Fatalf("TotalSamples = %d, want %d", report.TotalSamples, len(samples))
	}
	for _, b := range report.Buckets {
		if len(b.TopSignatures) > 1 {
			t.Fatalf("bucket %s exceeded --top 1: %+v", b.Bucket, b.TopSignatures)
		}
	}

	// Write error propagation for both formats.
	for _, format := range []string{"markdown", "json"} {
		errBuf.Reset()
		if code := run([]string{"eval", "taxonomy", "--input", samplesPath, "--format", format}, errWriter{}, &errBuf); code != 1 {
			t.Fatalf("expected exit 1 on write error (%s), got %d err=%q", format, code, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "broken pipe") {
			t.Fatalf("expected broken pipe on stderr (%s), got %q", format, errBuf.String())
		}
	}
}

func TestCLI_EvalReadiness(t *testing.T) {
	tmp := t.TempDir()
	writeSignals := func(name string, s eval.RepoReadinessSignals) string {
		p := filepath.Join(tmp, name)
		data, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	var out, errBuf bytes.Buffer
	if code := run([]string{"eval", "readiness"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on missing --input, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "readiness", "--input", "x.json", "extra"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on positional arg, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "readiness", "--input", "x.json", "--format", "xml"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on invalid --format, got %d", code)
	}

	promotePath := writeSignals("promote.json", eval.RepoReadinessSignals{
		RepoPath:            "org/payments",
		CurrentStage:        eval.StageShadow,
		ConsecutiveDays:     45,
		CodeownersCompliant: true,
		PassRate:            0.95,
		FlakeRate:           0.01,
		RevertRate:          0.0,
		SampleCount:         30,
	})
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "readiness", "--input", promotePath, "--fail-on-demote"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 on promote markdown, got %d err=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "## Repo Autonomy Readiness") || !strings.Contains(out.String(), "`promote`") {
		t.Fatalf("unexpected readiness markdown:\n%s", out.String())
	}

	demotePath := writeSignals("demote.json", eval.RepoReadinessSignals{
		RepoPath:            "org/payments",
		CurrentStage:        eval.StageTier0A,
		ConsecutiveDays:     45,
		CodeownersCompliant: false,
		PassRate:            0.95,
		FlakeRate:           0.01,
		RevertRate:          0.0,
		SampleCount:         30,
	})
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "readiness", "--input", demotePath}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 on demote without --fail-on-demote, got %d err=%q", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "readiness", "--input", demotePath, "--format", "json", "--fail-on-demote"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on demote with --fail-on-demote, got %d out=%s err=%q", code, out.String(), errBuf.String())
	}
	var report eval.RepoReadinessReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("decode readiness JSON: %v", err)
	}
	if report.Action != eval.ActionDemote {
		t.Fatalf("Action = %s, want demote", report.Action)
	}

	// DLP fail-closed for BOTH markdown and json (repoPath and currentStage).
	secretToken := "ghp_0123456789abcdefghijklmnopqrstuvwxyz"
	dlpPath := writeSignals("dlp.json", eval.RepoReadinessSignals{
		RepoPath:            "org/" + secretToken,
		CurrentStage:        eval.StageShadow,
		CodeownersCompliant: true,
	})
	dlpStagePath := writeSignals("dlp-stage.json", eval.RepoReadinessSignals{
		RepoPath:            "org/payments",
		CurrentStage:        eval.AutonomyStage(secretToken),
		CodeownersCompliant: true,
	})
	for _, tc := range []struct {
		name string
		path string
	}{
		{name: "repoPath", path: dlpPath},
		{name: "currentStage", path: dlpStagePath},
	} {
		for _, format := range []string{"markdown", "json"} {
			out.Reset()
			errBuf.Reset()
			if code := run([]string{"eval", "readiness", "--input", tc.path, "--format", format}, &out, &errBuf); code != 1 {
				t.Fatalf("expected exit 1 on DLP violation (%s/%s), got %d out=%q err=%q", tc.name, format, code, out.String(), errBuf.String())
			}
			if strings.Contains(out.String(), secretToken) || strings.Contains(errBuf.String(), secretToken) {
				t.Fatalf("DLP secret leaked in %s/%s mode", tc.name, format)
			}
		}
	}

	// Write error propagation.
	for _, format := range []string{"markdown", "json"} {
		errBuf.Reset()
		if code := run([]string{"eval", "readiness", "--input", promotePath, "--format", format}, errWriter{}, &errBuf); code != 1 {
			t.Fatalf("expected exit 1 on write error (%s), got %d", format, code)
		}
	}
}

func TestCLI_EvalGraduation(t *testing.T) {
	tmp := t.TempDir()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	writeMemories := func(name string, m []index.FailureMemory) string {
		p := filepath.Join(tmp, name)
		data, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	var out, errBuf bytes.Buffer
	if code := run([]string{"eval", "graduation", "--input", "x.json"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on missing --region, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "graduation", "--input", "x.json", "--region", "us", "--min-prevented", "-1"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on negative --min-prevented, got %d", code)
	}

	validPath := writeMemories("valid.json", []index.FailureMemory{
		{
			MemoryID:         "mem-1",
			DataRegion:       "us",
			RepoScope:        "org/svc",
			ToolName:          "go-test",
			NormalizedErrHash: "deadbeef01234567",
			LockfileMajorHash: "abc1234567890def",
			ErrorSignature:    "nil pointer dereference in handler",
			VerifiedFixHint:   "Check nil before accessing field.",
			PreventedRetries:  4,
			LastMatchedAt:     now,
			ExpiresAt:         now.Add(24 * time.Hour),
		},
	})
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "graduation", "--input", validPath, "--region", "us", "--scope", "org/svc"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 on graduation markdown, got %d err=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "go-test") {
		t.Fatalf("expected tool name in graduation markdown:\n%s", out.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "graduation", "--input", validPath, "--region", "us", "--format", "json"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 on graduation json, got %d err=%q", code, errBuf.String())
	}

	// Cross-region rejection.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "graduation", "--input", validPath, "--region", "eu"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on cross-region graduation, got %d err=%q", code, errBuf.String())
	}

	// DLP fail-closed without leaking secret.
	secretToken := "ghp_0123456789abcdefghijklmnopqrstuvwxyz"
	dlpPath := writeMemories("dlp.json", []index.FailureMemory{
		{
			MemoryID:         "mem-dlp",
			DataRegion:       "us",
			RepoScope:        "org/svc",
			ToolName:          "go-test",
			NormalizedErrHash: "deadbeef76543210",
			LockfileMajorHash: "abc1234567890def",
			ErrorSignature:    "token=" + secretToken,
			VerifiedFixHint:   "Remove secret.",
			PreventedRetries:  5,
			LastMatchedAt:     now,
			ExpiresAt:         now.Add(24 * time.Hour),
		},
	})
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "graduation", "--input", dlpPath, "--region", "us"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on DLP violation, got %d err=%q", code, errBuf.String())
	}
	if strings.Contains(out.String(), secretToken) || strings.Contains(errBuf.String(), secretToken) {
		t.Fatalf("DLP secret leaked in graduation error")
	}

	// Malformed timestamp decode errors must not echo input secrets.
	badTSPath := filepath.Join(tmp, "bad-ts.json")
	if err := os.WriteFile(badTSPath, []byte(`[{"lastMatchedAt":"`+secretToken+`"}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "graduation", "--input", badTSPath, "--region", "us"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on malformed timestamp, got %d", code)
	}
	if strings.Contains(errBuf.String(), secretToken) {
		t.Fatalf("secret leaked in graduation decode error: %q", errBuf.String())
	}

	// JSON-only hash field DLP check.
	dlpHashPath := writeMemories("dlp-hash.json", []index.FailureMemory{
		{
			MemoryID:          "mem-hash",
			DataRegion:        "us",
			RepoScope:         "org/svc",
			ToolName:          "go-test",
			NormalizedErrHash: secretToken,
			LockfileMajorHash: "abc1234567890def",
			ErrorSignature:    "clean signature",
			VerifiedFixHint:   "Clean hint.",
			PreventedRetries:  5,
			LastMatchedAt:     now,
			ExpiresAt:         now.Add(24 * time.Hour),
		},
	})
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "graduation", "--input", dlpHashPath, "--region", "us", "--format", "json"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on DLP hash violation in JSON mode, got %d out=%q err=%q", code, out.String(), errBuf.String())
	}
	if strings.Contains(out.String(), secretToken) || strings.Contains(errBuf.String(), secretToken) {
		t.Fatalf("DLP secret leaked in graduation JSON hash check")
	}

	// Write error propagation.
	for _, format := range []string{"markdown", "json"} {
		errBuf.Reset()
		if code := run([]string{"eval", "graduation", "--input", validPath, "--region", "us", "--format", format}, errWriter{}, &errBuf); code != 1 {
			t.Fatalf("expected exit 1 on write error (%s), got %d", format, code)
		}
	}
}

func TestCLI_EvalExemplars(t *testing.T) {
	tmp := t.TempDir()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	writeExemplars := func(name string, e []index.GoldenExemplar) string {
		p := filepath.Join(tmp, name)
		data, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	var out, errBuf bytes.Buffer
	if code := run([]string{"eval", "exemplars", "--input", "x.json", "--region", "us", "--max-tokens", "0"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on invalid --max-tokens, got %d", code)
	}

	validPath := writeExemplars("valid.json", []index.GoldenExemplar{
		{
			ExemplarID:          "ex-1",
			DataRegion:          "us",
			RepoScope:           "org/svc",
			TaskKind:            "bugfix",
			DiffPattern:         "add nil check before dereference",
			VerificationSummary: "go test -race ./... passed",
			SuccessCount:        3,
			UpdatedAt:           now,
		},
	})
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "exemplars", "--input", validPath, "--region", "us", "--scope", "org/svc"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 on exemplars, got %d err=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "add nil check before dereference") {
		t.Fatalf("unexpected exemplars output:\n%s", out.String())
	}

	// Cross-region rejection.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "exemplars", "--input", validPath, "--region", "eu"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on cross-region exemplars, got %d err=%q", code, errBuf.String())
	}

	// DLP fail-closed.
	secretToken := "ghp_0123456789abcdefghijklmnopqrstuvwxyz"
	dlpPath := writeExemplars("dlp.json", []index.GoldenExemplar{
		{
			ExemplarID:          "ex-dlp",
			DataRegion:          "us",
			RepoScope:           "org/svc",
			TaskKind:            "bugfix",
			DiffPattern:         "token=" + secretToken,
			VerificationSummary: "passed",
			SuccessCount:        2,
			UpdatedAt:           now,
		},
	})
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "exemplars", "--input", dlpPath, "--region", "us"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on DLP violation, got %d err=%q", code, errBuf.String())
	}
	if strings.Contains(out.String(), secretToken) || strings.Contains(errBuf.String(), secretToken) {
		t.Fatalf("DLP secret leaked in exemplars error")
	}

	// Malformed timestamp decode errors must not echo input secrets.
	badExTSPath := filepath.Join(tmp, "bad-ex-ts.json")
	if err := os.WriteFile(badExTSPath, []byte(`[{"updatedAt":"`+secretToken+`"}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "exemplars", "--input", badExTSPath, "--region", "us"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on malformed timestamp, got %d", code)
	}
	if strings.Contains(errBuf.String(), secretToken) {
		t.Fatalf("secret leaked in exemplars decode error: %q", errBuf.String())
	}

	// Write error propagation.
	errBuf.Reset()
	if code := run([]string{"eval", "exemplars", "--input", validPath, "--region", "us"}, errWriter{}, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on write error, got %d", code)
	}
}
