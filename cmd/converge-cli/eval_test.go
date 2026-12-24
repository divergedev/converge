// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/divergedev/converge/pkg/eval"
)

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
		FirstAttemptPassRate: 0.60,
		CostPerGreenCentsUSD: 20,
		WallClockP50Ms:       1000,
		WallClockP90Ms:       2000,
		MedianDiffRatio:      1.2,
	})
	goodPath := writeCard("good.json", eval.ShadowScorecard{
		Total:                10,
		Passed:               9,
		PassRate:             0.90,
		FirstAttemptPassRate: 0.70,
		CostPerGreenCentsUSD: 21,
		WallClockP50Ms:       950,
		WallClockP90Ms:       1900,
		MedianDiffRatio:      1.3,
	})
	badPath := writeCard("bad.json", eval.ShadowScorecard{
		Total:                10,
		Passed:               7,
		PassRate:             0.70,
		FirstAttemptPassRate: 0.50,
		CostPerGreenCentsUSD: 30,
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

	// Regression with --fail-on-regression exits 1.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval", "compare", "--baseline", basePath, "--candidate", badPath, "--format", "json", "--fail-on-regression"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 with --fail-on-regression, got %d out=%s err=%q", code, out.String(), errBuf.String())
	}
}
