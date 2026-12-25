// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package eval

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func writeJSONFile(t *testing.T, p string, v any) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestBuildCorpusFromDir_StratifiesDeterministicallyAndSkipsMalformed(t *testing.T) {
	root := t.TempDir()

	// Create 4 first_try_pass, 4 multi_try_pass, 4 failed_or_escalated runs.
	for i := 1; i <= 4; i++ {
		id := fmt.Sprintf("run-ftp-%02d", i)
		writeJSONFile(t, filepath.Join(root, "runs", id, "attempts", "1", "attempt.json"), map[string]any{
			"runId":               id,
			"repoPath":            "org/svc-a",
			"baseSha":             "abc123",
			"prompt":              "fix bug",
			"model":               "model-v1",
			"exitCode":            0,
			"terminationReason":   "completed",
			"durationMs":          1200,
			"patchSha256":         "deadbeef",
			"prefixSha256":        "cafebabe",
			"promptBytes":         512,
			"approxPromptTokens":  128,
			"citedContextPaths":   []string{"pkg/a.go"},
			"promptCacheHitRatio": 0.75,
		})
		writeJSONFile(t, filepath.Join(root, "outcomes", id+".json"), map[string]any{
			"runId":  id,
			"status": "passed",
		})
	}

	for i := 1; i <= 4; i++ {
		id := fmt.Sprintf("run-mtp-%02d", i)
		writeJSONFile(t, filepath.Join(root, "runs", id, "attempts", "attempt-1", "attempt.json"), map[string]any{
			"runId":      id,
			"repoPath":   "org/svc-b",
			"baseSha":    "def456",
			"prompt":     "repair test",
			"model":      "model-v1",
			"exitCode":   1,
			"durationMs": 1000,
		})
		writeJSONFile(t, filepath.Join(root, "runs", id, "attempts", "attempt-2", "attempt.json"), map[string]any{
			"runId":             id,
			"repoPath":          "org/svc-b",
			"baseSha":           "def456",
			"prompt":            "repair test",
			"model":             "model-v1",
			"exitCode":          0,
			"terminationReason": "completed",
			"durationMs":        1500,
		})
		writeJSONFile(t, filepath.Join(root, "outcomes", id+".json"), map[string]any{
			"runId":  id,
			"status": "merged",
		})
	}

	for i := 1; i <= 4; i++ {
		id := fmt.Sprintf("run-fail-%02d", i)
		writeJSONFile(t, filepath.Join(root, "runs", id, "attempts", "1", "attempt.json"), map[string]any{
			"runId":             id,
			"repoPath":          "org/svc-c",
			"baseSha":           "789xyz",
			"prompt":            "refactor module",
			"model":             "model-v1",
			"exitCode":          0,
			"terminationReason": "escalated",
			"durationMs":        3000,
		})
		writeJSONFile(t, filepath.Join(root, "outcomes", id+".json"), map[string]any{
			"runId":  id,
			"status": "escalated",
		})
	}

	// Malformed attempt and incomplete run (missing repoPath).
	malformedDir := filepath.Join(root, "runs", "run-bad", "attempts", "1")
	if err := os.MkdirAll(malformedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(malformedDir, "attempt.json"), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeJSONFile(t, filepath.Join(root, "runs", "run-incomplete", "attempts", "1", "attempt.json"), map[string]any{
		"runId":    "run-incomplete",
		"exitCode": 0,
	})
	// Malformed outcome file.
	if err := os.WriteFile(filepath.Join(root, "outcomes", "broken.json"), []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}

	corpus, err := BuildCorpusFromDir(root, CorpusOptions{Limit: 9})
	if err != nil {
		t.Fatalf("BuildCorpusFromDir error: %v", err)
	}

	if corpus.TotalScanned != 12 {
		t.Fatalf("TotalScanned = %d, want 12", corpus.TotalScanned)
	}
	if corpus.Selected != 9 {
		t.Fatalf("Selected = %d, want 9", corpus.Selected)
	}
	if corpus.Skipped != 3 {
		t.Fatalf("Skipped = %d, want 3", corpus.Skipped)
	}
	if corpus.BucketCounts[BucketFirstTryPass] != 3 ||
		corpus.BucketCounts[BucketMultiTryPass] != 3 ||
		corpus.BucketCounts[BucketFailedOrEscalated] != 3 {
		t.Fatalf("unexpected bucket counts: %+v", corpus.BucketCounts)
	}
	for i := 1; i < len(corpus.Entries); i++ {
		if corpus.Entries[i-1].RunID >= corpus.Entries[i].RunID {
			t.Fatalf("entries not sorted by RunID: %s >= %s", corpus.Entries[i-1].RunID, corpus.Entries[i].RunID)
		}
	}

	// Deterministic re-run check.
	corpus2, err := BuildCorpusFromDir(root, CorpusOptions{Limit: 9})
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := json.Marshal(corpus)
	b2, _ := json.Marshal(corpus2)
	if string(b1) != string(b2) {
		t.Fatalf("corpus generation was not deterministic:\n%s\nvs\n%s", b1, b2)
	}

	// Round-trip atomic write/read + ShadowTickets isolation check.
	outDir := filepath.Join(t.TempDir(), "nested")
	outPath := filepath.Join(outDir, "corpus.json")
	if err := WriteCorpusJSON(outPath, corpus); err != nil {
		t.Fatalf("WriteCorpusJSON error: %v", err)
	}
	// Ensure no temp files were left behind.
	dirEntries, err := os.ReadDir(outDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(dirEntries) != 1 || dirEntries[0].Name() != "corpus.json" {
		t.Fatalf("expected only corpus.json after atomic write, got %v", dirEntries)
	}
	loaded, err := ReadCorpusJSON(outPath)
	if err != nil {
		t.Fatalf("ReadCorpusJSON error: %v", err)
	}
	tickets := loaded.ShadowTickets()
	if len(tickets) != 9 {
		t.Fatalf("len(ShadowTickets) = %d, want 9", len(tickets))
	}
	if tickets[0].Order.RunID != "" || tickets[0].ID == "" || tickets[0].RepoPath == "" {
		t.Fatalf("expected empty Order.RunID for isolated replay, got %+v", tickets[0])
	}
}

func TestBuildCorpusFromDir_Attempt2OnlyAndTerminationReasonAndIdentityConsistency(t *testing.T) {
	root := t.TempDir()

	// Passing attempt 2 with missing attempt 1 must classify as multi_try_pass, NOT first_try_pass.
	writeJSONFile(t, filepath.Join(root, "runs", "run-a2-only", "attempts", "2", "attempt.json"), map[string]any{
		"runId":    "run-a2-only",
		"repoPath": "org/svc",
		"baseSha":  "aaa111",
		"exitCode": 0,
	})

	// No outcome file, exitCode 0, but failure terminationReason must classify as failed_or_escalated.
	writeJSONFile(t, filepath.Join(root, "runs", "run-term-timeout", "attempts", "1", "attempt.json"), map[string]any{
		"runId":             "run-term-timeout",
		"repoPath":          "org/svc",
		"baseSha":           "aaa111",
		"exitCode":          0,
		"terminationReason": "timeout",
	})

	// Authoritative outcome file overrides terminationReason.
	writeJSONFile(t, filepath.Join(root, "runs", "run-outcome-wins", "attempts", "1", "attempt.json"), map[string]any{
		"runId":             "run-outcome-wins",
		"repoPath":          "org/svc",
		"baseSha":           "aaa111",
		"exitCode":          1,
		"terminationReason": "failed",
	})
	writeJSONFile(t, filepath.Join(root, "outcomes", "run-outcome-wins.json"), map[string]any{
		"runId":  "run-outcome-wins",
		"status": "passed",
	})

	// Mismatched runId vs directory name -> skipped.
	writeJSONFile(t, filepath.Join(root, "runs", "run-dir-name", "attempts", "1", "attempt.json"), map[string]any{
		"runId":    "other-run-id",
		"repoPath": "org/svc",
		"exitCode": 0,
	})

	// Mismatched repoPath across attempts -> skipped.
	writeJSONFile(t, filepath.Join(root, "runs", "run-repo-mismatch", "attempts", "1", "attempt.json"), map[string]any{
		"runId":    "run-repo-mismatch",
		"repoPath": "org/svc-a",
		"exitCode": 1,
	})
	writeJSONFile(t, filepath.Join(root, "runs", "run-repo-mismatch", "attempts", "2", "attempt.json"), map[string]any{
		"runId":    "run-repo-mismatch",
		"repoPath": "org/svc-b",
		"exitCode": 0,
	})

	// Mismatched baseSha across attempts -> skipped.
	writeJSONFile(t, filepath.Join(root, "runs", "run-sha-mismatch", "attempts", "1", "attempt.json"), map[string]any{
		"runId":    "run-sha-mismatch",
		"repoPath": "org/svc",
		"baseSha":  "sha-1",
		"exitCode": 1,
	})
	writeJSONFile(t, filepath.Join(root, "runs", "run-sha-mismatch", "attempts", "2", "attempt.json"), map[string]any{
		"runId":    "run-sha-mismatch",
		"repoPath": "org/svc",
		"baseSha":  "sha-2",
		"exitCode": 0,
	})

	corpus, err := BuildCorpusFromDir(root, CorpusOptions{Limit: 10})
	if err != nil {
		t.Fatalf("BuildCorpusFromDir error: %v", err)
	}
	if corpus.TotalScanned != 3 || corpus.Skipped != 3 {
		t.Fatalf("got totalScanned=%d skipped=%d, want 3 and 3", corpus.TotalScanned, corpus.Skipped)
	}

	byID := make(map[string]CorpusEntry, len(corpus.Entries))
	for _, e := range corpus.Entries {
		byID[e.RunID] = e
	}
	if byID["run-a2-only"].Bucket != BucketMultiTryPass || byID["run-a2-only"].AttemptCount != 2 {
		t.Fatalf("run-a2-only = %+v, want multi_try_pass with attemptCount=2", byID["run-a2-only"])
	}
	if byID["run-term-timeout"].Bucket != BucketFailedOrEscalated {
		t.Fatalf("run-term-timeout = %+v, want failed_or_escalated", byID["run-term-timeout"])
	}
	if byID["run-outcome-wins"].Bucket != BucketFirstTryPass {
		t.Fatalf("run-outcome-wins = %+v, want first_try_pass (authoritative outcome)", byID["run-outcome-wins"])
	}
}

func TestBuildCorpusFromDir_RejectsSymlinkTraversal(t *testing.T) {
	outside := t.TempDir()
	writeJSONFile(t, filepath.Join(outside, "attempts", "1", "attempt.json"), map[string]any{
		"runId":    "escaped",
		"repoPath": "org/secret",
		"exitCode": 0,
	})

	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "runs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "runs", "escape")); err != nil {
		t.Fatalf("symlink failed: %v", err)
	}

	if _, err := BuildCorpusFromDir(root, CorpusOptions{}); err == nil {
		t.Fatal("expected symlink traversal error, got nil")
	}
}

func TestBuildCorpusFromDir_DefaultLimit30(t *testing.T) {
	root := t.TempDir()
	for i := 1; i <= 36; i++ {
		id := fmt.Sprintf("run-%03d", i)
		writeJSONFile(t, filepath.Join(root, "runs", id, "attempts", "1", "attempt.json"), map[string]any{
			"runId":    id,
			"repoPath": "org/repo",
			"exitCode": 0,
		})
	}
	corpus, err := BuildCorpusFromDir(root, CorpusOptions{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if corpus.Selected != DefaultCorpusLimit {
		t.Fatalf("Selected = %d, want default %d", corpus.Selected, DefaultCorpusLimit)
	}
}

func TestBuildCorpusFromDir_MixedAttemptNamesStrictOrdering(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"1z", "10", "2"} {
		writeJSONFile(t, filepath.Join(root, "runs", "run-mix", "attempts", name, "attempt.json"), map[string]any{
			"runId":    "run-mix",
			"repoPath": "org/repo",
			"exitCode": 0,
		})
	}
	corpus, err := BuildCorpusFromDir(root, CorpusOptions{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if corpus.Selected != 1 || corpus.Entries[0].Bucket != BucketMultiTryPass {
		t.Fatalf("unexpected corpus: %+v", corpus)
	}
	if corpus.Entries[0].Attempts[0].Attempt != 2 {
		t.Fatalf("expected attempt 2 first after strict ordering, got %+v", corpus.Entries[0].Attempts)
	}
}
