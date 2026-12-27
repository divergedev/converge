package activities

import (
	"context"
	"strings"
	"testing"

	"github.com/divergedev/converge/pkg/index"
	"github.com/divergedev/converge/pkg/residency"
)

func TestActivities_LookupFailureHintsAndRecordOutcome(t *testing.T) {
	ctx := context.Background()

	// Nil store is a safe no-op.
	nilActs := &Activities{}
	emptyRes, err := nilActs.LookupFailureHints(ctx, LookupFailureHintsRequest{
		DataRegion:    "us",
		RepoPath:      "acme/api",
		RawDiagnostic: "boom",
	})
	if err != nil || emptyRes.HintsBlock != "" {
		t.Fatalf("expected empty nil-store lookup, got res=%+v err=%v", emptyRes, err)
	}
	if err := nilActs.RecordFailureMemoryOutcome(ctx, RecordFailureMemoryOutcomeRequest{DataRegion: "us", MemoryIDs: []string{"fm-1"}, PreventedRetry: true}); err != nil {
		t.Fatalf("expected nil-store record outcome no-op, got %v", err)
	}

	memStore := index.NewMemoryStore()
	rawErr := "2026-12-26T01:02:03Z /tmp/build/main.go:42: undefined: FooBar"
	normSig, normHash := index.NormalizeErrorSignature(rawErr)
	saved, err := memStore.UpsertFailureMemory(ctx, index.FailureMemory{
		DataRegion:        "us",
		RepoScope:         "acme/api",
		ToolName:          "ci",
		NormalizedErrHash: normHash,
		LockfileMajorHash: "default",
		ErrorSignature:    normSig,
		VerifiedFixHint:   "Import package foo before calling FooBar.",
	})
	if err != nil {
		t.Fatalf("UpsertFailureMemory: %v", err)
	}

	acts := &Activities{
		FailureMemory: memStore,
		Residency:     &residency.Config{CellRegion: "us"},
	}

	// Cross-region request fails closed.
	if _, err := acts.LookupFailureHints(ctx, LookupFailureHintsRequest{
		DataRegion:    "eu",
		RepoPath:      "acme/api",
		RawDiagnostic: rawErr,
	}); err == nil {
		t.Fatal("expected residency mismatch error on LookupFailureHints")
	}
	if err := acts.RecordFailureMemoryOutcome(ctx, RecordFailureMemoryOutcomeRequest{
		DataRegion:     "eu",
		MemoryIDs:      []string{saved.MemoryID},
		PreventedRetry: true,
	}); err == nil {
		t.Fatal("expected residency mismatch error on RecordFailureMemoryOutcome")
	}

	// Different timestamp/line still matches normalized hash.
	res, err := acts.LookupFailureHints(ctx, LookupFailureHintsRequest{
		RepoPath:      "acme/api",
		RawDiagnostic: "2026-12-26T09:10:11Z /var/run/main.go:99: undefined: FooBar",
	})
	if err != nil {
		t.Fatalf("LookupFailureHints: %v", err)
	}
	if !strings.Contains(res.HintsBlock, "<historical_hint") || !strings.Contains(res.HintsBlock, "Import package foo") {
		t.Fatalf("unexpected hints block: %q", res.HintsBlock)
	}
	if len(res.MemoryIDs) != 1 || res.MemoryIDs[0] != saved.MemoryID {
		t.Fatalf("unexpected memory IDs: %+v", res.MemoryIDs)
	}

	// Record prevented retry and verify counter increments.
	if err := acts.RecordFailureMemoryOutcome(ctx, RecordFailureMemoryOutcomeRequest{
		MemoryIDs:      []string{saved.MemoryID, saved.MemoryID},
		PreventedRetry: true,
	}); err != nil {
		t.Fatalf("RecordFailureMemoryOutcome: %v", err)
	}
	listed, err := memStore.ListFailureMemories(ctx, "us", "acme/api", 10)
	if err != nil {
		t.Fatalf("ListFailureMemories: %v", err)
	}
	if len(listed) != 1 || listed[0].TimesRetrieved != 1 || listed[0].PreventedRetries != 1 {
		t.Fatalf("expected times_retrieved=1 prevented_retries=1, got %+v", listed)
	}
}
