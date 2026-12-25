package index

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestNormalizeErrorSignature(t *testing.T) {
	rawA := "2026-12-24T23:10:01.123Z ERROR [550e8400-e29b-41d4-a716-446655440000] /Users/alice/work/repo/pkg/foo.go:42:13 panic at 0xc0001a2b3c   line 42, col 13"
	rawB := "2026-12-25T08:00:00Z\tERROR [11111111-2222-3333-4444-555555555555] /tmp/ci-999/build/pkg/foo.go:99:2 panic at 0x7fff5fbff8c0 line 99, column 2"
	normA, hashA := NormalizeErrorSignature(rawA)
	normB, hashB := NormalizeErrorSignature(rawB)

	if normA == "" || hashA == "" {
		t.Fatalf("expected non-empty normalized signature and hash, got %q %q", normA, hashA)
	}
	if normA != normB || hashA != hashB {
		t.Fatalf("expected deterministic normalization:\nA: %q (%s)\nB: %q (%s)", normA, hashA, normB, hashB)
	}
	for _, forbidden := range []string{"2026-12-24", "550e8400", "/Users/alice", "0xc0001a2b3c", ":42:13"} {
		if strings.Contains(normA, forbidden) {
			t.Errorf("normalized signature still contains %q: %s", forbidden, normA)
		}
	}

	// Adjacent space-delimited Unix and Windows paths.
	adjNorm, _ := NormalizeErrorSignature("cannot copy /var/tmp/a/file.go /opt/build/b/out.go from C:\\Users\\dev\\src\\main.go")
	if strings.Contains(adjNorm, "/var/tmp") || strings.Contains(adjNorm, "/opt/build") || strings.Contains(adjNorm, `C:\Users`) {
		t.Fatalf("expected all absolute paths stripped, got %q", adjNorm)
	}

	// Capped to MaxErrorSignatureChars (rune-safe).
	longRaw := strings.Repeat("é", MaxErrorSignatureChars+120)
	longNorm, longHash := NormalizeErrorSignature(longRaw)
	if utf8.RuneCountInString(longNorm) != MaxErrorSignatureChars {
		t.Fatalf("expected rune length %d, got %d", MaxErrorSignatureChars, utf8.RuneCountInString(longNorm))
	}
	if !utf8.ValidString(longNorm) || len(longHash) != 64 {
		t.Fatalf("expected valid UTF-8 and 64-char sha256 hex, got valid=%v hashLen=%d", utf8.ValidString(longNorm), len(longHash))
	}

	// Empty / whitespace input.
	emptyNorm, emptyHash := NormalizeErrorSignature("   \n\t  ")
	if emptyNorm != "" || emptyHash != "" {
		t.Fatalf("expected empty result for whitespace input, got %q %q", emptyNorm, emptyHash)
	}
}

func TestValidateAndScrubFailureMemory(t *testing.T) {
	base := FailureMemory{
		DataRegion:        "US",
		RepoScope:         "acme/service",
		ToolName:          "go-test",
		LockfileMajorHash: "LockHashV1",
		ErrorSignature:    "undefined: FooBar at <path>:<loc>",
		VerifiedFixHint:   "Run codegen before executing go test on pkg/foo.",
		ProvenanceRunIDs:  []string{"run-2", "run-1", "run-2", " "},
	}

	clean, err := ValidateAndScrubFailureMemory(base)
	if err != nil {
		t.Fatalf("expected valid memory, got %v", err)
	}
	if clean.DataRegion != "us" || clean.LockfileMajorHash != "lockhashv1" {
		t.Fatalf("expected lowercased region/lockfile hash, got region=%q lock=%q", clean.DataRegion, clean.LockfileMajorHash)
	}
	if clean.NormalizedErrHash == "" || !strings.HasPrefix(clean.MemoryID, "fm-") {
		t.Fatalf("expected derived hash and memory ID, got hash=%q id=%q", clean.NormalizedErrHash, clean.MemoryID)
	}
	if strings.Join(clean.ProvenanceRunIDs, ",") != "run-1,run-2" {
		t.Fatalf("expected sorted deduplicated provenance run IDs, got %v", clean.ProvenanceRunIDs)
	}

	// Empty DataRegion rejected.
	noRegion := base
	noRegion.DataRegion = "   "
	if _, err := ValidateAndScrubFailureMemory(noRegion); !errors.Is(err, ErrInvalidFailureMemory) {
		t.Fatalf("expected ErrInvalidFailureMemory for empty dataRegion, got %v", err)
	}

	// Length bounds enforced.
	longSig := base
	longSig.ErrorSignature = strings.Repeat("x", MaxErrorSignatureChars+1)
	if _, err := ValidateAndScrubFailureMemory(longSig); !errors.Is(err, ErrInvalidFailureMemory) {
		t.Fatalf("expected ErrInvalidFailureMemory for oversized errorSignature, got %v", err)
	}
	longHint := base
	longHint.VerifiedFixHint = strings.Repeat("y", MaxVerifiedFixHintChars+1)
	if _, err := ValidateAndScrubFailureMemory(longHint); !errors.Is(err, ErrInvalidFailureMemory) {
		t.Fatalf("expected ErrInvalidFailureMemory for oversized verifiedFixHint, got %v", err)
	}

	// Negative counters rejected.
	neg := base
	neg.PreventedRetries = -1
	if _, err := ValidateAndScrubFailureMemory(neg); !errors.Is(err, ErrInvalidFailureMemory) {
		t.Fatalf("expected ErrInvalidFailureMemory for negative preventedRetries, got %v", err)
	}

	// Fail-closed DLP checks without echoing sensitive values.
	fakeToken := "ghp_" + "AbCdEf1234567890"
	secretCases := []struct {
		name   string
		mutate func(m *FailureMemory)
		leak   string
	}{
		{
			name:   "token in fix hint",
			mutate: func(m *FailureMemory) { m.VerifiedFixHint = "export TOKEN=" + fakeToken },
			leak:   fakeToken,
		},
		{
			name:   "email in error signature",
			mutate: func(m *FailureMemory) { m.ErrorSignature = "auth failed for alice@example.com" },
			leak:   "alice@example.com",
		},
		{
			name:   "ssn in provenance run id",
			mutate: func(m *FailureMemory) { m.ProvenanceRunIDs = []string{"run-123-45-6789"} },
			leak:   "123-45-6789",
		},
	}
	for _, tc := range secretCases {
		t.Run(tc.name, func(t *testing.T) {
			m := base
			tc.mutate(&m)
			_, err := ValidateAndScrubFailureMemory(m)
			if !errors.Is(err, ErrFailureMemoryDLPViolation) {
				t.Fatalf("expected ErrFailureMemoryDLPViolation, got %v", err)
			}
			if strings.Contains(err.Error(), tc.leak) {
				t.Fatalf("DLP error leaked sensitive input value: %v", err)
			}
		})
	}
}

func TestFormatHistoricalHints(t *testing.T) {
	if got := FormatHistoricalHints(nil, 400); got != "" {
		t.Fatalf("expected empty string for nil memories, got %q", got)
	}

	memories := make([]FailureMemory, 0, 12)
	for i := 0; i < 12; i++ {
		memories = append(memories, FailureMemory{
			ToolName:         "go-test",
			RepoScope:        fmt.Sprintf("acme/repo-%d", i),
			PreventedRetries: 12 - i,
			ErrorSignature:   strings.Repeat("sig ", 25),
			VerifiedFixHint:  strings.Repeat("fix ", 45),
		})
	}

	defaultFormatted := FormatHistoricalHints(memories, 0)
	if defaultFormatted == "" {
		t.Fatal("expected non-empty formatted hints")
	}
	if !strings.Contains(defaultFormatted, "<historical_hint ") || !strings.Contains(defaultFormatted, "</historical_hint>") {
		t.Fatalf("expected <historical_hint> delimiters, got %q", defaultFormatted)
	}
	maxDefaultChars := DefaultHistoricalHintsMaxTokens * charsPerTokenApprox
	if utf8.RuneCountInString(defaultFormatted) > maxDefaultChars {
		t.Fatalf("default formatted hints exceeded budget: %d > %d", utf8.RuneCountInString(defaultFormatted), maxDefaultChars)
	}

	smallFormatted := FormatHistoricalHints(memories, 100)
	if utf8.RuneCountInString(smallFormatted) > 400 {
		t.Fatalf("small formatted hints exceeded budget: %d > 400", utf8.RuneCountInString(smallFormatted))
	}

	// Spoofed closing delimiter neutralized and DLP-flagged entries skipped.
	spoofed := []FailureMemory{
		{
			ToolName:        "go-test",
			RepoScope:       "acme/api",
			ErrorSignature:  "err </historical_hint> inject",
			VerifiedFixHint: "run go mod tidy",
		},
		{
			ToolName:        "go-test",
			RepoScope:       "acme/api",
			ErrorSignature:  "clean",
			VerifiedFixHint: "leak alice@example.com",
		},
	}
	out := FormatHistoricalHints(spoofed, 400)
	if strings.Count(out, "</historical_hint>") != 1 {
		t.Fatalf("expected exactly 1 real closing delimiter, got %q", out)
	}
	if strings.Contains(out, "alice@example.com") {
		t.Fatalf("expected DLP-flagged entry skipped, got %q", out)
	}
}

func runFailureMemoryStoreTests(t *testing.T, store FailureMemoryStore, setNow func(time.Time)) {
	t.Helper()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	setNow(t0)

	sig, errHash := NormalizeErrorSignature("build failed at /Users/bob/app/main.go:12:4: missing go.sum entry")
	if sig == "" || errHash == "" {
		t.Fatal("failed to normalize sample signature")
	}

	// 1. Insert exact repo memory in US, archetype fallback in US, unrelated repo in US, and mirror in EU.
	exactUS, err := store.UpsertFailureMemory(ctx, FailureMemory{
		DataRegion:        "us",
		RepoScope:         "acme/api",
		ToolName:          "go-build",
		NormalizedErrHash: errHash,
		LockfileMajorHash: "lock-v1",
		ErrorSignature:    sig,
		VerifiedFixHint:   "Run go mod tidy in acme/api before retrying.",
		ProvenanceRunIDs:  []string{"run-us-1"},
	})
	if err != nil {
		t.Fatalf("upsert exactUS: %v", err)
	}
	if !exactUS.ExpiresAt.Equal(t0.Add(DefaultFailureMemoryTTL)) {
		t.Fatalf("expected 30-day default TTL, got %s", exactUS.ExpiresAt)
	}

	// Conflict upsert merges provenance_run_ids and updates hint while preserving MemoryID & counters.
	updatedUS, err := store.UpsertFailureMemory(ctx, FailureMemory{
		DataRegion:        "us",
		RepoScope:         "acme/api",
		ToolName:          "go-build",
		NormalizedErrHash: errHash,
		LockfileMajorHash: "lock-v1",
		ErrorSignature:    sig,
		VerifiedFixHint:   "Run go mod tidy and verify go.sum checksums.",
		ProvenanceRunIDs:  []string{"run-us-2", "run-us-1"},
	})
	if err != nil {
		t.Fatalf("conflict upsert exactUS: %v", err)
	}
	if updatedUS.MemoryID != exactUS.MemoryID {
		t.Fatalf("expected preserved memoryId %q, got %q", exactUS.MemoryID, updatedUS.MemoryID)
	}
	if strings.Join(updatedUS.ProvenanceRunIDs, ",") != "run-us-1,run-us-2" {
		t.Fatalf("expected merged provenance IDs, got %v", updatedUS.ProvenanceRunIDs)
	}

	if _, err := store.UpsertFailureMemory(ctx, FailureMemory{
		DataRegion:        "us",
		RepoScope:         "archetype:go-service",
		ToolName:          "go-build",
		NormalizedErrHash: errHash,
		LockfileMajorHash: "lock-v1",
		ErrorSignature:    sig,
		VerifiedFixHint:   "Generic Go service fix: run go mod tidy.",
		ProvenanceRunIDs:  []string{"run-arch-1"},
	}); err != nil {
		t.Fatalf("upsert archetype fallback: %v", err)
	}

	if _, err := store.UpsertFailureMemory(ctx, FailureMemory{
		DataRegion:        "us",
		RepoScope:         "acme/other",
		ToolName:          "go-build",
		NormalizedErrHash: errHash,
		LockfileMajorHash: "lock-v1",
		ErrorSignature:    sig,
		VerifiedFixHint:   "Should not leak to acme/api lookup.",
	}); err != nil {
		t.Fatalf("upsert unrelated repo: %v", err)
	}

	euMem, err := store.UpsertFailureMemory(ctx, FailureMemory{
		DataRegion:        "eu",
		RepoScope:         "acme/api",
		ToolName:          "go-build",
		NormalizedErrHash: errHash,
		LockfileMajorHash: "lock-v1",
		ErrorSignature:    sig,
		VerifiedFixHint:   "EU sovereign hint.",
	})
	if err != nil {
		t.Fatalf("upsert euMem: %v", err)
	}

	// 2. DLP fail-closed on upsert.
	if _, err := store.UpsertFailureMemory(ctx, FailureMemory{
		DataRegion:        "us",
		RepoScope:         "acme/api",
		ToolName:          "go-build",
		NormalizedErrHash: errHash,
		LockfileMajorHash: "lock-v2",
		ErrorSignature:    sig,
		VerifiedFixHint:   "Use key sk-supersecret1234567890",
	}); !errors.Is(err, ErrFailureMemoryDLPViolation) {
		t.Fatalf("expected DLP rejection on upsert, got %v", err)
	}

	// 3. Lookup prefers exact repo_scope before archetype fallback and excludes unrelated repos.
	hits, err := store.LookupFailureMemories(ctx, FailureMemoryQuery{
		DataRegion:        "us",
		RepoScope:         "acme/api",
		ToolName:          "go-build",
		NormalizedErrHash: errHash,
		LockfileMajorHash: "lock-v1",
		Now:               t0.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("lookup us: %v", err)
	}
	if len(hits) != 2 || hits[0].RepoScope != "acme/api" || hits[1].RepoScope != "archetype:go-service" {
		t.Fatalf("expected [acme/api, archetype:go-service], got %+v", hits)
	}

	// Cross-region isolation (eu vs us with apac returning 0 rows).
	apacHits, err := store.LookupFailureMemories(ctx, FailureMemoryQuery{
		DataRegion:        "apac",
		RepoScope:         "acme/api",
		ToolName:          "go-build",
		NormalizedErrHash: errHash,
		LockfileMajorHash: "lock-v1",
		Now:               t0.Add(time.Hour),
	})
	if err != nil || len(apacHits) != 0 {
		t.Fatalf("expected 0 apac rows, got %+v err=%v", apacHits, err)
	}

	// Cross-region EU lookup only returns EU row (never US archetype).
	euHits, err := store.LookupFailureMemories(ctx, FailureMemoryQuery{
		DataRegion:        "eu",
		RepoScope:         "acme/api",
		ToolName:          "go-build",
		NormalizedErrHash: errHash,
		LockfileMajorHash: "lock-v1",
		Now:               t0.Add(time.Hour),
	})
	if err != nil || len(euHits) != 1 || euHits[0].MemoryID != euMem.MemoryID {
		t.Fatalf("expected only euMem, got %+v err=%v", euHits, err)
	}

	// 4. Lockfile major-hash invalidation.
	mismatchHits, err := store.LookupFailureMemories(ctx, FailureMemoryQuery{
		DataRegion:        "us",
		RepoScope:         "acme/api",
		ToolName:          "go-build",
		NormalizedErrHash: errHash,
		LockfileMajorHash: "lock-v2",
		Now:               t0.Add(time.Hour),
	})
	if err != nil || len(mismatchHits) != 0 {
		t.Fatalf("expected 0 rows on lockfile hash mismatch, got %+v err=%v", mismatchHits, err)
	}

	// 5. RecordMemoryOutcome & graduation threshold (>= 3) + MarkMemoryGraduated.
	for i := 0; i < 3; i++ {
		if err := store.RecordMemoryOutcome(ctx, "us", exactUS.MemoryID, true); err != nil {
			t.Fatalf("record outcome %d: %v", i, err)
		}
	}
	if err := store.RecordMemoryOutcome(ctx, "eu", exactUS.MemoryID, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected cross-region RecordMemoryOutcome ErrNotFound, got %v", err)
	}
	// Re-upserting must NOT reset times_retrieved or prevented_retries.
	reUpsert, err := store.UpsertFailureMemory(ctx, FailureMemory{
		DataRegion:        "us",
		RepoScope:         "acme/api",
		ToolName:          "go-build",
		NormalizedErrHash: errHash,
		LockfileMajorHash: "lock-v1",
		ErrorSignature:    sig,
		VerifiedFixHint:   "Run go mod tidy and commit go.sum.",
		ProvenanceRunIDs:  []string{"run-us-3"},
	})
	if err != nil {
		t.Fatalf("re-upsert exactUS: %v", err)
	}
	if reUpsert.TimesRetrieved != 3 || reUpsert.PreventedRetries != 3 {
		t.Fatalf("expected counters preserved (3,3), got (%d,%d)", reUpsert.TimesRetrieved, reUpsert.PreventedRetries)
	}

	candsUS, err := store.ListGraduationCandidates(ctx, "us", DefaultGraduationThreshold)
	if err != nil || len(candsUS) != 1 || candsUS[0].MemoryID != exactUS.MemoryID {
		t.Fatalf("expected exactUS graduation candidate, got %+v err=%v", candsUS, err)
	}
	candsEU, err := store.ListGraduationCandidates(ctx, "eu", DefaultGraduationThreshold)
	if err != nil || len(candsEU) != 0 {
		t.Fatalf("expected 0 EU graduation candidates, got %+v err=%v", candsEU, err)
	}

	if err := store.MarkMemoryGraduated(ctx, "eu", exactUS.MemoryID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected cross-region MarkMemoryGraduated ErrNotFound, got %v", err)
	}
	if err := store.MarkMemoryGraduated(ctx, "us", exactUS.MemoryID); err != nil {
		t.Fatalf("mark graduated: %v", err)
	}
	candsAfter, err := store.ListGraduationCandidates(ctx, "us", DefaultGraduationThreshold)
	if err != nil || len(candsAfter) != 0 {
		t.Fatalf("expected 0 graduation candidates after graduation, got %+v err=%v", candsAfter, err)
	}

	// 6. 30-day expiry exclusion and pruning.
	afterTTL := t0.Add(DefaultFailureMemoryTTL + time.Minute)
	expiredHits, err := store.LookupFailureMemories(ctx, FailureMemoryQuery{
		DataRegion:        "us",
		RepoScope:         "acme/api",
		ToolName:          "go-build",
		NormalizedErrHash: errHash,
		LockfileMajorHash: "lock-v1",
		Now:               afterTTL,
	})
	if err != nil || len(expiredHits) != 0 {
		t.Fatalf("expected 0 hits after 30d TTL, got %+v err=%v", expiredHits, err)
	}

	// Insert one fresh record that survives pruning.
	if _, err := store.UpsertFailureMemory(ctx, FailureMemory{
		DataRegion:        "us",
		RepoScope:         "acme/api",
		ToolName:          "go-build",
		NormalizedErrHash: errHash,
		LockfileMajorHash: "lock-v3",
		ErrorSignature:    sig,
		VerifiedFixHint:   "Fresh hint surviving prune.",
		ExpiresAt:         afterTTL.Add(24 * time.Hour),
	}); err != nil {
		t.Fatalf("upsert fresh memory: %v", err)
	}

	pruned, err := store.PruneExpiredFailureMemories(ctx, afterTTL)
	if err != nil {
		t.Fatalf("prune expired: %v", err)
	}
	if pruned != 4 {
		t.Fatalf("expected 4 expired memories pruned, got %d", pruned)
	}

	surviving, err := store.LookupFailureMemories(ctx, FailureMemoryQuery{
		DataRegion:        "us",
		RepoScope:         "acme/api",
		ToolName:          "go-build",
		NormalizedErrHash: errHash,
		LockfileMajorHash: "lock-v3",
		Now:               afterTTL,
	})
	if err != nil || len(surviving) != 1 {
		t.Fatalf("expected 1 surviving memory after prune, got %+v err=%v", surviving, err)
	}
}

func TestMemoryStore_FailureMemoryStore(t *testing.T) {
	store := NewMemoryStore()
	runFailureMemoryStoreTests(t, store, func(now time.Time) {
		store.now = func() time.Time { return now }
	})
}

func TestSQLiteStore_FailureMemoryStore(t *testing.T) {
	store, err := NewSQLiteStore(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	runFailureMemoryStoreTests(t, store, func(now time.Time) {
		store.now = func() time.Time { return now }
	})
}

func TestFailureMemoryMigrationsEmbedded(t *testing.T) {
	cases := []struct {
		path  string
		extra string
	}{
		{path: "migrations/0005_failure_memories_postgres.sql", extra: "TEXT[]"},
		{path: "migrations/0005_failure_memories_sqlite.sql", extra: "DEFAULT '[]'"},
	}
	for _, tc := range cases {
		raw, err := migrationsFS.ReadFile(tc.path)
		if err != nil {
			t.Fatalf("read %s: %v", tc.path, err)
		}
		ddl := string(raw)
		for _, want := range []string{
			"CREATE TABLE IF NOT EXISTS failure_memories",
			"CHECK (length(trim(data_region)) > 0)",
			"UNIQUE (data_region, repo_scope, tool_name, normalized_err_hash, lockfile_major_hash)",
			"idx_failure_memories_lookup",
			tc.extra,
		} {
			if !strings.Contains(ddl, want) {
				t.Errorf("%s missing expected DDL clause %q", tc.path, want)
			}
		}
	}
}
