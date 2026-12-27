package metrics

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeEconomicsBackend struct {
	mu      sync.Mutex
	objects map[string][]byte
}

func newFakeEconomicsBackend() *fakeEconomicsBackend {
	return &fakeEconomicsBackend{objects: make(map[string][]byte)}
}

func (b *fakeEconomicsBackend) PutObject(_ context.Context, key string, data []byte, _ string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	cp := make([]byte, len(data))
	copy(cp, data)
	b.objects[key] = cp
	return nil
}

func (b *fakeEconomicsBackend) ListPrefix(_ context.Context, prefix string) ([]string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var keys []string
	for k := range b.objects {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	return keys, nil
}

func (b *fakeEconomicsBackend) GetObject(_ context.Context, key string) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	data := b.objects[key]
	cp := make([]byte, len(data))
	copy(cp, data)
	return cp, nil
}

func TestObjectEconomicsStore_WriteListAndAggregate(t *testing.T) {
	ctx := context.Background()
	backend := newFakeEconomicsBackend()
	store, err := NewObjectEconomicsStore(backend, "finops")
	if err != nil {
		t.Fatalf("NewObjectEconomicsStore: %v", err)
	}
	day1 := time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)
	day2 := time.Date(2026, 12, 21, 9, 30, 0, 0, time.UTC)
	cache := 0.75

	recs := []RunEconomicsRecord{
		{
			RunID:               "run-1",
			Team:                "platform",
			Repo:                "acme/api",
			Origin:              "factory",
			Outcome:             RunOutcomeMerged,
			Attempts:            1,
			LLMCostUSD:          1.50,
			SandboxComputeUSD:   0.30,
			PreviewComputeUSD:   0.20,
			PromptCacheHitRatio: &cache,
			CIRunnerMinutes:     4,
			WallClockSec:        120,
			CompletedAt:         day1,
		},
		{
			RunID:             "run-2",
			Team:              "core",
			Repo:              "acme/web",
			Origin:            "external",
			Outcome:           RunOutcomeEscalated,
			Attempts:          2,
			LLMCostUSD:        0.80,
			SandboxComputeUSD: 0.10,
			HumanReviewTouches: 1,
			CompletedAt:       day2,
		},
	}
	for _, r := range recs {
		if err := store.WriteRunEconomics(ctx, r); err != nil {
			t.Fatalf("WriteRunEconomics(%s): %v", r.RunID, err)
		}
	}

	// Inject one corrupt object and one DLP-tainted object plus a non-JSON marker.
	_ = backend.PutObject(ctx, "finops/economics/2026-12-20/corrupt.json", []byte("{bad-json"), "application/json")
	_ = backend.PutObject(ctx, "finops/economics/2026-12-21/dlp.json", []byte(`{"run_id":"run-dlp","repo":"acme/api","origin":"factory","outcome":"MERGED","completed_at":"2026-12-21T10:00:00Z","team":"ghp_123456789012345678901234567890123456"}`), "application/json")
	_ = backend.PutObject(ctx, "finops/economics/2026-12-21/ignore.txt", []byte("ignored"), "text/plain")

	listed, skipped, err := store.ListRunEconomics(ctx, EconomicsQuery{
		StartDate: day1,
		EndDate:   day2,
	})
	if err != nil {
		t.Fatalf("ListRunEconomics: %v", err)
	}
	if skipped != 2 {
		t.Fatalf("expected skipped=2 (corrupt + DLP), got %d", skipped)
	}
	if len(listed) != 2 {
		t.Fatalf("expected 2 valid records, got %d", len(listed))
	}

	rollup := AggregateRunEconomics(listed)
	if rollup.RunCount != 2 || rollup.MergedCount != 1 {
		t.Fatalf("unexpected rollup counts: %+v", rollup.EconomicsSummary)
	}
	if rollup.CostPerMergedRunUSD == nil || *rollup.CostPerMergedRunUSD != 2.90 {
		t.Fatalf("unexpected cost per merged run: %v", rollup.CostPerMergedRunUSD)
	}
	if rollup.AvgPromptCacheHitRatio == nil || *rollup.AvgPromptCacheHitRatio != 0.75 {
		t.Fatalf("unexpected avg cache hit ratio: %v", rollup.AvgPromptCacheHitRatio)
	}

	// Filter by team, repo, origin.
	filtered, _, err := store.ListRunEconomics(ctx, EconomicsQuery{
		StartDate: day1,
		EndDate:   day2,
		Team:      "platform",
		RepoPath:  "acme/api",
		Origin:    "factory",
	})
	if err != nil {
		t.Fatalf("filtered ListRunEconomics: %v", err)
	}
	if len(filtered) != 1 || filtered[0].RunID != "run-1" {
		t.Fatalf("unexpected filtered records: %+v", filtered)
	}
}

func TestNormalizeEconomicsDateRange_RejectsInvalidAndOverSpan(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	start, end, err := NormalizeEconomicsDateRange(time.Time{}, time.Time{}, now)
	if err != nil {
		t.Fatalf("default range error: %v", err)
	}
	if start.Format("2006-01-02") != "2026-12-20" || end.Format("2006-01-02") != "2026-12-26" {
		t.Fatalf("unexpected default range: %s..%s", start, end)
	}

	if _, _, err := NormalizeEconomicsDateRange(now, now.AddDate(0, 0, -1), now); err == nil {
		t.Fatal("expected error for inverted date range")
	}

	if _, _, err := NormalizeEconomicsDateRange(now.AddDate(0, 0, -MaxEconomicsQueryDays), now, now); err == nil {
		t.Fatal("expected error for range exceeding MaxEconomicsQueryDays")
	}
}

func TestMemoryEconomicsStore_FiltersAndDefaultRange(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryEconomicsStore()
	fixedNow := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return fixedNow }

	if err := store.WriteRunEconomics(ctx, RunEconomicsRecord{
		RunID:       "r-in",
		Team:        "t1",
		Repo:        "acme/a",
		Origin:      "factory",
		Outcome:     RunOutcomeMerged,
		LLMCostUSD:  1.0,
		CompletedAt: fixedNow.AddDate(0, 0, -2),
	}); err != nil {
		t.Fatalf("write r-in: %v", err)
	}
	if err := store.WriteRunEconomics(ctx, RunEconomicsRecord{
		RunID:       "r-old",
		Team:        "t1",
		Repo:        "acme/a",
		Origin:      "factory",
		Outcome:     RunOutcomeMerged,
		LLMCostUSD:  2.0,
		CompletedAt: fixedNow.AddDate(0, 0, -10),
	}); err != nil {
		t.Fatalf("write r-old: %v", err)
	}

	recs, skipped, err := store.ListRunEconomics(ctx, EconomicsQuery{})
	if err != nil {
		t.Fatalf("ListRunEconomics: %v", err)
	}
	if skipped != 0 || len(recs) != 1 || recs[0].RunID != "r-in" {
		t.Fatalf("expected only r-in in default 7d window, got recs=%+v skipped=%d", recs, skipped)
	}
}
