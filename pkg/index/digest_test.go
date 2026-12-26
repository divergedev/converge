package index

import (
	"context"
	"strings"
	"testing"
	"time"
)

func runDigestDeliveryStoreContract(t *testing.T, store DigestDeliveryStore) {
	t.Helper()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	t1 := t0.Add(24 * time.Hour)

	if err := store.UpsertDigestDeliveries(ctx, []DigestDeliveryRecord{
		{
			DataRegion:      "US",
			SinkKey:         "platform-digest",
			RepoPath:        "org/svc-a",
			ChangeID:        "12",
			LastHeadSHA:     "aaa111",
			LastReasonCode:  "ci_failed",
			FirstNotifiedAt: t0,
			LastNotifiedAt:  t0,
		},
		{
			DataRegion:      "eu",
			SinkKey:         "platform-digest",
			RepoPath:        "org/svc-eu",
			ChangeID:        "1",
			LastHeadSHA:     "eee111",
			LastReasonCode:  "ci_failed",
			FirstNotifiedAt: t0,
			LastNotifiedAt:  t0,
		},
	}); err != nil {
		t.Fatalf("initial upsert: %v", err)
	}

	// Update existing checkpoint; FirstNotifiedAt must be preserved.
	if err := store.UpsertDigestDeliveries(ctx, []DigestDeliveryRecord{
		{
			DataRegion:      "us",
			SinkKey:         "platform-digest",
			RepoPath:        "org/svc-a",
			ChangeID:        "12",
			LastHeadSHA:     "bbb222",
			LastReasonCode:  "rebase_conflict",
			FirstNotifiedAt: t1,
			LastNotifiedAt:  t1,
		},
	}); err != nil {
		t.Fatalf("second upsert: %v", err)
	}

	usList, err := store.ListDigestDeliveries(ctx, "us")
	if err != nil {
		t.Fatalf("list us: %v", err)
	}
	if len(usList) != 1 {
		t.Fatalf("expected 1 us record, got %d", len(usList))
	}
	got := usList[0]
	if got.LastHeadSHA != "bbb222" || got.LastReasonCode != "rebase_conflict" {
		t.Fatalf("unexpected updated fields: %+v", got)
	}
	if !got.FirstNotifiedAt.Equal(t0) {
		t.Fatalf("expected FirstNotifiedAt preserved as %s, got %s", t0, got.FirstNotifiedAt)
	}
	if !got.LastNotifiedAt.Equal(t1) {
		t.Fatalf("expected LastNotifiedAt updated to %s, got %s", t1, got.LastNotifiedAt)
	}

	// Validation failure check.
	if err := store.UpsertDigestDeliveries(ctx, []DigestDeliveryRecord{{DataRegion: "us"}}); err == nil {
		t.Fatal("expected error for incomplete record")
	}

	// Prune strictly before t1 removes nothing in us, removes eu record at t0.
	deleted, err := store.DeleteDigestDeliveriesBefore(ctx, "us", t1)
	if err != nil || deleted != 0 {
		t.Fatalf("expected 0 us deleted, got %d err=%v", deleted, err)
	}
	deleted, err = store.DeleteDigestDeliveriesBefore(ctx, "eu", t1)
	if err != nil || deleted != 1 {
		t.Fatalf("expected 1 eu deleted, got %d err=%v", deleted, err)
	}
}

func TestDigestDeliveryStore_Memory(t *testing.T) {
	runDigestDeliveryStoreContract(t, NewMemoryStore())
}

func TestDigestDeliveryStore_SQLite(t *testing.T) {
	store, err := NewSQLiteStore(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("new sqlite store: %v", err)
	}
	defer func() { _ = store.Close() }()
	runDigestDeliveryStoreContract(t, store)
}

func TestPostgresMigration0006_Embedded(t *testing.T) {
	raw, err := migrationsFS.ReadFile("migrations/0006_digest_deliveries_postgres.sql")
	if err != nil {
		t.Fatalf("read 0006 postgres migration: %v", err)
	}
	ddl := string(raw)
	for _, want := range []string{"CREATE TABLE IF NOT EXISTS digest_deliveries", "PRIMARY KEY (data_region, sink_key, repo_path, change_id)"} {
		if !strings.Contains(ddl, want) {
			t.Fatalf("expected postgres migration to contain %q", want)
		}
	}
}
