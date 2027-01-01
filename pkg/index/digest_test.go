package index

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/auth"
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

	// AlertDedupKey persistence, MarkDigestDeliveriesResolved, ListActiveDigestDeliveries, and re-upsert reset.
	t2 := t1.Add(2 * time.Hour)
	t3 := t2.Add(3 * time.Hour)
	if err := store.UpsertDigestDeliveries(ctx, []DigestDeliveryRecord{
		{
			DataRegion:      "us",
			SinkKey:         "goalert-queue",
			RepoPath:        "org/svc-b",
			ChangeID:        "99",
			LastHeadSHA:     "ccc333",
			LastReasonCode:  "human_merge_ready",
			AlertDedupKey:   "converge:us:org/svc-b!99",
			FirstNotifiedAt: t1,
			LastNotifiedAt:  t1,
		},
	}); err != nil {
		t.Fatalf("upsert alert record: %v", err)
	}
	active, err := store.ListActiveDigestDeliveries(ctx, "us")
	if err != nil || len(active) != 2 {
		t.Fatalf("expected 2 active us records, got %d err=%v", len(active), err)
	}
	if err := store.MarkDigestDeliveriesResolved(ctx, "us", []DigestDeliveryKey{
		{DataRegion: "us", SinkKey: "goalert-queue", RepoPath: "org/svc-b", ChangeID: "99"},
	}, t2); err != nil {
		t.Fatalf("mark resolved: %v", err)
	}
	active, err = store.ListActiveDigestDeliveries(ctx, "us")
	if err != nil || len(active) != 1 {
		t.Fatalf("expected 1 active us record after resolve, got %d err=%v", len(active), err)
	}
	// Re-upserting a resolved record clears ResolvedAt and resets FirstNotifiedAt.
	if err := store.UpsertDigestDeliveries(ctx, []DigestDeliveryRecord{
		{
			DataRegion:      "us",
			SinkKey:         "goalert-queue",
			RepoPath:        "org/svc-b",
			ChangeID:        "99",
			LastHeadSHA:     "ddd444",
			LastReasonCode:  "human_merge_ready",
			FirstNotifiedAt: t3,
			LastNotifiedAt:  t3,
		},
	}); err != nil {
		t.Fatalf("re-upsert resolved record: %v", err)
	}
	active, err = store.ListActiveDigestDeliveries(ctx, "us")
	if err != nil || len(active) != 2 {
		t.Fatalf("expected 2 active us records after re-upsert, got %d err=%v", len(active), err)
	}
	var found *DigestDeliveryRecord
	for i := range active {
		if active[i].SinkKey == "goalert-queue" {
			found = &active[i]
		}
	}
	if found == nil {
		t.Fatal("expected goalert-queue record to be active again")
	}
	if found.AlertDedupKey != "converge:us:org/svc-b!99" {
		t.Fatalf("expected AlertDedupKey preserved, got %q", found.AlertDedupKey)
	}
	if !found.FirstNotifiedAt.Equal(t3) {
		t.Fatalf("expected FirstNotifiedAt reset to %s after resolve, got %s", t3, found.FirstNotifiedAt)
	}
	if found.ResolvedAt != nil {
		t.Fatalf("expected ResolvedAt cleared, got %v", found.ResolvedAt)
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

	// Verify RunRecord.ProofsVerified round-trips through SQLite.
	ctx := context.Background()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	if err := store.UpsertRun(ctx, RunRecord{
		WorkflowID:     "adopt-org-svc-mr-5",
		RunID:          "r-5",
		Kind:           "adopt_external_change",
		DataRegion:     "us",
		Team:           "platform",
		RepoPath:       "org/svc",
		Visibility:     "org_wide",
		State:          "ESCALATED",
		Outcome:        "ESCALATED",
		ReasonCode:     "human_merge_ready",
		ProofsVerified: true,
		CreatedAt:      now,
		UpdatedAt:      now,
	}); err != nil {
		t.Fatalf("upsert run with ProofsVerified: %v", err)
	}
	got, err := store.GetRun(ctx, auth.ReadScope{GlobalRead: true}, "adopt-org-svc-mr-5")
	if err != nil {
		t.Fatalf("get run: %v", err)
	}
	if !got.ProofsVerified {
		t.Fatal("expected ProofsVerified=true round-tripped from SQLite")
	}
}

func TestPostgresMigration0007_Embedded(t *testing.T) {
	raw, err := migrationsFS.ReadFile("migrations/0007_human_gate_and_alert_state_postgres.sql")
	if err != nil {
		t.Fatalf("read 0007 postgres migration: %v", err)
	}
	ddl := string(raw)
	for _, want := range []string{"proofs_verified", "alert_dedup_key", "resolved_at", "idx_digest_deliveries_active_lookup"} {
		if !strings.Contains(ddl, want) {
			t.Fatalf("expected 0007 postgres migration to contain %q", want)
		}
	}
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

func TestWorkOrderKindPersistenceAndMigration0008(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

	checkStore := func(t *testing.T, store RunIndex) {
		t.Helper()
		rec := RunRecord{
			WorkflowID:    "wf-kind-1",
			RunID:         "r-kind-1",
			Kind:          "repo_task",
			WorkOrderKind: "alert_repro",
			DataRegion:    "us",
			Team:          "platform",
			RepoPath:      "org/svc",
			Visibility:    "org_wide",
			State:         "RUNNING",
			StateVersion:  1,
			CreatedAt:     now,
			UpdatedAt:     now,
		}
		if err := store.UpsertRun(ctx, rec); err != nil {
			t.Fatalf("upsert initial run: %v", err)
		}
		got, err := store.GetRun(ctx, auth.ReadScope{GlobalRead: true}, rec.WorkflowID)
		if err != nil {
			t.Fatalf("get initial run: %v", err)
		}
		if got.Kind != "repo_task" || got.WorkOrderKind != "alert_repro" {
			t.Fatalf("expected Kind=repo_task WorkOrderKind=alert_repro, got Kind=%q WorkOrderKind=%q", got.Kind, got.WorkOrderKind)
		}

		// Subsequent upsert with empty WorkOrderKind preserves previously stored value.
		rec.WorkOrderKind = ""
		rec.State = "WAITING_APPROVAL"
		rec.StateVersion = 2
		rec.UpdatedAt = now.Add(time.Minute)
		if err := store.UpsertRun(ctx, rec); err != nil {
			t.Fatalf("upsert follow-up run: %v", err)
		}
		got, err = store.GetRun(ctx, auth.ReadScope{GlobalRead: true}, rec.WorkflowID)
		if err != nil {
			t.Fatalf("get follow-up run: %v", err)
		}
		if got.Kind != "repo_task" || got.WorkOrderKind != "alert_repro" {
			t.Fatalf("expected preserved WorkOrderKind=alert_repro and Kind=repo_task, got Kind=%q WorkOrderKind=%q", got.Kind, got.WorkOrderKind)
		}
	}

	t.Run("memory", func(t *testing.T) {
		checkStore(t, NewMemoryStore())
	})
	t.Run("sqlite", func(t *testing.T) {
		store, err := NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "index.db"))
		if err != nil {
			t.Fatalf("open sqlite: %v", err)
		}
		defer func() { _ = store.Close() }()
		checkStore(t, store)
	})

	raw, err := migrationsFS.ReadFile("migrations/0008_work_order_kind_postgres.sql")
	if err != nil {
		t.Fatalf("read 0008 postgres migration: %v", err)
	}
	if !strings.Contains(string(raw), "work_order_kind") {
		t.Fatalf("expected 0008 postgres migration to contain work_order_kind, got %q", string(raw))
	}
}
