package index

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"
)

func runPushDeviceStoreTests(t *testing.T, store PushDeviceStore) {
	t.Helper()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)

	// Upsert & list.
	if err := store.UpsertPushDevice(ctx, PushDeviceRecord{
		PrincipalID: "alice",
		DataRegion:  "us",
		DeviceID:    "dev-1",
		Platform:    "ios",
		PushToken:   "tok-alice-ios-123456",
		AppVersion:  "0.1.0",
		CreatedAt:   t0,
		UpdatedAt:   t0,
	}); err != nil {
		t.Fatalf("upsert alice us: %v", err)
	}
	if err := store.UpsertPushDevice(ctx, PushDeviceRecord{
		PrincipalID: "alice",
		DataRegion:  "eu",
		DeviceID:    "dev-1",
		Platform:    "ios",
		PushToken:   "tok-alice-eu-123456",
		AppVersion:  "0.1.0",
		CreatedAt:   t0,
		UpdatedAt:   t0,
	}); err != nil {
		t.Fatalf("upsert alice eu: %v", err)
	}

	usList, err := store.ListPushDevices(ctx, "alice", "us")
	if err != nil || len(usList) != 1 || usList[0].PushToken != "tok-alice-ios-123456" {
		t.Fatalf("expected 1 us device for alice, got %+v err=%v", usList, err)
	}
	euList, err := store.ListPushDevices(ctx, "alice", "eu")
	if err != nil || len(euList) != 1 || euList[0].PushToken != "tok-alice-eu-123456" {
		t.Fatalf("expected 1 eu device for alice, got %+v err=%v", euList, err)
	}

	// Token rotation updates existing row in place.
	if err := store.UpsertPushDevice(ctx, PushDeviceRecord{
		PrincipalID: "alice",
		DataRegion:  "us",
		DeviceID:    "dev-1",
		Platform:    "ios",
		PushToken:   "tok-alice-rotated-1234",
		AppVersion:  "0.2.0",
		UpdatedAt:   t0.Add(time.Minute),
	}); err != nil {
		t.Fatalf("rotate token: %v", err)
	}
	usList, err = store.ListPushDevices(ctx, "alice", "us")
	if err != nil || len(usList) != 1 || usList[0].PushToken != "tok-alice-rotated-1234" || usList[0].AppVersion != "0.2.0" {
		t.Fatalf("expected rotated token, got %+v err=%v", usList, err)
	}

	// Same token registered by bob in US evicts alice's US registration (leaves alice's EU intact).
	if err := store.UpsertPushDevice(ctx, PushDeviceRecord{
		PrincipalID: "bob",
		DataRegion:  "us",
		DeviceID:    "dev-bob",
		Platform:    "android",
		PushToken:   "tok-alice-rotated-1234",
		AppVersion:  "0.2.0",
		UpdatedAt:   t0.Add(2 * time.Minute),
	}); err != nil {
		t.Fatalf("bob claim token: %v", err)
	}
	usAlice, _ := store.ListPushDevices(ctx, "alice", "us")
	if len(usAlice) != 0 {
		t.Fatalf("expected alice us evicted after token reassignment, got %+v", usAlice)
	}
	euAlice, _ := store.ListPushDevices(ctx, "alice", "eu")
	if len(euAlice) != 1 {
		t.Fatalf("expected alice eu untouched, got %+v", euAlice)
	}

	// Cross-principal delete refusal.
	if deleted, err := store.DeletePushDevice(ctx, "alice", "us", "dev-bob"); err != nil || deleted {
		t.Fatalf("expected cross-principal delete=false, got deleted=%v err=%v", deleted, err)
	}
	if deleted, err := store.DeletePushDeviceByToken(ctx, "alice", "us", "tok-alice-rotated-1234"); err != nil || deleted {
		t.Fatalf("expected cross-principal token delete=false, got deleted=%v err=%v", deleted, err)
	}

	// Delete by token for owner.
	if deleted, err := store.DeletePushDeviceByToken(ctx, "bob", "us", "tok-alice-rotated-1234"); err != nil || !deleted {
		t.Fatalf("expected bob token delete=true, got deleted=%v err=%v", deleted, err)
	}
	bobList, _ := store.ListPushDevices(ctx, "bob", "us")
	if len(bobList) != 0 {
		t.Fatalf("expected bob devices empty, got %+v", bobList)
	}

	// Delete by device ID for alice EU.
	if deleted, err := store.DeletePushDevice(ctx, "alice", "eu", "dev-1"); err != nil || !deleted {
		t.Fatalf("expected alice eu delete=true, got deleted=%v err=%v", deleted, err)
	}
	euAlice, _ = store.ListPushDevices(ctx, "alice", "eu")
	if len(euAlice) != 0 {
		t.Fatalf("expected alice eu empty, got %+v", euAlice)
	}

	// Concurrent claims for the same (data_region, push_token) leave exactly one owner.
	const sharedToken = "tok-shared-race-123456"
	const workers = 6
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			errs <- store.UpsertPushDevice(ctx, PushDeviceRecord{
				PrincipalID: fmt.Sprintf("user-%d", idx),
				DataRegion:  "us",
				DeviceID:    fmt.Sprintf("dev-%d", idx),
				Platform:    "ios",
				PushToken:   sharedToken,
			})
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent upsert: %v", err)
		}
	}
	owners := 0
	for i := 0; i < workers; i++ {
		list, err := store.ListPushDevices(ctx, fmt.Sprintf("user-%d", i), "us")
		if err != nil {
			t.Fatalf("list user-%d: %v", i, err)
		}
		for _, rec := range list {
			if rec.PushToken == sharedToken {
				owners++
			}
		}
	}
	if owners != 1 {
		t.Fatalf("expected exactly 1 owner for shared token, got %d", owners)
	}
}

func TestMemoryStore_PushDeviceStore(t *testing.T) {
	runPushDeviceStoreTests(t, NewMemoryStore())
}

func TestSQLiteStore_PushDeviceStore(t *testing.T) {
	store, err := NewSQLiteStore(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	runPushDeviceStoreTests(t, store)
}
