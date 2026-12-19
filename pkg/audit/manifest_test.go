package audit

import (
	"errors"
	"testing"
)

func TestDailyManifest_ChainAndTamperDetection(t *testing.T) {
	day1Objs := map[string][]byte{
		"audit/2026/12/18/a.ndjson": []byte(`{"index":0}` + "\n"),
		"audit/2026/12/18/b.ndjson": []byte(`{"index":1}` + "\n"),
	}
	m1, err := BuildDailyManifest("2026-12-18", "", day1Objs)
	if err != nil {
		t.Fatalf("BuildDailyManifest day1: %v", err)
	}
	if err := VerifyDailyManifest(m1, day1Objs, genesisHash); err != nil {
		t.Fatalf("VerifyDailyManifest day1: %v", err)
	}

	day2Objs := map[string][]byte{
		"audit/2026/12/19/a.ndjson": []byte(`{"index":2}` + "\n"),
	}
	m2, err := BuildDailyManifest("2026-12-19", m1.ManifestSHA256, day2Objs)
	if err != nil {
		t.Fatalf("BuildDailyManifest day2: %v", err)
	}
	if err := VerifyDailyManifest(m2, day2Objs, m1.ManifestSHA256); err != nil {
		t.Fatalf("VerifyDailyManifest day2: %v", err)
	}

	// Whole-object deletion.
	missingObj := map[string][]byte{
		"audit/2026/12/18/a.ndjson": day1Objs["audit/2026/12/18/a.ndjson"],
	}
	if err := VerifyDailyManifest(m1, missingObj, ""); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("expected ErrManifestInvalid for missing object, got %v", err)
	}

	// Extra unindexed object.
	extraObj := map[string][]byte{
		"audit/2026/12/18/a.ndjson": day1Objs["audit/2026/12/18/a.ndjson"],
		"audit/2026/12/18/b.ndjson": day1Objs["audit/2026/12/18/b.ndjson"],
		"audit/2026/12/18/c.ndjson": []byte(`{"index":99}` + "\n"),
	}
	if err := VerifyDailyManifest(m1, extraObj, ""); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("expected ErrManifestInvalid for extra object, got %v", err)
	}

	// Single-byte content tamper.
	tamperedObj := map[string][]byte{
		"audit/2026/12/18/a.ndjson": []byte(`{"index":9}` + "\n"),
		"audit/2026/12/18/b.ndjson": day1Objs["audit/2026/12/18/b.ndjson"],
	}
	if err := VerifyDailyManifest(m1, tamperedObj, ""); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("expected ErrManifestInvalid for tampered object bytes, got %v", err)
	}

	// Broken previous-day linkage.
	if err := VerifyDailyManifest(m2, day2Objs, genesisHash); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("expected ErrManifestInvalid for broken prev chain, got %v", err)
	}

	// Tampered manifest digest.
	badManifest := m1
	badManifest.ManifestSHA256 = genesisHash
	if err := VerifyDailyManifest(badManifest, day1Objs, ""); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("expected ErrManifestInvalid for tampered manifestSha256, got %v", err)
	}

	// Invalid date and path-traversal key.
	if _, err := BuildDailyManifest("2026/12/18", "", day1Objs); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("expected ErrManifestInvalid for non-canonical date, got %v", err)
	}
	if _, err := BuildDailyManifest("2026-12-18", "", map[string][]byte{"audit/../escape.ndjson": []byte("x")}); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("expected ErrManifestInvalid for traversal key, got %v", err)
	}
}
