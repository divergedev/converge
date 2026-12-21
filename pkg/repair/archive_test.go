package repair

import (
	"errors"
	"slices"
	"testing"
	"testing/quick"
)

func TestCellKeyCanonicalID_NormalizedAndDeterministic(t *testing.T) {
	k1 := CellKey{
		BaseSHA:   "abc123",
		Strategy:  "  MINIMAL_FIX ",
		ModelRung: "FLASH",
	}
	k2 := CellKey{
		BaseSHA:      "abc123",
		ParentCellID: RootCellID,
		Strategy:     StrategyMinimalFix,
		ModelRung:    "flash",
		FailureFP:    RootCellID,
	}
	id1 := k1.CanonicalID()
	id2 := k2.CanonicalID()
	if id1 != id2 {
		t.Fatalf("expected identical canonical IDs, got %q vs %q", id1, id2)
	}
	if len(id1) != 16 {
		t.Fatalf("expected 16-hex ID, got %d chars (%q)", len(id1), id1)
	}
}

func TestAttemptArchive_InfraFailureNeverPoisonsDeadEndsAndEnforcesLimit(t *testing.T) {
	a := NewAttemptArchive(8, 2)
	key := CellKey{BaseSHA: "sha1", Strategy: StrategyMinimalFix, ModelRung: "flash"}

	if _, err := a.Upsert(AttemptCell{Key: key, Status: CellInfraFailed}); err != nil {
		t.Fatalf("first infra failure failed: %v", err)
	}
	if a.IsDeadEnd(key) {
		t.Fatal("CellInfraFailed must never enter DeadEnds")
	}
	if a.InfraRetries != 1 {
		t.Fatalf("expected InfraRetries=1, got %d", a.InfraRetries)
	}

	if _, err := a.Upsert(AttemptCell{Key: key, Status: CellInfraFailed}); err != nil {
		t.Fatalf("second infra failure failed: %v", err)
	}
	if a.IsDeadEnd(key) {
		t.Fatal("CellInfraFailed must never enter DeadEnds on retry")
	}
	got, ok := a.Get(key.CanonicalID())
	if !ok || got.InfraRetryCount != 2 {
		t.Fatalf("expected InfraRetryCount=2, got %+v ok=%v", got, ok)
	}

	if _, err := a.Upsert(AttemptCell{Key: key, Status: CellInfraFailed}); !errors.Is(err, ErrInfraRetryExceeded) {
		t.Fatalf("expected ErrInfraRetryExceeded, got %v", err)
	}

	// Semantic dead-end IS recorded in DeadEnds.
	if _, err := a.Upsert(AttemptCell{Key: key, Status: CellDeadEnd}); err != nil {
		t.Fatalf("dead end upsert failed: %v", err)
	}
	if !a.IsDeadEnd(key) {
		t.Fatal("expected CellDeadEnd to be recorded in DeadEnds")
	}
}

func TestAttemptArchive_PatchDedupAndInvalidateBaseSHA(t *testing.T) {
	a := NewAttemptArchive(8, 2)
	k1 := CellKey{BaseSHA: "base-1", Strategy: StrategyMinimalFix, ModelRung: "flash"}
	k2 := CellKey{BaseSHA: "base-1", Strategy: StrategyTestFirst, ModelRung: "flash"}
	k3 := CellKey{BaseSHA: "base-2", Strategy: StrategyMinimalFix, ModelRung: "flash"}

	dup1, err := a.Upsert(AttemptCell{Key: k1, PatchSHA256: "DEADbeef", InspectorOK: true, Status: CellCandidate})
	if err != nil || dup1 != "" {
		t.Fatalf("unexpected dup1=%q err=%v", dup1, err)
	}
	dup2, err := a.Upsert(AttemptCell{Key: k2, PatchSHA256: "deadbeef", InspectorOK: true, Status: CellCandidate})
	if err != nil || dup2 != k1.CanonicalID() {
		t.Fatalf("expected k2 to alias k1 (%q), got dup2=%q err=%v", k1.CanonicalID(), dup2, err)
	}
	resolved, ok := a.ResolveCanonical(k2.CanonicalID())
	if !ok || resolved.CellID != k1.CanonicalID() {
		t.Fatalf("expected ResolveCanonical(k2) = k1, got %+v ok=%v", resolved, ok)
	}

	// Advancing BaseSHA marks base-1 cells stale so they are never falsely aliased.
	a.InvalidateBaseSHA("base-2")
	c1, _ := a.Get(k1.CanonicalID())
	c2, _ := a.Get(k2.CanonicalID())
	if c1.Status != CellStaleBase || c2.Status != CellStaleBase {
		t.Fatalf("expected base-1 cells marked STALE_BASE, got c1=%s c2=%s", c1.Status, c2.Status)
	}
	dup3, err := a.Upsert(AttemptCell{Key: k3, PatchSHA256: "deadbeef", InspectorOK: true, Status: CellCandidate})
	if err != nil || dup3 != "" {
		t.Fatalf("expected fresh BaseSHA cell not to alias stale-base cell, got dup3=%q err=%v", dup3, err)
	}
}

func TestAttemptArchive_RankCandidatesFourTiers(t *testing.T) {
	a := NewAttemptArchive(8, 2)
	add := func(strategy StrategyKind, cell AttemptCell) string {
		cell.Key = CellKey{BaseSHA: "b1", Strategy: strategy, ModelRung: "flash"}
		_, err := a.Upsert(cell)
		if err != nil {
			t.Fatalf("upsert %s: %v", strategy, err)
		}
		return cell.Key.CanonicalID()
	}

	// Excluded: InspectorOK=false and alias cell.
	add(StrategyCodemod, AttemptCell{InspectorOK: false, PreverifyOK: true, Status: CellCandidate})
	idSlow := add(StrategyRefactor, AttemptCell{
		InspectorOK:      true,
		PreverifyOK:      true,
		Criteria:         map[string]string{"unit": "PASS", "lint": "FAIL"},
		DiffJudgeVerdict: "APPROVED",
		DiffJudgeConf:    5,
		DiffLines:        10,
		Status:           CellCandidate,
	})
	idJudge := add(StrategyTestFirst, AttemptCell{
		InspectorOK:      true,
		PreverifyOK:      true,
		Criteria:         map[string]string{"unit": "PASS", "lint": "PASS"},
		DiffJudgeVerdict: "APPROVED",
		DiffJudgeConf:    5,
		DiffLines:        25,
		ChangedFiles:     3,
		SpendCents:       40,
		Status:           CellVerified,
	})
	idWinner := add(StrategyMinimalFix, AttemptCell{
		InspectorOK:      true,
		PreverifyOK:      true,
		Criteria:         map[string]string{"unit": "PASS", "lint": "PASS"},
		DiffJudgeVerdict: "APPROVED",
		DiffJudgeConf:    5,
		DiffLines:        12,
		ChangedFiles:     1,
		SpendCents:       20,
		Status:           CellCandidate,
	})
	// Duplicate patch of winner should be excluded from ranking.
	_, err := a.Upsert(AttemptCell{
		Key:          CellKey{BaseSHA: "b1", Strategy: StrategyMinimalFix, ModelRung: "pro"},
		PatchSHA256:  "",
		InspectorOK:  true,
		PreverifyOK:  false,
		Status:       CellCandidate,
		DiffLines:    1,
		ChangedFiles: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	idNoPreverify := (CellKey{BaseSHA: "b1", Strategy: StrategyMinimalFix, ModelRung: "pro"}).CanonicalID()

	ranked := a.RankCandidates()
	got := make([]string, len(ranked))
	for i, c := range ranked {
		got[i] = c.CellID
	}
	want := []string{idWinner, idJudge, idSlow, idNoPreverify}
	if !slices.Equal(got, want) {
		t.Fatalf("RankCandidates order = %v, want %v", got, want)
	}

	keys := SortedCriteriaKeys(ranked[0])
	if !slices.Equal(keys, []string{"lint", "unit"}) {
		t.Fatalf("SortedCriteriaKeys = %v, want [lint unit]", keys)
	}
}

func TestAttemptArchive_MaxCellsBoundAndStrategyRotation(t *testing.T) {
	a := NewAttemptArchive(2, 2)
	if _, err := a.Upsert(AttemptCell{Key: CellKey{BaseSHA: "b", Strategy: StrategyMinimalFix, ModelRung: "m1"}, Status: CellCandidate}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Upsert(AttemptCell{Key: CellKey{BaseSHA: "b", Strategy: StrategyTestFirst, ModelRung: "m1"}, Status: CellCandidate}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Upsert(AttemptCell{Key: CellKey{BaseSHA: "b", Strategy: StrategyRefactor, ModelRung: "m1"}, Status: CellCandidate}); !errors.Is(err, ErrArchiveFull) {
		t.Fatalf("expected ErrArchiveFull, got %v", err)
	}

	s1, ok := NextStrategy(StrategyMinimalFix)
	if !ok || s1 != StrategyTestFirst {
		t.Fatalf("expected test_first, got %q ok=%v", s1, ok)
	}
	s2, ok := NextStrategy(s1)
	if !ok || s2 != StrategyRefactor {
		t.Fatalf("expected refactor, got %q ok=%v", s2, ok)
	}
	if _, ok := NextStrategy(s2); ok {
		t.Fatal("expected no strategy after refactor")
	}
}

func TestAttemptArchive_PropertyOrderDeterminism(t *testing.T) {
	fn := func(n uint8, infraCount uint8) bool {
		count := int(n%8) + 1
		a := NewAttemptArchive(count, int(infraCount%3)+1)
		var inserted []string
		for i := range count {
			key := CellKey{
				BaseSHA:      "base",
				Strategy:     StrategyKind([]string{"minimal_fix", "test_first", "refactor"}[i%3]),
				ModelRung:    "rung",
				FailureFP:    string(rune('a' + i)),
			}
			id := key.CanonicalID()
			status := CellCandidate
			if i%2 == 0 {
				status = CellDeadEnd
			}
			if _, err := a.Upsert(AttemptCell{
				Key:         key,
				PatchSHA256: id,
				InspectorOK: true,
				Status:      status,
			}); err != nil {
				return false
			}
			inserted = append(inserted, id)
		}
		cells := a.OrderedCells()
		if len(cells) != len(inserted) {
			return false
		}
		for i := range inserted {
			if cells[i].CellID != inserted[i] {
				return false
			}
		}
		// DeadEnds must always be strictly sorted.
		return slices.IsSorted(a.DeadEnds)
	}
	if err := quick.Check(fn, nil); err != nil {
		t.Fatalf("property check failed: %v", err)
	}
}

func TestAttemptArchive_ReplacePayloadCleansStalePatchesAndRebindsAliases(t *testing.T) {
	a := NewAttemptArchive(8, 2)
	k1 := CellKey{BaseSHA: "b1", Strategy: StrategyMinimalFix, ModelRung: "flash"}
	k2 := CellKey{BaseSHA: "b1", Strategy: StrategyTestFirst, ModelRung: "flash"}
	k3 := CellKey{BaseSHA: "b1", Strategy: StrategyRefactor, ModelRung: "flash"}
	k4 := CellKey{BaseSHA: "b1", Strategy: StrategyCodemod, ModelRung: "flash"}

	id1 := k1.CanonicalID()
	id2 := k2.CanonicalID()
	id3 := k3.CanonicalID()
	id4 := k4.CanonicalID()

	_, _ = a.Upsert(AttemptCell{Key: k1, PatchSHA256: "aaaa", Status: CellCandidate})
	dup2, _ := a.Upsert(AttemptCell{Key: k2, PatchSHA256: "aaaa", Status: CellCandidate})
	dup3, _ := a.Upsert(AttemptCell{Key: k3, PatchSHA256: "aaaa", Status: CellCandidate})
	if dup2 != id1 || dup3 != id1 {
		t.Fatalf("expected k2/k3 to alias k1 (%s), got %s / %s", id1, dup2, dup3)
	}

	// Status-only update on k1 preserves aliases.
	if _, err := a.Upsert(AttemptCell{Key: k1, PatchSHA256: "aaaa", Status: CellVerified}); err != nil {
		t.Fatal(err)
	}
	if r, ok := a.ResolveCanonical(id2); !ok || r.CellID != id1 {
		t.Fatalf("expected status-only update to preserve alias to %s, got %+v ok=%v", id1, r, ok)
	}

	// Replacing k1's payload promotes k2 as canonical for "aaaa" and repoints k3 -> k2.
	if _, err := a.Upsert(AttemptCell{Key: k1, PatchSHA256: "bbbb", Status: CellCandidate}); err != nil {
		t.Fatal(err)
	}
	if got := a.Patches[patchDedupKey("b1", "aaaa")]; got != id2 {
		t.Fatalf("expected Patches[b1:aaaa] rebound to %s, got %s", id2, got)
	}
	if r, ok := a.ResolveCanonical(id3); !ok || r.CellID != id2 {
		t.Fatalf("expected k3 repointed to %s, got %+v ok=%v", id2, r, ok)
	}
	if r, ok := a.ResolveCanonical(id2); !ok || r.CellID != id2 || r.AliasOf != "" {
		t.Fatalf("expected k2 promoted to canonical, got %+v ok=%v", r, ok)
	}

	// Replacing k2's payload with no remaining cell holding "aaaa" deletes the stale index.
	if _, err := a.Upsert(AttemptCell{Key: k2, PatchSHA256: "cccc", Status: CellCandidate}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Upsert(AttemptCell{Key: k3, PatchSHA256: "dddd", Status: CellCandidate}); err != nil {
		t.Fatal(err)
	}
	if _, exists := a.Patches[patchDedupKey("b1", "aaaa")]; exists {
		t.Fatalf("expected stale index b1:aaaa deleted, got %v", a.Patches)
	}
	// A new cell with "aaaa" must NOT alias the replaced k1.
	dup4, err := a.Upsert(AttemptCell{Key: k4, PatchSHA256: "aaaa", Status: CellCandidate})
	if err != nil || dup4 != "" {
		t.Fatalf("expected k4 with aaaa not to alias anything, got dup4=%q err=%v (id4=%s)", dup4, err, id4)
	}
}
