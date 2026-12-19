package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
)

func TestNDJSONArchiver_ChainVerifyAndTamperDetection(t *testing.T) {
	var buf bytes.Buffer
	arch := NewNDJSONArchiver(&buf)
	ctx := t.Context()

	ts := time.Date(2026, 12, 11, 18, 0, 0, 0, time.UTC)
	for i, outcome := range []string{"MERGED", "ESCALATED", "CANCELLED"} {
		err := arch.Archive(ctx, activities.AuditRecord{
			Timestamp: ts.Add(time.Duration(i) * time.Minute),
			Order: converge.WorkOrder{
				RunID:  "run-" + outcome,
				Tier:   converge.AutonomyTier0Automated,
				Team:   "platform",
				Driver: "agy",
			},
			Proof: converge.ProofBundle{
				RepoPath: "platform/svc",
				HeadSHA:  "head-" + outcome,
			},
			Outcome:  outcome,
			ChangeID: "12",
		})
		if err != nil {
			t.Fatalf("archive %d failed: %v", i, err)
		}
	}

	n, err := VerifyChain(bytes.NewReader(buf.Bytes()))
	if err != nil || n != 3 {
		t.Fatalf("expected valid chain with 3 records, got n=%d err=%v", n, err)
	}

	// Empty stream has 0 records and intact chain.
	if emptyN, err := VerifyChain(strings.NewReader("")); err != nil || emptyN != 0 {
		t.Fatalf("expected 0 records for empty stream, got n=%d err=%v", emptyN, err)
	}

	// Tamper with outcome field -> ErrChainBroken
	tampered := strings.Replace(buf.String(), `"ESCALATED"`, `"MERGED"`, 1)
	if _, err := VerifyChain(strings.NewReader(tampered)); !errors.Is(err, ErrChainBroken) {
		t.Fatalf("expected ErrChainBroken on field tamper, got %v", err)
	}

	// Delete middle line -> ErrChainBroken
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	missingMiddle := lines[0] + "\n" + lines[2] + "\n"
	if _, err := VerifyChain(strings.NewReader(missingMiddle)); !errors.Is(err, ErrChainBroken) {
		t.Fatalf("expected ErrChainBroken on deleted middle line, got %v", err)
	}
}

func TestFileArchiver_ResumeAndRace(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.ndjson")
	arch, closer, err := NewFileArchiver(p)
	if err != nil {
		t.Fatalf("NewFileArchiver failed: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_ = arch.Archive(t.Context(), activities.AuditRecord{
				Outcome: "MERGED",
				Reason:  "concurrent",
			})
		}(i)
	}
	wg.Wait()
	if err := closer.Close(); err != nil {
		t.Fatal(err)
	}

	// Re-open same file and append one more record, extending the chain.
	arch2, closer2, err := NewFileArchiver(p)
	if err != nil {
		t.Fatalf("reopen NewFileArchiver failed: %v", err)
	}
	if err := arch2.Archive(t.Context(), activities.AuditRecord{Outcome: "ESCALATED"}); err != nil {
		t.Fatalf("append failed: %v", err)
	}
	if err := closer2.Close(); err != nil {
		t.Fatal(err)
	}

	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	n, err := VerifyChain(f)
	if err != nil || n != 9 {
		t.Fatalf("expected 9 intact records across reopen, got n=%d err=%v", n, err)
	}
}

func TestVerifyChain_SchemaEvolutionAndRawTamperDetection(t *testing.T) {
	hashRaw := func(index uint64, prevHash, rawRecord string) string {
		h := sha256.New()
		_, _ = fmt.Fprintf(h, "%d|%s|", index, prevHash)
		_, _ = h.Write([]byte(rawRecord))
		return hex.EncodeToString(h.Sum(nil))
	}

	// Historical pre-v0.16 record omitting DataRegion/Environment/TenantID/MissionID on workOrder
	// and DataRegion on proofBundle (previously failed when VerifyChain re-marshaled the struct).
	legacyRec := `{"timestamp":"2026-12-18T04:33:09.782020388Z","workOrder":{"RunID":"run-legacy-1","Tier":2,"Priority":3,"Team":"core","Driver":"agy","SourceRef":"issue:101","TargetRepos":["org/service-a"],"IntentSummary":"fix validation","BudgetCentsUSD":500,"MaxRepairAttempts":3,"AllowAutoMerge":false},"proofBundle":{"RepoPath":"org/service-a","BaseSHA":"aaa111","MainBaseSHA":"bbb222","HeadSHA":"ccc333","CISourceSHA":"ccc333","CodemodOnly":false,"TouchedProtectedPaths":false,"Results":[{"CriterionID":"unit","ProofKind":"test","Status":"PROVEN","Summary":"","Command":"","ArtifactURI":"","SHA256":""}],"SpendCentsUSD":120},"outcome":"ESCALATED","changeId":"42","reason":"ci_failed_human_takeover"}`
	legacyHash := hashRaw(0, genesisHash, legacyRec)
	legacyLine := fmt.Sprintf(`{"index":0,"prevSha256":%q,"recordSha256":%q,"record":%s}`+"\n", genesisHash, legacyHash, legacyRec)

	if n, err := VerifyChain(strings.NewReader(legacyLine)); err != nil || n != 1 {
		t.Fatalf("expected historical record to verify cleanly, got n=%d err=%v", n, err)
	}

	// Injecting an unknown field into record without updating recordSha256 must be rejected.
	injectedRec := strings.TrimSuffix(legacyRec, "}") + `,"extra":"tamper"}`
	injectedLine := fmt.Sprintf(`{"index":0,"prevSha256":%q,"recordSha256":%q,"record":%s}`+"\n", genesisHash, legacyHash, injectedRec)
	if _, err := VerifyChain(strings.NewReader(injectedLine)); !errors.Is(err, ErrChainBroken) {
		t.Fatalf("expected ErrChainBroken on injected unknown field, got %v", err)
	}

	// Forward-compatible record containing a future field included in recordSha256 must verify.
	futureRec := strings.TrimSuffix(legacyRec, "}") + `,"futureField":"v99"}`
	futureHash := hashRaw(0, genesisHash, futureRec)
	futureLine := fmt.Sprintf(`{"index":0,"prevSha256":%q,"recordSha256":%q,"record":%s}`+"\n", genesisHash, futureHash, futureRec)
	if n, err := VerifyChain(strings.NewReader(futureLine)); err != nil || n != 1 {
		t.Fatalf("expected future-schema record to verify cleanly, got n=%d err=%v", n, err)
	}

	// Null and omitted record payloads must fail closed.
	nullLine := fmt.Sprintf(`{"index":0,"prevSha256":%q,"recordSha256":%q,"record":null}`+"\n", genesisHash, hashRaw(0, genesisHash, "null"))
	if _, err := VerifyChain(strings.NewReader(nullLine)); !errors.Is(err, ErrChainBroken) {
		t.Fatalf("expected ErrChainBroken on null record, got %v", err)
	}
	omittedLine := fmt.Sprintf(`{"index":0,"prevSha256":%q,"recordSha256":%q}`+"\n", genesisHash, hashRaw(0, genesisHash, ""))
	if _, err := VerifyChain(strings.NewReader(omittedLine)); !errors.Is(err, ErrChainBroken) {
		t.Fatalf("expected ErrChainBroken on omitted record, got %v", err)
	}
}
