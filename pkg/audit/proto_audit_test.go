package audit

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
)

func TestProtoNDJSONArchiver_ChainVerifyTamperAndReopen(t *testing.T) {
	ctx := context.Background()
	var buf bytes.Buffer
	arch := NewProtoNDJSONArchiver(&buf)

	rec1 := activities.AuditRecord{
		Timestamp: time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC),
		Order: converge.WorkOrder{
			RunID:         "run-audit-1",
			Tier:          converge.AutonomyTier0Automated,
			Priority:      converge.PriorityP1Fleet,
			Team:          "platform",
			Driver:        "agy",
			SourceRef:     "cve:CVE-2026-0001",
			TargetRepos:   []string{"acme/service-a"},
			IntentSummary: "bump base image",
		},
		Proof: converge.ProofBundle{
			RepoPath:    "acme/service-a",
			BaseSHA:     "base1",
			HeadSHA:     "head1",
			CISourceSHA: "head1",
			CodemodOnly: true,
			Results: []converge.CriterionProof{{
				CriterionID: "ci",
				ProofKind:   "ci",
				Status:      converge.ProofProven,
			}},
		},
		Outcome:  "MERGED",
		ChangeID: "19",
		Reason:   "auto-merged",
	}
	rec2 := rec1
	rec2.Timestamp = rec1.Timestamp.Add(time.Minute)
	rec2.Outcome = "ESCALATED"
	rec2.Reason = "awaiting human approval"

	if rt := AuditRecordFromProto(AuditRecordToProto(rec1)); !reflect.DeepEqual(rt, rec1) {
		t.Fatalf("AuditRecord round-trip mismatch:\ngot:  %+v\nwant: %+v", rt, rec1)
	}
	if rt := AuditRecordFromProto(nil); !reflect.DeepEqual(rt, activities.AuditRecord{}) {
		t.Fatalf("expected zero AuditRecord on nil, got %+v", rt)
	}

	if err := arch.Archive(ctx, rec1); err != nil {
		t.Fatalf("Archive rec1: %v", err)
	}
	if err := arch.Archive(ctx, rec2); err != nil {
		t.Fatalf("Archive rec2: %v", err)
	}

	n, err := VerifyProtoChain(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("VerifyProtoChain failed: %v", err)
	}
	if n != 2 {
		t.Fatalf("expected 2 verified records, got %d", n)
	}

	tampered := strings.Replace(buf.String(), `"MERGED"`, `"FAILED"`, 1)
	_, err = VerifyProtoChain(strings.NewReader(tampered))
	if !errors.Is(err, ErrChainBroken) {
		t.Fatalf("expected ErrChainBroken on tampered stream, got %v", err)
	}

	// Reopening file resumes index and hash chain seamlessly.
	path := filepath.Join(t.TempDir(), "audit.proto.ndjson")
	fileArch, closer, err := NewProtoFileArchiver(path)
	if err != nil {
		t.Fatalf("NewProtoFileArchiver initial: %v", err)
	}
	if err := fileArch.Archive(ctx, rec1); err != nil {
		t.Fatalf("file Archive rec1: %v", err)
	}
	if err := closer.Close(); err != nil {
		t.Fatalf("close fileArch: %v", err)
	}

	fileArch2, closer2, err := NewProtoFileArchiver(path)
	if err != nil {
		t.Fatalf("NewProtoFileArchiver reopen: %v", err)
	}
	if err := fileArch2.Archive(ctx, rec2); err != nil {
		t.Fatalf("file Archive rec2: %v", err)
	}
	if err := closer2.Close(); err != nil {
		t.Fatalf("close fileArch2: %v", err)
	}
}
