package repair

import "testing"

func TestFingerprintAndStuckLoopDetector(t *testing.T) {
	pkt1 := FailurePacket{
		RunID:      "run-1",
		Attempt:    1,
		Job:        "go-test",
		Diagnostic: "2026-12-12T01:02:03Z panic at 0xdeadbeef req 550e8400-e29b-41d4-a716-446655440000",
		Findings: []FindingRef{
			{File: "b.go", Line: 10, Rule: "nil-deref"},
			{File: "a.go", Line: 4, Rule: "type-mismatch"},
		},
	}
	pkt2 := FailurePacket{
		RunID:      "run-1",
		Attempt:    2,
		Job:        "go-test",
		Diagnostic: "2026-12-12T09:08:07.123Z   panic at 0xcafebabe req 123e4567-e89b-12d3-a456-426614174000",
		Findings: []FindingRef{
			{File: "a.go", Line: 4, Rule: "type-mismatch"},
			{File: "b.go", Line: 10, Rule: "nil-deref"},
		},
	}

	det := NewStuckLoopDetector(2)
	fp1, stuck1 := det.Record(pkt1)
	if stuck1 {
		t.Fatal("first failure should not be marked stuck")
	}
	fp2, stuck2 := det.Record(pkt2)
	if fp1 != fp2 || !stuck2 {
		t.Fatalf("expected identical fingerprint and stuck=true on repeat, fp1=%s fp2=%s stuck=%v", fp1, fp2, stuck2)
	}

	different := FailurePacket{RunID: "run-1", Attempt: 3, Job: "lint", Diagnostic: "unused var"}
	if fp3, stuck3 := det.Record(different); fp3 == fp1 || stuck3 {
		t.Fatalf("expected distinct non-stuck fingerprint for new failure, fp3=%s stuck=%v", fp3, stuck3)
	}
}
