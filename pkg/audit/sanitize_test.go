package audit

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestAuditRecordContainsZeroFreeText(t *testing.T) {
	const (
		secretIntent  = "Patient Alice Smith SSN 123-45-6789 diagnosis note"
		secretReason  = "Diagnostic detail for John Doe dob 1980-01-01"
		secretSummary = "FAILED assertion for alice@example.com"
		secretCommand = "curl -H 'Authorization: Bearer supersecret' https://internal.example"
	)

	rec := activities.AuditRecord{
		Timestamp: time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC),
		Order: converge.WorkOrder{
			RunID:         "run-worm-1",
			Tier:          converge.AutonomyTier1Scoped,
			Priority:      converge.PriorityP2Product,
			Team:          "platform",
			Driver:        "agy",
			SourceRef:     "ticket:123",
			IntentSummary: secretIntent,
			DataRegion:    "eu",
			Environment:   "dev",
			TenantID:      "tenant-a",
			MissionID:     "mission-1",
		},
		Proof: converge.ProofBundle{
			RepoPath:   "acme/svc",
			HeadSHA:    "abc123",
			DataRegion: "eu",
			Results: []converge.CriterionProof{
				{
					CriterionID: "unit-tests",
					ProofKind:   "test",
					Status:      converge.ProofFailed,
					Summary:     secretSummary,
					Command:     secretCommand,
					ArtifactURI: "https://user:pass@storage.example.com/artifacts/run-1/log.txt?X-Amz-Signature=secret123&token=abc#frag",
					SHA256:      "deadbeef",
				},
			},
		},
		Outcome:  "ESCALATED",
		ChangeID: "42",
		Reason:   secretReason,
		AuthMode: "gateway-sso",
		Actor:    "alice@example.com",
	}

	// Verify NDJSONArchiver strips all free text and stores SHA256 + bounded reason code.
	var ndjsonBuf bytes.Buffer
	ndjsonArch := NewNDJSONArchiver(&ndjsonBuf)
	if err := ndjsonArch.Archive(t.Context(), rec); err != nil {
		t.Fatalf("NDJSONArchiver.Archive failed: %v", err)
	}
	if n, err := VerifyChain(bytes.NewReader(ndjsonBuf.Bytes())); err != nil || n != 1 {
		t.Fatalf("VerifyChain failed: n=%d err=%v", n, err)
	}
	ndjsonRaw := ndjsonBuf.String()
	for _, leaked := range []string{secretIntent, secretReason, secretSummary, secretCommand, "X-Amz-Signature", "secret123", "token=abc", "user:pass", "#frag"} {
		if strings.Contains(ndjsonRaw, leaked) {
			t.Fatalf("NDJSON WORM output leaked %q:\n%s", leaked, ndjsonRaw)
		}
	}
	var chainEntry ChainRecord
	if err := json.Unmarshal(ndjsonBuf.Bytes(), &chainEntry); err != nil {
		t.Fatalf("decode ChainRecord: %v", err)
	}
	if chainEntry.Record.Order.IntentSummary != "" || chainEntry.Record.Reason != "" {
		t.Fatalf("expected empty IntentSummary and Reason, got %+v", chainEntry.Record)
	}
	if chainEntry.Record.IntentSummarySHA256 != SHA256Hex(secretIntent) {
		t.Fatalf("IntentSummarySHA256 = %q, want %q", chainEntry.Record.IntentSummarySHA256, SHA256Hex(secretIntent))
	}
	if chainEntry.Record.ReasonCode != "other" {
		t.Fatalf("ReasonCode = %q, want %q", chainEntry.Record.ReasonCode, "other")
	}
	if len(chainEntry.Record.Proof.Results) != 1 {
		t.Fatalf("expected 1 proof result, got %d", len(chainEntry.Record.Proof.Results))
	}
	res := chainEntry.Record.Proof.Results[0]
	if res.Summary != "" || res.Command != "" {
		t.Fatalf("expected cleared Summary and Command, got %+v", res)
	}
	if res.ArtifactURI != "https://storage.example.com/artifacts/run-1/log.txt" {
		t.Fatalf("expected stripped ArtifactURI, got %q", res.ArtifactURI)
	}
	if res.CriterionID != "unit-tests" || res.ProofKind != "test" || res.Status != converge.ProofFailed || res.SHA256 != "deadbeef" {
		t.Fatalf("expected proof metadata retained, got %+v", res)
	}

	// Verify ProtoNDJSONArchiver strips all free text and emits v2 schema version.
	var protoBuf bytes.Buffer
	protoArch := NewProtoNDJSONArchiver(&protoBuf)
	if err := protoArch.Archive(t.Context(), rec); err != nil {
		t.Fatalf("ProtoNDJSONArchiver.Archive failed: %v", err)
	}
	if n, err := VerifyProtoChain(bytes.NewReader(protoBuf.Bytes())); err != nil || n != 1 {
		t.Fatalf("VerifyProtoChain failed: n=%d err=%v", n, err)
	}
	protoRaw := protoBuf.String()
	for _, leaked := range []string{secretIntent, secretReason, secretSummary, secretCommand, "X-Amz-Signature", "secret123", "token=abc", "user:pass", "#frag"} {
		if strings.Contains(protoRaw, leaked) {
			t.Fatalf("ProtoNDJSON WORM output leaked %q:\n%s", leaked, protoRaw)
		}
	}
	if !strings.Contains(protoRaw, ProtoAuditSchemaVersion) {
		t.Fatalf("expected schemaVersion %q in proto output: %s", ProtoAuditSchemaVersion, protoRaw)
	}

	// SourceRef URL query/credentials are stripped, while plain ticket keys remain intact.
	urlRec := activities.AuditRecord{
		Timestamp: time.Date(2026, 12, 17, 12, 5, 0, 0, time.UTC),
		Order: converge.WorkOrder{
			RunID:     "run-sourceref-url",
			SourceRef: "https://svc:secret@tracker.example.com/browse/PLAT-42?token=tok123&view=raw#top",
		},
		Outcome: "MERGED",
	}
	sanitizedURL := SanitizeForWORM(urlRec)
	if sanitizedURL.Order.SourceRef != "https://tracker.example.com/browse/PLAT-42" {
		t.Fatalf("expected stripped SourceRef URL, got %q", sanitizedURL.Order.SourceRef)
	}

	plainRec := activities.AuditRecord{
		Timestamp: time.Date(2026, 12, 17, 12, 5, 0, 0, time.UTC),
		Order: converge.WorkOrder{
			RunID:     "run-sourceref-plain",
			SourceRef: "PROJ-123",
		},
		Outcome: "MERGED",
	}
	sanitizedPlain := SanitizeForWORM(plainRec)
	if sanitizedPlain.Order.SourceRef != "PROJ-123" {
		t.Fatalf("expected plain SourceRef preserved, got %q", sanitizedPlain.Order.SourceRef)
	}

	// Invalid WorkOrder.Kind strings must be scrubbed before archival.
	badKindRec := activities.AuditRecord{
		Timestamp: time.Date(2026, 12, 17, 12, 6, 0, 0, time.UTC),
		Order: converge.WorkOrder{
			RunID: "run-bad-kind",
			Kind:  converge.WorkOrderKind("SSN-123-45-6789"),
		},
		Outcome: "ESCALATED",
	}
	sanitizedKind := SanitizeForWORM(badKindRec)
	if sanitizedKind.Order.Kind != converge.WorkOrderKindUnspecified {
		t.Fatalf("expected invalid Kind scrubbed to unspecified, got %q", sanitizedKind.Order.Kind)
	}
	var badKindBuf bytes.Buffer
	if err := NewNDJSONArchiver(&badKindBuf).Archive(t.Context(), badKindRec); err != nil {
		t.Fatalf("NDJSONArchiver.Archive(badKind) failed: %v", err)
	}
	if strings.Contains(badKindBuf.String(), "SSN-123-45-6789") {
		t.Fatalf("NDJSON output leaked invalid Kind: %s", badKindBuf.String())
	}
}

func TestVerifyLegacyProtoChainBackwardCompat(t *testing.T) {
	ts := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)
	legacyRec := &convergev1.AuditRecord{
		Order: &convergev1.WorkOrder{
			RunId:         "legacy-run-1",
			Team:          "platform",
			IntentSummary: "legacy v0.15 record",
		},
		Proof: &convergev1.ProofBundle{
			RepoPath: "acme/svc",
			HeadSha:  "sha1",
		},
		Outcome:   "MERGED",
		Reason:    "auto-merged",
		ChangeId:  "10",
		Timestamp: timestamppb.New(ts),
	}
	recHash, err := computeProtoRecordHash(0, genesisHash, legacyRec)
	if err != nil {
		t.Fatal(err)
	}
	signedRec := proto.CloneOf(legacyRec)
	signedRec.PrevHash = genesisHash
	signedRec.RecordHash = recHash

	entry := &convergev1.AuditChainRecord{
		Index:         0,
		PrevSha256:    genesisHash,
		RecordSha256:  recHash,
		Record:        signedRec,
		SchemaVersion: LegacyProtoAuditSchemaVersion,
	}
	line, err := protoAuditMarshal.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	line = append(line, '\n')

	n, err := VerifyProtoChain(bytes.NewReader(line))
	if err != nil || n != 1 {
		t.Fatalf("expected legacy v0.14/v0.15 proto chain to verify, got n=%d err=%v", n, err)
	}
}

func TestNormalizeAuditReason_LiveControlCodes(t *testing.T) {
	for _, code := range []string{
		"operator_pause",
		"operator_resume",
		"operator_steer",
		"archive_fork_steer",
		"operator_promote_cell",
		"preempt_steer",
		"pause_timeout",
		"rollout_paused",
		"stale_upstream",
		"clean_rebase",
		"auto_escalate_stuck",
		"external_auto_merge_disabled",
		"shadow_mode",
		"missing_commit_authors",
		"disallowed_external_author",
		"missing_required_criterion",
		"prerequisite_mr_pending",
		"shadow_evaluated",
		"deferred",
		"head_advanced",
		"approval_mergeable_timeout",
		"version_downgrade_detected",
		"diagnostic_approved",
		"diagnostic_denied",
		"diagnostic_revoked",
		"diagnostic_post_export_revoked",
		"diagnostic_expired",
		"diagnostic_dlp_rejected",
		"diagnostic_ner_rejected",
		"diagnostic_signed_off",
		"diagnostic_exported",
		"diagnostic_export_denied",
		"human_merge_ready",
		"verify_only_policy",
		"human_merge_ready:verify_only_policy",
		"human_merge_ready:high_assurance_excluded",
	} {
		if got := NormalizeAuditReason(code); got != code {
			t.Fatalf("NormalizeAuditReason(%q) = %q, want %q", code, got, code)
		}
	}
	if got := NormalizeAuditReason("human_merge_ready:unknown free text"); got != "human_merge_ready" {
		t.Fatalf("expected unknown human_merge_ready suffix collapsed to human_merge_ready, got %q", got)
	}
	for _, code := range []string{
		"external_auto_merge_disabled",
		"verify_only_policy",
		"shadow_mode",
		"missing_commit_authors",
		"disallowed_external_author",
		"missing_required_criterion",
		"prerequisite_mr_pending",
		"version_downgrade_detected",
	} {
		if got, ok := converge.NormalizeAutoMergeDenialReason(code); !ok || got != code {
			t.Fatalf("NormalizeAutoMergeDenialReason(%q) = (%q, %v), want (%q, true)", code, got, ok, code)
		}
	}
	if got := NormalizeAuditReason("diagnostic failed: invalid date 'Jane Doe'"); got != "other" {
		t.Fatalf("expected free-text diagnostic reason collapsed to other, got %q", got)
	}
}
