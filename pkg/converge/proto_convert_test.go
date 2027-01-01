package converge_test

import (
	"reflect"
	"testing"
	"time"

	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/pkg/converge"
)

func TestProtoConversions_RoundTripAndNilSafety(t *testing.T) {
	if got := converge.WorkOrderFromProto(nil); !reflect.DeepEqual(got, converge.WorkOrder{}) {
		t.Fatalf("expected zero WorkOrder on nil proto, got %+v", got)
	}
	if got := converge.RepoStepFromProto(nil); !reflect.DeepEqual(got, converge.RepoStep{}) {
		t.Fatalf("expected zero RepoStep on nil proto, got %+v", got)
	}
	if got := converge.ProofBundleFromProto(nil); !reflect.DeepEqual(got, converge.ProofBundle{}) {
		t.Fatalf("expected zero ProofBundle on nil proto, got %+v", got)
	}

	wo := converge.WorkOrder{
		RunID:             "run-proto-1",
		Kind:              converge.WorkOrderKindAlertRepro,
		Tier:              converge.AutonomyTier2MultiRepo,
		Priority:          converge.PriorityP0Security,
		Team:              "platform",
		Driver:            "agy",
		SourceRef:         "cve:CVE-2026-0001",
		TargetRepos:       []string{"platform/api", "platform/worker"},
		IntentSummary:     "upgrade tls dependency",
		BudgetCentsUSD:    250,
		MaxRepairAttempts: 3,
		AllowAutoMerge:    true,
		DataRegion:        "eu",
		Environment:       "dev",
		TenantID:          "tenant-a",
		MissionID:         "mission-1",
	}
	pbWO := converge.WorkOrderToProto(wo)
	if pbWO.GetKind() != convergev1.WorkOrderKind_WORK_ORDER_KIND_ALERT_REPRO || pbWO.GetTier() != convergev1.AutonomyTier_AUTONOMY_TIER_2_MULTI_REPO || pbWO.GetPriority() != convergev1.Priority_PRIORITY_P0_SECURITY {
		t.Fatalf("unexpected proto enums: %+v", pbWO)
	}
	if rt := converge.WorkOrderFromProto(pbWO); !reflect.DeepEqual(rt, wo) {
		t.Fatalf("WorkOrder round-trip mismatch:\ngot:  %+v\nwant: %+v", rt, wo)
	}

	// Verify round-trip for all 9 WorkOrderKind enum values (0..8).
	kindCases := []struct {
		domain converge.WorkOrderKind
		proto  convergev1.WorkOrderKind
	}{
		{converge.WorkOrderKindUnspecified, convergev1.WorkOrderKind_WORK_ORDER_KIND_UNSPECIFIED},
		{converge.WorkOrderKindCVEFix, convergev1.WorkOrderKind_WORK_ORDER_KIND_CVE_FIX},
		{converge.WorkOrderKindDependencyFix, convergev1.WorkOrderKind_WORK_ORDER_KIND_DEPENDENCY_FIX},
		{converge.WorkOrderKindFleetBump, convergev1.WorkOrderKind_WORK_ORDER_KIND_FLEET_BUMP},
		{converge.WorkOrderKindTicket, convergev1.WorkOrderKind_WORK_ORDER_KIND_TICKET},
		{converge.WorkOrderKindContractPropagation, convergev1.WorkOrderKind_WORK_ORDER_KIND_CONTRACT_PROPAGATION},
		{converge.WorkOrderKindAlertRepro, convergev1.WorkOrderKind_WORK_ORDER_KIND_ALERT_REPRO},
		{converge.WorkOrderKindReviewFixup, convergev1.WorkOrderKind_WORK_ORDER_KIND_REVIEW_FIXUP},
		{converge.WorkOrderKindFlakeQuarantine, convergev1.WorkOrderKind_WORK_ORDER_KIND_FLAKE_QUARANTINE},
	}
	for _, kc := range kindCases {
		if gotP := converge.WorkOrderKindToProto(kc.domain); gotP != kc.proto {
			t.Fatalf("WorkOrderKindToProto(%q) = %v, want %v", kc.domain, gotP, kc.proto)
		}
		if gotD := converge.WorkOrderKindFromProto(kc.proto); gotD != kc.domain {
			t.Fatalf("WorkOrderKindFromProto(%v) = %q, want %q", kc.proto, gotD, kc.domain)
		}
	}

	unknownKind := converge.WorkOrderKindFromProto(convergev1.WorkOrderKind(9))
	if unknownKind == "" || unknownKind == converge.WorkOrderKindUnspecified {
		t.Fatalf("expected non-empty invalid sentinel for unknown WorkOrderKind(9), got %q", unknownKind)
	}
	if unknownKind.IsValid() || unknownKind.AllowsAutoMerge() {
		t.Fatalf("unknown kind %q must be invalid and disallow auto-merge", unknownKind)
	}
	decAM := converge.EvaluateAutoMerge(converge.AutoMergeInput{
		EffectiveTier: converge.AutonomyTier0Automated,
		Order: converge.WorkOrder{
			Kind:           unknownKind,
			AllowAutoMerge: true,
		},
	})
	if decAM.Allowed || decAM.Reason != "invalid_work_order_kind" {
		t.Fatalf("EvaluateAutoMerge(unknownKind) = %+v, want denied invalid_work_order_kind", decAM)
	}

	step := converge.RepoStep{
		RepoPath:           "platform/worker",
		DependsOn:          []string{"platform/api"},
		RequiredProofKinds: []string{"test", "ci", "tla_trace"},
	}
	if rt := converge.RepoStepFromProto(converge.RepoStepToProto(step)); !reflect.DeepEqual(rt, step) {
		t.Fatalf("RepoStep round-trip mismatch:\ngot:  %+v\nwant: %+v", rt, step)
	}

	bundle := converge.ProofBundle{
		RepoPath:              "platform/api",
		BaseSHA:               "base1",
		MainBaseSHA:           "main1",
		HeadSHA:               "head2",
		CISourceSHA:           "head2",
		CodemodOnly:           false,
		TouchedProtectedPaths: false,
		SpendCentsUSD:         42,
		DataRegion:            "eu",
		Results: []converge.CriterionProof{
			{
				CriterionID: "unit-tests",
				ProofKind:   "test",
				Status:      converge.ProofProven,
				Summary:     "passed",
				Command:     "go test ./...",
				ArtifactURI: "artifacts/run-1/patch.diff",
				SHA256:      "deadbeef",
			},
		},
	}
	if rt := converge.ProofBundleFromProto(converge.ProofBundleToProto(bundle)); !reflect.DeepEqual(rt, bundle) {
		t.Fatalf("ProofBundle round-trip mismatch:\ngot:  %+v\nwant: %+v", rt, bundle)
	}

	if got := converge.ReviewDecisionFromProto(nil); !reflect.DeepEqual(got, converge.ReviewDecision{}) {
		t.Fatalf("expected zero ReviewDecision on nil proto, got %+v", got)
	}
	dec := converge.ReviewDecision{
		Verdict:         converge.VerdictApproved,
		ApprovedSHA:     "deadbeef",
		AuthorActor:     "builder-bot",
		ApproverActor:   "reviewer-bot",
		MergeConfidence: 92,
		TruncatedDiff:   false,
	}
	if rt := converge.ReviewDecisionFromProto(converge.ReviewDecisionToProto(dec)); !reflect.DeepEqual(rt, dec) {
		t.Fatalf("ReviewDecision round-trip mismatch:\ngot:  %+v\nwant: %+v", rt, dec)
	}

	if got := converge.TraceEventFromProto(nil); !reflect.DeepEqual(got, converge.TraceEvent{}) {
		t.Fatalf("expected zero TraceEvent on nil proto, got %+v", got)
	}
	ev := converge.TraceEvent{
		Timestamp: time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC),
		RunID:     "run-proto-1",
		Action:    "AcquireLease",
		State:     "PUBLISHING",
		Repo:      "platform/api",
		Attempt:   1,
		Epoch:     7,
		Metadata:  map[string]string{"changeId": "19"},
	}
	if rt := converge.TraceEventFromProto(converge.TraceEventToProto(ev)); !reflect.DeepEqual(rt, ev) {
		t.Fatalf("TraceEvent round-trip mismatch:\ngot:  %+v\nwant: %+v", rt, ev)
	}
}

func TestUnmarshalRunnerProtoJSON(t *testing.T) {
	metaJSON := []byte(`{
		"taskName": "converge-run-1",
		"runId": "run-1",
		"baseSha": "abc123",
		"driver": "agy",
		"model": "gemini-3-flash",
		"codemodOnly": true,
		"exitCode": 0,
		"verifyPassed": true,
		"iterations": 1,
		"changedFiles": ["README.md"],
		"patchSha256": "deadbeef",
		"patchBytes": 42,
		"unknownField": "ignored"
	}`)
	meta, err := converge.UnmarshalBuilderMetaProtoJSON(metaJSON)
	if err != nil {
		t.Fatalf("UnmarshalBuilderMetaProtoJSON failed: %v", err)
	}
	if meta.GetTaskName() != "converge-run-1" || !meta.GetCodemodOnly() || !meta.GetVerifyPassed() || len(meta.GetChangedFiles()) != 1 {
		t.Fatalf("unexpected decoded BuilderMeta: %+v", meta)
	}

	termJSON := []byte(`{"exitCode": 0, "patchSha256": "aaa", "metaSha256": "bbb", "error": ""}`)
	term, err := converge.UnmarshalTerminationRecordProtoJSON(termJSON)
	if err != nil {
		t.Fatalf("UnmarshalTerminationRecordProtoJSON failed: %v", err)
	}
	if term.GetPatchSha256() != "aaa" || term.GetMetaSha256() != "bbb" || term.GetExitCode() != 0 {
		t.Fatalf("unexpected decoded TerminationRecord: %+v", term)
	}

	if _, err := converge.UnmarshalBuilderMetaProtoJSON([]byte(`{not-json`)); err == nil {
		t.Fatal("expected error for malformed BuilderMeta JSON")
	}
	if _, err := converge.UnmarshalTerminationRecordProtoJSON([]byte(`{not-json`)); err == nil {
		t.Fatal("expected error for malformed TerminationRecord JSON")
	}
}
