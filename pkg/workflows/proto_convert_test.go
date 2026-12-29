package workflows

import (
	"reflect"
	"testing"
	"time"

	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/pkg/converge"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

func roundTripProtoJSON[M proto.Message](t *testing.T, msg M, dst M) {
	t.Helper()
	raw, err := protojson.Marshal(msg)
	if err != nil {
		t.Fatalf("protojson.Marshal(%T): %v", msg, err)
	}
	if err := protojson.Unmarshal(raw, dst); err != nil {
		t.Fatalf("protojson.Unmarshal(%T): %v", msg, err)
	}
}

func TestWorkflowProtoConversions_RoundTripAndNilSafety(t *testing.T) {
	if got := RepoTaskInputFromProto(nil); !reflect.DeepEqual(got, RepoTaskInput{}) {
		t.Fatalf("expected zero RepoTaskInput on nil, got %+v", got)
	}
	if got := RepoTaskResultFromProto(nil); !reflect.DeepEqual(got, RepoTaskResult{}) {
		t.Fatalf("expected zero RepoTaskResult on nil, got %+v", got)
	}
	if got := FleetRolloutInputFromProto(nil); !reflect.DeepEqual(got, FleetRolloutInput{}) {
		t.Fatalf("expected zero FleetRolloutInput on nil, got %+v", got)
	}
	if got := FactoryRunInputFromProto(nil); !reflect.DeepEqual(got, FactoryRunInput{}) {
		t.Fatalf("expected zero FactoryRunInput on nil, got %+v", got)
	}
	if got := AbortChangeInputFromProto(nil); !reflect.DeepEqual(got, AbortChangeInput{}) {
		t.Fatalf("expected zero AbortChangeInput on nil, got %+v", got)
	}
	if got := AbortChangeResultFromProto(nil); !reflect.DeepEqual(got, AbortChangeResult{}) {
		t.Fatalf("expected zero AbortChangeResult on nil, got %+v", got)
	}
	if got := LeaseAcquireSignalFromProto(nil); !reflect.DeepEqual(got, LeaseAcquireSignal{}) {
		t.Fatalf("expected zero LeaseAcquireSignal on nil, got %+v", got)
	}
	if got := LeaseReleaseSignalFromProto(nil); !reflect.DeepEqual(got, LeaseReleaseSignal{}) {
		t.Fatalf("expected zero LeaseReleaseSignal on nil, got %+v", got)
	}
	if got := LeaseGrantFromProto(nil); !reflect.DeepEqual(got, LeaseGrant{}) {
		t.Fatalf("expected zero LeaseGrant on nil, got %+v", got)
	}
	if got := LeaseStateSnapshotFromProto(nil); !reflect.DeepEqual(got, LeaseStateSnapshot{}) {
		t.Fatalf("expected zero LeaseStateSnapshot on nil, got %+v", got)
	}
	if got := CIResultSignalFromProto(nil); !reflect.DeepEqual(got, CIResultSignal{}) {
		t.Fatalf("expected zero CIResultSignal on nil, got %+v", got)
	}
	if got := ReviewVerdictSignalFromProto(nil); !reflect.DeepEqual(got, ReviewVerdictSignal{}) {
		t.Fatalf("expected zero ReviewVerdictSignal on nil, got %+v", got)
	}
	if got := AbortSignalFromProto(nil); !reflect.DeepEqual(got, AbortSignal{}) {
		t.Fatalf("expected zero AbortSignal on nil, got %+v", got)
	}
	if got := TaskStateSnapshotFromProto(nil); !reflect.DeepEqual(got, TaskStateSnapshot{}) {
		t.Fatalf("expected zero TaskStateSnapshot on nil, got %+v", got)
	}
	if got := RolloutStateSnapshotFromProto(nil); !reflect.DeepEqual(got, RolloutStateSnapshot{}) {
		t.Fatalf("expected zero RolloutStateSnapshot on nil, got %+v", got)
	}

	wo := converge.WorkOrder{
		RunID:             "run-wf-1",
		Tier:              converge.AutonomyTier1Scoped,
		Priority:          converge.PriorityP1Fleet,
		Team:              "platform",
		Driver:            "claude",
		SourceRef:         "ticket:PLAT-99",
		TargetRepos:       []string{"acme/service-a"},
		IntentSummary:     "fix flaky retry check",
		BudgetCentsUSD:    150,
		MaxRepairAttempts: 2,
		AllowAutoMerge:    false,
	}

	taskIn := RepoTaskInput{
		Order:            wo,
		RepoPath:         "acme/service-a",
		EffectiveTier:    converge.AutonomyTier1Scoped,
		CodemodOnly:      false,
		Command:          "go test ./...",
		Model:            "claude-sonnet",
		ReviewerIDs:      []string{"101", "102"},
		LeaseWorkflowID:  "lease-acme-service-a",
		PollInterval:     30 * time.Second,
		LeaseWaitTimeout: 3 * time.Minute,
		VerifyTimeout:    25 * time.Minute,
		ExistingChangeID: "42",
		ExistingBranch:   "converge/run-wf-1",
		ExpectedHeadSHA:  "abc123",
		SandboxPoolRef:   "sandbox-go",
		FixInstructions:     "address review feedback",
		FixActor:            "human-reviewer",
		NotProvenNotes:      []string{"missing e2e proof"},
		HoldoutBundleRef:    "gs://acme-factory-holdouts/v1/shell-bff/1.0.0/abc.pb",
		HoldoutBundleSHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}
	var pbTaskIn convergev1.RepoTaskSpec
	roundTripProtoJSON(t, RepoTaskInputToProto(taskIn), &pbTaskIn)
	if rt := RepoTaskInputFromProto(&pbTaskIn); !reflect.DeepEqual(rt, taskIn) {
		t.Fatalf("RepoTaskInput round-trip mismatch:\ngot:  %+v\nwant: %+v", rt, taskIn)
	}

	taskRes := RepoTaskResult{
		RunID:    "run-wf-1",
		RepoPath: "acme/service-a",
		Outcome:  "MERGED",
		MergedBy: "auto",
		ChangeID: "42",
		HeadSHA:  "def456",
		Attempts: 2,
		Reason:   "all checks green",
		Proof: converge.ProofBundle{
			RepoPath:      "acme/service-a",
			BaseSHA:       "base0",
			HeadSHA:       "def456",
			CodemodOnly:   true,
			SpendCentsUSD: 12,
			Results: []converge.CriterionProof{{
				CriterionID: "ci",
				ProofKind:   "ci",
				Status:      converge.ProofProven,
			}},
		},
	}
	var pbTaskRes convergev1.RepoTaskResult
	roundTripProtoJSON(t, RepoTaskResultToProto(taskRes), &pbTaskRes)
	if rt := RepoTaskResultFromProto(&pbTaskRes); !reflect.DeepEqual(rt, taskRes) {
		t.Fatalf("RepoTaskResult round-trip mismatch:\ngot:  %+v\nwant: %+v", rt, taskRes)
	}

	fleetIn := FleetRolloutInput{
		Order:               wo,
		CodemodOnly:         true,
		Command:             "gofmt -w .",
		Model:               "fast",
		Concurrency:         4,
		MaxWaveFailPercent:  15,
		MaxOpenHumanReviews: 5,
	}
	var pbFleetIn convergev1.FleetRolloutSpec
	roundTripProtoJSON(t, FleetRolloutInputToProto(fleetIn), &pbFleetIn)
	if rt := FleetRolloutInputFromProto(&pbFleetIn); !reflect.DeepEqual(rt, fleetIn) {
		t.Fatalf("FleetRolloutInput round-trip mismatch:\ngot:  %+v\nwant: %+v", rt, fleetIn)
	}

	factoryIn := FactoryRunInput{
		Order:         wo,
		EffectiveTier: converge.AutonomyTier2MultiRepo,
		Steps: []converge.RepoStep{{
			RepoPath:           "acme/service-a",
			DependsOn:          []string{"acme/proto"},
			RequiredProofKinds: []string{"test", "ci"},
		}},
		CodemodOnly: false,
		Command:     "make check",
		Model:       "smart",
		Concurrency: 4,
	}
	var pbFactoryIn convergev1.FactoryRunSpec
	roundTripProtoJSON(t, FactoryRunInputToProto(factoryIn), &pbFactoryIn)
	if rt := FactoryRunInputFromProto(&pbFactoryIn); !reflect.DeepEqual(rt, factoryIn) {
		t.Fatalf("FactoryRunInput round-trip mismatch:\ngot:  %+v\nwant: %+v", rt, factoryIn)
	}

	abortIn := AbortChangeInput{
		Order:            wo,
		RepoPath:         "acme/service-a",
		ChangeID:         "42",
		Branch:           "converge/run-wf-1",
		Reason:           "superseded",
		Actor:            "operator",
		LeaseWorkflowID:  "lease-acme-service-a",
		LeaseWaitTimeout: 2 * time.Minute,
	}
	var pbAbortIn convergev1.AbortChangeSpec
	roundTripProtoJSON(t, AbortChangeInputToProto(abortIn), &pbAbortIn)
	if rt := AbortChangeInputFromProto(&pbAbortIn); !reflect.DeepEqual(rt, abortIn) {
		t.Fatalf("AbortChangeInput round-trip mismatch:\ngot:  %+v\nwant: %+v", rt, abortIn)
	}

	abortRes := AbortChangeResult{
		RunID:         "run-wf-1",
		RepoPath:      "acme/service-a",
		ChangeID:      "42",
		Branch:        "converge/run-wf-1",
		BranchDeleted: true,
		Outcome:       "CANCELLED",
		Reason:        "superseded",
	}
	var pbAbortRes convergev1.AbortChangeResult
	roundTripProtoJSON(t, AbortChangeResultToProto(abortRes), &pbAbortRes)
	if rt := AbortChangeResultFromProto(&pbAbortRes); !reflect.DeepEqual(rt, abortRes) {
		t.Fatalf("AbortChangeResult round-trip mismatch:\ngot:  %+v\nwant: %+v", rt, abortRes)
	}

	acquireSig := LeaseAcquireSignal{RequesterWorkflowID: "wf-1", Priority: converge.PriorityP0Security, Purpose: "MERGING"}
	var pbAcquire convergev1.LeaseAcquireSignal
	roundTripProtoJSON(t, LeaseAcquireSignalToProto(acquireSig), &pbAcquire)
	if rt := LeaseAcquireSignalFromProto(&pbAcquire); !reflect.DeepEqual(rt, acquireSig) {
		t.Fatalf("LeaseAcquireSignal mismatch: got %+v want %+v", rt, acquireSig)
	}

	relSig := LeaseReleaseSignal{RequesterWorkflowID: "wf-1", Epoch: 9}
	var pbRel convergev1.LeaseReleaseSignal
	roundTripProtoJSON(t, LeaseReleaseSignalToProto(relSig), &pbRel)
	if rt := LeaseReleaseSignalFromProto(&pbRel); !reflect.DeepEqual(rt, relSig) {
		t.Fatalf("LeaseReleaseSignal mismatch: got %+v want %+v", rt, relSig)
	}

	grant := LeaseGrant{RepoPath: "acme/service-a", Epoch: 9, Purpose: "PUBLISHING"}
	var pbGrant convergev1.LeaseGrant
	roundTripProtoJSON(t, LeaseGrantToProto(grant), &pbGrant)
	if rt := LeaseGrantFromProto(&pbGrant); !reflect.DeepEqual(rt, grant) {
		t.Fatalf("LeaseGrant mismatch: got %+v want %+v", rt, grant)
	}

	leaseSnap := LeaseStateSnapshot{RepoPath: "acme/service-a", Holder: "wf-1", Epoch: 9, QueueDepth: 2, EventsProcessed: 11}
	var pbLeaseSnap convergev1.LeaseStateSnapshot
	roundTripProtoJSON(t, LeaseStateSnapshotToProto(leaseSnap), &pbLeaseSnap)
	if rt := LeaseStateSnapshotFromProto(&pbLeaseSnap); !reflect.DeepEqual(rt, leaseSnap) {
		t.Fatalf("LeaseStateSnapshot mismatch: got %+v want %+v", rt, leaseSnap)
	}

	ciSig := CIResultSignal{HeadSHA: "h1", SourceSHA: "s1", Passed: false, Diagnostic: "unit failed", FailureDigest: "digest-1"}
	var pbCI convergev1.CIResultSignal
	roundTripProtoJSON(t, CIResultSignalToProto(ciSig), &pbCI)
	if rt := CIResultSignalFromProto(&pbCI); !reflect.DeepEqual(rt, ciSig) {
		t.Fatalf("CIResultSignal mismatch: got %+v want %+v", rt, ciSig)
	}

	revSig := ReviewVerdictSignal{
		Decision: converge.ReviewDecision{
			Verdict:         converge.VerdictChangesRequested,
			ApprovedSHA:     "h1",
			AuthorActor:     "bot-a",
			ApproverActor:   "reviewer-b",
			MergeConfidence: 70,
			TruncatedDiff:   true,
		},
	}
	var pbRev convergev1.ReviewVerdictSignal
	roundTripProtoJSON(t, ReviewVerdictSignalToProto(revSig), &pbRev)
	if rt := ReviewVerdictSignalFromProto(&pbRev); !reflect.DeepEqual(rt, revSig) {
		t.Fatalf("ReviewVerdictSignal mismatch: got %+v want %+v", rt, revSig)
	}

	abortSig := AbortSignal{Reason: "operator cancel", Actor: "ops"}
	var pbAbortSig convergev1.AbortSignal
	roundTripProtoJSON(t, AbortSignalToProto(abortSig), &pbAbortSig)
	if rt := AbortSignalFromProto(&pbAbortSig); !reflect.DeepEqual(rt, abortSig) {
		t.Fatalf("AbortSignal mismatch: got %+v want %+v", rt, abortSig)
	}

	taskSnap := TaskStateSnapshot{RunID: "r1", RepoPath: "acme/service-a", State: "VERIFYING", Attempts: 2, ChangeID: "42", HeadSHA: "h1"}
	var pbTaskSnap convergev1.TaskStateSnapshot
	roundTripProtoJSON(t, TaskStateSnapshotToProto(taskSnap), &pbTaskSnap)
	if rt := TaskStateSnapshotFromProto(&pbTaskSnap); !reflect.DeepEqual(rt, taskSnap) {
		t.Fatalf("TaskStateSnapshot mismatch: got %+v want %+v", rt, taskSnap)
	}

	rolloutSnap := RolloutStateSnapshot{RunID: "w1", TotalRepos: 10, Completed: 8, Merged: 6, Escalated: 1, Failed: 1, Cancelled: 0, HaltedReason: ""}
	var pbRolloutSnap convergev1.RolloutStateSnapshot
	roundTripProtoJSON(t, RolloutStateSnapshotToProto(rolloutSnap), &pbRolloutSnap)
	if rt := RolloutStateSnapshotFromProto(&pbRolloutSnap); !reflect.DeepEqual(rt, rolloutSnap) {
		t.Fatalf("RolloutStateSnapshot mismatch: got %+v want %+v", rt, rolloutSnap)
	}
}
