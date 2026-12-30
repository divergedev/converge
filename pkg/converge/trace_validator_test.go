package converge_test

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/converge"
)

func TestValidateControlPlaneTrace_ValidAutoMerge(t *testing.T) {
	now := time.Now().UTC()
	var buf bytes.Buffer
	sink := converge.NewNDJSONTraceSink(&buf)
	seq := []converge.TraceEvent{
		{Timestamp: now, RunID: "r1", Action: "StartBuild", State: "BUILDING", Attempt: 1},
		{Timestamp: now, RunID: "r1", Action: "FinishBuildAndTriggerCI", State: "VERIFYING", Attempt: 1},
		{Timestamp: now, RunID: "r1", Action: "BeginPublishMR", State: "PUBLISHING", Epoch: 1},
		{Timestamp: now, RunID: "r1", Action: "CommitPublishMR", State: "PUBLISHED", Epoch: 1},
		{Timestamp: now, RunID: "r1", Action: "RecordReview", State: "PUBLISHED"},
		{Timestamp: now, RunID: "r1", Action: "BeginAutoMerge", State: "MERGING", Epoch: 2},
		{Timestamp: now, RunID: "r1", Action: "CommitAutoMerge", State: "MERGED", Epoch: 2},
	}
	for _, ev := range seq {
		if err := sink.Record(t.Context(), ev); err != nil {
			t.Fatalf("record: %v", err)
		}
	}

	parsed, err := converge.ParseNDJSONTrace(&buf)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := converge.ValidateControlPlaneTrace(parsed); err != nil {
		t.Fatalf("expected valid trace, got error: %v", err)
	}
}

func TestValidateControlPlaneTrace_Errors(t *testing.T) {
	tests := []struct {
		name    string
		events  []converge.TraceEvent
		wantErr string
	}{
		{
			name:    "empty trace",
			events:  nil,
			wantErr: "no events",
		},
		{
			name: "illegal state jump",
			events: []converge.TraceEvent{
				{Action: "StartBuild", State: "BUILDING"},
				{Action: "BeginAutoMerge", State: "MERGING", Epoch: 1},
			},
			wantErr: "illegal transition",
		},
		{
			name: "missing review before merge",
			events: []converge.TraceEvent{
				{Action: "StartBuild", State: "BUILDING"},
				{Action: "FinishBuildAndTriggerCI", State: "VERIFYING"},
				{Action: "BeginPublishMR", State: "PUBLISHING", Epoch: 1},
				{Action: "CommitPublishMR", State: "PUBLISHED", Epoch: 1},
				{Action: "BeginAutoMerge", State: "MERGING", Epoch: 2},
			},
			wantErr: "RecordReview",
		},
		{
			name: "mismatched epoch on commit merge",
			events: []converge.TraceEvent{
				{Action: "StartBuild", State: "BUILDING"},
				{Action: "FinishBuildAndTriggerCI", State: "VERIFYING"},
				{Action: "BeginPublishMR", State: "PUBLISHING", Epoch: 1},
				{Action: "CommitPublishMR", State: "PUBLISHED", Epoch: 1},
				{Action: "RecordReview", State: "PUBLISHED"},
				{Action: "BeginAutoMerge", State: "MERGING", Epoch: 2},
				{Action: "CommitAutoMerge", State: "MERGED", Epoch: 1},
			},
			wantErr: "epoch mismatch",
		},
		{
			name: "transition after merged terminal state",
			events: []converge.TraceEvent{
				{Action: "StartBuild", State: "BUILDING"},
				{Action: "FinishBuildAndTriggerCI", State: "VERIFYING"},
				{Action: "BeginPublishMR", State: "PUBLISHING", Epoch: 1},
				{Action: "CommitPublishMR", State: "PUBLISHED", Epoch: 1},
				{Action: "RecordReview", State: "PUBLISHED"},
				{Action: "BeginAutoMerge", State: "MERGING", Epoch: 2},
				{Action: "CommitAutoMerge", State: "MERGED", Epoch: 2},
				{Action: "CancelRun", State: "CANCELLED"},
			},
			wantErr: "terminal state",
		},
		{
			name: "resume to wrong state fails",
			events: []converge.TraceEvent{
				{Action: "StartBuild", State: "BUILDING"},
				{Action: "PauseRun", State: "PAUSED"},
				{Action: "ResumeRun", State: "PUBLISHED"},
			},
			wantErr: "expected state BUILDING, got PUBLISHED",
		},
		{
			name: "pause while holding lease epoch fails",
			events: []converge.TraceEvent{
				{Action: "StartBuild", State: "BUILDING"},
				{Action: "PauseRun", State: "PAUSED", Epoch: 1},
			},
			wantErr: "lease epoch",
		},
		{
			name: "preempt steer clears review before auto merge",
			events: []converge.TraceEvent{
				{Action: "StartBuild", State: "BUILDING"},
				{Action: "FinishBuildAndTriggerCI", State: "VERIFYING"},
				{Action: "BeginPublishMR", State: "PUBLISHING", Epoch: 1},
				{Action: "CommitPublishMR", State: "PUBLISHED", Epoch: 1},
				{Action: "RecordReview", State: "PUBLISHED"},
				{Action: "PreemptSteer", State: "BUILDING"},
				{Action: "FinishBuildAndTriggerCI", State: "VERIFYING"},
				{Action: "BeginPublishMR", State: "PUBLISHING", Epoch: 2},
				{Action: "CommitPublishMR", State: "PUBLISHED", Epoch: 2},
				{Action: "BeginAutoMerge", State: "MERGING", Epoch: 3},
			},
			wantErr: "RecordReview",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := converge.ValidateControlPlaneTrace(tc.events)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestValidateControlPlaneTrace_PauseResumePreemptAndTimeout(t *testing.T) {
	seq := []converge.TraceEvent{
		{Action: "StartBuild", State: "BUILDING", Attempt: 1},
		{Action: "PauseRun", State: "PAUSED", Attempt: 1},
		{Action: "ResumeRun", State: "BUILDING", Attempt: 1},
		{Action: "FinishBuildAndTriggerCI", State: "VERIFYING", Attempt: 1},
		{Action: "BeginPublishMR", State: "PUBLISHING", Epoch: 1},
		{Action: "CommitPublishMR", State: "PUBLISHED", Epoch: 1},
		{Action: "RecordReview", State: "PUBLISHED"},
		{Action: "PreemptSteer", State: "BUILDING", Attempt: 2},
		{Action: "FinishBuildAndTriggerCI", State: "VERIFYING", Attempt: 2},
		{Action: "BeginPublishMR", State: "PUBLISHING", Epoch: 2},
		{Action: "CommitPublishMR", State: "PUBLISHED", Epoch: 2},
		{Action: "RecordReview", State: "PUBLISHED"},
		{Action: "PauseRun", State: "PAUSED", Attempt: 2},
		{Action: "ResumeRun", State: "PUBLISHED", Attempt: 2},
		{Action: "BeginAutoMerge", State: "MERGING", Epoch: 3},
		{Action: "CommitAutoMerge", State: "MERGED", Epoch: 3},
	}
	if err := converge.ValidateControlPlaneTrace(seq); err != nil {
		t.Fatalf("expected valid pause/resume/preempt trace, got %v", err)
	}

	timeoutSeq := []converge.TraceEvent{
		{Action: "StartBuild", State: "BUILDING", Attempt: 1},
		{Action: "PauseRun", State: "PAUSED", Attempt: 1},
		{Action: "PauseTimeoutCancel", State: "CANCELLED", Attempt: 1},
	}
	if err := converge.ValidateControlPlaneTrace(timeoutSeq); err != nil {
		t.Fatalf("expected valid pause timeout trace, got %v", err)
	}
}

func TestValidateControlPlaneTrace_AttemptArchiveActions(t *testing.T) {
	seq := []converge.TraceEvent{
		{Action: "StartBuild", State: "BUILDING", Attempt: 1},
		{Action: "DispatchCandidateCell", State: "BUILDING", Attempt: 1},
		{Action: "PauseRunArchive", State: "PAUSED", Attempt: 1},
		{Action: "ResumeRunArchive", State: "BUILDING", Attempt: 1},
		{Action: "DispatchCandidateCell", State: "BUILDING", Attempt: 1},
		{Action: "RecordInfraFailure", State: "BUILDING", Attempt: 1},
		{Action: "DispatchCandidateCell", State: "BUILDING", Attempt: 1},
		{Action: "FinishCandidateCell", State: "BUILDING", Attempt: 1},
		{Action: "PromoteWinningCell", State: "VERIFYING", Attempt: 1},
		{Action: "BeginPublishMR", State: "PUBLISHING", Epoch: 1},
		{Action: "CommitPublishMR", State: "PUBLISHED", Epoch: 1},
		{Action: "RecordReview", State: "PUBLISHED"},
		{Action: "BeginPromoteCellReplace", State: "PUBLISHING", Epoch: 2},
		{Action: "CommitPublishMR", State: "PUBLISHED", Epoch: 2},
		{Action: "RecordPostCI", State: "PUBLISHED"},
		{Action: "RecordReview", State: "PUBLISHED"},
		{Action: "BeginAutoMerge", State: "MERGING", Epoch: 3},
		{Action: "CommitAutoMerge", State: "MERGED", Epoch: 3},
	}
	if err := converge.ValidateControlPlaneTrace(seq); err != nil {
		t.Fatalf("expected valid archive trace, got %v", err)
	}

	// BeginPromoteCellReplace resets reviewRecorded so BeginAutoMerge without fresh RecordReview must fail.
	missingReview := []converge.TraceEvent{
		{Action: "StartBuild", State: "BUILDING", Attempt: 1},
		{Action: "PromoteWinningCell", State: "VERIFYING", Attempt: 1},
		{Action: "BeginPublishMR", State: "PUBLISHING", Epoch: 1},
		{Action: "CommitPublishMR", State: "PUBLISHED", Epoch: 1},
		{Action: "RecordReview", State: "PUBLISHED"},
		{Action: "BeginPromoteCellReplace", State: "PUBLISHING", Epoch: 2},
		{Action: "CommitPublishMR", State: "PUBLISHED", Epoch: 2},
		{Action: "BeginAutoMerge", State: "MERGING", Epoch: 3},
	}
	if err := converge.ValidateControlPlaneTrace(missingReview); err == nil || !strings.Contains(err.Error(), "RecordReview") {
		t.Fatalf("expected RecordReview error after BeginPromoteCellReplace, got %v", err)
	}

	// FinishCandidateCell without an active builder must be rejected.
	noActiveBuilder := []converge.TraceEvent{
		{Action: "StartBuild", State: "BUILDING", Attempt: 1},
		{Action: "FinishCandidateCell", State: "BUILDING", Attempt: 1},
	}
	if err := converge.ValidateControlPlaneTrace(noActiveBuilder); err == nil || !strings.Contains(err.Error(), "no active candidate builder") {
		t.Fatalf("expected no active candidate builder error, got %v", err)
	}
}

func TestValidateControlPlaneTrace_ExternalAdoption(t *testing.T) {
	validExternal := []converge.TraceEvent{
		{Action: "AdoptExternalMR", State: "PUBLISHED"},
		{Action: "RecordExternalCIPass", State: "PUBLISHED"},
		{Action: "VerifyProofs", State: "PUBLISHED"},
		{Action: "RecordReview", State: "PUBLISHED"},
		{Action: "BeginAutoMerge", State: "MERGING", Epoch: 1},
		{Action: "CommitAutoMerge", State: "MERGED", Epoch: 1},
	}
	if err := converge.ValidateControlPlaneTrace(validExternal); err != nil {
		t.Fatalf("expected valid external adoption trace, got %v", err)
	}

	shadowSeq := []converge.TraceEvent{
		{Action: "AdoptExternalMR", State: "PUBLISHED"},
		{Action: "VerifyProofs", State: "PUBLISHED"},
		{Action: "RecordShadowDecision", State: "SHADOW_EVALUATED"},
	}
	if err := converge.ValidateControlPlaneTrace(shadowSeq); err != nil {
		t.Fatalf("expected valid shadow trace, got %v", err)
	}

	missingVerify := []converge.TraceEvent{
		{Action: "AdoptExternalMR", State: "PUBLISHED"},
		{Action: "RecordExternalCIPass", State: "PUBLISHED"},
		{Action: "RecordReview", State: "PUBLISHED"},
		{Action: "BeginAutoMerge", State: "MERGING", Epoch: 1},
	}
	if err := converge.ValidateControlPlaneTrace(missingVerify); err == nil || !strings.Contains(err.Error(), "VerifyProofs") {
		t.Fatalf("expected VerifyProofs error, got %v", err)
	}

	afterShadow := []converge.TraceEvent{
		{Action: "AdoptExternalMR", State: "PUBLISHED"},
		{Action: "RecordShadowDecision", State: "SHADOW_EVALUATED"},
		{Action: "RecordReview", State: "PUBLISHED"},
	}
	if err := converge.ValidateControlPlaneTrace(afterShadow); err == nil || !strings.Contains(err.Error(), "terminal state") {
		t.Fatalf("expected terminal state error after SHADOW_EVALUATED, got %v", err)
	}
}

func TestExternalLLMRepaired_UnconditionalHumanMergeRejection(t *testing.T) {
	in := converge.AutoMergeInput{
		EffectiveTier: converge.AutonomyTier0Automated,
		Policy: converge.RepoPolicy{
			AllowAutoMerge:         true,
			AllowLLMAutoMerge:      true,
			AllowExternalAutoMerge: true,
			MinConfidence:          4,
			AllowedExternalAuthors: []converge.ExternalAuthorRule{
				{Username: "renovate-bot", DeterministicBot: false},
			},
			RequiredCriteria: []string{"ci"},
		},
		Order: converge.WorkOrder{AllowAutoMerge: true},
		Proof: converge.ProofBundle{
			Origin:              converge.OriginExternal,
			HeadSHA:             "abc123",
			MainBaseSHA:         "main-1",
			CISourceSHA:         "abc123",
			CommitAuthors:       []string{"renovate-bot"},
			ExternalLLMRepaired: true,
			Results:             []converge.CriterionProof{{CriterionID: "ci", Status: converge.ProofProven}},
		},
		Review: converge.ReviewDecision{
			Verdict:         converge.VerdictApproved,
			ApprovedSHA:     "abc123",
			MergeConfidence: 5,
		},
		LiveChange: converge.MergeState{
			ChangeHeadSHA:   "abc123",
			CISourceSHA:     "abc123",
			LiveMainHeadSHA: "main-1",
		},
	}

	dec := converge.EvaluateAutoMerge(in)
	if dec.Allowed || dec.Reason != "external_llm_repaired_requires_human_review" {
		t.Fatalf("expected external_llm_repaired_requires_human_review, got %+v", dec)
	}
	if norm, ok := converge.NormalizeAutoMergeDenialReason(dec.Reason); !ok || norm != dec.Reason {
		t.Fatalf("expected denial reason normalized, got (%q, %v)", norm, ok)
	}
	expl := converge.ExplainAutoMerge(in)
	if expl.Allowed {
		t.Fatalf("expected ExplainAutoMerge Allowed=false, got %+v", expl)
	}
	found := false
	for _, c := range expl.Checks {
		if c.Name == "external_llm_repaired" && !c.Passed && c.ReasonCode == "external_llm_repaired_requires_human_review" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected failed external_llm_repaired check in explanation, got %+v", expl.Checks)
	}
}

func TestValidateControlPlaneTrace_Phase2Transitions(t *testing.T) {
	// ExternalRepair blocks auto-merge unconditionally.
	extRepairAutoMerge := []converge.TraceEvent{
		{Action: "AdoptExternalMR", State: "PUBLISHED"},
		{Action: "ExternalRepair", State: "BUILDING"},
		{Action: "FinishBuildAndTriggerCI", State: "VERIFYING"},
		{Action: "BeginPublishMR", State: "PUBLISHING", Epoch: 1},
		{Action: "CommitPublishMR", State: "PUBLISHED", Epoch: 1},
		{Action: "VerifyProofs", State: "PUBLISHED"},
		{Action: "RecordReview", State: "PUBLISHED", Metadata: map[string]string{"verdict": "APPROVED", "verdictSeq": "1"}},
		{Action: "BeginAutoMerge", State: "MERGING", Epoch: 2},
	}
	if err := converge.ValidateControlPlaneTrace(extRepairAutoMerge); err == nil || !strings.Contains(err.Error(), "ExternalRepair") {
		t.Fatalf("expected ExternalRepair auto-merge rejection, got %v", err)
	}

	// LateVerdictOverwrite accepts stale sequence numbers without changing state, rejects non-stale.
	staleOK := []converge.TraceEvent{
		{Action: "AdoptExternalMR", State: "PUBLISHED"},
		{Action: "RecordReview", State: "PUBLISHED", Metadata: map[string]string{"verdict": "APPROVED", "verdictSeq": "3"}},
		{Action: "LateVerdictOverwrite", State: "PUBLISHED", Metadata: map[string]string{"verdictSeq": "2"}},
	}
	if err := converge.ValidateControlPlaneTrace(staleOK); err != nil {
		t.Fatalf("expected stale LateVerdictOverwrite accepted, got %v", err)
	}

	// LateReviewRejectionBeforeMerge clears reviewApproved and blocks CommitAutoMerge.
	lateReject := []converge.TraceEvent{
		{Action: "AdoptExternalMR", State: "PUBLISHED"},
		{Action: "VerifyProofs", State: "PUBLISHED"},
		{Action: "RecordReview", State: "PUBLISHED", Metadata: map[string]string{"verdict": "APPROVED", "verdictSeq": "1"}},
		{Action: "BeginAutoMerge", State: "MERGING", Epoch: 1},
		{Action: "LateReviewRejectionBeforeMerge", State: "MERGING", Epoch: 1, Metadata: map[string]string{"verdictSeq": "2"}},
		{Action: "CommitAutoMerge", State: "MERGED", Epoch: 1},
	}
	if err := converge.ValidateControlPlaneTrace(lateReject); err == nil || !strings.Contains(err.Error(), "APPROVED") {
		t.Fatalf("expected CommitAutoMerge blocked after LateReviewRejectionBeforeMerge, got %v", err)
	}
}
