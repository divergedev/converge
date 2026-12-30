package converge

import "testing"

func TestNormalizeEscalationReasonAndLabel(t *testing.T) {
	cases := []struct {
		raw   string
		norm  string
		label string
	}{
		{"ci_failed", "ci_failed", "converge::ci-failed"},
		{"ci_failed_human_takeover", "ci_failed", "converge::ci-failed"},
		{"ci_timeout", "ci_timeout", "converge::ci-timeout"},
		{"not_mergeable:not_approved", "not_approved", "converge::needs-approval"},
		{"approve_failed:HTTP 403 forbidden", "not_approved", "converge::needs-approval"},
		{"not_mergeable:conflict", "not_mergeable", "converge::not-mergeable"},
		{"touched_protected_paths", "protected_path", "converge::protected-path"},
		{"rebase_conflict", "rebase_conflict", "converge::rebase-conflict"},
		{"unproven_criterion:ci_monotonic", "ci_monotonic", "converge::ci-monotonic"},
		{"unproven_criterion:supply_chain_cooldown", "cooldown", "converge::cooldown"},
		{"unproven_criterion:depsdev", "unproven", "converge::unproven"},
		{"confidence_below_threshold:0<5", "low_confidence", "converge::low-confidence"},
		{"human_review_required", "human_review", "converge::human-review"},
		{"auto_merge_paused", "paused", "converge::paused"},
		{"factory_paused", "paused", "converge::paused"},
		{"prerequisite_mr_pending", "prerequisite_pending", "converge::deferred"},
		{"human_merge_ready", "human_merge_ready", "converge::human-merge-ready"},
		{"human_merge_ready:high_assurance_excluded", "human_merge_ready", "converge::human-merge-ready"},
		{"atomic_merge_failed:arbitrary detail 123", "other", "converge::escalated"},
	}
	for _, tc := range cases {
		if got := NormalizeEscalationReason(tc.raw); got != tc.norm {
			t.Errorf("NormalizeEscalationReason(%q) = %q, want %q", tc.raw, got, tc.norm)
		}
		if got := EscalationReasonLabel("converge::", tc.raw); got != tc.label {
			t.Errorf("EscalationReasonLabel(%q) = %q, want %q", tc.raw, got, tc.label)
		}
		if got := EscalationReasonLabel("", tc.raw); got != "" {
			t.Errorf("empty prefix should disable label, got %q", got)
		}
	}
}

func TestIsHumanGateReason(t *testing.T) {
	gateReasons := []string{
		"human_merge_ready",
		"human_merge_ready:high_assurance_excluded",
		"not_mergeable:not_approved",
		"human_review_required",
		"high_assurance_excluded",
		"touched_protected_paths",
		"auto_merge_disabled_by_policy",
		"effective_tier_not_tier0",
		"verify_only_policy",
		"shadow_would_auto_merge",
	}
	for _, r := range gateReasons {
		if !IsHumanGateReason(r, true) {
			t.Errorf("IsHumanGateReason(%q, true) = false, want true", r)
		}
		if IsHumanGateReason(r, false) {
			t.Errorf("IsHumanGateReason(%q, false) = true, want false", r)
		}
	}
	nonGateReasons := []string{
		"ci_failed",
		"ci_timeout",
		"rebase_conflict",
		"unproven_criterion:sbom_diff",
		"confidence_below_threshold:3<4",
		"approve_failed:HTTP 403",
		"other",
	}
	for _, r := range nonGateReasons {
		if IsHumanGateReason(r, true) {
			t.Errorf("IsHumanGateReason(%q, true) = true, want false", r)
		}
	}
}

func TestEvaluateProofsVerifiedAndVerifyOnlyDenials(t *testing.T) {
	base := AutoMergeInput{
		EffectiveTier: AutonomyTier0Automated,
		Policy: RepoPolicy{
			RepoPath:                 "org/infra-repo",
			HighAssuranceExcluded:    true,
			AllowExternalAutoMerge:   false,
			AllowExternalVerifyOnly:  true,
			MinConfidence:            4,
			RequiredCriteria:         []string{"ci"},
			ExternalRequiredCriteria: []string{"sbom_diff"},
		},
		Order: WorkOrder{
			AllowAutoMerge: true,
		},
		Proof: ProofBundle{
			Origin:      OriginExternal,
			HeadSHA:     "sha-1",
			CISourceSHA: "sha-1",
			MainBaseSHA: "main-1",
			Results: []CriterionProof{
				{CriterionID: "ci", Status: ProofProven},
				{CriterionID: "sbom_diff", Status: ProofProven},
			},
		},
		Review: ReviewDecision{
			Verdict:         VerdictApproved,
			ApprovedSHA:     "sha-1",
			AuthorActor:     "dep-bot",
			ApproverActor:   "review-bot",
			MergeConfidence: 4,
		},
		LiveChange: MergeState{
			ChangeHeadSHA:   "sha-1",
			CISourceSHA:     "sha-1",
			LiveMainHeadSHA: "main-1",
		},
	}

	if !EvaluateProofsVerified(base) {
		t.Fatal("expected EvaluateProofsVerified=true for fully proven high-assurance repo")
	}
	if d := EvaluateAutoMerge(base); d.Allowed || d.Reason != "high_assurance_excluded" {
		t.Fatalf("expected hard high_assurance_excluded denial, got %+v", d)
	}

	// Non-high-assurance verify_only repo must also be denied with verify_only_policy.
	verifyOnly := base
	verifyOnly.Policy.HighAssuranceExcluded = false
	if !EvaluateProofsVerified(verifyOnly) {
		t.Fatal("expected EvaluateProofsVerified=true for verify_only repo")
	}
	if d := EvaluateAutoMerge(verifyOnly); d.Allowed || d.Reason != "verify_only_policy" {
		t.Fatalf("expected verify_only_policy denial, got %+v", d)
	}

	// Unproven criterion fails EvaluateProofsVerified.
	unproven := base
	unproven.Proof.Results = []CriterionProof{{CriterionID: "ci", Status: ProofProven}}
	if EvaluateProofsVerified(unproven) {
		t.Fatal("expected EvaluateProofsVerified=false when external required criterion missing")
	}

	// Truncated diff fails EvaluateProofsVerified.
	trunc := base
	trunc.Review.TruncatedDiff = true
	if EvaluateProofsVerified(trunc) {
		t.Fatal("expected EvaluateProofsVerified=false for truncated diff")
	}

	// Self approval fails EvaluateProofsVerified.
	self := base
	self.Review.ApproverActor = self.Review.AuthorActor
	if EvaluateProofsVerified(self) {
		t.Fatal("expected EvaluateProofsVerified=false for self approval")
	}

	// SHA mismatch fails EvaluateProofsVerified.
	shaMismatch := base
	shaMismatch.LiveChange.ChangeHeadSHA = "sha-2"
	if EvaluateProofsVerified(shaMismatch) {
		t.Fatal("expected EvaluateProofsVerified=false for SHA mismatch")
	}
}
