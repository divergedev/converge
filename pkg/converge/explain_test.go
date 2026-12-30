package converge

import (
	"strings"
	"testing"
)

func TestExplainAutoMerge_ParityWithEvaluateAutoMerge(t *testing.T) {
	cases := []struct {
		name       string
		base       func() AutoMergeInput
		mutate     func(*AutoMergeInput)
		wantAllow  bool
		wantReason string
	}{
		{
			name:       "factory allowed",
			base:       validAutoMergeInput,
			wantAllow:  true,
			wantReason: "allowed",
		},
		{
			name:       "external allowed",
			base:       validExternalAutoMergeInput,
			wantAllow:  true,
			wantReason: "allowed",
		},
		{
			name:       "effective_tier_not_tier0",
			base:       validAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.EffectiveTier = AutonomyTier1Scoped },
			wantReason: "effective_tier_not_tier0",
		},
		{
			name:       "high_assurance_excluded",
			base:       validAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Policy.HighAssuranceExcluded = true },
			wantReason: "high_assurance_excluded",
		},
		{
			name:       "work_order_kind invalid",
			base:       validAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Order.Kind = WorkOrderKind("bogus") },
			wantReason: "invalid_work_order_kind",
		},
		{
			name:       "work_order_kind alert_repro requires human review",
			base:       validAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Order.Kind = WorkOrderKindAlertRepro },
			wantReason: "work_order_kind_requires_human_review",
		},
		{
			name:       "work_order_kind review_fixup requires human review",
			base:       validAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Order.Kind = WorkOrderKindReviewFixup },
			wantReason: "work_order_kind_requires_human_review",
		},
		{
			name:       "work_order_kind flake_quarantine requires human review",
			base:       validAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Order.Kind = WorkOrderKindFlakeQuarantine },
			wantReason: "work_order_kind_requires_human_review",
		},
		{
			name:       "work_order_kind cve_fix allowed",
			base:       validAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Order.Kind = WorkOrderKindCVEFix },
			wantAllow:  true,
			wantReason: "allowed",
		},
		{
			name:       "work_order_kind dependency_fix allowed",
			base:       validAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Order.Kind = WorkOrderKindDependencyFix },
			wantAllow:  true,
			wantReason: "allowed",
		},
		{
			name:       "work_order_kind fleet_bump allowed",
			base:       validAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Order.Kind = WorkOrderKindFleetBump },
			wantAllow:  true,
			wantReason: "allowed",
		},
		{
			name:       "work_order_kind ticket allowed",
			base:       validAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Order.Kind = WorkOrderKindTicket },
			wantAllow:  true,
			wantReason: "allowed",
		},
		{
			name:       "work_order_kind contract_propagation allowed",
			base:       validAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Order.Kind = WorkOrderKindContractPropagation },
			wantAllow:  true,
			wantReason: "allowed",
		},
		{
			name:       "work_order_kind unspecified allowed",
			base:       validAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Order.Kind = WorkOrderKindUnspecified },
			wantAllow:  true,
			wantReason: "allowed",
		},
		{
			name:       "auto_merge_disabled_by_policy via order",
			base:       validAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Order.AllowAutoMerge = false },
			wantReason: "auto_merge_disabled_by_policy",
		},
		{
			name:       "auto_merge_disabled_by_policy via factory repo policy",
			base:       validAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Policy.AllowAutoMerge = false },
			wantReason: "auto_merge_disabled_by_policy",
		},
		{
			name:       "min_confidence_unconfigured",
			base:       validAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Policy.MinConfidence = 0 },
			wantReason: "min_confidence_unconfigured",
		},
		{
			name:       "external_auto_merge_disabled",
			base:       validExternalAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Policy.AllowExternalAutoMerge = false },
			wantReason: "external_auto_merge_disabled",
		},
		{
			name:       "shadow_mode",
			base:       validExternalAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Policy.ExternalShadowMode = true },
			wantReason: "shadow_mode",
		},
		{
			name:       "missing_commit_authors",
			base:       validExternalAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Proof.CommitAuthors = nil },
			wantReason: "missing_commit_authors",
		},
		{
			name:       "disallowed_external_author",
			base:       validExternalAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Proof.CommitAuthors = []string{"dep-bot", "unknown-user"} },
			wantReason: "disallowed_external_author",
		},
		{
			name:       "disallowed_external_author takes precedence over non-deterministic author",
			base:       validExternalAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Proof.CommitAuthors = []string{"unknown-user", "coding-agent"} },
			wantReason: "disallowed_external_author",
		},
		{
			name:       "llm_edits_require_human_review factory",
			base:       validAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Proof.CodemodOnly = false },
			wantReason: "llm_edits_require_human_review",
		},
		{
			name:       "llm_edits_require_human_review external non-deterministic",
			base:       validExternalAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Proof.CommitAuthors = []string{"coding-agent"} },
			wantReason: "llm_edits_require_human_review",
		},
		{
			name:       "touched_protected_paths",
			base:       validAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Proof.TouchedProtectedPaths = true },
			wantReason: "touched_protected_paths",
		},
		{
			name:       "missing_proof_results",
			base:       validAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Proof.Results = nil },
			wantReason: "missing_proof_results",
		},
		{
			name: "missing_proof_results takes precedence over required_criteria",
			base: validAutoMergeInput,
			mutate: func(in *AutoMergeInput) {
				in.Proof.Results = nil
				in.Policy.RequiredCriteria = []string{"ci"}
			},
			wantReason: "missing_proof_results",
		},
		{
			name: "unproven_criterion",
			base: validAutoMergeInput,
			mutate: func(in *AutoMergeInput) {
				in.Proof.Results = []CriterionProof{
					{CriterionID: "c1", ProofKind: "ci", Status: ProofProven},
					{CriterionID: "lint", ProofKind: "ci", Status: ProofFailed},
					{CriterionID: "smoke", ProofKind: "ci", Status: ProofNotProven},
				}
			},
			wantReason: "unproven_criterion:lint",
		},
		{
			name: "missing_required_criterion factory",
			base: validAutoMergeInput,
			mutate: func(in *AutoMergeInput) {
				in.Policy.RequiredCriteria = []string{"c1", "smoke"}
			},
			wantReason: "missing_required_criterion",
		},
		{
			name: "missing_required_criterion external",
			base: validExternalAutoMergeInput,
			mutate: func(in *AutoMergeInput) {
				in.Proof.Results = []CriterionProof{
					{CriterionID: "ci", ProofKind: "ci", Status: ProofProven},
				}
			},
			wantReason: "missing_required_criterion",
		},
		{
			name:       "review_not_approved",
			base:       validAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Review.Verdict = VerdictChangesRequested },
			wantReason: "review_not_approved",
		},
		{
			name:       "self_approval_forbidden",
			base:       validAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Review.ApproverActor = in.Review.AuthorActor },
			wantReason: "self_approval_forbidden",
		},
		{
			name:       "review_diff_truncated",
			base:       validAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Review.TruncatedDiff = true },
			wantReason: "review_diff_truncated",
		},
		{
			name:       "confidence_below_threshold",
			base:       validAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Review.MergeConfidence = 3 },
			wantReason: "confidence_below_threshold:3<5",
		},
		{
			name:       "sha_mismatch empty head",
			base:       validAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Proof.HeadSHA = "" },
			wantReason: "sha_mismatch_across_change_ci_or_review",
		},
		{
			name:       "sha_mismatch change head",
			base:       validAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.LiveChange.ChangeHeadSHA = "head-other" },
			wantReason: "sha_mismatch_across_change_ci_or_review",
		},
		{
			name:       "sha_mismatch live ci",
			base:       validAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.LiveChange.CISourceSHA = "ci-stale" },
			wantReason: "sha_mismatch_across_change_ci_or_review",
		},
		{
			name:       "sha_mismatch proof ci",
			base:       validAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Proof.CISourceSHA = "ci-proof-stale" },
			wantReason: "sha_mismatch_across_change_ci_or_review",
		},
		{
			name:       "sha_mismatch approved sha",
			base:       validAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Review.ApprovedSHA = "review-stale" },
			wantReason: "sha_mismatch_across_change_ci_or_review",
		},
		{
			name:       "main_branch_drifted empty proof main",
			base:       validAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.Proof.MainBaseSHA = "" },
			wantReason: "main_branch_drifted",
		},
		{
			name:       "main_branch_drifted mismatch",
			base:       validAutoMergeInput,
			mutate:     func(in *AutoMergeInput) { in.LiveChange.LiveMainHeadSHA = "main-2" },
			wantReason: "main_branch_drifted",
		},
		{
			name: "external allowed when AllowAutoMerge false",
			base: validExternalAutoMergeInput,
			mutate: func(in *AutoMergeInput) {
				in.Policy.AllowAutoMerge = false
			},
			wantAllow:  true,
			wantReason: "allowed",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := tc.base()
			if tc.mutate != nil {
				tc.mutate(&in)
			}
			dec := EvaluateAutoMerge(in)
			exp := ExplainAutoMerge(in)

			if dec.Allowed != tc.wantAllow || dec.Reason != tc.wantReason {
				t.Fatalf("EvaluateAutoMerge got (%v, %q), want (%v, %q)", dec.Allowed, dec.Reason, tc.wantAllow, tc.wantReason)
			}
			if exp.Allowed != dec.Allowed || exp.PrimaryReason != dec.Reason {
				t.Fatalf("ExplainAutoMerge parity mismatch: got (%v, %q), EvaluateAutoMerge=(%v, %q)", exp.Allowed, exp.PrimaryReason, dec.Allowed, dec.Reason)
			}
			if len(exp.Checks) == 0 {
				t.Fatal("expected non-empty checks slice")
			}
			for _, c := range exp.Checks {
				if !c.Passed {
					if c.ReasonCode == "" {
						t.Errorf("failed check %q missing ReasonCode", c.Name)
					}
					if c.Remediation == "" {
						t.Errorf("failed check %q missing Remediation", c.Name)
					}
				}
			}
		})
	}
}

func TestExplainAutoMerge_MultiFailureNoShortCircuit(t *testing.T) {
	in := validAutoMergeInput()
	in.EffectiveTier = AutonomyTier1Scoped
	in.Policy.HighAssuranceExcluded = true
	in.Policy.RequiredCriteria = []string{"ci", "smoke"}
	in.Proof.CodemodOnly = false
	in.Proof.TouchedProtectedPaths = true
	in.Proof.Results = []CriterionProof{
		{CriterionID: "c1", ProofKind: "ci", Status: ProofFailed},
		{CriterionID: "c2", ProofKind: "ci", Status: ProofNotProven},
	}
	in.Review.Verdict = VerdictChangesRequested
	in.Review.ApproverActor = in.Review.AuthorActor
	in.Review.TruncatedDiff = true
	in.Review.MergeConfidence = 2
	in.LiveChange.CISourceSHA = "stale"
	in.LiveChange.LiveMainHeadSHA = "main2"

	dec := EvaluateAutoMerge(in)
	exp := ExplainAutoMerge(in)

	if exp.Allowed != dec.Allowed || exp.PrimaryReason != dec.Reason {
		t.Fatalf("parity mismatch: exp=(%v, %q) dec=(%v, %q)", exp.Allowed, exp.PrimaryReason, dec.Allowed, dec.Reason)
	}

	failed := make(map[string]bool)
	for _, c := range exp.Checks {
		if !c.Passed {
			failed[c.ReasonCode] = true
		}
	}

	wantFailed := []string{
		"effective_tier_not_tier0",
		"high_assurance_excluded",
		"llm_edits_require_human_review",
		"touched_protected_paths",
		"unproven_criterion:c1",
		"unproven_criterion:c2",
		"missing_required_criterion",
		"review_not_approved",
		"self_approval_forbidden",
		"review_diff_truncated",
		"confidence_below_threshold:2<5",
		"sha_mismatch_across_change_ci_or_review",
		"main_branch_drifted",
	}
	for _, r := range wantFailed {
		if !failed[r] {
			t.Errorf("expected failing reason %q to be reported in multi-failure explanation, got %+v", r, exp.Checks)
		}
	}
}

func TestFormatAutoMergeExplanationMarkdown(t *testing.T) {
	t.Run("passed table", func(t *testing.T) {
		exp := ExplainAutoMerge(validAutoMergeInput())
		md := FormatAutoMergeExplanationMarkdown(exp)
		if !strings.Contains(md, "### Auto-Merge Checks Passed") {
			t.Fatalf("expected passed heading, got:\n%s", md)
		}
		if !strings.Contains(md, "| Check | Status | Reason | Remediation |") {
			t.Fatalf("expected table header, got:\n%s", md)
		}
		if strings.Contains(md, "| FAIL |") {
			t.Fatalf("unexpected FAIL row in passed explanation:\n%s", md)
		}
	})

	t.Run("denied table escapes pipes and newlines", func(t *testing.T) {
		in := validAutoMergeInput()
		in.Proof.Results = []CriterionProof{
			{CriterionID: "crit|inject\nnext`tick\\end", ProofKind: "ci", Status: ProofFailed},
		}
		exp := ExplainAutoMerge(in)
		md := FormatAutoMergeExplanationMarkdown(exp)

		if !strings.Contains(md, "### Why Not Auto-Merged") {
			t.Fatalf("expected denied heading, got:\n%s", md)
		}
		// Verify deterministic table row structure: every data row must have exactly 4 columns (4 unescaped pipes + trailing pipe = 5 unescaped pipes).
		lines := strings.Split(strings.TrimSpace(md), "\n")
		for _, line := range lines {
			if !strings.HasPrefix(line, "| ") {
				continue
			}
			unescaped := countUnescapedPipes(line)
			if unescaped != 5 {
				t.Errorf("expected 5 unescaped pipes in markdown table row, got %d in %q", unescaped, line)
			}
		}
		if !strings.Contains(md, `crit\|inject next`) {
			t.Fatalf("expected escaped pipe and collapsed newline in table:\n%s", md)
		}
	})

	t.Run("deterministic output", func(t *testing.T) {
		in := validExternalAutoMergeInput()
		in.Policy.ExternalShadowMode = true
		in.Review.MergeConfidence = 2
		exp := ExplainAutoMerge(in)
		first := FormatAutoMergeExplanationMarkdown(exp)
		second := FormatAutoMergeExplanationMarkdown(exp)
		if first != second {
			t.Fatalf("expected deterministic markdown output:\n---first---\n%s\n---second---\n%s", first, second)
		}
	})
}

func TestExplainAutoMerge_RedactsInvalidWorkOrderKindDetail(t *testing.T) {
	rawKind := "sk-TESTONLYNOTREALSECRET1234567890"
	in := validAutoMergeInput()
	in.Order.Kind = WorkOrderKind(rawKind)
	exp := ExplainAutoMerge(in)
	if exp.Allowed || exp.PrimaryReason != "invalid_work_order_kind" {
		t.Fatalf("unexpected explanation: %+v", exp)
	}
	var found bool
	for _, c := range exp.Checks {
		if c.Name != "work_order_kind" {
			continue
		}
		found = true
		if c.Passed {
			t.Fatal("expected work_order_kind check to fail")
		}
		if strings.Contains(c.Detail, rawKind) {
			t.Fatalf("expected invalid kind detail to redact raw value, got %q", c.Detail)
		}
		if c.Detail != "kind=<invalid>" {
			t.Fatalf("Detail = %q, want %q", c.Detail, "kind=<invalid>")
		}
	}
	if !found {
		t.Fatal("work_order_kind check not found in explanation")
	}
}

func countUnescapedPipes(s string) int {
	count := 0
	backslashes := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			backslashes++
		case '|':
			if backslashes%2 == 0 {
				count++
			}
			backslashes = 0
		default:
			backslashes = 0
		}
	}
	return count
}
