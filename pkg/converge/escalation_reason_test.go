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
