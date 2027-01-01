package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"strings"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
)

// SHA256Hex returns the lowercase hex-encoded SHA-256 digest of s, or "" when s is empty.
func SHA256Hex(s string) string {
	if s == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// NormalizeAuditReason maps free-text or diagnostic audit reasons onto a bounded
// enum of safe reason codes so arbitrary text cannot enter immutable WORM storage.
func NormalizeAuditReason(reason string) string {
	r := strings.TrimSpace(reason)
	if r == "" {
		return ""
	}
	if code, ok := converge.NormalizeAutoMergeDenialReason(r); ok {
		return code
	}

	lower := strings.ToLower(r)
	switch lower {
	case "allowed",
		"auto_merge_paused",
		"auto_merged",
		"factory_paused",
		"empty_diff",
		"ci_failed",
		"ci_failed_human_takeover",
		"tier0_ci_failed_consolidated_to_digest",
		"human_commit_detected_on_bot_branch",
		"human_handback",
		"human_review_required",
		"human_merge_ready",
		"human_merge_ready:verify_only_policy",
		"human_merge_ready:high_assurance_excluded",
		"verify_only_policy",
		"manual_review_required",
		"upstream_dependency_not_merged",
		"superseded",
		"aborted",
		"operator_abort",
		"operator_abort_during_build",
		"operator_abort_from_inspector",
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
		"escalated_for_review",
		"codemod_no_match",
		"concurrent",
		"cancelled",
		"lease_timeout",
		"verify_timeout",
		"max_repair_attempts_exceeded",
		"budget_exhausted",
		"dlp_violation",
		"policy_denied",
		"region_denied",
		"review_changes_requested",
		"human_approved",
		"shadow_evaluated",
		"deferred",
		"head_advanced",
		"approval_mergeable_timeout",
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
		"redacted",
		"unspecified",
		"other":
		return lower
	case "auto-merged":
		return "auto_merged"
	case "awaiting human approval":
		return "human_review_required"
	case "canceled", "workflow_cancelled":
		return "cancelled"
	case "timed out waiting for repo write lease":
		return "lease_timeout"
	}

	switch {
	case strings.HasPrefix(lower, "ci_failed:"):
		return "ci_failed"
	case strings.HasPrefix(lower, "operator_abort"):
		return "operator_abort"
	case strings.HasPrefix(lower, "superseded"):
		return "superseded"
	case strings.HasPrefix(lower, "aborted"):
		return "aborted"
	case strings.HasPrefix(lower, "wave_") && strings.Contains(lower, "failure_threshold_exceeded"):
		return "wave_failure_threshold_exceeded"
	case strings.HasPrefix(lower, "human_review_wip_cap_reached"):
		return "human_review_wip_cap_reached"
	case strings.HasPrefix(lower, "human_merge_ready:"):
		suffix := strings.TrimPrefix(lower, "human_merge_ready:")
		if code, ok := converge.NormalizeAutoMergeDenialReason(suffix); ok {
			return "human_merge_ready:" + code
		}
		return "human_merge_ready"
	default:
		return "other"
	}
}

// SanitizeForWORM strips all free-text fields from rec and replaces them with
// deterministic digests or bounded enum codes prior to immutable WORM archival.
func SanitizeForWORM(rec activities.AuditRecord) activities.AuditRecord {
	if strings.TrimSpace(rec.IntentSummarySHA256) == "" && strings.TrimSpace(rec.Order.IntentSummary) != "" {
		rec.IntentSummarySHA256 = SHA256Hex(rec.Order.IntentSummary)
	}
	rec.Order.IntentSummary = ""

	if !rec.Order.Kind.IsValid() {
		rec.Order.Kind = converge.WorkOrderKindUnspecified
	}

	if strings.TrimSpace(rec.ReasonCode) == "" {
		rec.ReasonCode = NormalizeAuditReason(rec.Reason)
	} else {
		rec.ReasonCode = NormalizeAuditReason(rec.ReasonCode)
	}
	rec.Reason = ""

	if strings.Contains(rec.Order.SourceRef, "://") {
		rec.Order.SourceRef = stripURIQueryAndToken(rec.Order.SourceRef)
	}

	if strings.TrimSpace(rec.DataRegion) == "" {
		if region := strings.TrimSpace(rec.Order.DataRegion); region != "" {
			rec.DataRegion = region
		} else if region := strings.TrimSpace(rec.Proof.DataRegion); region != "" {
			rec.DataRegion = region
		}
	}

	if len(rec.Proof.Results) > 0 {
		cleanResults := make([]converge.CriterionProof, len(rec.Proof.Results))
		for i, r := range rec.Proof.Results {
			cleanResults[i] = converge.CriterionProof{
				CriterionID: r.CriterionID,
				ProofKind:   r.ProofKind,
				Status:      r.Status,
				ArtifactURI: stripURIQueryAndToken(r.ArtifactURI),
				SHA256:      r.SHA256,
			}
		}
		rec.Proof.Results = cleanResults
	}

	return rec
}

func stripURIQueryAndToken(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err == nil {
		u.User = nil
		u.RawQuery = ""
		u.ForceQuery = false
		u.Fragment = ""
		return u.String()
	}
	withoutQuery := strings.SplitN(trimmed, "?", 2)[0]
	return strings.SplitN(withoutQuery, "#", 2)[0]
}
