package converge

import (
	"fmt"
	"strings"
)

// AutoMergeCheck captures the outcome of one auto-merge safety gate.
type AutoMergeCheck struct {
	Name        string `json:"name"`
	Passed      bool   `json:"passed"`
	ReasonCode  string `json:"reasonCode,omitempty"`
	Remediation string `json:"remediation,omitempty"`
	Detail      string `json:"detail,omitempty"`
}

// AutoMergeExplanation is the non-short-circuiting diagnostic breakdown of EvaluateAutoMerge.
type AutoMergeExplanation struct {
	Allowed       bool             `json:"allowed"`
	PrimaryReason string           `json:"primaryReason"`
	Checks        []AutoMergeCheck `json:"checks"`
}

// ExplainAutoMerge evaluates every gate enforced by EvaluateAutoMerge in the exact
// same order without short-circuiting so callers can surface all blockers in a single
// card. For every input, Allowed and PrimaryReason match EvaluateAutoMerge exactly.
func ExplainAutoMerge(in AutoMergeInput) AutoMergeExplanation {
	var checks []AutoMergeCheck

	add := func(c AutoMergeCheck) {
		checks = append(checks, c)
	}

	// 1. Effective autonomy tier must be Tier 0.
	add(AutoMergeCheck{
		Name:        "effective_tier",
		Passed:      in.EffectiveTier == AutonomyTier0Automated,
		ReasonCode:  reasonIfFailed(in.EffectiveTier == AutonomyTier0Automated, "effective_tier_not_tier0"),
		Remediation: remediationIfFailed(in.EffectiveTier == AutonomyTier0Automated, "Restrict work order to Tier 0 or escalate for human review and merge."),
		Detail:      detailIfFailed(in.EffectiveTier == AutonomyTier0Automated, fmt.Sprintf("effective_tier=%d", in.EffectiveTier)),
	})

	// 2. High-assurance repository exclusion.
	add(AutoMergeCheck{
		Name:        "high_assurance_exclusion",
		Passed:      !in.Policy.HighAssuranceExcluded,
		ReasonCode:  reasonIfFailed(!in.Policy.HighAssuranceExcluded, "high_assurance_excluded"),
		Remediation: remediationIfFailed(!in.Policy.HighAssuranceExcluded, "Route this repository change through manual human review and merge."),
	})

	// 2b. Work order kind gate.
	kindValid := in.Order.Kind.IsValid()
	kindAllows := in.Order.Kind.AllowsAutoMerge()
	kindOK := kindValid && kindAllows
	kindReason := ""
	kindRemediation := ""
	kindDetail := ""
	if !kindValid {
		kindReason = "invalid_work_order_kind"
		kindRemediation = "Specify a valid WorkOrderKind value."
		kindDetail = fmt.Sprintf("kind=%s", in.Order.Kind)
	} else if !kindAllows {
		kindReason = "work_order_kind_requires_human_review"
		kindRemediation = "Route this work order kind through human review and manual merge."
		kindDetail = fmt.Sprintf("kind=%s", in.Order.Kind)
	}
	add(AutoMergeCheck{
		Name:        "work_order_kind",
		Passed:      kindOK,
		ReasonCode:  kindReason,
		Remediation: kindRemediation,
		Detail:      kindDetail,
	})

	// 3. Work order auto-merge opt-in.
	add(AutoMergeCheck{
		Name:        "order_auto_merge_enabled",
		Passed:      in.Order.AllowAutoMerge,
		ReasonCode:  reasonIfFailed(in.Order.AllowAutoMerge, "auto_merge_disabled_by_policy"),
		Remediation: remediationIfFailed(in.Order.AllowAutoMerge, "Set AllowAutoMerge=true on the work order or merge manually."),
	})

	// 4. Repository auto-merge policy (factory origin only; external origin uses AllowExternalAutoMerge).
	repoPolicyOK := in.Proof.Origin == OriginExternal || in.Policy.AllowAutoMerge
	add(AutoMergeCheck{
		Name:        "repo_auto_merge_policy",
		Passed:      repoPolicyOK,
		ReasonCode:  reasonIfFailed(repoPolicyOK, "auto_merge_disabled_by_policy"),
		Remediation: remediationIfFailed(repoPolicyOK, "Enable allow_auto_merge in the repository policy or merge manually."),
	})

	// 5. Minimum confidence threshold must be configured (> 0).
	minConfOK := in.Policy.MinConfidence > 0
	add(AutoMergeCheck{
		Name:        "min_confidence_configured",
		Passed:      minConfOK,
		ReasonCode:  reasonIfFailed(minConfOK, "min_confidence_unconfigured"),
		Remediation: remediationIfFailed(minConfOK, "Configure policy.min_confidence to a positive integer threshold."),
		Detail:      detailIfFailed(minConfOK, fmt.Sprintf("min_confidence=%d", in.Policy.MinConfidence)),
	})

	// 6. Origin-specific author/shadow checks and LLM-edit gate.
	if in.Proof.Origin == OriginExternal {
		add(AutoMergeCheck{
			Name:        "external_llm_repaired",
			Passed:      !in.Proof.ExternalLLMRepaired,
			ReasonCode:  reasonIfFailed(!in.Proof.ExternalLLMRepaired, "external_llm_repaired_requires_human_review"),
			Remediation: remediationIfFailed(!in.Proof.ExternalLLMRepaired, "External MRs repaired by an LLM sandbox always require human approval and merge."),
		})

		add(AutoMergeCheck{
			Name:        "external_auto_merge_enabled",
			Passed:      in.Policy.AllowExternalAutoMerge,
			ReasonCode:  reasonIfFailed(in.Policy.AllowExternalAutoMerge, "external_auto_merge_disabled"),
			Remediation: remediationIfFailed(in.Policy.AllowExternalAutoMerge, "Enable allow_external_auto_merge in the repository policy or merge manually."),
		})

		add(AutoMergeCheck{
			Name:        "external_shadow_mode",
			Passed:      !in.Policy.ExternalShadowMode,
			ReasonCode:  reasonIfFailed(!in.Policy.ExternalShadowMode, "shadow_mode"),
			Remediation: remediationIfFailed(!in.Policy.ExternalShadowMode, "Disable external_shadow_mode in policy when ready to permit automated merges."),
		})

		authorsPresent := len(in.Proof.CommitAuthors) > 0
		add(AutoMergeCheck{
			Name:        "commit_authors_present",
			Passed:      authorsPresent,
			ReasonCode:  reasonIfFailed(authorsPresent, "missing_commit_authors"),
			Remediation: remediationIfFailed(authorsPresent, "Ensure the VCS integration reports commit authors before re-evaluating."),
		})

		allDeterministic := true
		var disallowedAuthors []string
		var nonDeterministicAuthors []string
		for _, rawAuthor := range in.Proof.CommitAuthors {
			author := strings.TrimSpace(rawAuthor)
			rule, ok := matchExternalAuthor(author, in.Policy.AllowedExternalAuthors)
			if !ok {
				disallowedAuthors = append(disallowedAuthors, author)
				continue
			}
			if !rule.DeterministicBot {
				allDeterministic = false
				nonDeterministicAuthors = append(nonDeterministicAuthors, author)
			}
		}

		if authorsPresent {
			authorsOK := len(disallowedAuthors) == 0
			add(AutoMergeCheck{
				Name:        "external_authors_allowed",
				Passed:      authorsOK,
				ReasonCode:  reasonIfFailed(authorsOK, "disallowed_external_author"),
				Remediation: remediationIfFailed(authorsOK, "Add the trusted author to policy.allowed_external_authors or require human review."),
				Detail:      detailIfFailed(authorsOK, fmt.Sprintf("disallowed=%s", strings.Join(disallowedAuthors, ", "))),
			})
		}

		llmOK := allDeterministic || in.Proof.CodemodOnly || in.Policy.AllowLLMAutoMerge
		add(AutoMergeCheck{
			Name:        "llm_edits_policy",
			Passed:      llmOK,
			ReasonCode:  reasonIfFailed(llmOK, "llm_edits_require_human_review"),
			Remediation: remediationIfFailed(llmOK, "Request human review or enable allow_llm_auto_merge in repository policy."),
			Detail:      detailIfFailed(llmOK, fmt.Sprintf("non_deterministic=%s", strings.Join(nonDeterministicAuthors, ", "))),
		})
	} else {
		llmOK := in.Proof.CodemodOnly || in.Policy.AllowLLMAutoMerge
		add(AutoMergeCheck{
			Name:        "llm_edits_policy",
			Passed:      llmOK,
			ReasonCode:  reasonIfFailed(llmOK, "llm_edits_require_human_review"),
			Remediation: remediationIfFailed(llmOK, "Request human review or enable allow_llm_auto_merge in repository policy."),
		})
	}

	// 7. Protected paths gate.
	add(AutoMergeCheck{
		Name:        "protected_paths",
		Passed:      !in.Proof.TouchedProtectedPaths,
		ReasonCode:  reasonIfFailed(!in.Proof.TouchedProtectedPaths, "touched_protected_paths"),
		Remediation: remediationIfFailed(!in.Proof.TouchedProtectedPaths, "Revert changes to protected paths or obtain human approval and merge manually."),
	})

	// 8. Proof bundle presence and individual criterion proofs.
	hasResults := len(in.Proof.Results) > 0
	proven := make(map[string]struct{}, len(in.Proof.Results))
	if !hasResults {
		add(AutoMergeCheck{
			Name:        "proof_results_present",
			Passed:      false,
			ReasonCode:  "missing_proof_results",
			Remediation: "Run acceptance criterion verification to produce a non-empty proof bundle.",
		})
	} else {
		unprovenCount := 0
		for _, r := range in.Proof.Results {
			if r.Status != ProofProven {
				unprovenCount++
				add(AutoMergeCheck{
					Name:        fmt.Sprintf("criterion_proven:%s", r.CriterionID),
					Passed:      false,
					ReasonCode:  fmt.Sprintf("unproven_criterion:%s", r.CriterionID),
					Remediation: fmt.Sprintf("Fix and re-verify criterion %q until its proof status is PROVEN.", r.CriterionID),
					Detail:      fmt.Sprintf("status=%s", r.Status),
				})
				continue
			}
			proven[strings.TrimSpace(r.CriterionID)] = struct{}{}
		}
		if unprovenCount == 0 {
			add(AutoMergeCheck{
				Name:   "criteria_proven",
				Passed: true,
			})
		}
	}

	// 9. Required repository criteria.
	missingReq := missingCriteria(proven, in.Policy.RequiredCriteria)
	reqOK := len(missingReq) == 0
	add(AutoMergeCheck{
		Name:        "required_criteria",
		Passed:      reqOK,
		ReasonCode:  reasonIfFailed(reqOK, "missing_required_criterion"),
		Remediation: remediationIfFailed(reqOK, "Run and pass all criteria listed in policy.required_criteria."),
		Detail:      detailIfFailed(reqOK, fmt.Sprintf("missing=%s", strings.Join(missingReq, ", "))),
	})

	// 10. External-origin required criteria.
	if in.Proof.Origin == OriginExternal {
		missingExt := missingCriteria(proven, in.Policy.ExternalRequiredCriteria)
		extOK := len(missingExt) == 0
		add(AutoMergeCheck{
			Name:        "external_required_criteria",
			Passed:      extOK,
			ReasonCode:  reasonIfFailed(extOK, "missing_required_criterion"),
			Remediation: remediationIfFailed(extOK, "Run and pass all criteria listed in policy.external_required_criteria."),
			Detail:      detailIfFailed(extOK, fmt.Sprintf("missing=%s", strings.Join(missingExt, ", "))),
		})
	}

	// 11. Independent review verdict.
	approvedOK := in.Review.Verdict == VerdictApproved
	add(AutoMergeCheck{
		Name:        "review_approved",
		Passed:      approvedOK,
		ReasonCode:  reasonIfFailed(approvedOK, "review_not_approved"),
		Remediation: remediationIfFailed(approvedOK, "Obtain an APPROVED verdict from an independent reviewer for the current head SHA."),
		Detail:      detailIfFailed(approvedOK, fmt.Sprintf("verdict=%s", in.Review.Verdict)),
	})

	// 12. No self-approval.
	notSelfApproved := in.Review.AuthorActor == "" || in.Review.AuthorActor != in.Review.ApproverActor
	add(AutoMergeCheck{
		Name:        "independent_approver",
		Passed:      notSelfApproved,
		ReasonCode:  reasonIfFailed(notSelfApproved, "self_approval_forbidden"),
		Remediation: remediationIfFailed(notSelfApproved, "Have a different actor from the change author approve the change."),
		Detail:      detailIfFailed(notSelfApproved, fmt.Sprintf("actor=%s", in.Review.AuthorActor)),
	})

	// 13. Review diff must not be truncated.
	add(AutoMergeCheck{
		Name:        "review_diff_complete",
		Passed:      !in.Review.TruncatedDiff,
		ReasonCode:  reasonIfFailed(!in.Review.TruncatedDiff, "review_diff_truncated"),
		Remediation: remediationIfFailed(!in.Review.TruncatedDiff, "Split the change or run a human review covering the full untruncated diff."),
	})

	// 14. Review confidence threshold.
	confOK := in.Review.MergeConfidence >= in.Policy.MinConfidence
	add(AutoMergeCheck{
		Name:        "review_confidence",
		Passed:      confOK,
		ReasonCode:  reasonIfFailed(confOK, fmt.Sprintf("confidence_below_threshold:%d<%d", in.Review.MergeConfidence, in.Policy.MinConfidence)),
		Remediation: remediationIfFailed(confOK, "Address reviewer concerns or obtain human approval to merge below the confidence threshold."),
	})

	// 15. SHA consistency across proof bundle, live VCS change, CI source, and approved review.
	shaOK := in.Proof.HeadSHA != "" &&
		in.Proof.HeadSHA == in.LiveChange.ChangeHeadSHA &&
		in.Proof.HeadSHA == in.LiveChange.CISourceSHA &&
		in.Proof.HeadSHA == in.Proof.CISourceSHA &&
		in.Proof.HeadSHA == in.Review.ApprovedSHA
	add(AutoMergeCheck{
		Name:        "sha_consistency",
		Passed:      shaOK,
		ReasonCode:  reasonIfFailed(shaOK, "sha_mismatch_across_change_ci_or_review"),
		Remediation: remediationIfFailed(shaOK, "Re-run CI and independent review on the latest head SHA."),
		Detail:      detailIfFailed(shaOK, shaMismatchDetail(in)),
	})

	// 16. Main branch drift check.
	mainOK := in.Proof.MainBaseSHA != "" && in.Proof.MainBaseSHA == in.LiveChange.LiveMainHeadSHA
	add(AutoMergeCheck{
		Name:        "main_branch_freshness",
		Passed:      mainOK,
		ReasonCode:  reasonIfFailed(mainOK, "main_branch_drifted"),
		Remediation: remediationIfFailed(mainOK, "Rebase onto the latest main branch head and re-run verification."),
		Detail:      detailIfFailed(mainOK, fmt.Sprintf("proof_main=%s live_main=%s", in.Proof.MainBaseSHA, in.LiveChange.LiveMainHeadSHA)),
	})

	exp := AutoMergeExplanation{
		Allowed:       true,
		PrimaryReason: "allowed",
		Checks:        checks,
	}
	for _, c := range checks {
		if !c.Passed {
			exp.Allowed = false
			exp.PrimaryReason = c.ReasonCode
			break
		}
	}
	return exp
}

// FormatAutoMergeExplanationMarkdown renders an AutoMergeExplanation as a deterministic
// Markdown summary table safe against untrusted pipes and newlines.
func FormatAutoMergeExplanationMarkdown(exp AutoMergeExplanation) string {
	var b strings.Builder
	if exp.Allowed {
		b.WriteString("### Auto-Merge Checks Passed\n\n")
	} else {
		b.WriteString("### Why Not Auto-Merged\n\n")
	}
	primary := exp.PrimaryReason
	if primary == "" {
		if exp.Allowed {
			primary = "allowed"
		} else {
			primary = "unknown"
		}
	}
	fmt.Fprintf(&b, "Primary reason: `%s`\n\n", escapeInlineCode(primary))
	b.WriteString("| Check | Status | Reason | Remediation |\n")
	b.WriteString("| --- | --- | --- | --- |\n")
	for _, c := range exp.Checks {
		status := "PASS"
		reason := "-"
		remediation := "-"
		if !c.Passed {
			status = "FAIL"
			reasonText := c.ReasonCode
			if c.Detail != "" {
				if reasonText != "" {
					reasonText = reasonText + " (" + c.Detail + ")"
				} else {
					reasonText = c.Detail
				}
			}
			if reasonText != "" {
				reason = escapeMarkdownCell(reasonText)
			}
			if c.Remediation != "" {
				remediation = escapeMarkdownCell(c.Remediation)
			}
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n",
			escapeMarkdownCell(c.Name),
			status,
			reason,
			remediation,
		)
	}
	return b.String()
}

func missingCriteria(proven map[string]struct{}, required []string) []string {
	var missing []string
	for _, raw := range required {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, ok := proven[id]; !ok {
			missing = append(missing, id)
		}
	}
	return missing
}

func shaMismatchDetail(in AutoMergeInput) string {
	head := in.Proof.HeadSHA
	if head == "" {
		return "proof_head=<empty>"
	}
	var mismatches []string
	if head != in.LiveChange.ChangeHeadSHA {
		mismatches = append(mismatches, fmt.Sprintf("live_head=%s", in.LiveChange.ChangeHeadSHA))
	}
	if head != in.LiveChange.CISourceSHA {
		mismatches = append(mismatches, fmt.Sprintf("live_ci=%s", in.LiveChange.CISourceSHA))
	}
	if head != in.Proof.CISourceSHA {
		mismatches = append(mismatches, fmt.Sprintf("proof_ci=%s", in.Proof.CISourceSHA))
	}
	if head != in.Review.ApprovedSHA {
		mismatches = append(mismatches, fmt.Sprintf("approved=%s", in.Review.ApprovedSHA))
	}
	if len(mismatches) == 0 {
		return ""
	}
	return fmt.Sprintf("proof_head=%s %s", head, strings.Join(mismatches, " "))
}

func reasonIfFailed(passed bool, reason string) string {
	if passed {
		return ""
	}
	return reason
}

func remediationIfFailed(passed bool, msg string) string {
	if passed {
		return ""
	}
	return msg
}

func detailIfFailed(passed bool, detail string) string {
	if passed {
		return ""
	}
	return detail
}

func escapeMarkdownCell(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "|", `\|`)
	return strings.TrimSpace(s)
}

func escapeInlineCode(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "`", "'")
	return strings.TrimSpace(s)
}
