package activities

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"go.temporal.io/sdk/temporal"

	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/index"
)

// DefaultReceiptMarker is the stable HTML comment key used for sticky external PR/MR receipts.
const DefaultReceiptMarker = "<!-- converge-receipt -->"

// RunExternalVerifiersRequest asks the activity host to evaluate protected paths,
// scope exceptions, and all registered composable ProofVerifier plugins.
type RunExternalVerifiersRequest struct {
	VC                     converge.VerificationContext `json:"vc"`
	ExtraProtectedPatterns []string                     `json:"extraProtectedPatterns,omitempty"`
}

// RunExternalVerifiersResult returns bounded verification proofs and optional re-evaluation hints.
type RunExternalVerifiersResult struct {
	TouchedProtectedPaths bool                      `json:"touchedProtectedPaths"`
	ProtectedHits         []string                  `json:"protectedHits,omitempty"`
	Results               []converge.CriterionProof `json:"results,omitempty"`
	ReevaluateAfter       *time.Time                `json:"reevaluateAfter,omitempty"`
	BlockingReason        string                    `json:"blockingReason,omitempty"`
}

// RunExternalVerifiers evaluates protected paths via converge.CheckProtectedPaths and
// ScopeExceptionEvaluator plugins, then runs every registered ProofVerifier with timing metrics.
func (a *Activities) RunExternalVerifiers(ctx context.Context, req RunExternalVerifiersRequest) (RunExternalVerifiersResult, error) {
	var out RunExternalVerifiersResult
	hits := converge.CheckProtectedPaths(req.VC.ChangedFiles, req.ExtraProtectedPatterns)
	var remaining []string
	for _, hit := range hits {
		allowed := false
		for _, eval := range a.ScopeExceptions {
			if eval == nil {
				continue
			}
			ok, proof, err := eval.AllowProtectedFile(ctx, req.VC, hit)
			if err != nil {
				if ctx.Err() != nil {
					return out, ctx.Err()
				}
				continue
			}
			if ok {
				allowed = true
				if proof != nil {
					out.Results = append(out.Results, *proof)
				}
				break
			}
		}
		if !allowed {
			remaining = append(remaining, hit)
		}
	}
	out.ProtectedHits = remaining
	out.TouchedProtectedPaths = len(remaining) > 0
	if out.TouchedProtectedPaths && out.BlockingReason == "" {
		out.BlockingReason = "touched_protected_paths"
	}

	for _, verifier := range a.Verifiers {
		if verifier == nil {
			continue
		}
		start := time.Now()
		proofs, err := verifier.Verify(ctx, req.VC)
		durSec := time.Since(start).Seconds()
		if err != nil {
			if ctx.Err() != nil {
				return out, ctx.Err()
			}
			if a.OnVerifierOutcome != nil {
				a.OnVerifierOutcome(verifier.Name(), "error", durSec)
			}
			out.Results = append(out.Results, converge.CriterionProof{
				CriterionID: verifier.Name(),
				ProofKind:   verifier.Name(),
				Status:      converge.ProofNotProven,
				Summary:     strings.TrimSpace(err.Error()),
			})
			if out.BlockingReason == "" {
				out.BlockingReason = verifier.Name()
			}
			continue
		}

		outcome := "proven"
		for _, p := range proofs {
			out.Results = append(out.Results, p)
			switch p.Status {
			case converge.ProofFailed:
				outcome = "failed"
			case converge.ProofNotProven:
				if outcome != "failed" {
					outcome = "not_proven"
				}
			}
			if p.Status != converge.ProofProven {
				if out.BlockingReason == "" {
					out.BlockingReason = extractBlockingReason(p.Summary)
				}
				if readyAt := extractCooldownReadyAt(p.Summary); readyAt != nil {
					if out.ReevaluateAfter == nil || readyAt.After(*out.ReevaluateAfter) {
						t := *readyAt
						out.ReevaluateAfter = &t
					}
				}
			}
		}
		if a.OnVerifierOutcome != nil {
			a.OnVerifierOutcome(verifier.Name(), outcome, durSec)
		}
	}
	return out, nil
}

func extractBlockingReason(summary string) string {
	s := strings.ToLower(strings.TrimSpace(summary))
	switch {
	case strings.Contains(s, "version_downgrade_detected"):
		return "version_downgrade_detected"
	case strings.Contains(s, "prerequisite_mr_pending"):
		return "prerequisite_mr_pending"
	case strings.Contains(s, "cooldown_pending"):
		return "cooldown_pending"
	default:
		return strings.TrimSpace(summary)
	}
}

func extractCooldownReadyAt(summary string) *time.Time {
	const marker = "ready_at="
	idx := strings.Index(summary, marker)
	if idx < 0 {
		return nil
	}
	rest := summary[idx+len(marker):]
	if end := strings.IndexAny(rest, ") ;,\t\n"); end >= 0 {
		rest = rest[:end]
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(rest))
	if err != nil {
		return nil
	}
	u := t.UTC()
	return &u
}

// UpsertStickyReceiptRequest updates or posts a bot-authored sticky comment on an external change.
type UpsertStickyReceiptRequest struct {
	RepoPath string `json:"repoPath"`
	ChangeID string `json:"changeId"`
	Marker   string `json:"marker,omitempty"`
	Body     string `json:"body"`
}

// UpsertStickyReceipt posts or updates a sticky comment without mutating the PR/MR description.
func (a *Activities) UpsertStickyReceipt(ctx context.Context, req UpsertStickyReceiptRequest) error {
	sc, ok := a.VCS.(converge.StickyCommenter)
	if !ok {
		return nil
	}
	marker := strings.TrimSpace(req.Marker)
	if marker == "" {
		marker = DefaultReceiptMarker
	}
	return sc.UpsertStickyComment(ctx, req.RepoPath, req.ChangeID, marker, req.Body)
}

// AddChangeLabelsRequest appends labels onto an existing pull/merge request.
type AddChangeLabelsRequest struct {
	RepoPath string   `json:"repoPath"`
	ChangeID string   `json:"changeId"`
	Labels   []string `json:"labels"`
}

// AddChangeLabels appends labels onto an external PR/MR when LabelAdder is implemented.
func (a *Activities) AddChangeLabels(ctx context.Context, req AddChangeLabelsRequest) error {
	la, ok := a.VCS.(converge.LabelAdder)
	if !ok {
		return nil
	}
	return la.AddLabels(ctx, req.RepoPath, req.ChangeID, req.Labels)
}

// ApproveExternalChangeRequest approves an external change pinned to HeadSHA.
type ApproveExternalChangeRequest struct {
	RepoPath string `json:"repoPath"`
	ChangeID string `json:"changeId"`
	HeadSHA  string `json:"headSha"`
}

// ApproveExternalChange submits a SHA-pinned approval when ChangeApprover is implemented.
func (a *Activities) ApproveExternalChange(ctx context.Context, req ApproveExternalChangeRequest) error {
	ca, ok := a.VCS.(converge.ChangeApprover)
	if !ok {
		return temporal.NewNonRetryableApplicationError("vcs provider does not implement ChangeApprover", "ERR_CONFIG", nil)
	}
	return ca.ApproveChange(ctx, req.RepoPath, req.ChangeID, req.HeadSHA)
}

// WaitChangeMergeableRequest polls until the change reports mergeable state or timeout elapses.
type WaitChangeMergeableRequest struct {
	RepoPath        string        `json:"repoPath"`
	ChangeID        string        `json:"changeId"`
	ExpectedHeadSHA string        `json:"expectedHeadSha"`
	Timeout         time.Duration `json:"timeout,omitempty"`
}

// WaitChangeMergeableResult captures mergeability polling outcome.
type WaitChangeMergeableResult struct {
	Ready  bool   `json:"ready"`
	Status string `json:"status"`
}

// WaitChangeMergeable waits for forge mergeability calculation when MergeReadinessPoller is implemented.
func (a *Activities) WaitChangeMergeable(ctx context.Context, req WaitChangeMergeableRequest) (WaitChangeMergeableResult, error) {
	mp, ok := a.VCS.(converge.MergeReadinessPoller)
	if !ok {
		return WaitChangeMergeableResult{Ready: true, Status: "poller_unconfigured"}, nil
	}
	ready, status, err := mp.WaitMergeable(ctx, req.RepoPath, req.ChangeID, req.ExpectedHeadSHA, req.Timeout)
	return WaitChangeMergeableResult{Ready: ready, Status: status}, err
}

// RebaseExternalChangeRequest requests a server-side CAS rebase guarded by ExpectedHeadSHA.
type RebaseExternalChangeRequest struct {
	RepoPath        string `json:"repoPath"`
	ChangeID        string `json:"changeId"`
	ExpectedHeadSHA string `json:"expectedHeadSha"`
}

// RebaseExternalChange triggers a CAS server-side rebase when CASRebaser is implemented.
func (a *Activities) RebaseExternalChange(ctx context.Context, req RebaseExternalChangeRequest) (converge.RebaseResult, error) {
	rb, ok := a.VCS.(converge.CASRebaser)
	if !ok {
		return converge.RebaseResult{Rebased: false, Reason: "cas_rebaser_not_configured"}, nil
	}
	return rb.RebaseChangeWithCAS(ctx, req.RepoPath, req.ChangeID, req.ExpectedHeadSHA)
}

// ListOpenExternalChangesRequest scopes external PR/MR discovery by groups and authors.
type ListOpenExternalChangesRequest struct {
	Groups  []string `json:"groups,omitempty"`
	Authors []string `json:"authors"`
}

const maxExternalChangeDescriptionBytes = 4096

// ListOpenExternalChanges lists open external changes when ExternalChangeEnumerator is implemented,
// filtering to policy-eligible repos (when Policy is configured) and capping description sizes.
func (a *Activities) ListOpenExternalChanges(ctx context.Context, req ListOpenExternalChangesRequest) ([]converge.ExternalChange, error) {
	en, ok := a.VCS.(converge.ExternalChangeEnumerator)
	if !ok {
		return nil, temporal.NewNonRetryableApplicationError("vcs provider does not implement ExternalChangeEnumerator", "ERR_CONFIG", nil)
	}
	changes, err := en.ListOpenExternalChanges(ctx, req.Groups, req.Authors)
	if err != nil {
		return nil, err
	}
	policyCache := make(map[string]bool)
	out := make([]converge.ExternalChange, 0, len(changes))
	for _, ch := range changes {
		if a.Policy != nil {
			repo := strings.TrimSpace(ch.RepoPath)
			allowed, cached := policyCache[repo]
			if !cached {
				pol, pErr := a.Policy.ResolveRepoPolicy(ctx, repo)
				allowed = pErr == nil && ((!pol.HighAssuranceExcluded && pol.AllowExternalAutoMerge) || pol.AllowExternalVerifyOnly)
				policyCache[repo] = allowed
			}
			if !allowed {
				continue
			}
		}
		if len(ch.Description) > maxExternalChangeDescriptionBytes {
			end := maxExternalChangeDescriptionBytes
			for end > 0 && !utf8.RuneStart(ch.Description[end]) {
				end--
			}
			ch.Description = ch.Description[:end]
		}
		out = append(out, ch)
	}
	return out, nil
}

// HydrateExternalChangeRequest identifies a single external PR/MR to hydrate.
type HydrateExternalChangeRequest struct {
	RepoPath string `json:"repoPath"`
	ChangeID string `json:"changeId"`
}

// HydrateExternalChange fetches SHAs, commit authors, and changed file paths when ExternalChangeHydrator is implemented.
func (a *Activities) HydrateExternalChange(ctx context.Context, req HydrateExternalChangeRequest) (converge.ExternalChangeDetails, error) {
	h, ok := a.VCS.(converge.ExternalChangeHydrator)
	if !ok {
		return converge.ExternalChangeDetails{}, nil
	}
	return h.HydrateExternalChange(ctx, req.RepoPath, req.ChangeID)
}

// CheckExternalChangesStateRequest asks the VCS edge worker to confirm open/merged/closed state.
type CheckExternalChangesStateRequest struct {
	Changes []OpenChangeRef `json:"changes,omitempty"`
}

// CheckExternalChangesState inspects each change via ChangeStateChecker and returns only those
// explicitly confirmed "merged" or "closed" (failing closed on open states or lookup errors).
func (a *Activities) CheckExternalChangesState(ctx context.Context, req CheckExternalChangesStateRequest) ([]ClosedChangeRef, error) {
	checker, ok := a.VCS.(converge.ChangeStateChecker)
	if !ok || len(req.Changes) == 0 {
		return nil, nil
	}
	var closed []ClosedChangeRef
	for _, ch := range req.Changes {
		if ctx.Err() != nil {
			return closed, ctx.Err()
		}
		state, err := checker.GetChangeState(ctx, ch.RepoPath, ch.ChangeID)
		if err != nil {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(state)) {
		case "merged", "closed":
			closed = append(closed, ClosedChangeRef{
				RepoPath: ch.RepoPath,
				ChangeID: ch.ChangeID,
				State:    strings.ToLower(strings.TrimSpace(state)),
			})
		}
	}
	return closed, nil
}

// RecordShadowDecisionRequest records a shadow evaluation metric outcome.
type RecordShadowDecisionRequest struct {
	Outcome string `json:"outcome"`
}

// RecordShadowDecision emits the shadow decision callback/metric when configured.
func (a *Activities) RecordShadowDecision(_ context.Context, req RecordShadowDecisionRequest) error {
	if a.OnShadowDecision != nil {
		a.OnShadowDecision(strings.TrimSpace(req.Outcome))
	}
	return nil
}

// ExternalDedupState summarizes persisted adoption state for (repoPath, changeID).
type ExternalDedupState struct {
	Exists               bool       `json:"exists"`
	WorkflowID           string     `json:"workflowId,omitempty"`
	State                string     `json:"state,omitempty"`
	Outcome              string     `json:"outcome,omitempty"`
	ReasonCode           string     `json:"reasonCode,omitempty"`
	LastEvaluatedHeadSHA string     `json:"lastEvaluatedHeadSha,omitempty"`
	ReevaluateAfter      *time.Time `json:"reevaluateAfter,omitempty"`
}

// LookupExternalDedupStateRequest identifies an external change to check in RunIndex.
type LookupExternalDedupStateRequest struct {
	RepoPath string `json:"repoPath"`
	ChangeID string `json:"changeId"`
}

// LookupExternalDedupState returns the latest persisted RunRecord metadata for an external change.
func (a *Activities) LookupExternalDedupState(ctx context.Context, req LookupExternalDedupStateRequest) (ExternalDedupState, error) {
	if a.RunIndex == nil {
		return ExternalDedupState{}, nil
	}
	page, err := a.RunIndex.ListRuns(ctx, auth.ReadScope{GlobalRead: true}, index.ListRunsFilter{
		Origin:   string(converge.OriginExternal),
		RepoPath: strings.TrimSpace(req.RepoPath),
		ChangeID: strings.TrimSpace(req.ChangeID),
		PageSize: 1,
	})
	if err != nil {
		return ExternalDedupState{}, err
	}
	if len(page.Runs) == 0 {
		return ExternalDedupState{}, nil
	}
	rec := page.Runs[0]
	return ExternalDedupState{
		Exists:               true,
		WorkflowID:           rec.WorkflowID,
		State:                rec.State,
		Outcome:              rec.Outcome,
		ReasonCode:           rec.ReasonCode,
		LastEvaluatedHeadSHA: rec.LastEvaluatedHeadSHA,
		ReevaluateAfter:      rec.ReevaluateAfter,
	}, nil
}

// ReconcileShadowDecisionsRequest scopes shadow calibration reconciliation.
type ReconcileShadowDecisionsRequest struct {
	RepoPath string `json:"repoPath,omitempty"`
	Limit    int    `json:"limit,omitempty"`
}

// ReconcileShadowDecisionsResult reports calibration counts comparing shadow predictions to human outcomes.
type ReconcileShadowDecisionsResult struct {
	Evaluated int `json:"evaluated"`
	TP        int `json:"tp"`
	FP        int `json:"fp"`
	TN        int `json:"tn"`
	FN        int `json:"fn"`
	Skipped   int `json:"skipped"`
}

// ReconcileShadowDecisions classifies historical SHADOW_EVALUATED runs as tp/fp/tn/fn
// by comparing predicted shadow outcome against actual VCS/human decisions.
func (a *Activities) ReconcileShadowDecisions(ctx context.Context, req ReconcileShadowDecisionsRequest) (ReconcileShadowDecisionsResult, error) {
	var res ReconcileShadowDecisionsResult
	if a.RunIndex == nil {
		return res, nil
	}
	limit := req.Limit
	if limit <= 0 {
		limit = 100
	}
	page, err := a.RunIndex.ListRuns(ctx, auth.ReadScope{GlobalRead: true}, index.ListRunsFilter{
		Origin:   string(converge.OriginExternal),
		States:   []string{"SHADOW_EVALUATED"},
		RepoPath: strings.TrimSpace(req.RepoPath),
		PageSize: limit,
	})
	if err != nil {
		return res, err
	}

	for _, rec := range page.Runs {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		predictedMerge := strings.EqualFold(strings.TrimSpace(rec.Outcome), "would_auto_merge")
		var (
			humanPositive bool
			ok            bool
		)
		if a.ShadowOutcomeResolver != nil {
			humanPositive, ok, err = a.ShadowOutcomeResolver(ctx, rec)
			if err != nil {
				res.Skipped++
				continue
			}
		} else if a.Poller != nil && strings.TrimSpace(rec.RepoPath) != "" && strings.TrimSpace(rec.ChangeID) != "" {
			st, pollErr := a.Poller.PollChangeStatus(ctx, rec.RepoPath, rec.ChangeID)
			if pollErr != nil || !st.HasReviewDecision {
				res.Skipped++
				continue
			}
			switch st.Review.Verdict {
			case converge.VerdictApproved:
				humanPositive = true
				ok = true
			case converge.VerdictChangesRequested:
				humanPositive = false
				ok = true
			}
		}
		if !ok {
			res.Skipped++
			continue
		}
		res.Evaluated++
		var cls string
		switch {
		case predictedMerge && humanPositive:
			res.TP++
			cls = "tp"
		case predictedMerge && !humanPositive:
			res.FP++
			cls = "fp"
		case !predictedMerge && !humanPositive:
			res.TN++
			cls = "tn"
		default:
			res.FN++
			cls = "fn"
		}
		if a.OnShadowCalibration != nil {
			a.OnShadowCalibration(cls)
		}
	}
	return res, nil
}

// FormatExternalReceipt renders a concise zero-snippet sticky comment markdown receipt.
func FormatExternalReceipt(runID, outcome, headSHA, reason string, proofs []converge.CriterionProof) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n## Converge Proof Receipt — `%s`\n\n", DefaultReceiptMarker, strings.ToUpper(strings.TrimSpace(outcome)))
	fmt.Fprintf(&b, "- **Run ID:** `%s` (`%s`)\n", strings.TrimSpace(runID), strings.TrimSpace(headSHA))
	if r := strings.TrimSpace(reason); r != "" {
		if converge.NormalizeEscalationReason(r) == converge.NormalizedReasonHumanMergeReady {
			b.WriteString("- **Status:** Pre-flight verified (CI + proofs + AI review green) — human review & merge required\n")
		}
		fmt.Fprintf(&b, "- **Reason:** `%s`\n", strings.ReplaceAll(r, "`", "'"))
	}
	b.WriteString("\n### Criteria\n")
	if len(proofs) == 0 {
		b.WriteString("- None recorded\n")
	} else {
		for _, p := range proofs {
			fmt.Fprintf(&b, "- `%s` (%s): `%s` — %s\n",
				strings.TrimSpace(p.CriterionID),
				strings.TrimSpace(p.ProofKind),
				strings.TrimSpace(string(p.Status)),
				strings.ReplaceAll(strings.TrimSpace(p.Summary), "\n", " "),
			)
		}
	}
	return b.String()
}
