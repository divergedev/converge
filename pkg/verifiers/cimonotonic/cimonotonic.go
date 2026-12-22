package cimonotonic

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/divergedev/converge/pkg/converge"
)

// DefaultCriterionID is the criterion ID emitted by Verifier when CriterionID is empty.
const DefaultCriterionID = "ci_monotonic"

// CheckStatus represents one CI job or commit check on a specific commit SHA.
type CheckStatus struct {
	Name         string `json:"name"`
	Status       string `json:"status"`
	AllowFailure bool   `json:"allowFailure,omitempty"`
}

// Provider fetches CI check statuses for a repository commit ref.
type Provider interface {
	ListChecks(ctx context.Context, repoPath, ref string) ([]CheckStatus, error)
}

// Verifier ensures head CI checks form a monotonic passing superset of base and required checks.
type Verifier struct {
	Provider       Provider
	CriterionID    string
	RequiredChecks []string
	// IgnoreBaseChecks lists case-insensitive exact names or `*` wildcard patterns for
	// base-branch-only jobs (such as deploy or release jobs) that do not run on PR/MR
	// pipelines. Never bypasses RequiredChecks.
	IgnoreBaseChecks []string
}

var _ converge.ProofVerifier = (*Verifier)(nil)

// Name returns the stable verifier identifier.
func (v *Verifier) Name() string {
	return "ci_monotonic"
}

// Verify compares non-optional CI checks between vc.BaseSHA and vc.HeadSHA.
func (v *Verifier) Verify(ctx context.Context, vc converge.VerificationContext) ([]converge.CriterionProof, error) {
	critID := strings.TrimSpace(v.CriterionID)
	if critID == "" {
		critID = DefaultCriterionID
	}
	if v.Provider == nil {
		return []converge.CriterionProof{{
			CriterionID: critID,
			ProofKind:   v.Name(),
			Status:      converge.ProofNotProven,
			Summary:     "ci_check_provider_not_configured",
		}}, nil
	}
	if strings.TrimSpace(vc.BaseSHA) == "" || strings.TrimSpace(vc.HeadSHA) == "" {
		return []converge.CriterionProof{{
			CriterionID: critID,
			ProofKind:   v.Name(),
			Status:      converge.ProofNotProven,
			Summary:     "missing_base_or_head_sha",
		}}, nil
	}

	baseChecks, err := v.Provider.ListChecks(ctx, vc.RepoPath, vc.BaseSHA)
	if err != nil {
		return nil, fmt.Errorf("cimonotonic: list base checks: %w", err)
	}
	headChecks, err := v.Provider.ListChecks(ctx, vc.RepoPath, vc.HeadSHA)
	if err != nil {
		return nil, fmt.Errorf("cimonotonic: list head checks: %w", err)
	}

	headByName := make(map[string]CheckStatus, len(headChecks))
	for _, ch := range headChecks {
		name := strings.TrimSpace(ch.Name)
		if name == "" {
			continue
		}
		headByName[strings.ToLower(name)] = ch
	}

	var missing []string
	var regressed []string
	seen := make(map[string]struct{})

	for _, rawReq := range v.RequiredChecks {
		req := strings.TrimSpace(rawReq)
		if req == "" {
			continue
		}
		key := strings.ToLower(req)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		hc, ok := headByName[key]
		if !ok {
			missing = append(missing, req)
			continue
		}
		if !isPassingStatus(hc.Status) {
			regressed = append(regressed, fmt.Sprintf("%s(%s)", req, hc.Status))
		}
	}

	for _, bc := range baseChecks {
		if bc.AllowFailure || !isPassingStatus(bc.Status) {
			continue
		}
		name := strings.TrimSpace(bc.Name)
		if name == "" {
			continue
		}
		if matchesAnyCheckPattern(name, v.IgnoreBaseChecks) {
			continue
		}
		key := strings.ToLower(name)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		hc, ok := headByName[key]
		if !ok {
			missing = append(missing, name)
			continue
		}
		if hc.AllowFailure || !isPassingStatus(hc.Status) {
			status := hc.Status
			if hc.AllowFailure && isPassingStatus(hc.Status) {
				status = "allow_failure"
			}
			regressed = append(regressed, fmt.Sprintf("%s(%s)", name, status))
		}
	}

	if len(missing) > 0 || len(regressed) > 0 {
		sort.Strings(missing)
		sort.Strings(regressed)
		var parts []string
		if len(missing) > 0 {
			parts = append(parts, "missing="+strings.Join(missing, ","))
		}
		if len(regressed) > 0 {
			parts = append(parts, "regressed="+strings.Join(regressed, ","))
		}
		return []converge.CriterionProof{{
			CriterionID: critID,
			ProofKind:   v.Name(),
			Status:      converge.ProofFailed,
			Summary:     "ci_check_regression: " + strings.Join(parts, "; "),
		}}, nil
	}

	return []converge.CriterionProof{{
		CriterionID: critID,
		ProofKind:   v.Name(),
		Status:      converge.ProofProven,
		Summary:     fmt.Sprintf("verified %d head checks monotonic vs %d base checks", len(headChecks), len(baseChecks)),
	}}, nil
}

func isPassingStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "success", "passed":
		return true
	default:
		return false
	}
}

func matchesAnyCheckPattern(name string, patterns []string) bool {
	if len(patterns) == 0 {
		return false
	}
	lowerName := strings.ToLower(name)
	for _, raw := range patterns {
		pat := strings.ToLower(strings.TrimSpace(raw))
		if pat == "" {
			continue
		}
		if matchesCheckPattern(lowerName, pat) {
			return true
		}
	}
	return false
}

// matchesCheckPattern matches lowercased name against lowercased pattern supporting `*`
// wildcards without treating `[` / `]` as character classes (unlike path.Match).
func matchesCheckPattern(name, pattern string) bool {
	if !strings.Contains(pattern, "*") {
		return name == pattern
	}
	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(pattern, "*") {
		if !strings.HasPrefix(name, parts[0]) {
			return false
		}
		name = name[len(parts[0]):]
		parts = parts[1:]
	}
	hasTrailingStar := strings.HasSuffix(pattern, "*")
	if !hasTrailingStar {
		last := parts[len(parts)-1]
		if !strings.HasSuffix(name, last) {
			return false
		}
		name = name[:len(name)-len(last)]
		parts = parts[:len(parts)-1]
	}
	for _, part := range parts {
		if part == "" {
			continue
		}
		idx := strings.Index(name, part)
		if idx < 0 {
			return false
		}
		name = name[idx+len(part):]
	}
	return true
}
