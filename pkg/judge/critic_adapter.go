package judge

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/divergedev/converge/pkg/activities"
)

// ErrCriticNilPatchReader is returned when ActivitiesCriticAdapter is invoked without a PatchReader.
var ErrCriticNilPatchReader = errors.New("critic: patch reader must not be nil")

// ActivitiesCriticAdapter adapts a CriticEvaluator and out-of-band PatchReader to
// activities.DiffCritic without introducing an import cycle between pkg/activities and pkg/judge.
type ActivitiesCriticAdapter struct {
	Evaluator    CriticEvaluator
	PatchReader  activities.PatchReader
	DefaultModel string
	MaxDiffBytes int
}

var _ activities.DiffCritic = (*ActivitiesCriticAdapter)(nil)

// EvaluateDiff fetches the candidate patch bounded by MaxDiffBytes, invokes Evaluator,
// and returns a bounded summary containing DLP-safe <critic_feedback>.
func (a *ActivitiesCriticAdapter) EvaluateDiff(ctx context.Context, req activities.EvaluateDiffCriticRequest) (activities.EvaluateDiffCriticResult, error) {
	if a == nil || a.Evaluator == nil || strings.TrimSpace(req.PatchURI) == "" {
		return activities.EvaluateDiffCriticResult{Skipped: true, Approved: true}, nil
	}
	criticModel := strings.TrimSpace(req.CriticModel)
	if criticModel == "" {
		criticModel = strings.TrimSpace(a.DefaultModel)
	}
	if criticModel == "" {
		return activities.EvaluateDiffCriticResult{Skipped: true, Approved: true}, nil
	}
	if a.PatchReader == nil {
		return activities.EvaluateDiffCriticResult{}, ErrCriticNilPatchReader
	}

	maxDiff := req.MaxDiffBytes
	if maxDiff <= 0 {
		maxDiff = a.MaxDiffBytes
	}
	if maxDiff <= 0 {
		maxDiff = DefaultCriticMaxDiffBytes
	}
	diffBytes, err := a.PatchReader.FetchPatch(ctx, req.PatchURI, int64(maxDiff))
	if err != nil {
		return activities.EvaluateDiffCriticResult{}, fmt.Errorf("critic: fetch patch: %w", err)
	}

	verdict, err := a.Evaluator.Evaluate(ctx, CriticRequest{
		RepoPath:         req.RepoPath,
		BuilderModel:     req.BuilderModel,
		CriticModel:      criticModel,
		Diff:             diffBytes,
		WorkOrderSummary: req.WorkOrderSummary,
		SkillRules:       req.SkillRules,
		MaxCostCents:     req.MaxCostCents,
	})
	if err != nil {
		return activities.EvaluateDiffCriticResult{}, err
	}
	return activities.EvaluateDiffCriticResult{
		Approved:      verdict.Approved,
		Feedback:      FormatCriticFeedback(verdict, 0),
		CostCents:     verdict.CostCents,
		BlockingCount: len(verdict.BlockingFindings),
		AdvisoryCount: len(verdict.AdvisoryFindings),
		CriticModel:   verdict.CriticModel,
		CriticFamily:  string(verdict.CriticFamily),
	}, nil
}
