package judge

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/dlp"
)

// ErrCriticNilPatchReader is returned when ActivitiesCriticAdapter is invoked without a PatchReader.
var ErrCriticNilPatchReader = errors.New("critic: patch reader must not be nil")

// ErrCriticDiffBlockedByDLP is returned when a candidate diff fails DLP screening before critic evaluation.
var ErrCriticDiffBlockedByDLP = errors.New("critic: candidate diff blocked by DLP policy")

// ActivitiesCriticAdapter adapts a CriticEvaluator and out-of-band PatchReader to
// activities.DiffCritic without introducing an import cycle between pkg/activities and pkg/judge.
type ActivitiesCriticAdapter struct {
	Evaluator    CriticEvaluator
	PatchReader  activities.PatchReader
	DLPInspector dlp.Inspector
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
	var diffBytes []byte
	var err error
	if parentURI := strings.TrimSpace(req.ParentPatchURI); parentURI != "" {
		parentBytes, pErr := a.PatchReader.FetchPatch(ctx, parentURI, int64(maxDiff))
		if pErr != nil {
			return activities.EvaluateDiffCriticResult{}, fmt.Errorf("critic: fetch parent patch: %w", pErr)
		}
		deltaBytes, dErr := a.PatchReader.FetchPatch(ctx, req.PatchURI, int64(maxDiff))
		if dErr != nil {
			return activities.EvaluateDiffCriticResult{}, fmt.Errorf("critic: fetch patch: %w", dErr)
		}
		const (
			parentHeader = "# Inherited parent patch\n"
			deltaHeader  = "\n# Candidate delta patch\n"
		)
		composedLen := len(parentHeader) + len(parentBytes) + len(deltaHeader) + len(deltaBytes)
		if len(parentBytes)+len(deltaBytes) > maxDiff || composedLen > maxDiff {
			return activities.EvaluateDiffCriticResult{}, ErrCriticDiffTooLarge
		}
		composed := make([]byte, 0, composedLen)
		composed = append(composed, parentHeader...)
		composed = append(composed, parentBytes...)
		composed = append(composed, deltaHeader...)
		composed = append(composed, deltaBytes...)
		diffBytes = composed
	} else {
		diffBytes, err = a.PatchReader.FetchPatch(ctx, req.PatchURI, int64(maxDiff))
		if err != nil {
			return activities.EvaluateDiffCriticResult{}, fmt.Errorf("critic: fetch patch: %w", err)
		}
	}

	diffText := string(diffBytes)
	if hits := dlp.CheckText(diffText); len(hits) > 0 {
		return activities.EvaluateDiffCriticResult{}, fmt.Errorf("%w (%s)", ErrCriticDiffBlockedByDLP, strings.Join(hits, ","))
	}
	if a.DLPInspector != nil {
		hits, dlpErr := a.DLPInspector.CheckText(ctx, diffText)
		if dlpErr != nil {
			return activities.EvaluateDiffCriticResult{}, fmt.Errorf("%w: %v", ErrCriticDiffBlockedByDLP, dlpErr)
		}
		if len(hits) > 0 {
			return activities.EvaluateDiffCriticResult{}, fmt.Errorf("%w (%s)", ErrCriticDiffBlockedByDLP, strings.Join(hits, ","))
		}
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
