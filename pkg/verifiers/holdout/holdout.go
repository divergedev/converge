package holdout

import (
	"context"
	"strings"

	"github.com/divergedev/converge/pkg/converge"
)

// DefaultCriterionID is the criterion ID emitted by Verifier when CriterionID is empty.
const DefaultCriterionID = "holdout_smoke"

// ProbeRunner executes an active verification probe against a change candidate.
type ProbeRunner interface {
	Run(ctx context.Context, vc converge.VerificationContext) (passed bool, summary string, artifactURI string, err error)
}

// Verifier wraps a ProbeRunner as a converge.ProofVerifier.
type Verifier struct {
	Runner      ProbeRunner
	CriterionID string
}

var _ converge.ProofVerifier = (*Verifier)(nil)

// Name returns the stable verifier identifier.
func (v *Verifier) Name() string {
	return "holdout"
}

// Verify invokes Runner and translates its outcome into a CriterionProof.
func (v *Verifier) Verify(ctx context.Context, vc converge.VerificationContext) ([]converge.CriterionProof, error) {
	critID := strings.TrimSpace(v.CriterionID)
	if critID == "" {
		critID = DefaultCriterionID
	}
	if v.Runner == nil {
		return []converge.CriterionProof{{
			CriterionID: critID,
			ProofKind:   v.Name(),
			Status:      converge.ProofNotProven,
			Summary:     "holdout_runner_not_configured",
		}}, nil
	}
	passed, summary, artifactURI, err := v.Runner.Run(ctx, vc)
	if err != nil {
		return []converge.CriterionProof{{
			CriterionID: critID,
			ProofKind:   v.Name(),
			Status:      converge.ProofNotProven,
			Summary:     strings.TrimSpace(err.Error()),
			ArtifactURI: strings.TrimSpace(artifactURI),
		}}, nil
	}
	status := converge.ProofFailed
	if passed {
		status = converge.ProofProven
	}
	return []converge.CriterionProof{{
		CriterionID: critID,
		ProofKind:   v.Name(),
		Status:      status,
		Summary:     strings.TrimSpace(summary),
		ArtifactURI: strings.TrimSpace(artifactURI),
	}}, nil
}
