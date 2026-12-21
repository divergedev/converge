package cimonotonic

import (
	"context"
	"strings"
	"testing"

	"github.com/divergedev/converge/pkg/converge"
)

type stubProvider struct {
	checks map[string][]CheckStatus
	err    error
}

func (s *stubProvider) ListChecks(_ context.Context, _, ref string) ([]CheckStatus, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.checks[ref], nil
}

func TestVerifier_Verify(t *testing.T) {
	vc := converge.VerificationContext{RepoPath: "org/app", BaseSHA: "base", HeadSHA: "head"}

	t.Run("nil provider returns NOT_PROVEN", func(t *testing.T) {
		v := &Verifier{}
		res, err := v.Verify(t.Context(), vc)
		if err != nil || len(res) != 1 || res[0].Status != converge.ProofNotProven {
			t.Fatalf("unexpected result: %+v err=%v", res, err)
		}
	})

	t.Run("monotonic superset passes", func(t *testing.T) {
		v := &Verifier{
			RequiredChecks: []string{"lint"},
			Provider: &stubProvider{checks: map[string][]CheckStatus{
				"base": {{Name: "lint", Status: "success"}, {Name: "unit", Status: "success"}, {Name: "opt", Status: "failed", AllowFailure: true}},
				"head": {{Name: "lint", Status: "success"}, {Name: "unit", Status: "success"}, {Name: "sec", Status: "success"}},
			}},
		}
		res, err := v.Verify(t.Context(), vc)
		if err != nil || len(res) != 1 || res[0].Status != converge.ProofProven {
			t.Fatalf("expected PROVEN, got %+v err=%v", res, err)
		}
	})

	t.Run("missing base check fails closed", func(t *testing.T) {
		v := &Verifier{
			Provider: &stubProvider{checks: map[string][]CheckStatus{
				"base": {{Name: "unit", Status: "success"}, {Name: "trivy", Status: "success"}},
				"head": {{Name: "unit", Status: "success"}},
			}},
		}
		res, err := v.Verify(t.Context(), vc)
		if err != nil || len(res) != 1 || res[0].Status != converge.ProofFailed || !strings.Contains(res[0].Summary, "missing=trivy") {
			t.Fatalf("expected FAILED missing=trivy, got %+v err=%v", res, err)
		}
	})

	t.Run("regressed or allow_failure check fails closed", func(t *testing.T) {
		v := &Verifier{
			RequiredChecks: []string{"lint"},
			Provider: &stubProvider{checks: map[string][]CheckStatus{
				"base": {{Name: "unit", Status: "success"}},
				"head": {{Name: "lint", Status: "failed"}, {Name: "unit", Status: "success", AllowFailure: true}},
			}},
		}
		res, err := v.Verify(t.Context(), vc)
		if err != nil || len(res) != 1 || res[0].Status != converge.ProofFailed || !strings.Contains(res[0].Summary, "regressed=") {
			t.Fatalf("expected FAILED regressed, got %+v err=%v", res, err)
		}
	})
}
