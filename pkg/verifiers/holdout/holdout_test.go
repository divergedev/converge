package holdout

import (
	"context"
	"errors"
	"testing"

	"github.com/divergedev/converge/pkg/converge"
)

type stubRunner struct {
	passed   bool
	summary  string
	artifact string
	err      error
}

func (r stubRunner) Run(_ context.Context, _ converge.VerificationContext) (bool, string, string, error) {
	return r.passed, r.summary, r.artifact, r.err
}

func TestVerifier_Verify(t *testing.T) {
	vc := converge.VerificationContext{RepoPath: "org/app", HeadSHA: "abc"}

	for _, tc := range []struct {
		name       string
		runner     ProbeRunner
		wantStatus converge.ProofStatus
	}{
		{name: "nil runner", runner: nil, wantStatus: converge.ProofNotProven},
		{name: "runner error", runner: stubRunner{err: errors.New("timeout")}, wantStatus: converge.ProofNotProven},
		{name: "probe failed", runner: stubRunner{passed: false, summary: "500"}, wantStatus: converge.ProofFailed},
		{name: "probe passed", runner: stubRunner{passed: true, summary: "ok", artifact: "gs://bucket/a.json"}, wantStatus: converge.ProofProven},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := &Verifier{Runner: tc.runner}
			res, err := v.Verify(t.Context(), vc)
			if err != nil || len(res) != 1 || res[0].Status != tc.wantStatus {
				t.Fatalf("got %+v err=%v, want status %s", res, err, tc.wantStatus)
			}
		})
	}
}
