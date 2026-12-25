package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/divergedev/converge/pkg/converge"
)

type failingWriter struct {
	err error
}

func (w failingWriter) Write(_ []byte) (int, error) {
	return 0, w.err
}

type cliStubVerifier struct {
	name   string
	proofs []converge.CriterionProof
}

func (v cliStubVerifier) Name() string { return v.name }
func (v cliStubVerifier) Verify(_ context.Context, _ converge.VerificationContext) ([]converge.CriterionProof, error) {
	return v.proofs, nil
}

func TestCLI_VerifyChange(t *testing.T) {
	orig := newVerifyChangeDeps
	t.Cleanup(func() { newVerifyChangeDeps = orig })

	t.Run("json output exits 0 when all criteria proven", func(t *testing.T) {
		newVerifyChangeDeps = func() verifyChangeDeps {
			return verifyChangeDeps{
				ResolveChange: func(_ context.Context, provider, repoPath, changeID string) (converge.VerificationContext, []converge.ProofVerifier, error) {
					return converge.VerificationContext{
							RepoPath: repoPath,
							ChangeID: changeID,
							Origin:   converge.OriginExternal,
							BaseSHA:  "base-1",
							HeadSHA:  "head-1",
						}, []converge.ProofVerifier{
							cliStubVerifier{name: "sbom_diff", proofs: []converge.CriterionProof{
								{CriterionID: "sbom_diff", ProofKind: "sbom_diff", Status: converge.ProofProven, Summary: "ok"},
							}},
						}, nil
				},
			}
		}

		var out, errBuf bytes.Buffer
		code := run([]string{"verify-change", "--provider", "gitlab", "--repo", "org/svc", "--mr", "42", "--format", "json"}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d stderr=%s", code, errBuf.String())
		}
		var rep verifyChangeResult
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("decode json: %v\n%s", err, out.String())
		}
		if !rep.AllProven || rep.ChangeID != "42" || rep.HeadSHA != "head-1" {
			t.Fatalf("unexpected report: %+v", rep)
		}
	})

	t.Run("markdown receipt exits non-zero when criterion fails", func(t *testing.T) {
		newVerifyChangeDeps = func() verifyChangeDeps {
			return verifyChangeDeps{
				ResolveChange: func(_ context.Context, _, repoPath, changeID string) (converge.VerificationContext, []converge.ProofVerifier, error) {
					return converge.VerificationContext{
							RepoPath: repoPath,
							ChangeID: changeID,
							Origin:   converge.OriginExternal,
							BaseSHA:  "base-1",
							HeadSHA:  "head-1",
						}, []converge.ProofVerifier{
							cliStubVerifier{name: "sbom_diff", proofs: []converge.CriterionProof{
								{CriterionID: "sbom_diff", ProofKind: "sbom_diff", Status: converge.ProofFailed, Summary: "version_downgrade_detected"},
							}},
						}, nil
				},
			}
		}

		var out, errBuf bytes.Buffer
		code := run([]string{"verify-change", "--provider", "github", "--repo", "org/svc", "--pr", "7", "--format", "markdown"}, &out, &errBuf)
		if code == 0 {
			t.Fatalf("expected non-zero exit on failure, stdout=%s", out.String())
		}
		if !strings.Contains(out.String(), "<!-- converge-receipt -->") || !strings.Contains(out.String(), "version_downgrade_detected") {
			t.Fatalf("unexpected markdown receipt:\n%s", out.String())
		}
	})

	t.Run("write error exits non-zero instead of succeeding silently", func(t *testing.T) {
		newVerifyChangeDeps = func() verifyChangeDeps {
			return verifyChangeDeps{
				ResolveChange: func(_ context.Context, _, repoPath, changeID string) (converge.VerificationContext, []converge.ProofVerifier, error) {
					return converge.VerificationContext{
							RepoPath: repoPath,
							ChangeID: changeID,
							Origin:   converge.OriginExternal,
							BaseSHA:  "base-1",
							HeadSHA:  "head-1",
						}, []converge.ProofVerifier{
							cliStubVerifier{name: "sbom_diff", proofs: []converge.CriterionProof{
								{CriterionID: "sbom_diff", ProofKind: "sbom_diff", Status: converge.ProofProven, Summary: "ok"},
							}},
						}, nil
				},
			}
		}

		for _, format := range []string{"json", "markdown"} {
			var errBuf bytes.Buffer
			code := run([]string{"verify-change", "--provider", "github", "--repo", "org/svc", "--pr", "7", "--format", format}, failingWriter{err: errors.New("disk full")}, &errBuf)
			if code != 1 {
				t.Fatalf("format=%s: expected exit 1 on write error, got %d stderr=%s", format, code, errBuf.String())
			}
			if !strings.Contains(errBuf.String(), "disk full") {
				t.Fatalf("format=%s: expected write error in stderr, got %q", format, errBuf.String())
			}
		}
	})
}
