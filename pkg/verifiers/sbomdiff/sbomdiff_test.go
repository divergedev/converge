package sbomdiff

import (
	"context"
	"strings"
	"testing"

	"github.com/divergedev/converge/pkg/converge"
)

type stubSource struct {
	comps map[string][]Component
}

func (s *stubSource) LoadComponents(_ context.Context, _, ref string) ([]Component, error) {
	return s.comps[ref], nil
}

type stubBlobReader struct {
	files map[string]string
}

func (b *stubBlobReader) GetFileAtRef(_ context.Context, _, ref, filePath string) ([]byte, error) {
	data, ok := b.files[ref+":"+filePath]
	if !ok {
		return nil, context.DeadlineExceeded
	}
	return []byte(data), nil
}

func TestVerifier_VerifyAndParsers(t *testing.T) {
	vc := converge.VerificationContext{RepoPath: "org/app", BaseSHA: "base", HeadSHA: "head"}

	t.Run("clean upgrade passes", func(t *testing.T) {
		v := &Verifier{
			DisallowedLicenses:  []string{"AGPL", "SSPL"},
			FailOnCriticalVulns: true,
			Source: &stubSource{comps: map[string][]Component{
				"base": {{Name: "lib-a", Version: "1.2.3", License: "MIT"}},
				"head": {{Name: "lib-a", Version: "1.2.4", License: "MIT"}},
			}},
		}
		res, err := v.Verify(t.Context(), vc)
		if err != nil || len(res) != 1 || res[0].Status != converge.ProofProven {
			t.Fatalf("expected PROVEN, got %+v err=%v", res, err)
		}
	})

	t.Run("detects semver downgrade", func(t *testing.T) {
		v := &Verifier{
			Source: &stubSource{comps: map[string][]Component{
				"base": {{Name: "lib-a", Version: "v2.1.0"}},
				"head": {{Name: "lib-a", Version: "v2.0.9"}},
			}},
		}
		res, err := v.Verify(t.Context(), vc)
		if err != nil || len(res) != 1 || res[0].Status != converge.ProofFailed || !strings.Contains(res[0].Summary, "version_downgrade_detected") {
			t.Fatalf("expected version_downgrade_detected, got %+v err=%v", res, err)
		}
	})

	t.Run("detects disallowed license", func(t *testing.T) {
		v := &Verifier{
			DisallowedLicenses: []string{"AGPL"},
			Source: &stubSource{comps: map[string][]Component{
				"base": {{Name: "lib-a", Version: "1.0.0", License: "MIT"}},
				"head": {{Name: "lib-a", Version: "1.1.0", License: "AGPL-3.0-only"}},
			}},
		}
		res, err := v.Verify(t.Context(), vc)
		if err != nil || len(res) != 1 || res[0].Status != converge.ProofFailed || !strings.Contains(res[0].Summary, "disallowed_license") {
			t.Fatalf("expected disallowed_license, got %+v err=%v", res, err)
		}
	})

	t.Run("detects critical unfixed vulnerability", func(t *testing.T) {
		v := &Verifier{
			FailOnCriticalVulns: true,
			Source: &stubSource{comps: map[string][]Component{
				"base": {{Name: "lib-a", Version: "1.0.0", CriticalUnfixedVulns: 0}},
				"head": {{Name: "lib-a", Version: "1.0.1", CriticalUnfixedVulns: 1}},
			}},
		}
		res, err := v.Verify(t.Context(), vc)
		if err != nil || len(res) != 1 || res[0].Status != converge.ProofFailed || !strings.Contains(res[0].Summary, "critical_unfixed_vulnerability") {
			t.Fatalf("expected critical_unfixed_vulnerability, got %+v err=%v", res, err)
		}
	})

	t.Run("blob source parses cyclonedx, go.mod, and package.json", func(t *testing.T) {
		bs := &BlobSource{
			Reader: &stubBlobReader{files: map[string]string{
				"r1:sbom.cdx.json": `{"components":[{"name":"foo","version":"1.0.0","bom-ref":"foo@1","licenses":[{"license":{"id":"MIT"}}]}],"vulnerabilities":[{"ratings":[{"severity":"critical"}],"affects":[{"ref":"foo@1"}]}]}`,
				"r1:go.mod":        "module example.com/app\n\nrequire (\n\texample.com/x v1.2.3 // indirect\n)\nrequire example.com/y v0.4.0\n",
				"r1:package.json":  `{"dependencies":{"lodash":"^4.17.21"}}`,
			}},
		}
		comps, err := bs.LoadComponents(t.Context(), "org/app", "r1")
		if err != nil || len(comps) != 4 {
			t.Fatalf("expected 4 parsed components, got %+v err=%v", comps, err)
		}
		if comps[0].CriticalUnfixedVulns != 1 || comps[0].License != "MIT" {
			t.Fatalf("unexpected CycloneDX component: %+v", comps[0])
		}
	})
}
