package sbomdiff

import (
	"context"
	"errors"
	"fmt"
	"net/http"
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
	errs  map[string]error
}

func (b *stubBlobReader) GetFileAtRef(_ context.Context, _, ref, filePath string) ([]byte, error) {
	key := ref + ":" + filePath
	if err, ok := b.errs[key]; ok {
		return nil, err
	}
	data, ok := b.files[key]
	if !ok {
		return nil, fmt.Errorf("%w: %s", converge.ErrBlobNotFound, key)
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

	t.Run("blob source skips wrapped ErrBlobNotFound", func(t *testing.T) {
		bs := &BlobSource{
			Reader: &stubBlobReader{files: map[string]string{
				"r1:go.mod": "module example.com/app\n\nrequire example.com/only v1.0.0\n",
			}},
		}
		comps, err := bs.LoadComponents(t.Context(), "org/app", "r1")
		if err != nil {
			t.Fatalf("expected nil error for absent manifests, got %v", err)
		}
		if len(comps) != 1 || comps[0].Name != "example.com/only" {
			t.Fatalf("unexpected components: %+v", comps)
		}
	})

	t.Run("blob source fails closed on deadline exceeded", func(t *testing.T) {
		bs := &BlobSource{
			Reader: &stubBlobReader{
				files: map[string]string{
					"r1:go.mod": "module example.com/app\n",
				},
				errs: map[string]error{
					"r1:sbom.cdx.json": context.DeadlineExceeded,
				},
			},
		}
		_, err := bs.LoadComponents(t.Context(), "org/app", "r1")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
	})

	t.Run("blob source fails closed on unexpected server error", func(t *testing.T) {
		serverErr := errors.New("gitlab API error (HTTP 500): internal error")
		bs := &BlobSource{
			Reader: &stubBlobReader{
				errs: map[string]error{
					"r1:package.json": serverErr,
				},
			},
		}
		_, err := bs.LoadComponents(t.Context(), "org/app", "r1")
		if !errors.Is(err, serverErr) {
			t.Fatalf("expected server error propagated, got %v", err)
		}
		if errors.Is(err, converge.ErrBlobNotFound) {
			t.Fatalf("unexpected ErrBlobNotFound wrapping server error: %v", err)
		}
	})

	t.Run("verifier propagates non-not-found blob read error", func(t *testing.T) {
		upstreamErr := fmt.Errorf("upstream status %d", http.StatusInternalServerError)
		v := &Verifier{
			Source: &BlobSource{
				Reader: &stubBlobReader{
					errs: map[string]error{
						"base:go.mod": upstreamErr,
					},
				},
			},
		}
		_, err := v.Verify(t.Context(), vc)
		if !errors.Is(err, upstreamErr) {
			t.Fatalf("expected Verify to propagate upstream error, got %v", err)
		}
	})
}
