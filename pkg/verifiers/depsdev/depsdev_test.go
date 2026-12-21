package depsdev

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/converge"
)

type stubResolver struct {
	pkgs []PackageRef
}

func (r stubResolver) ResolvePackages(_ context.Context, _ converge.VerificationContext) ([]PackageRef, error) {
	return r.pkgs, nil
}

func TestVerifier_PrivatePrefixSkipCooldownDeprecatedAndAdvisories(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	var queriedPaths []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queriedPaths = append(queriedPaths, r.URL.RawPath)
		if r.URL.RawPath == "" {
			queriedPaths[len(queriedPaths)-1] = r.URL.Path
		}
		switch {
		case strings.Contains(r.URL.Path, "mature"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"publishedAt": now.Add(-10 * 24 * time.Hour).Format(time.RFC3339),
			})
		case strings.Contains(r.URL.Path, "fresh"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"publishedAt": now.Add(-12 * time.Hour).Format(time.RFC3339),
			})
		case strings.Contains(r.URL.Path, "bad"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"publishedAt":  now.Add(-30 * 24 * time.Hour).Format(time.RFC3339),
				"isDeprecated": true,
				"advisoryKeys": []map[string]string{{"id": "GHSA-1234"}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	vc := converge.VerificationContext{RepoPath: "org/app", BaseSHA: "b", HeadSHA: "h"}

	t.Run("skips private packages without HTTP call", func(t *testing.T) {
		queriedPaths = nil
		v := New(Config{
			BaseURL:                srv.URL,
			HTTPClient:             srv.Client(),
			PrivatePackagePrefixes: []string{"@internal/", "git.example.com/private/"},
			MinReleaseAge:          24 * time.Hour,
			Now:                    func() time.Time { return now },
			Resolver: stubResolver{pkgs: []PackageRef{
				{System: "npm", Name: "@internal/secret-pkg", Version: "1.0.0"},
				{System: "go", Name: "git.example.com/private/sdk", Version: "v0.1.0"},
				{System: "npm", Name: "mature", Version: "1.0.0"},
			}},
		})
		res, err := v.Verify(t.Context(), vc)
		if err != nil || len(res) != 1 || res[0].Status != converge.ProofProven {
			t.Fatalf("expected PROVEN, got %+v err=%v", res, err)
		}
		if len(queriedPaths) != 1 || !strings.Contains(queriedPaths[0], "mature") {
			t.Fatalf("private packages must never be queried externally, got paths: %v", queriedPaths)
		}
	})

	t.Run("enforces cooldown including MinorMinReleaseAge", func(t *testing.T) {
		v := New(Config{
			BaseURL:            srv.URL,
			HTTPClient:         srv.Client(),
			MinReleaseAge:      6 * time.Hour,
			MinorMinReleaseAge: 72 * time.Hour,
			Now:                func() time.Time { return now },
			Resolver: stubResolver{pkgs: []PackageRef{
				{System: "npm", Name: "fresh", Version: "1.2.0", IsMinor: true},
			}},
		})
		res, err := v.Verify(t.Context(), vc)
		if err != nil || len(res) != 1 || res[0].Status != converge.ProofFailed || !strings.Contains(res[0].Summary, "cooldown_pending") {
			t.Fatalf("expected cooldown_pending failure, got %+v err=%v", res, err)
		}
	})

	t.Run("fails on deprecation and advisory", func(t *testing.T) {
		v := New(Config{
			BaseURL:          srv.URL,
			HTTPClient:       srv.Client(),
			FailOnDeprecated: true,
			FailOnAdvisories: true,
			Now:              func() time.Time { return now },
			Resolver: stubResolver{pkgs: []PackageRef{
				{System: "go", Name: "bad", Version: "v1.0.0"},
			}},
		})
		res, err := v.Verify(t.Context(), vc)
		if err != nil || len(res) != 1 || res[0].Status != converge.ProofFailed ||
			!strings.Contains(res[0].Summary, "deprecated:") || !strings.Contains(res[0].Summary, "GHSA-1234") {
			t.Fatalf("expected deprecated + advisory failure, got %+v err=%v", res, err)
		}
	})
}
