package depsdev

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/converge"
)

const (
	// DefaultBaseURL is the public deps.dev v3 REST API endpoint.
	DefaultBaseURL = "https://api.deps.dev/v3"
	// DefaultCriterionID is the criterion ID emitted by Verifier when CriterionID is empty.
	DefaultCriterionID = "supply_chain_cooldown"
)

// PackageRef identifies a dependency version to evaluate against deps.dev.
type PackageRef struct {
	System   string `json:"system"` // go | npm | pypi | maven | cargo | nuget
	Name     string `json:"name"`
	Version  string `json:"version"`
	IsMinor  bool   `json:"isMinor,omitempty"`
	IsMajor  bool   `json:"isMajor,omitempty"`
}

// PackageResolver extracts changed package references for a verification context.
type PackageResolver interface {
	ResolvePackages(ctx context.Context, vc converge.VerificationContext) ([]PackageRef, error)
}

// Config configures the deps.dev supply-chain cooldown, deprecation, and advisory verifier.
type Config struct {
	BaseURL                string
	HTTPClient             *http.Client
	Resolver               PackageResolver
	CriterionID            string
	PrivatePackagePrefixes []string
	MinReleaseAge          time.Duration
	MinorMinReleaseAge     time.Duration
	FailOnDeprecated       bool
	FailOnAdvisories       bool
	Now                    func() time.Time
}

// Verifier checks package release age, deprecation, and OSV advisories via deps.dev v3.
// Private packages matching PrivatePackagePrefixes are skipped before any external HTTP call.
type Verifier struct {
	baseURL                string
	client                 *http.Client
	resolver               PackageResolver
	criterionID            string
	privatePackagePrefixes []string
	minReleaseAge          time.Duration
	minorMinReleaseAge     time.Duration
	failOnDeprecated       bool
	failOnAdvisories       bool
	now                    func() time.Time
}

var _ converge.ProofVerifier = (*Verifier)(nil)

// New creates a configured deps.dev Verifier.
func New(cfg Config) *Verifier {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = DefaultBaseURL
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	critID := strings.TrimSpace(cfg.CriterionID)
	if critID == "" {
		critID = DefaultCriterionID
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	var prefixes []string
	for _, p := range cfg.PrivatePackagePrefixes {
		if trimmed := strings.ToLower(strings.TrimSpace(p)); trimmed != "" {
			prefixes = append(prefixes, trimmed)
		}
	}
	return &Verifier{
		baseURL:                base,
		client:                 client,
		resolver:               cfg.Resolver,
		criterionID:            critID,
		privatePackagePrefixes: prefixes,
		minReleaseAge:          cfg.MinReleaseAge,
		minorMinReleaseAge:     cfg.MinorMinReleaseAge,
		failOnDeprecated:       cfg.FailOnDeprecated,
		failOnAdvisories:       cfg.FailOnAdvisories,
		now:                    nowFn,
	}
}

// Name returns the stable verifier identifier.
func (v *Verifier) Name() string {
	return "depsdev"
}

func (v *Verifier) isPrivatePackage(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	for _, pref := range v.privatePackagePrefixes {
		if strings.HasPrefix(lower, pref) {
			return true
		}
	}
	return false
}

type versionResponse struct {
	PublishedAt  string `json:"publishedAt"`
	IsDeprecated bool   `json:"isDeprecated"`
	AdvisoryKeys []struct {
		ID string `json:"id"`
	} `json:"advisoryKeys"`
}

// Verify resolves dependencies and checks cooldown, deprecation, and advisories on public packages.
func (v *Verifier) Verify(ctx context.Context, vc converge.VerificationContext) ([]converge.CriterionProof, error) {
	if v.resolver == nil {
		return []converge.CriterionProof{{
			CriterionID: v.criterionID,
			ProofKind:   v.Name(),
			Status:      converge.ProofNotProven,
			Summary:     "package_resolver_not_configured",
		}}, nil
	}
	pkgs, err := v.resolver.ResolvePackages(ctx, vc)
	if err != nil {
		return nil, fmt.Errorf("depsdev: resolve packages: %w", err)
	}
	now := v.now().UTC()
	var (
		checked        int
		skippedPrivate int
		failures       []string
	)
	for _, pkg := range pkgs {
		name := strings.TrimSpace(pkg.Name)
		ver := strings.TrimSpace(pkg.Version)
		if name == "" || ver == "" {
			continue
		}
		if v.isPrivatePackage(name) {
			skippedPrivate++
			continue
		}
		sys := normalizeSystem(pkg.System)
		if sys == "" {
			return []converge.CriterionProof{{
				CriterionID: v.criterionID,
				ProofKind:   v.Name(),
				Status:      converge.ProofNotProven,
				Summary:     fmt.Sprintf("unsupported_ecosystem:%s", pkg.System),
			}}, nil
		}
		info, err := v.fetchVersion(ctx, sys, name, ver)
		if err != nil {
			return nil, fmt.Errorf("depsdev: query %s@%s: %w", name, ver, err)
		}
		checked++

		if v.failOnDeprecated && info.IsDeprecated {
			failures = append(failures, fmt.Sprintf("deprecated:%s@%s", name, ver))
		}
		if v.failOnAdvisories && len(info.AdvisoryKeys) > 0 {
			failures = append(failures, fmt.Sprintf("advisory:%s@%s(%s)", name, ver, info.AdvisoryKeys[0].ID))
		}
		requiredAge := v.minReleaseAge
		if (pkg.IsMinor || pkg.IsMajor) && v.minorMinReleaseAge > requiredAge {
			requiredAge = v.minorMinReleaseAge
		}
		if requiredAge > 0 && strings.TrimSpace(info.PublishedAt) != "" {
			pub, parseErr := time.Parse(time.RFC3339, strings.TrimSpace(info.PublishedAt))
			if parseErr == nil {
				readyAt := pub.UTC().Add(requiredAge)
				if now.Before(readyAt) {
					failures = append(failures, fmt.Sprintf("cooldown_pending:%s@%s(ready_at=%s)", name, ver, readyAt.Format(time.RFC3339)))
				}
			}
		}
	}

	if len(failures) > 0 {
		sort.Strings(failures)
		return []converge.CriterionProof{{
			CriterionID: v.criterionID,
			ProofKind:   v.Name(),
			Status:      converge.ProofFailed,
			Summary:     strings.Join(failures, "; "),
		}}, nil
	}
	return []converge.CriterionProof{{
		CriterionID: v.criterionID,
		ProofKind:   v.Name(),
		Status:      converge.ProofProven,
		Summary:     fmt.Sprintf("checked %d public packages (%d private skipped)", checked, skippedPrivate),
	}}, nil
}

func (v *Verifier) fetchVersion(ctx context.Context, system, name, version string) (versionResponse, error) {
	endpoint := fmt.Sprintf("%s/systems/%s/packages/%s/versions/%s",
		v.baseURL,
		url.PathEscape(system),
		url.PathEscape(name),
		url.PathEscape(version),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return versionResponse{}, err
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return versionResponse{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return versionResponse{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return versionResponse{}, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out versionResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return versionResponse{}, err
	}
	return out, nil
}

func normalizeSystem(sys string) string {
	switch strings.ToLower(strings.TrimSpace(sys)) {
	case "go", "gomod":
		return "GO"
	case "npm":
		return "NPM"
	case "pypi", "pip":
		return "PYPI"
	case "maven":
		return "MAVEN"
	case "cargo":
		return "CARGO"
	case "nuget":
		return "NUGET"
	default:
		return ""
	}
}
