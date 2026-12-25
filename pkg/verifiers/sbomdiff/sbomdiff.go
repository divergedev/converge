package sbomdiff

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/divergedev/converge/pkg/converge"
)

// DefaultCriterionID is the criterion ID emitted by Verifier when CriterionID is empty.
const DefaultCriterionID = "sbom_diff"

// Component represents one software dependency with optional license and critical vulnerability count.
type Component struct {
	Name                 string `json:"name"`
	Version              string `json:"version"`
	License              string `json:"license,omitempty"`
	CriticalUnfixedVulns int    `json:"criticalUnfixedVulns,omitempty"`
}

// Source loads normalized dependency components at a specific Git commit ref.
type Source interface {
	LoadComponents(ctx context.Context, repoPath, ref string) ([]Component, error)
}

// BlobSource adapts a converge.BlobReader by parsing CycloneDX JSON, go.mod, or package.json files.
type BlobSource struct {
	Reader converge.BlobReader
	Files  []string
}

// LoadComponents fetches and parses configured manifest/SBOM files at ref.
func (s *BlobSource) LoadComponents(ctx context.Context, repoPath, ref string) ([]Component, error) {
	if s.Reader == nil {
		return nil, fmt.Errorf("sbomdiff: blob reader is nil")
	}
	files := s.Files
	if len(files) == 0 {
		files = []string{"sbom.cdx.json", "go.mod", "package.json"}
	}
	var out []Component
	for _, file := range files {
		raw, err := s.Reader.GetFileAtRef(ctx, repoPath, ref, file)
		if err != nil {
			if errors.Is(err, converge.ErrBlobNotFound) {
				continue
			}
			return nil, fmt.Errorf("sbomdiff: read %s at %s: %w", file, ref, err)
		}
		base := strings.ToLower(path.Base(file))
		switch {
		case strings.HasSuffix(base, ".cdx.json") || base == "bom.json" || base == "sbom.json":
			comps, parseErr := ParseCycloneDX(raw)
			if parseErr != nil {
				return nil, fmt.Errorf("sbomdiff: parse %s: %w", file, parseErr)
			}
			out = append(out, comps...)
		case base == "go.mod":
			out = append(out, ParseGoMod(raw)...)
		case base == "package.json":
			comps, parseErr := ParsePackageJSON(raw)
			if parseErr != nil {
				return nil, fmt.Errorf("sbomdiff: parse %s: %w", file, parseErr)
			}
			out = append(out, comps...)
		}
	}
	return out, nil
}

// ParseCycloneDX decodes a CycloneDX JSON BOM into normalized Component entries.
func ParseCycloneDX(data []byte) ([]Component, error) {
	var bom struct {
		Components []struct {
			Name     string `json:"name"`
			Version  string `json:"version"`
			BOMRef   string `json:"bom-ref"`
			Licenses []struct {
				License struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				} `json:"license"`
			} `json:"licenses"`
		} `json:"components"`
		Vulnerabilities []struct {
			Ratings []struct {
				Severity string `json:"severity"`
			} `json:"ratings"`
			Affects []struct {
				Ref string `json:"ref"`
			} `json:"affects"`
			Analysis *struct {
				State string `json:"state"`
			} `json:"analysis"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(data, &bom); err != nil {
		return nil, err
	}

	critByRef := make(map[string]int)
	for _, vuln := range bom.Vulnerabilities {
		if vuln.Analysis != nil && strings.EqualFold(strings.TrimSpace(vuln.Analysis.State), "not_affected") {
			continue
		}
		isCritical := false
		for _, r := range vuln.Ratings {
			if strings.EqualFold(strings.TrimSpace(r.Severity), "critical") {
				isCritical = true
				break
			}
		}
		if !isCritical {
			continue
		}
		for _, aff := range vuln.Affects {
			if ref := strings.TrimSpace(aff.Ref); ref != "" {
				critByRef[ref]++
			}
		}
	}

	out := make([]Component, 0, len(bom.Components))
	for _, c := range bom.Components {
		name := strings.TrimSpace(c.Name)
		if name == "" {
			continue
		}
		var lics []string
		for _, l := range c.Licenses {
			id := strings.TrimSpace(l.License.ID)
			if id == "" {
				id = strings.TrimSpace(l.License.Name)
			}
			if id != "" {
				lics = append(lics, id)
			}
		}
		vulns := critByRef[strings.TrimSpace(c.BOMRef)]
		if vulns == 0 {
			vulns = critByRef[name]
		}
		out = append(out, Component{
			Name:                 name,
			Version:              strings.TrimSpace(c.Version),
			License:              strings.Join(lics, " OR "),
			CriticalUnfixedVulns: vulns,
		})
	}
	return out, nil
}

// ParseGoMod extracts required module versions from a go.mod file.
func ParseGoMod(data []byte) []Component {
	var out []Component
	inRequire := false
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "require (") || line == "require(" {
			inRequire = true
			continue
		}
		if inRequire {
			if line == ")" {
				inRequire = false
				continue
			}
			if c, ok := parseGoRequireLine(line); ok {
				out = append(out, c)
			}
			continue
		}
		if strings.HasPrefix(line, "require ") {
			rest := strings.TrimSpace(strings.TrimPrefix(line, "require "))
			if c, ok := parseGoRequireLine(rest); ok {
				out = append(out, c)
			}
		}
	}
	return out
}

func parseGoRequireLine(line string) (Component, bool) {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return Component{}, false
	}
	return Component{
		Name:    fields[0],
		Version: fields[1],
	}, true
}

// ParsePackageJSON extracts dependency versions from package.json.
func ParsePackageJSON(data []byte) ([]Component, error) {
	var pkg struct {
		Dependencies     map[string]string `json:"dependencies"`
		DevDependencies  map[string]string `json:"devDependencies"`
		PeerDependencies map[string]string `json:"peerDependencies"`
	}
	if err := json.Unmarshal(data, &pkg); err != nil {
		return nil, err
	}
	seen := make(map[string]Component)
	for _, group := range []map[string]string{pkg.Dependencies, pkg.DevDependencies, pkg.PeerDependencies} {
		for name, ver := range group {
			n := strings.TrimSpace(name)
			v := strings.TrimSpace(ver)
			if n == "" || v == "" {
				continue
			}
			seen[n] = Component{Name: n, Version: v}
		}
	}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]Component, 0, len(keys))
	for _, k := range keys {
		out = append(out, seen[k])
	}
	return out, nil
}

// Verifier compares base vs head dependency components to block version downgrades,
// disallowed licenses, and newly introduced critical unfixed vulnerabilities.
type Verifier struct {
	Source              Source
	CriterionID         string
	DisallowedLicenses  []string
	FailOnCriticalVulns bool
}

var _ converge.ProofVerifier = (*Verifier)(nil)

// Name returns the stable verifier identifier.
func (v *Verifier) Name() string {
	return "sbom_diff"
}

// Verify compares components at vc.BaseSHA and vc.HeadSHA.
func (v *Verifier) Verify(ctx context.Context, vc converge.VerificationContext) ([]converge.CriterionProof, error) {
	critID := strings.TrimSpace(v.CriterionID)
	if critID == "" {
		critID = DefaultCriterionID
	}
	if v.Source == nil {
		return []converge.CriterionProof{{
			CriterionID: critID,
			ProofKind:   v.Name(),
			Status:      converge.ProofNotProven,
			Summary:     "sbom_source_not_configured",
		}}, nil
	}
	if strings.TrimSpace(vc.BaseSHA) == "" || strings.TrimSpace(vc.HeadSHA) == "" {
		return []converge.CriterionProof{{
			CriterionID: critID,
			ProofKind:   v.Name(),
			Status:      converge.ProofNotProven,
			Summary:     "missing_base_or_head_sha",
		}}, nil
	}

	baseComps, err := v.Source.LoadComponents(ctx, vc.RepoPath, vc.BaseSHA)
	if err != nil {
		return nil, fmt.Errorf("sbomdiff: load base components: %w", err)
	}
	headComps, err := v.Source.LoadComponents(ctx, vc.RepoPath, vc.HeadSHA)
	if err != nil {
		return nil, fmt.Errorf("sbomdiff: load head components: %w", err)
	}

	baseByName := make(map[string]Component, len(baseComps))
	for _, c := range baseComps {
		key := strings.ToLower(strings.TrimSpace(c.Name))
		if key != "" {
			baseByName[key] = c
		}
	}

	var downgrades []string
	var badLicenses []string
	var critVulns []string

	for _, hc := range headComps {
		name := strings.TrimSpace(hc.Name)
		if name == "" {
			continue
		}
		key := strings.ToLower(name)
		bc, existed := baseByName[key]
		if existed {
			if cmp, ok := compareSemver(hc.Version, bc.Version); ok && cmp < 0 {
				downgrades = append(downgrades, fmt.Sprintf("%s %s->%s", name, bc.Version, hc.Version))
			}
		}
		if v.isDisallowedLicense(hc.License) {
			badLicenses = append(badLicenses, fmt.Sprintf("%s(%s)", name, hc.License))
		}
		if v.FailOnCriticalVulns && hc.CriticalUnfixedVulns > bc.CriticalUnfixedVulns {
			critVulns = append(critVulns, fmt.Sprintf("%s(%d)", name, hc.CriticalUnfixedVulns))
		}
	}

	if len(downgrades) > 0 {
		sort.Strings(downgrades)
		return []converge.CriterionProof{{
			CriterionID: critID,
			ProofKind:   v.Name(),
			Status:      converge.ProofFailed,
			Summary:     "version_downgrade_detected: " + strings.Join(downgrades, ", "),
		}}, nil
	}
	if len(badLicenses) > 0 {
		sort.Strings(badLicenses)
		return []converge.CriterionProof{{
			CriterionID: critID,
			ProofKind:   v.Name(),
			Status:      converge.ProofFailed,
			Summary:     "disallowed_license: " + strings.Join(badLicenses, ", "),
		}}, nil
	}
	if len(critVulns) > 0 {
		sort.Strings(critVulns)
		return []converge.CriterionProof{{
			CriterionID: critID,
			ProofKind:   v.Name(),
			Status:      converge.ProofFailed,
			Summary:     "critical_unfixed_vulnerability: " + strings.Join(critVulns, ", "),
		}}, nil
	}

	return []converge.CriterionProof{{
		CriterionID: critID,
		ProofKind:   v.Name(),
		Status:      converge.ProofProven,
		Summary:     fmt.Sprintf("verified %d head components vs %d base components with no downgrades or policy violations", len(headComps), len(baseComps)),
	}}, nil
}

func (v *Verifier) isDisallowedLicense(lic string) bool {
	if strings.TrimSpace(lic) == "" || len(v.DisallowedLicenses) == 0 {
		return false
	}
	lower := strings.ToLower(lic)
	for _, raw := range v.DisallowedLicenses {
		needle := strings.ToLower(strings.TrimSpace(raw))
		if needle != "" && strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

type parsedSemver struct {
	major int
	minor int
	patch int
	pre   string
}

func parseSemver(raw string) (parsedSemver, bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimLeft(s, "^~=")
	s = strings.TrimPrefix(s, "v")
	if s == "" {
		return parsedSemver{}, false
	}
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	var pre string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		pre = s[idx+1:]
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return parsedSemver{}, false
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return parsedSemver{}, false
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil {
		return parsedSemver{}, false
	}
	patch := 0
	if len(parts) == 3 {
		patch, err = strconv.Atoi(parts[2])
		if err != nil {
			return parsedSemver{}, false
		}
	}
	return parsedSemver{major: major, minor: minor, patch: patch, pre: pre}, true
}

func compareSemver(aRaw, bRaw string) (int, bool) {
	a, okA := parseSemver(aRaw)
	b, okB := parseSemver(bRaw)
	if !okA || !okB {
		return 0, false
	}
	switch {
	case a.major != b.major:
		return cmpInt(a.major, b.major), true
	case a.minor != b.minor:
		return cmpInt(a.minor, b.minor), true
	case a.patch != b.patch:
		return cmpInt(a.patch, b.patch), true
	case a.pre == b.pre:
		return 0, true
	case a.pre == "":
		return 1, true
	case b.pre == "":
		return -1, true
	default:
		return strings.Compare(a.pre, b.pre), true
	}
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
