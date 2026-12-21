package renovate

import (
	"regexp"
	"sort"
	"strings"

	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/intake"
)

// Proposal re-exports intake.Proposal for callers importing pkg/intake/renovate directly.
type Proposal = intake.Proposal

var (
	updateDepRe   = regexp.MustCompile(`(?i)update\s+(?:dependency\s+|module\s+)?([^\s,]+)\s+to\s+v?(\d+\.\d+(?:\.\d+)?)`)
	tablePkgRowRe = regexp.MustCompile(`(?m)^\|\s*\[?([^\]|\s]+)\]?(?:\([^)]*\))?\s*\|\s*` + "`" + `?([^|` + "`" + `]+)` + "`" + `?`)
	majorHintRe   = regexp.MustCompile(`(?i)\b(major|breaking)\b`)
	minorHintRe   = regexp.MustCompile(`(?i)\bminor\b`)
	patchHintRe   = regexp.MustCompile(`(?i)\bpatch\b`)
	digestHintRe  = regexp.MustCompile(`(?i)\bdigest\b`)
	pinHintRe     = regexp.MustCompile(`(?i)\bpin\b`)
	securityRe    = regexp.MustCompile(`(?i)\b(security|cve-\d{4}-\d+|vulnerability|ghsa-)\b`)
)

// Parse classifies a Renovate PR/MR from its title, source branch, labels, and description.
func Parse(title, branch string, labels []string, description string) Proposal {
	p := Proposal{
		Provider:   "renovate",
		UpdateType: "unknown",
		Priority:   converge.PriorityP2Product,
	}

	lowerBranch := strings.ToLower(strings.TrimSpace(branch))
	if slug := strings.TrimPrefix(lowerBranch, "renovate/"); slug != lowerBranch && slug != "" {
		p.GroupSlug = slug
	}
	p.Ecosystem = detectEcosystem(title, lowerBranch, labels, description)

	combined := strings.Join([]string{title, branch, strings.Join(labels, " "), description}, "\n")
	if securityRe.MatchString(combined) || hasLabel(labels, "security") || hasLabel(labels, "vulnerability") {
		p.IsSecurity = true
		p.Priority = converge.PriorityP0Security
	}

	switch {
	case patchHintRe.MatchString(title) || strings.Contains(lowerBranch, "patch") || hasLabel(labels, "patch"):
		p.UpdateType = "patch"
	case minorHintRe.MatchString(title) || strings.Contains(lowerBranch, "minor") || hasLabel(labels, "minor"):
		p.UpdateType = "minor"
	case majorHintRe.MatchString(title) || strings.Contains(lowerBranch, "major") || hasLabel(labels, "major"):
		p.UpdateType = "major"
	case digestHintRe.MatchString(title) || strings.Contains(lowerBranch, "digest"):
		p.UpdateType = "digest"
	case pinHintRe.MatchString(title) || strings.Contains(lowerBranch, "pin"):
		p.UpdateType = "pin"
	}

	if !p.IsSecurity && p.GroupSlug != "" && (strings.Contains(p.GroupSlug, "patch") || p.UpdateType == "patch") {
		p.Priority = converge.PriorityP1Fleet
	}

	seen := make(map[string]struct{})
	addPkg := func(name string) {
		n := strings.TrimSpace(name)
		if n == "" || strings.EqualFold(n, "Package") || strings.HasPrefix(n, "---") {
			return
		}
		key := strings.ToLower(n)
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		p.Packages = append(p.Packages, n)
	}
	for _, m := range updateDepRe.FindAllStringSubmatch(title, -1) {
		addPkg(m[1])
	}
	for _, m := range tablePkgRowRe.FindAllStringSubmatch(description, -1) {
		addPkg(m[1])
	}
	sort.Strings(p.Packages)
	return p
}

func detectEcosystem(title, lowerBranch string, labels []string, description string) string {
	text := strings.ToLower(title + " " + lowerBranch + " " + strings.Join(labels, " ") + " " + description)
	switch {
	case strings.Contains(text, "gomod") || strings.Contains(text, "go.mod") || strings.Contains(text, "golang"):
		return "go"
	case strings.Contains(text, "npm") || strings.Contains(text, "pnpm") || strings.Contains(text, "package.json") || strings.Contains(text, "yarn"):
		return "npm"
	case strings.Contains(text, "docker") || strings.Contains(text, "dockerfile"):
		return "docker"
	case strings.Contains(text, "terraform"):
		return "terraform"
	case strings.Contains(text, "helm"):
		return "helm"
	case strings.Contains(text, "pypi") || strings.Contains(text, "pip") || strings.Contains(text, "poetry") || strings.Contains(text, "uv.lock"):
		return "pypi"
	case strings.Contains(text, "cargo") || strings.Contains(text, "rust"):
		return "cargo"
	default:
		return ""
	}
}

func hasLabel(labels []string, target string) bool {
	for _, l := range labels {
		if strings.EqualFold(strings.TrimSpace(l), target) {
			return true
		}
	}
	return false
}
