package dependabot

import (
	"regexp"
	"sort"
	"strings"

	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/intake"
)

// Proposal re-exports intake.Proposal for callers importing pkg/intake/dependabot directly.
type Proposal = intake.Proposal

var (
	bumpRe     = regexp.MustCompile(`(?i)bump\s+([^\s]+)\s+from\s+v?(\d+\.\d+(?:\.\d+)?)\s+to\s+v?(\d+\.\d+(?:\.\d+)?)`)
	groupRe    = regexp.MustCompile(`(?i)bump\s+the\s+([a-z0-9._-]+)\s+group`)
	securityRe = regexp.MustCompile(`(?i)\b(security|cve-\d{4}-\d+|vulnerability|ghsa-)\b`)
)

// Parse classifies a Dependabot PR/MR from its title, source branch, labels, and description.
func Parse(title, branch string, labels []string, description string) Proposal {
	p := Proposal{
		Provider:   "dependabot",
		UpdateType: "unknown",
		Priority:   converge.PriorityP2Product,
	}

	lowerBranch := strings.ToLower(strings.TrimSpace(branch))
	if strings.HasPrefix(lowerBranch, "dependabot/") {
		parts := strings.Split(strings.TrimPrefix(lowerBranch, "dependabot/"), "/")
		if len(parts) > 0 && parts[0] != "" {
			p.Ecosystem = normalizeEcosystem(parts[0])
		}
	}
	if p.Ecosystem == "" {
		for _, l := range labels {
			ll := strings.ToLower(strings.TrimSpace(l))
			if strings.HasPrefix(ll, "dependencies:") {
				p.Ecosystem = normalizeEcosystem(strings.TrimPrefix(ll, "dependencies:"))
				break
			}
		}
	}

	if m := groupRe.FindStringSubmatch(title); len(m) == 2 {
		p.GroupSlug = strings.ToLower(strings.TrimSpace(m[1]))
	}

	combined := strings.Join([]string{title, branch, strings.Join(labels, " "), description}, "\n")
	if securityRe.MatchString(combined) || hasLabel(labels, "security") {
		p.IsSecurity = true
		p.Priority = converge.PriorityP0Security
	}

	seen := make(map[string]struct{})
	for _, m := range bumpRe.FindAllStringSubmatch(title, -1) {
		pkg := strings.TrimSpace(m[1])
		if pkg != "" {
			key := strings.ToLower(pkg)
			if _, dup := seen[key]; !dup {
				seen[key] = struct{}{}
				p.Packages = append(p.Packages, pkg)
			}
		}
		if ut := classifyBump(m[2], m[3]); ut != "unknown" {
			p.UpdateType = ut
		}
	}
	sort.Strings(p.Packages)

	if p.UpdateType == "unknown" {
		switch {
		case hasLabel(labels, "patch") || strings.Contains(lowerBranch, "patch"):
			p.UpdateType = "patch"
		case hasLabel(labels, "minor") || strings.Contains(lowerBranch, "minor"):
			p.UpdateType = "minor"
		case hasLabel(labels, "major") || strings.Contains(lowerBranch, "major"):
			p.UpdateType = "major"
		}
	}
	if !p.IsSecurity && p.UpdateType == "patch" {
		p.Priority = converge.PriorityP1Fleet
	}
	return p
}

func normalizeEcosystem(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "go_modules", "gomod", "go":
		return "go"
	case "npm_and_yarn", "npm", "pnpm", "yarn":
		return "npm"
	case "pip", "pypi", "uv", "poetry":
		return "pypi"
	case "cargo":
		return "cargo"
	case "docker":
		return "docker"
	case "github_actions", "github-actions":
		return "github_actions"
	case "terraform":
		return "terraform"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func classifyBump(fromVer, toVer string) string {
	fp := strings.Split(fromVer, ".")
	tp := strings.Split(toVer, ".")
	if len(fp) < 2 || len(tp) < 2 {
		return "unknown"
	}
	if fp[0] != tp[0] {
		return "major"
	}
	if fp[1] != tp[1] {
		return "minor"
	}
	return "patch"
}

func hasLabel(labels []string, target string) bool {
	for _, l := range labels {
		if strings.EqualFold(strings.TrimSpace(l), target) {
			return true
		}
	}
	return false
}
