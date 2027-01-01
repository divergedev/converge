package converge

import (
	"path"
	"regexp"
	"strings"

	"github.com/divergedev/converge/internal/diffwalk"
)

var defaultProtectedExactPaths = map[string]bool{
	"codeowners":     true,
	".gitlab-ci.yml": true,
	"buf.yaml":       true,
	".gitattributes": true,
	".gitmodules":    true,
	".envrc":         true,
	"flake.nix":      true,
	"flake.lock":     true,
}

var defaultProtectedPrefixes = []string{
	".gitlab/",
	".github/workflows/",
	"specs/tla/",
}

var defaultProtectedGlobs = []string{
	"lefthook*",
	".trivyignore*",
	".golangci*",
	"tsconfig*",
	"eslint*",
	"vitest*",
	"playwright*",
	"dockerfile*",
	"*-ack",
	"*_invariants.tla",
}

// CheckProtectedPaths inspects changed file paths out-of-band and returns any
// protected control-plane, CI, or caller-specified paths touched by a patch.
//
// extraPatterns supports exact relative paths (e.g. "buf.yaml"), path prefixes
// ending in "/" (e.g. "specs/tla/"), or segment-aware globs with doublestar
// ("**") support (e.g. "*.secret", "**/migrations/**").
func CheckProtectedPaths(changedFiles []string, extraPatterns []string) []string {
	var hits []string
	for _, raw := range changedFiles {
		clean := path.Clean(strings.TrimSpace(raw))
		if clean == "." || clean == "" {
			continue
		}
		if isProtectedPath(clean, extraPatterns) {
			hits = append(hits, clean)
		}
	}
	return hits
}

func isProtectedPath(p string, extraPatterns []string) bool {
	lower := strings.ToLower(p)
	base := path.Base(lower)

	if defaultProtectedExactPaths[lower] || defaultProtectedExactPaths[base] {
		return true
	}
	for _, pref := range defaultProtectedPrefixes {
		if strings.HasPrefix(lower, pref) {
			return true
		}
	}
	for _, pat := range defaultProtectedGlobs {
		if ok, err := MatchGlob(pat, lower); err == nil && ok {
			return true
		}
		if !strings.Contains(pat, "/") {
			if ok, err := MatchGlob(pat, base); err == nil && ok {
				return true
			}
		}
	}
	for _, rawPat := range extraPatterns {
		pat := strings.ToLower(strings.TrimSpace(rawPat))
		if pat == "" {
			continue
		}
		if strings.HasSuffix(pat, "/") && strings.HasPrefix(lower, pat) {
			return true
		}
		if pat == lower || pat == base {
			return true
		}
		if ok, err := MatchGlob(pat, lower); err == nil && ok {
			return true
		}
		if !strings.Contains(pat, "/") {
			if ok, err := MatchGlob(pat, base); err == nil && ok {
				return true
			}
		}
	}
	return false
}

// DiffContentRule defines a caller-configured policy check against added unified-diff lines.
type DiffContentRule struct {
	Name             string
	FileGlob         string
	AddedLinePrefix  string
	AddedLinePattern *regexp.Regexp
}

// DiffContentHit records one diff line matched by a DiffContentRule.
type DiffContentHit struct {
	Rule string
	File string
	Line string
}

// CheckDiffContent scans added lines in a unified diff against caller-supplied rules
// (for example, forbidding package-manager overrides or lint suppressions).
func CheckDiffContent(diff []byte, rules []DiffContentRule) []DiffContentHit {
	if len(rules) == 0 {
		return nil
	}
	var currentFile string
	var hits []DiffContentHit
	if walkErr := diffwalk.WalkLenient(diff, func(ev diffwalk.Event) error {
		switch ev.Kind {
		case diffwalk.KindDiffGit:
			currentFile = ""
		case diffwalk.KindNewFile:
			p := strings.TrimPrefix(ev.Path, "b/")
			if p == "" || p == "/dev/null" {
				currentFile = ""
			} else {
				clean := path.Clean(p)
				if clean == "." || clean == "" || clean == "/dev/null" {
					currentFile = ""
				} else {
					currentFile = clean
				}
			}
		case diffwalk.KindAdd:
			if currentFile == "" {
				return nil
			}
			added := strings.TrimSpace(ev.Text)
			for _, rule := range rules {
				if !matchesFileGlob(currentFile, rule.FileGlob) {
					continue
				}
				matched := false
				if rule.AddedLinePrefix != "" && strings.HasPrefix(added, rule.AddedLinePrefix) {
					matched = true
				}
				if !matched && rule.AddedLinePattern != nil && rule.AddedLinePattern.MatchString(added) {
					matched = true
				}
				if matched {
					hits = append(hits, DiffContentHit{Rule: rule.Name, File: currentFile, Line: added})
				}
			}
		}
		return nil
	}); walkErr != nil {
		hits = append(hits, DiffContentHit{Rule: "malformed_diff", File: "<unknown>", Line: "malformed unified diff"})
	}
	return hits
}

func matchesFileGlob(filePath, glob string) bool {
	if glob == "" {
		return true
	}
	lowerFile := strings.ToLower(filePath)
	lowerGlob := strings.ToLower(glob)
	if ok, err := MatchGlob(lowerGlob, lowerFile); err == nil && ok {
		return true
	}
	if !strings.Contains(lowerGlob, "/") {
		if ok, err := MatchGlob(lowerGlob, path.Base(lowerFile)); err == nil && ok {
			return true
		}
	}
	return false
}
