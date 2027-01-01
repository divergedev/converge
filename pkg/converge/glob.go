package converge

import (
	"path"
	"strings"
)

// MatchGlob matches name against pattern using segment-aware glob semantics
// supporting doublestar ("**") segments that match zero or more path segments.
//
// Patterns without "**" delegate directly to path.Match so escaped separators
// and character classes containing "/" retain stdlib semantics. Doublestar
// matching runs in O(P*N) time via dynamic programming without backtracking.
// All non-"**" segments are validated upfront with path.Match so malformed
// patterns return path.ErrBadPattern deterministically.
func MatchGlob(pattern, name string) (bool, error) {
	if pattern == "" {
		return name == "", nil
	}
	if !strings.Contains(pattern, "**") {
		return path.Match(pattern, name)
	}
	patSegs := splitGlobPattern(pattern)
	for _, seg := range patSegs {
		if seg == "**" {
			continue
		}
		if _, err := path.Match(seg, ""); err != nil {
			return false, err
		}
	}
	nameSegs := strings.Split(name, "/")
	pLen, nLen := len(patSegs), len(nameSegs)
	dp := make([][]bool, pLen+1)
	for i := range dp {
		dp[i] = make([]bool, nLen+1)
	}
	dp[pLen][nLen] = true
	for pi := pLen - 1; pi >= 0; pi-- {
		if patSegs[pi] == "**" {
			dp[pi][nLen] = dp[pi+1][nLen]
			for ni := nLen - 1; ni >= 0; ni-- {
				dp[pi][ni] = dp[pi+1][ni] || dp[pi][ni+1]
			}
			continue
		}
		for ni := nLen - 1; ni >= 0; ni-- {
			if ok, _ := path.Match(patSegs[pi], nameSegs[ni]); ok {
				dp[pi][ni] = dp[pi+1][ni+1]
			}
		}
	}
	return dp[0][0], nil
}

// splitGlobPattern splits pattern on '/' characters outside [...] character
// classes and not escaped by '\'. Leading ']' or '^]' inside a character class
// are treated as literal characters rather than closing the class.
func splitGlobPattern(pattern string) []string {
	var segs []string
	start := 0
	inClass := false
	classStart := false
	afterCaret := false
	escaped := false
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		if escaped {
			escaped = false
			classStart = false
			afterCaret = false
			continue
		}
		if c == '\\' {
			escaped = true
			classStart = false
			afterCaret = false
			continue
		}
		if inClass {
			if classStart && c == '^' {
				classStart = false
				afterCaret = true
				continue
			}
			if (classStart || afterCaret) && c == ']' {
				classStart = false
				afterCaret = false
				continue
			}
			classStart = false
			afterCaret = false
			if c == ']' {
				inClass = false
			}
			continue
		}
		switch c {
		case '[':
			inClass = true
			classStart = true
			afterCaret = false
		case '/':
			segs = append(segs, pattern[start:i])
			start = i + 1
		}
	}
	return append(segs, pattern[start:])
}
