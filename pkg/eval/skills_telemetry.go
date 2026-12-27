// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package eval

import (
	"path"
	"regexp"
	"sort"
	"strings"
)

const maxCitedContextPaths = 64

var defaultCitationContextDirs = []string{
	".factory-context",
	".converge-context",
	".skills",
}

// ExtractCitedContextPaths scans transcript text or NDJSON for referenced paths under
// contextDirs (defaulting to .factory-context, .converge-context, and .skills).
// Returned paths are normalized, deduplicated, sorted, and reject traversal segments.
func ExtractCitedContextPaths(transcript []byte, contextDirs ...string) []string {
	if len(transcript) == 0 {
		return nil
	}
	dirs := make([]string, 0, len(contextDirs))
	for _, d := range contextDirs {
		cleaned := strings.Trim(strings.TrimSpace(d), "/")
		if cleaned != "" && !strings.Contains(cleaned, "..") {
			dirs = append(dirs, cleaned)
		}
	}
	if len(dirs) == 0 {
		dirs = defaultCitationContextDirs
	}

	dirSet := make(map[string]struct{}, len(dirs))
	quotedDirs := make([]string, len(dirs))
	for i, d := range dirs {
		dirSet[path.Clean(d)] = struct{}{}
		quotedDirs[i] = regexp.QuoteMeta(d)
	}
	pattern := `(?:` + strings.Join(quotedDirs, "|") + `)/[A-Za-z0-9._/\-]+`
	re := regexp.MustCompile(pattern)

	matches := re.FindAllString(string(transcript), -1)
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(matches))
	out := make([]string, 0, len(matches))
	for _, raw := range matches {
		if hasDotDotSegment(raw) {
			continue
		}
		cleaned := strings.TrimRight(raw, ".,;:!?)'\"`]")
		if cleaned == "" || hasDotDotSegment(cleaned) {
			continue
		}
		norm := path.Clean(cleaned)
		if norm == "." || norm == ".." || hasDotDotSegment(norm) {
			continue
		}
		if _, isRoot := dirSet[norm]; isRoot {
			continue
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	sort.Strings(out)
	if len(out) > maxCitedContextPaths {
		out = out[:maxCitedContextPaths]
	}
	return out
}

func hasDotDotSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// SkillCitationStat summarizes how frequently one staged skill, rule, or context
// artifact is read by agents and how its citation correlates with first-try pass rates.
type SkillCitationStat struct {
	Name                    string  `json:"name"`
	Source                  string  `json:"source"`
	StagedRuns              int     `json:"stagedRuns"`
	CitedRuns               int     `json:"citedRuns"`
	CitationRate            float64 `json:"citationRate"`
	CitedFirstTryPassRate   float64 `json:"citedFirstTryPassRate"`
	UncitedFirstTryPassRate float64 `json:"uncitedFirstTryPassRate"`
	AvgApproxTokens         float64 `json:"avgApproxTokens"`
}

// SkillCitationReport aggregates context/skill usage metrics across an eval corpus.
type SkillCitationReport struct {
	TotalRuns          int                 `json:"totalRuns"`
	Stats              []SkillCitationStat `json:"stats,omitempty"`
	ZeroCitationSkills []string            `json:"zeroCitationSkills,omitempty"`
}

type citationAccum struct {
	name            string
	source          string
	stagedRuns      int
	stagedCitedRuns int
	citedRuns       int
	citedFirstTry   int
	uncitedRuns     int
	uncitedFirstTry int
	totalTokens     int
	tokenSamples    int
}

// SummarizeSkillCitations aggregates ContextManifest staging metadata and CitedContextPaths
// across corpus entries to surface high-value skills and zero-citation prune candidates.
func SummarizeSkillCitations(corpus Corpus) SkillCitationReport {
	accByKey := make(map[string]*citationAccum)
	get := func(name, source string) *citationAccum {
		key := source + "\x00" + name
		acc, ok := accByKey[key]
		if !ok {
			acc = &citationAccum{name: name, source: source}
			accByKey[key] = acc
		}
		return acc
	}

	for _, entry := range corpus.Entries {
		firstTry := entry.Bucket == BucketFirstTryPass

		stagedTokens := make(map[string]int)
		stagedSource := make(map[string]string)
		for _, m := range entry.ContextManifest {
			name, src := canonicalSkillKey(m.Path, m.Source)
			if name == "" {
				continue
			}
			stagedTokens[name] += m.ApproxTokens
			if _, ok := stagedSource[name]; !ok {
				stagedSource[name] = src
			}
		}

		citedSet := make(map[string]string)
		for _, p := range entry.CitedContextPaths {
			name, src := canonicalSkillKey(p, "")
			if name == "" {
				continue
			}
			if _, ok := citedSet[name]; !ok {
				citedSet[name] = src
			}
		}

		for name, tokens := range stagedTokens {
			src := stagedSource[name]
			acc := get(name, src)
			acc.stagedRuns++
			acc.totalTokens += tokens
			acc.tokenSamples++
			if _, cited := citedSet[name]; cited {
				acc.stagedCitedRuns++
				acc.citedRuns++
				if firstTry {
					acc.citedFirstTry++
				}
			} else {
				acc.uncitedRuns++
				if firstTry {
					acc.uncitedFirstTry++
				}
			}
		}

		// Record cited artifacts that were not listed in ContextManifest (e.g. repo-local .skills/).
		for name, src := range citedSet {
			if _, staged := stagedTokens[name]; staged {
				continue
			}
			acc := get(name, src)
			acc.citedRuns++
			if firstTry {
				acc.citedFirstTry++
			}
		}
	}

	stats := make([]SkillCitationStat, 0, len(accByKey))
	var zeroCited []string
	for _, acc := range accByKey {
		st := SkillCitationStat{
			Name:       acc.name,
			Source:     acc.source,
			StagedRuns: acc.stagedRuns,
			CitedRuns:  acc.citedRuns,
		}
		if acc.stagedRuns > 0 {
			st.CitationRate = float64(acc.stagedCitedRuns) / float64(acc.stagedRuns)
		}
		if acc.citedRuns > 0 {
			st.CitedFirstTryPassRate = float64(acc.citedFirstTry) / float64(acc.citedRuns)
		}
		if acc.uncitedRuns > 0 {
			st.UncitedFirstTryPassRate = float64(acc.uncitedFirstTry) / float64(acc.uncitedRuns)
		}
		if acc.tokenSamples > 0 {
			st.AvgApproxTokens = float64(acc.totalTokens) / float64(acc.tokenSamples)
		}
		if acc.source == "skill" && acc.stagedRuns > 0 && acc.citedRuns == 0 {
			zeroCited = append(zeroCited, acc.name)
		}
		stats = append(stats, st)
	}
	sort.Slice(stats, func(i, j int) bool {
		if stats[i].Source != stats[j].Source {
			return stats[i].Source < stats[j].Source
		}
		return stats[i].Name < stats[j].Name
	})
	sort.Strings(zeroCited)
	return SkillCitationReport{
		TotalRuns:          len(corpus.Entries),
		Stats:              stats,
		ZeroCitationSkills: zeroCited,
	}
}

func canonicalSkillKey(rawPath, hintedSource string) (name, source string) {
	cleaned := strings.TrimPrefix(path.Clean(strings.TrimSpace(rawPath)), "./")
	if cleaned == "" || cleaned == "." || hasDotDotSegment(cleaned) {
		return "", ""
	}
	src := strings.TrimSpace(hintedSource)
	if idx := strings.Index(cleaned, "/skills/"); idx >= 0 {
		rest := cleaned[idx+len("/skills/"):]
		parts := strings.Split(rest, "/")
		if parts[0] != "" {
			return "skills/" + parts[0], "skill"
		}
	}
	if strings.HasPrefix(cleaned, ".skills/") {
		rest := strings.TrimPrefix(cleaned, ".skills/")
		parts := strings.Split(rest, "/")
		if parts[0] != "" {
			return ".skills/" + parts[0], "skill"
		}
	}
	if idx := strings.Index(cleaned, "/rules/"); idx >= 0 {
		rest := cleaned[idx+len("/rules/"):]
		if rest != "" {
			return "rules/" + rest, "rule"
		}
	}
	if src == "" {
		src = "context"
	}
	return cleaned, src
}
