// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package eval

import (
	"reflect"
	"testing"

	"github.com/divergedev/converge/pkg/converge"
)

func TestExtractCitedContextPaths(t *testing.T) {
	transcript := []byte(`
{"tool":"read_file","path":".factory-context/skills/temporal-developer/SKILL.md"}
{"tool":"read_file","text":"also checked .factory-context/skills/temporal-developer/SKILL.md, .skills/service/SKILL.md, and .converge-context/graph-summary.md."}
{"tool":"read_file","path":".factory-context/../secret.env"}
`)
	got := ExtractCitedContextPaths(transcript)
	want := []string{
		".converge-context/graph-summary.md",
		".factory-context/skills/temporal-developer/SKILL.md",
		".skills/service/SKILL.md",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ExtractCitedContextPaths = %+v, want %+v", got, want)
	}
}

func TestSummarizeSkillCitations(t *testing.T) {
	corpus := Corpus{
		Entries: []CorpusEntry{
			{
				RunID:  "r1",
				Bucket: BucketFirstTryPass,
				ContextManifest: []converge.ContextManifestEntry{
					{Path: ".factory-context/skills/temporal-developer/SKILL.md", ApproxTokens: 200, Source: "skill"},
					{Path: ".factory-context/skills/temporal-developer/references/go.md", ApproxTokens: 300, Source: "skill"},
					{Path: ".factory-context/skills/unused-skill/SKILL.md", ApproxTokens: 400, Source: "skill"},
					{Path: ".factory-context/rules/style/slog.md", ApproxTokens: 50, Source: "rule"},
				},
				CitedContextPaths: []string{
					".factory-context/skills/temporal-developer/SKILL.md",
					".skills/service/SKILL.md",
				},
			},
			{
				RunID:  "r2",
				Bucket: BucketFailedOrEscalated,
				ContextManifest: []converge.ContextManifestEntry{
					{Path: ".factory-context/skills/temporal-developer/SKILL.md", ApproxTokens: 200, Source: "skill"},
					{Path: ".factory-context/skills/unused-skill/SKILL.md", ApproxTokens: 400, Source: "skill"},
				},
			},
		},
	}

	report := SummarizeSkillCitations(corpus)
	if report.TotalRuns != 2 {
		t.Fatalf("TotalRuns = %d, want 2", report.TotalRuns)
	}
	wantZero := []string{"skills/unused-skill"}
	if !reflect.DeepEqual(report.ZeroCitationSkills, wantZero) {
		t.Fatalf("ZeroCitationSkills = %+v, want %+v", report.ZeroCitationSkills, wantZero)
	}
	var temporalStat *SkillCitationStat
	for i := range report.Stats {
		if report.Stats[i].Name == "skills/temporal-developer" {
			temporalStat = &report.Stats[i]
			break
		}
	}
	if temporalStat == nil {
		t.Fatalf("missing skills/temporal-developer stat in %+v", report.Stats)
	}
	if temporalStat.StagedRuns != 2 || temporalStat.CitedRuns != 1 || temporalStat.CitationRate != 0.5 ||
		temporalStat.CitedFirstTryPassRate != 1.0 || temporalStat.UncitedFirstTryPassRate != 0.0 ||
		temporalStat.AvgApproxTokens != 350 {
		t.Fatalf("unexpected temporal stat: %+v", *temporalStat)
	}
}
