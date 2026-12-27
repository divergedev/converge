// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package eval

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/divergedev/converge/pkg/converge"
)

func TestExtractCitedContextPaths(t *testing.T) {
	transcript := []byte(`
{"tool":"read_file","path":".factory-context/skills/temporal-developer/SKILL.md"}
{"tool":"read_file","text":"also checked .factory-context/skills/temporal-developer/SKILL.md, .skills/service/SKILL.md, and .converge-context/graph-summary.md."}
{"tool":"read_file","path":".factory-context/../secret.env"}
{"tool":"read_file","path":".factory-context/skills/testing/.."}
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

func TestExtractCitedContextPathsRejectsBareRootsAndCaps(t *testing.T) {
	bareTranscript := []byte(`
.factory-context/
.factory-context/.
.factory-context/...
.converge-context/.
.skills/.
.factory-context/skills/real/SKILL.md
.converge-context/notes.md
.skills/alpha/SKILL.md
`)
	got := ExtractCitedContextPaths(bareTranscript)
	want := []string{
		".converge-context/notes.md",
		".factory-context/skills/real/SKILL.md",
		".skills/alpha/SKILL.md",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("bare-root filter = %+v, want %+v", got, want)
	}

	custom := ExtractCitedContextPaths([]byte(`.custom/ .custom/. .custom/... .custom/doc.md`), ".custom/")
	if !reflect.DeepEqual(custom, []string{".custom/doc.md"}) {
		t.Fatalf("custom context dir filter = %+v, want [.custom/doc.md]", custom)
	}

	var b strings.Builder
	for i := 79; i >= 0; i-- {
		fmt.Fprintf(&b, ".factory-context/p%02d.md\n", i)
	}
	capped := ExtractCitedContextPaths([]byte(b.String()))
	if len(capped) != maxCitedContextPaths {
		t.Fatalf("len(capped) = %d, want %d", len(capped), maxCitedContextPaths)
	}
	if capped[0] != ".factory-context/p00.md" || capped[maxCitedContextPaths-1] != ".factory-context/p63.md" {
		t.Fatalf("unexpected cap bounds: first=%q last=%q", capped[0], capped[maxCitedContextPaths-1])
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

	// Mixed corpus: citation-only run must not push CitationRate above 1.0.
	mixed := Corpus{
		Entries: []CorpusEntry{
			{
				RunID:  "m1",
				Bucket: BucketFirstTryPass,
				ContextManifest: []converge.ContextManifestEntry{
					{Path: ".factory-context/skills/testing/SKILL.md", ApproxTokens: 100, Source: "skill"},
				},
				CitedContextPaths: []string{".factory-context/skills/testing/SKILL.md"},
			},
			{
				RunID:             "m2",
				Bucket:            BucketFirstTryPass,
				CitedContextPaths: []string{".factory-context/skills/testing/SKILL.md"},
			},
		},
	}
	mixedReport := SummarizeSkillCitations(mixed)
	for _, st := range mixedReport.Stats {
		if st.Name == "skills/testing" {
			if st.StagedRuns != 1 || st.CitedRuns != 2 || st.CitationRate != 1.0 {
				t.Fatalf("expected stagedRuns=1 citedRuns=2 citationRate=1.0, got %+v", st)
			}
		}
	}
}
