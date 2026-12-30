package planner

import (
	"context"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/divergedev/converge/pkg/converge"
)

type capturePlanner struct {
	got PlanRequest
}

func (c *capturePlanner) PlanTurn(_ context.Context, req PlanRequest) (PlanResponse, error) {
	c.got = req
	return PlanResponse{ReplyMarkdown: "ok"}, nil
}

type stubCtxProv struct{ summary string }

func (s stubCtxProv) BuildRepoContext(_ context.Context, _ converge.RepoContextRequest) (converge.RepoContextBundle, error) {
	return converge.RepoContextBundle{PlannerSummary: s.summary}, nil
}

func TestContextEnrichingPlanner_InjectsSummaryAndImpactedRepos(t *testing.T) {
	inner := &capturePlanner{}
	g := converge.NewStaticCodeGraph(
		[]converge.GraphEntity{
			{ID: "svc:a", Kind: "service", Repo: "org/svc", Name: "a"},
			{ID: "bff:b", Kind: "service", Repo: "org/bff", Name: "b"},
		},
		[]converge.GraphRelation{
			{From: "bff:b", To: "svc:a", Kind: "calls"},
		},
		[]converge.RepoDependency{
			{Repo: "org/bff", DependsOn: "org/svc", Reason: "calls"},
		},
	)
	p := NewContextEnrichingPlanner(inner, stubCtxProv{summary: "Service owns billing"}, g)
	_, err := p.PlanTurn(context.Background(), PlanRequest{
		MissionID:   "m-1",
		Title:       "Update invoice field",
		TargetRepos: []string{"org/svc"},
	})
	if err != nil {
		t.Fatalf("PlanTurn: %v", err)
	}
	if len(inner.got.Sources) != 1 {
		t.Fatalf("expected 1 enriched source snapshot, got %d", len(inner.got.Sources))
	}
	raw := inner.got.Sources[0].RawFramedText
	if !strings.Contains(raw, "Service owns billing") {
		t.Fatalf("missing summary in snapshot: %s", raw)
	}
	if !strings.Contains(raw, "org/bff") {
		t.Fatalf("missing suggested impacted repo org/bff in snapshot: %s", raw)
	}
}

func TestContextEnrichingPlanner_PerProviderBudgetsPreventStarvation(t *testing.T) {
	inner := &capturePlanner{}
	g := converge.NewStaticCodeGraph(
		[]converge.GraphEntity{
			{ID: "svc:a", Kind: "service", Repo: "org/svc", Name: "a"},
			{ID: "bff:b", Kind: "service", Repo: "org/bff", Name: "b"},
		},
		[]converge.GraphRelation{
			{From: "bff:b", To: "svc:a", Kind: "calls"},
		},
		[]converge.RepoDependency{
			{Repo: "org/bff", DependsOn: "org/svc", Reason: "calls"},
		},
	)
	verbose := "verbose-doc-" + strings.Repeat("x", 20000)
	p := &ContextEnrichingPlanner{
		Inner:            inner,
		Provider:         stubCtxProv{summary: verbose},
		ProviderMaxBytes: 1024,
		Providers: []NamedContextProvider{
			{
				Name:     "UI Catalog",
				Provider: stubCtxProv{summary: "Button, DataTable, SidePanel"},
				MaxBytes: 4096,
			},
		},
		Graph:         g,
		GraphMaxBytes: 1024,
	}
	if _, err := p.PlanTurn(context.Background(), PlanRequest{
		MissionID:   "m-2",
		Title:       "Add triage table",
		TargetRepos: []string{"org/svc"},
	}); err != nil {
		t.Fatalf("PlanTurn: %v", err)
	}
	if len(inner.got.Sources) != 1 {
		t.Fatalf("expected 1 enriched source snapshot, got %d", len(inner.got.Sources))
	}
	raw := inner.got.Sources[0].RawFramedText
	if !utf8.ValidString(raw) {
		t.Fatalf("expected valid UTF-8 in RawFramedText")
	}
	if !strings.Contains(raw, "verbose-doc-") {
		t.Fatalf("missing primary provider prefix")
	}
	if !strings.Contains(raw, "## UI Catalog") || !strings.Contains(raw, "DataTable") {
		t.Fatalf("secondary named provider was starved: %s", raw)
	}
	if !strings.Contains(raw, "org/bff") {
		t.Fatalf("CodeGraph impacted repo was starved: %s", raw)
	}
	if strings.Contains(raw, strings.Repeat("x", 5000)) {
		t.Fatalf("expected verbose provider to be truncated to its budget")
	}
}

func TestContextEnrichingPlanner_TruncateUTF8PreservesMultiByteRunes(t *testing.T) {
	s := "hello " + strings.Repeat("é", 20)
	out := truncateUTF8(s, 9) // 6 ASCII + 3 bytes -> should keep 1 two-byte rune (8 bytes)
	if !utf8.ValidString(out) {
		t.Fatalf("invalid UTF-8 after truncation: %q", out)
	}
	if len(out) > 9 {
		t.Fatalf("expected len <= 9, got %d", len(out))
	}
	if out != "hello é" {
		t.Fatalf("unexpected truncation result: %q", out)
	}
}

func TestContextEnrichingPlanner_DLPDropsUnsafeProviderOnly(t *testing.T) {
	inner := &capturePlanner{}
	g := converge.NewStaticCodeGraph(
		[]converge.GraphEntity{
			{ID: "svc:a", Kind: "service", Repo: "org/svc", Name: "a"},
			{ID: "bff:b", Kind: "service", Repo: "org/bff", Name: "b"},
		},
		[]converge.GraphRelation{{From: "bff:b", To: "svc:a", Kind: "calls"}},
		[]converge.RepoDependency{{Repo: "org/bff", DependsOn: "org/svc", Reason: "calls"}},
	)
	p := &ContextEnrichingPlanner{
		Inner: inner,
		Providers: []NamedContextProvider{
			{Name: "Unsafe", Provider: stubCtxProv{summary: "leaked SSN 123-45-6789"}, MaxBytes: 1024},
			{Name: "Clean", Provider: stubCtxProv{summary: "Use standard card layout"}, MaxBytes: 1024},
		},
		Graph: g,
	}
	if _, err := p.PlanTurn(context.Background(), PlanRequest{
		MissionID:   "m-3",
		Title:       "Safe enrichment",
		TargetRepos: []string{"org/svc"},
	}); err != nil {
		t.Fatalf("PlanTurn: %v", err)
	}
	if len(inner.got.Sources) != 1 {
		t.Fatalf("expected 1 enriched source snapshot, got %d", len(inner.got.Sources))
	}
	raw := inner.got.Sources[0].RawFramedText
	if strings.Contains(raw, "123-45-6789") {
		t.Fatalf("unsafe provider content leaked into snapshot")
	}
	if !strings.Contains(raw, "Use standard card layout") || !strings.Contains(raw, "org/bff") {
		t.Fatalf("expected clean provider and graph to survive: %s", raw)
	}
}
