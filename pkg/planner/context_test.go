package planner

import (
	"context"
	"strings"
	"testing"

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
