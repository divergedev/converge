package converge

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

func sampleStaticCodeGraph() *StaticCodeGraph {
	return NewStaticCodeGraph(
		[]GraphEntity{
			{ID: "svc-a:api", Kind: "service", Repo: "org/svc-a", Name: "OrdersAPI", Path: "cmd/api/main.go", Metadata: map[string]string{"owner": "orders"}},
			{ID: "svc-b:worker", Kind: "worker", Repo: "org/svc-b", Name: "BillingWorker", Path: "cmd/worker/main.go", Metadata: map[string]string{"owner": "billing"}},
			{ID: "lib-c:schema", Kind: "package", Repo: "org/lib-c", Name: "SharedSchema", Path: "proto/v1/schema.proto"},
			{ID: "svc-d:edge", Kind: "service", Repo: "org/svc-d", Name: "Gateway", Path: "cmd/gw/main.go"},
		},
		[]GraphRelation{
			{From: "svc-a:api", To: "lib-c:schema", Kind: "imports", Detail: "v1"},
			{From: "svc-b:worker", To: "svc-a:api", Kind: "calls", Detail: "grpc"},
			{From: "svc-d:edge", To: "svc-b:worker", Kind: "routes", Detail: "http"},
			{From: "svc-b:worker", To: "lib-c:schema", Kind: "imports", Detail: "v1"},
		},
		[]RepoDependency{
			{Repo: "org/svc-a", DependsOn: "org/lib-c", Reason: "schema contract"},
			{Repo: "org/svc-b", DependsOn: "org/svc-a", Reason: "orders api client"},
			{Repo: "org/svc-d", DependsOn: "org/svc-b", Reason: "billing route"},
		},
	)
}

func TestGraphQueryClamp(t *testing.T) {
	q := (GraphQuery{
		Kind:          "  IMPACT ",
		Repo:          " org/lib-c ",
		EntityID:      " e1 ",
		TargetID:      " e2 ",
		Query:         " schema ",
		RelationKinds: []string{"imports", " Imports ", "", "calls"},
		MaxHops:       99,
		Limit:         500,
		MaxBytes:      1024 * 1024,
	}).Clamp()

	if q.Kind != GraphQueryImpact {
		t.Fatalf("expected kind=%q, got %q", GraphQueryImpact, q.Kind)
	}
	if q.Repo != "org/lib-c" || q.EntityID != "e1" || q.TargetID != "e2" || q.Query != "schema" {
		t.Fatalf("unexpected trimmed fields: %+v", q)
	}
	if !slices.Equal(q.RelationKinds, []string{"calls", "imports"}) {
		t.Fatalf("unexpected relation kinds: %v", q.RelationKinds)
	}
	if q.MaxHops != MaxGraphQueryHops {
		t.Fatalf("expected maxHops=%d, got %d", MaxGraphQueryHops, q.MaxHops)
	}
	if q.Limit != MaxGraphQueryLimit {
		t.Fatalf("expected limit=%d, got %d", MaxGraphQueryLimit, q.Limit)
	}
	if q.MaxBytes != MaxGraphQueryBytes {
		t.Fatalf("expected maxBytes=%d, got %d", MaxGraphQueryBytes, q.MaxBytes)
	}

	def := (GraphQuery{}).Clamp()
	if def.Kind != GraphQuerySummary || def.MaxHops <= 0 || def.Limit <= 0 || def.MaxBytes != MaxGraphQueryBytes {
		t.Fatalf("unexpected defaults: %+v", def)
	}
}

func TestStaticCodeGraph_AllQueryKinds(t *testing.T) {
	ctx := context.Background()
	g := sampleStaticCodeGraph()
	g.Provenance = map[string]string{"source": "static-fixture"}

	t.Run("summary", func(t *testing.T) {
		res, err := g.Query(ctx, GraphQuery{Kind: GraphQuerySummary})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Entities) != 4 || len(res.Relations) != 4 {
			t.Fatalf("expected 4 entities and 4 relations, got %d/%d", len(res.Entities), len(res.Relations))
		}
		if res.Provenance["source"] != "static-fixture" {
			t.Fatalf("expected provenance preserved, got %+v", res.Provenance)
		}

		repoRes, err := g.Query(ctx, GraphQuery{Kind: GraphQuerySummary, Repo: "org/svc-a"})
		if err != nil {
			t.Fatal(err)
		}
		if len(repoRes.Entities) != 1 || repoRes.Entities[0].ID != "svc-a:api" {
			t.Fatalf("unexpected repo-filtered summary entities: %+v", repoRes.Entities)
		}
	})

	t.Run("neighbors", func(t *testing.T) {
		res, err := g.Query(ctx, GraphQuery{
			Kind:          GraphQueryNeighbors,
			EntityID:      "svc-a:api",
			RelationKinds: []string{"imports"},
			MaxHops:       1,
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Entities) != 2 || len(res.Relations) != 1 {
			t.Fatalf("expected 2 entities and 1 import relation, got %+v", res)
		}

		if _, err := g.Query(ctx, GraphQuery{Kind: GraphQueryNeighbors}); err == nil {
			t.Fatal("expected error when entity_id is missing")
		}
	})

	t.Run("path", func(t *testing.T) {
		res, err := g.Query(ctx, GraphQuery{
			Kind:     GraphQueryPath,
			EntityID: "svc-d:edge",
			TargetID: "lib-c:schema",
			MaxHops:  4,
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Entities) != 3 || len(res.Relations) != 2 {
			t.Fatalf("expected 2-hop shortest path (svc-d -> svc-b -> lib-c), got %+v", res)
		}

		miss, err := g.Query(ctx, GraphQuery{
			Kind:     GraphQueryPath,
			EntityID: "svc-d:edge",
			TargetID: "lib-c:schema",
			MaxHops:  1,
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(miss.Entities) != 0 || len(miss.Warnings) == 0 {
			t.Fatalf("expected no path within 1 hop with warning, got %+v", miss)
		}
	})

	t.Run("search", func(t *testing.T) {
		res, err := g.Query(ctx, GraphQuery{Kind: GraphQuerySearch, Query: "billing"})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Entities) != 1 || res.Entities[0].ID != "svc-b:worker" {
			t.Fatalf("expected svc-b:worker match, got %+v", res.Entities)
		}
	})

	t.Run("impact", func(t *testing.T) {
		res, err := g.Query(ctx, GraphQuery{
			Kind:    GraphQueryImpact,
			Repo:    "org/lib-c",
			MaxHops: 4,
		})
		if err != nil {
			t.Fatal(err)
		}
		wantRepos := []string{"org/lib-c", "org/svc-a", "org/svc-b", "org/svc-d"}
		if !slices.Equal(res.ImpactedRepos, wantRepos) {
			t.Fatalf("expected impacted repos %v, got %v", wantRepos, res.ImpactedRepos)
		}
		if len(res.Warnings) == 0 || !strings.Contains(res.SummaryMarkdown, "4 impacted repos") {
			t.Fatalf("expected warnings and summary, got %+v", res)
		}
	})

	t.Run("limits_and_max_bytes", func(t *testing.T) {
		res, err := g.Query(ctx, GraphQuery{
			Kind:  GraphQuerySummary,
			Limit: 1,
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Entities) != 1 || !res.Truncated {
			t.Fatalf("expected truncated result with 1 entity, got %+v", res)
		}

		byteLimited, err := g.Query(ctx, GraphQuery{
			Kind:     GraphQuerySummary,
			MaxBytes: 120,
		})
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(byteLimited)
		if len(raw) > 120 || !byteLimited.Truncated {
			t.Fatalf("expected truncated payload <=120 bytes, got %d bytes truncated=%v", len(raw), byteLimited.Truncated)
		}
	})

	t.Run("invalid_kind", func(t *testing.T) {
		if _, err := g.Query(ctx, GraphQuery{Kind: "drop_all"}); err == nil {
			t.Fatal("expected error for unsupported query kind")
		}
	})
}

func TestPlanStepsFromGraph(t *testing.T) {
	ctx := context.Background()
	g := sampleStaticCodeGraph()

	levels, err := PlanStepsFromGraph(ctx, g, []string{"org/svc-d", "org/svc-b", "org/svc-a", "org/lib-c"})
	if err != nil {
		t.Fatalf("PlanStepsFromGraph failed: %v", err)
	}
	if len(levels) != 4 {
		t.Fatalf("expected 4 topological levels, got %+v", levels)
	}
	gotOrder := []string{levels[0][0].RepoPath, levels[1][0].RepoPath, levels[2][0].RepoPath, levels[3][0].RepoPath}
	wantOrder := []string{"org/lib-c", "org/svc-a", "org/svc-b", "org/svc-d"}
	if !slices.Equal(gotOrder, wantOrder) {
		t.Fatalf("expected order %v, got %v", wantOrder, gotOrder)
	}

	cyclic := NewStaticCodeGraph(nil, nil, []RepoDependency{
		{Repo: "org/a", DependsOn: "org/b"},
		{Repo: "org/b", DependsOn: "org/a"},
	})
	if _, err := PlanStepsFromGraph(ctx, cyclic, []string{"org/a", "org/b"}); !errors.Is(err, ErrCyclicDependency) {
		t.Fatalf("expected ErrCyclicDependency, got %v", err)
	}
}
