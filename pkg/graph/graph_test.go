package graph

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/converge"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestJSONStoreGraph_V2DualSchemaQueryAndSeededSlice(t *testing.T) {
	store := NewMemStore()
	gg := GlobalGraph{
		Nodes: []Node{
			{ID: "proto:UserService", Label: "UserService", Repo: "org/proto", SourceFile: "proto/user/v1/user.proto", NodeKind: "proto"},
			{ID: "svc:HandlerA", Label: "HandlerA", Repo: "org/svc", SourceFile: "internal/generic/a.go"},
			{ID: "svc:HandlerB", Label: "HandlerB", Repo: "org/svc", SourceFile: "internal/billing/invoice.go"},
			{ID: "bff:Client", Label: "Client", Repo: "org/bff", SourceFile: "client/user.go"},
			{ID: "table:invoices", Label: "invoices", NodeKind: "table"},
		},
		Links: []Link{
			{Source: "svc:HandlerB", Target: "proto:UserService", Relation: "imports"},
			{Source: "bff:Client", Target: "svc:HandlerB", Relation: "calls"},
			{Source: "svc:HandlerB", Target: "table:invoices", Relation: "writes_table"},
			{Source: "bff:Client", Target: "table:invoices", Relation: "reads_table"},
		},
	}
	rawGraph, _ := json.Marshal(gg)
	graphSHA := sha256Hex(rawGraph)
	snapKey := "snapshots/" + graphSHA + ".json"

	rawDAG := []byte(`{
		"generated_at": "2026-12-20T12:00:00Z",
		"edges": [
			{"source_repo": "svc", "target_repo": "proto", "relation": "imports", "count": 3, "sample_contexts": ["user.proto"]},
			{"source_repo": "bff", "target_repo": "svc", "relation": "calls", "count": 2}
		],
		"tables": [
			{"table": "invoices", "writers": ["svc", "billing"], "readers": ["bff"]}
		],
		"multi_writer_warnings": [
			{"table": "invoices", "declared_writer": "billing", "writers": ["svc", "billing"], "message": "svc writes invoices owned by billing"}
		]
	}`)
	dagSHA := sha256Hex(rawDAG)

	manifest := Manifest{
		Version:      "v2",
		GeneratedAt:  "2026-12-20T12:00:00Z",
		GlobalSHA256: graphSHA,
		SnapshotKey:  snapKey,
		DAGKey:       "repo-dag.json",
		DAGSHA256:    dagSHA,
		Repos:        map[string]string{"svc": "abc123def456"},
	}
	rawManifest, _ := json.Marshal(manifest)

	store.Put(DefaultManifestKey, rawManifest)
	store.Put(snapKey, rawGraph)
	store.Put("repo-dag.json", rawDAG)

	now := time.Date(2026, 12, 20, 12, 30, 0, 0, time.UTC)
	var refreshEvents []string
	g := NewJSONStoreGraph(Config{
		Store:     store,
		Now:       func() time.Time { return now },
		OnRefresh: func(res string) { refreshEvents = append(refreshEvents, res) },
	})

	var _ converge.CodeGraph = g

	deps, err := g.ResolveDependencies(context.Background(), []string{"org/proto", "org/svc", "org/bff"})
	if err != nil {
		t.Fatalf("ResolveDependencies: %v", err)
	}
	if len(deps) != 2 {
		t.Fatalf("expected 2 deps, got %+v", deps)
	}
	if deps[0].Repo != "org/bff" || deps[0].DependsOn != "org/svc" {
		t.Fatalf("unexpected dep[0]: %+v", deps[0])
	}
	if deps[1].Repo != "org/svc" || deps[1].DependsOn != "org/proto" {
		t.Fatalf("unexpected dep[1]: %+v", deps[1])
	}

	impactRes, err := g.Query(context.Background(), converge.GraphQuery{
		Kind:    converge.GraphQueryImpact,
		Repo:    "org/proto",
		MaxHops: 2,
	})
	if err != nil {
		t.Fatalf("Query(impact): %v", err)
	}
	if len(impactRes.ImpactedRepos) < 2 {
		t.Fatalf("unexpected impacted repos: %v", impactRes.ImpactedRepos)
	}

	searchRes, err := g.Query(context.Background(), converge.GraphQuery{
		Kind:  converge.GraphQuerySearch,
		Query: "invoice",
	})
	if err != nil || len(searchRes.Entities) == 0 {
		t.Fatalf("Query(search) failed: err=%v entities=%v", err, searchRes.Entities)
	}

	pathRes, err := g.Query(context.Background(), converge.GraphQuery{
		Kind:     converge.GraphQueryPath,
		EntityID: "bff:Client",
		TargetID: "proto:UserService",
		MaxHops:  3,
	})
	if err != nil || len(pathRes.Entities) != 3 {
		t.Fatalf("Query(path) failed: err=%v entities=%+v", err, pathRes.Entities)
	}

	sliceRes, err := g.SliceRepo(context.Background(), SliceRequest{
		RepoPath:  "org/svc",
		BaseSHA:   "999999999999",
		SeedPaths: []string{"internal/billing/invoice.go"},
		MaxBytes:  280,
	})
	if err != nil {
		t.Fatalf("SliceRepo: %v", err)
	}
	if !sliceRes.Stats.Truncated {
		t.Fatalf("expected slice to truncate at 280 bytes")
	}
	if !strings.Contains(string(sliceRes.JSON), "svc:HandlerB") {
		t.Fatalf("expected seeded node svc:HandlerB to be prioritized, got %s", string(sliceRes.JSON))
	}
	if !strings.Contains(sliceRes.SummaryMarkdown, "differs from workspace base") {
		t.Fatalf("expected SHA lag warning in summary:\n%s", sliceRes.SummaryMarkdown)
	}
	if !strings.Contains(sliceRes.SummaryMarkdown, "svc writes invoices owned by billing") {
		t.Fatalf("expected multi-writer warning in summary:\n%s", sliceRes.SummaryMarkdown)
	}

	if len(refreshEvents) == 0 || refreshEvents[0] != "updated" {
		t.Fatalf("expected updated refresh event, got %v", refreshEvents)
	}
}

func TestJSONStoreGraph_SHA256MismatchFailsClosed(t *testing.T) {
	store := NewMemStore()
	rawGraph := []byte(`{"nodes":[],"links":[]}`)
	store.Put(DefaultGlobalGraphKey, rawGraph)
	store.Put(DefaultManifestKey, []byte(`{"version":"v1","global_sha256":"deadbeef"}`))

	g := NewJSONStoreGraph(Config{Store: store})
	if _, err := g.Get(context.Background()); err == nil {
		t.Fatal("expected sha256 mismatch error")
	}
}

func TestManifestFallbackGraph(t *testing.T) {
	files := map[string]string{
		"org/api|go.mod":                  "module example.com/org/api\nrequire example.com/org/contracts v1.0.0\n",
		"org/ui|package.json":             `{"dependencies":{"@org/contracts":"^1.0.0"}}`,
		"org/worker|.converge/graph.yaml": "dependencies:\n  - to: org/api\n    relation: calls\n",
	}
	fg := &ManifestFallbackGraph{
		KnownRepos: []string{"org/contracts", "org/api", "org/ui", "org/worker"},
		Reader: func(_ context.Context, repo, file string) ([]byte, bool, error) {
			v, ok := files[repo+"|"+file]
			return []byte(v), ok, nil
		},
	}
	var _ converge.CodeGraph = fg

	deps, err := fg.ResolveDependencies(context.Background(), fg.KnownRepos)
	if err != nil {
		t.Fatalf("ResolveDependencies: %v", err)
	}
	if len(deps) != 3 {
		t.Fatalf("expected 3 manifest deps, got %+v", deps)
	}
	res, err := fg.Query(context.Background(), converge.GraphQuery{
		Kind:    converge.GraphQueryImpact,
		Repo:    "org/contracts",
		MaxHops: 2,
	})
	if err != nil {
		t.Fatalf("Query(impact): %v", err)
	}
	if len(res.ImpactedRepos) < 4 {
		t.Fatalf("expected contracts + api + ui + worker impacted, got %v", res.ImpactedRepos)
	}
}
