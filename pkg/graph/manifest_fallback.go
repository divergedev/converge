package graph

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/divergedev/converge/pkg/converge"
	"go.yaml.in/yaml/v3"
)

// RepoManifestReader supplies raw file bytes (e.g. go.mod, package.json, Cargo.toml,
// or .converge/graph.yaml) for a repository when no external graph builder is configured.
type RepoManifestReader func(ctx context.Context, repoPath, filePath string) ([]byte, bool, error)

// ExplicitGraphEdge declares a dependency in .converge/graph.yaml.
type ExplicitGraphEdge struct {
	From     string `yaml:"from,omitempty"`
	To       string `yaml:"to"`
	Relation string `yaml:"relation,omitempty"`
}

// ExplicitGraphConfig matches .converge/graph.yaml for lightweight OSS dependency declarations.
type ExplicitGraphConfig struct {
	Dependencies []ExplicitGraphEdge `yaml:"dependencies"`
}

// ManifestFallbackGraph implements converge.CodeGraph using repository manifest files
// (go.mod, package.json, Cargo.toml, .converge/graph.yaml) with zero external infrastructure.
type ManifestFallbackGraph struct {
	Reader        RepoManifestReader
	KnownRepos    []string
	ExplicitEdges []converge.RepoDependency
}

var _ converge.CodeGraph = (*ManifestFallbackGraph)(nil)

// ResolveDependencies implements converge.CodeGraph by inspecting manifest files across repos.
func (m *ManifestFallbackGraph) ResolveDependencies(ctx context.Context, targetRepos []string) ([]converge.RepoDependency, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, nil
	}
	targets := normalizeRepoList(append(append([]string(nil), targetRepos...), m.KnownRepos...))
	if len(targetRepos) == 0 {
		targetRepos = targets
	}
	reqTargets := normalizeRepoList(targetRepos)
	edgeMap := make(map[string]converge.RepoDependency)

	addEdge := func(from, to, rel string) {
		f := matchTargetRepo(from, targets)
		t := matchTargetRepo(to, targets)
		if f == "" || t == "" || f == t {
			return
		}
		key := f + "\x00" + t
		if _, exists := edgeMap[key]; !exists {
			edgeMap[key] = converge.RepoDependency{Repo: f, DependsOn: t, Reason: rel}
		}
	}

	for _, e := range m.ExplicitEdges {
		rel := e.Reason
		if rel == "" {
			rel = "declared_dep"
		}
		addEdge(e.Repo, e.DependsOn, rel)
	}

	if m.Reader != nil {
		for _, repo := range reqTargets {
			if raw, ok, err := m.Reader(ctx, repo, ".converge/graph.yaml"); err == nil && ok {
				var cfg ExplicitGraphConfig
				if yaml.Unmarshal(raw, &cfg) == nil {
					for _, e := range cfg.Dependencies {
						from := e.From
						if from == "" {
							from = repo
						}
						rel := e.Relation
						if rel == "" {
							rel = "declared_dep"
						}
						addEdge(from, e.To, rel)
					}
				}
			}
			if raw, ok, err := m.Reader(ctx, repo, "go.mod"); err == nil && ok {
				for _, dep := range parseGoModDeps(raw, targets) {
					addEdge(repo, dep, "go_mod")
				}
			}
			if raw, ok, err := m.Reader(ctx, repo, "package.json"); err == nil && ok {
				for _, dep := range parsePackageJSONDeps(raw, targets) {
					addEdge(repo, dep, "npm_dep")
				}
			}
			if raw, ok, err := m.Reader(ctx, repo, "Cargo.toml"); err == nil && ok {
				for _, dep := range parseCargoDeps(raw, targets) {
					addEdge(repo, dep, "cargo_dep")
				}
			}
		}
	}

	out := make([]converge.RepoDependency, 0, len(edgeMap))
	for _, e := range edgeMap {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Repo != out[j].Repo {
			return out[i].Repo < out[j].Repo
		}
		return out[i].DependsOn < out[j].DependsOn
	})
	return out, nil
}

// Query implements converge.CodeGraph using an ephemeral StaticCodeGraph derived from manifests.
func (m *ManifestFallbackGraph) Query(ctx context.Context, q converge.GraphQuery) (converge.GraphQueryResult, error) {
	repos := normalizeRepoList(m.KnownRepos)
	if q.Repo != "" {
		repos = normalizeRepoList(append(repos, q.Repo))
	}
	deps, err := m.ResolveDependencies(ctx, repos)
	if err != nil {
		return converge.GraphQueryResult{}, err
	}
	entities := make([]converge.GraphEntity, 0, len(repos))
	for _, r := range repos {
		entities = append(entities, converge.GraphEntity{ID: "repo:" + r, Kind: "repo", Repo: r, Name: path.Base(r)})
	}
	static := converge.NewStaticCodeGraph(entities, nil, deps)
	static.Provenance = map[string]string{"version": "manifest-fallback"}
	res, err := static.Query(ctx, q)
	if err != nil {
		return converge.GraphQueryResult{}, err
	}
	if q.Clamp().Kind == converge.GraphQuerySummary && q.Repo != "" {
		var b strings.Builder
		fmt.Fprintf(&b, "# Code Graph Summary (manifest fallback): `%s`\n", normalizeRepo(q.Repo))
		for _, d := range deps {
			if sameRepo(d.Repo, q.Repo) {
				fmt.Fprintf(&b, "- depends on `%s` (%s)\n", d.DependsOn, d.Reason)
			} else if sameRepo(d.DependsOn, q.Repo) {
				fmt.Fprintf(&b, "- depended on by `%s` (%s)\n", d.Repo, d.Reason)
			}
		}
		res.SummaryMarkdown = strings.TrimSpace(b.String())
	}
	return res, nil
}

func normalizeRepoList(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, r := range in {
		n := normalizeRepo(r)
		if n == "" || seen[strings.ToLower(n)] {
			continue
		}
		seen[strings.ToLower(n)] = true
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func parseGoModDeps(raw []byte, known []string) []string {
	found := make(map[string]bool)
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "module ") {
			continue
		}
		lower := strings.ToLower(trimmed)
		for _, repo := range known {
			if strings.Contains(lower, strings.ToLower(repo)) {
				found[repo] = true
			}
		}
	}
	return sortedSetKeys(found)
}

func parsePackageJSONDeps(raw []byte, known []string) []string {
	var pkg struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if err := json.Unmarshal(raw, &pkg); err != nil {
		return nil
	}
	found := make(map[string]bool)
	check := func(name string) {
		lname := strings.ToLower(strings.TrimSpace(name))
		for _, repo := range known {
			if lname == strings.ToLower(path.Base(repo)) || strings.HasSuffix(lname, "/"+strings.ToLower(path.Base(repo))) {
				found[repo] = true
			}
		}
	}
	for name := range pkg.Dependencies {
		check(name)
	}
	for name := range pkg.DevDependencies {
		check(name)
	}
	return sortedSetKeys(found)
}

func parseCargoDeps(raw []byte, known []string) []string {
	found := make(map[string]bool)
	inDeps := false
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") {
			inDeps = strings.HasPrefix(trimmed, "[dependencies") || strings.HasPrefix(trimmed, "[dev-dependencies")
			continue
		}
		if !inDeps || trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		key, _, ok := strings.Cut(trimmed, "=")
		if !ok {
			continue
		}
		lk := strings.ToLower(strings.TrimSpace(key))
		for _, repo := range known {
			if lk == strings.ToLower(path.Base(repo)) {
				found[repo] = true
			}
		}
	}
	return sortedSetKeys(found)
}
