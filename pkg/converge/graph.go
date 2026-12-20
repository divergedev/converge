package converge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"sort"
	"strings"
)

const (
	// MaxGraphQueryHops caps traversal depth for code graph queries.
	MaxGraphQueryHops = 4
	// MaxGraphQueryLimit caps the number of entities/relations returned per query.
	MaxGraphQueryLimit = 100
	// MaxGraphQueryBytes caps the JSON payload size of a single graph query result (64 KiB).
	MaxGraphQueryBytes = 64 * 1024

	defaultGraphQueryHops  = 2
	defaultGraphQueryLimit = 25
)

// GraphEntity describes a node in a repository or cross-repository code graph.
type GraphEntity struct {
	ID       string            `json:"id"`
	Kind     string            `json:"kind"`
	Repo     string            `json:"repo"`
	Name     string            `json:"name"`
	Path     string            `json:"path,omitempty"`
	Metadata map[string]string `json:"metadata,omitempty"`
}

// GraphRelation describes a directed edge between two GraphEntity nodes.
type GraphRelation struct {
	From   string `json:"from"`
	To     string `json:"to"`
	Kind   string `json:"kind"`
	Detail string `json:"detail,omitempty"`
}

// RepoDependency declares that Repo depends on DependsOn for execution ordering.
type RepoDependency struct {
	Repo      string `json:"repo"`
	DependsOn string `json:"dependsOn"`
	Reason    string `json:"reason,omitempty"`
}

// GraphQueryKind enumerates supported read-only code graph query operations.
type GraphQueryKind string

const (
	GraphQuerySummary   GraphQueryKind = "summary"
	GraphQueryNeighbors GraphQueryKind = "neighbors"
	GraphQueryPath      GraphQueryKind = "path"
	GraphQuerySearch    GraphQueryKind = "search"
	GraphQueryImpact    GraphQueryKind = "impact"
)

// GraphQuery specifies a bounded read-only query against a CodeGraph.
type GraphQuery struct {
	Kind          GraphQueryKind `json:"kind"`
	Repo          string         `json:"repo,omitempty"`
	EntityID      string         `json:"entityId,omitempty"`
	TargetID      string         `json:"targetId,omitempty"`
	Query         string         `json:"query,omitempty"`
	RelationKinds []string       `json:"relationKinds,omitempty"`
	MaxHops       int            `json:"maxHops,omitempty"`
	Limit         int            `json:"limit,omitempty"`
	MaxBytes      int            `json:"maxBytes,omitempty"`
}

// Clamp returns a normalized copy of q bounded to MaxGraphQueryHops, MaxGraphQueryLimit,
// and MaxGraphQueryBytes.
func (q GraphQuery) Clamp() GraphQuery {
	out := q
	out.Kind = GraphQueryKind(strings.ToLower(strings.TrimSpace(string(q.Kind))))
	if out.Kind == "" {
		out.Kind = GraphQuerySummary
	}
	out.Repo = strings.TrimSpace(q.Repo)
	out.EntityID = strings.TrimSpace(q.EntityID)
	out.TargetID = strings.TrimSpace(q.TargetID)
	out.Query = strings.TrimSpace(q.Query)

	if len(q.RelationKinds) > 0 {
		seen := make(map[string]bool, len(q.RelationKinds))
		clean := make([]string, 0, len(q.RelationKinds))
		for _, raw := range q.RelationKinds {
			rk := strings.TrimSpace(raw)
			if rk == "" {
				continue
			}
			key := strings.ToLower(rk)
			if seen[key] {
				continue
			}
			seen[key] = true
			clean = append(clean, rk)
		}
		sort.Strings(clean)
		out.RelationKinds = clean
	} else {
		out.RelationKinds = nil
	}

	if out.MaxHops <= 0 {
		if out.Kind == GraphQueryPath {
			out.MaxHops = MaxGraphQueryHops
		} else {
			out.MaxHops = defaultGraphQueryHops
		}
	}
	if out.MaxHops > MaxGraphQueryHops {
		out.MaxHops = MaxGraphQueryHops
	}

	if out.Limit <= 0 {
		out.Limit = defaultGraphQueryLimit
	}
	if out.Limit > MaxGraphQueryLimit {
		out.Limit = MaxGraphQueryLimit
	}

	if out.MaxBytes <= 0 || out.MaxBytes > MaxGraphQueryBytes {
		out.MaxBytes = MaxGraphQueryBytes
	}
	return out
}

// GraphQueryResult carries the bounded output of a CodeGraph query.
type GraphQueryResult struct {
	Entities        []GraphEntity     `json:"entities,omitempty"`
	Relations       []GraphRelation   `json:"relations,omitempty"`
	SummaryMarkdown string            `json:"summaryMarkdown,omitempty"`
	ImpactedRepos   []string          `json:"impactedRepos,omitempty"`
	Warnings        []string          `json:"warnings,omitempty"`
	Truncated       bool              `json:"truncated,omitempty"`
	Provenance      map[string]string `json:"provenance,omitempty"`
}

// CodeGraph exposes read-only structural dependency and impact queries across repositories.
type CodeGraph interface {
	ResolveDependencies(ctx context.Context, repos []string) ([]RepoDependency, error)
	Query(ctx context.Context, q GraphQuery) (GraphQueryResult, error)
}

// StaticCodeGraph is a zero-dependency in-memory CodeGraph implementation.
type StaticCodeGraph struct {
	Entities     []GraphEntity
	Relations    []GraphRelation
	Dependencies []RepoDependency
	Provenance   map[string]string
}

var _ CodeGraph = (*StaticCodeGraph)(nil)

// NewStaticCodeGraph constructs a StaticCodeGraph with defensive copies of its inputs.
func NewStaticCodeGraph(entities []GraphEntity, relations []GraphRelation, deps []RepoDependency) *StaticCodeGraph {
	g := &StaticCodeGraph{
		Entities:     make([]GraphEntity, len(entities)),
		Relations:    append([]GraphRelation(nil), relations...),
		Dependencies: append([]RepoDependency(nil), deps...),
	}
	for i, e := range entities {
		g.Entities[i] = cloneEntity(e)
	}
	return g
}

// ResolveDependencies returns deterministic repository dependencies covering repos
// and their transitive upstream dependencies. When repos is empty, all dependencies are returned.
func (g *StaticCodeGraph) ResolveDependencies(ctx context.Context, repos []string) ([]RepoDependency, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if g == nil || len(g.Dependencies) == 0 {
		return nil, nil
	}

	filter := make(map[string]bool, len(repos))
	var queue []string
	for _, raw := range repos {
		r := strings.TrimSpace(raw)
		if r == "" || filter[r] {
			continue
		}
		filter[r] = true
		queue = append(queue, r)
	}

	if len(filter) == 0 {
		out := append([]RepoDependency(nil), g.Dependencies...)
		sortRepoDependencies(out)
		return out, nil
	}

	byRepo := make(map[string][]RepoDependency)
	for _, d := range g.Dependencies {
		r := strings.TrimSpace(d.Repo)
		dep := strings.TrimSpace(d.DependsOn)
		if r == "" || dep == "" {
			continue
		}
		byRepo[r] = append(byRepo[r], RepoDependency{
			Repo:      r,
			DependsOn: dep,
			Reason:    strings.TrimSpace(d.Reason),
		})
	}

	var out []RepoDependency
	seenEdge := make(map[string]bool)
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, d := range byRepo[cur] {
			key := d.Repo + "\x00" + d.DependsOn
			if !seenEdge[key] {
				seenEdge[key] = true
				out = append(out, d)
			}
			if !filter[d.DependsOn] {
				filter[d.DependsOn] = true
				queue = append(queue, d.DependsOn)
			}
		}
	}
	sortRepoDependencies(out)
	return out, nil
}

// Query executes a bounded read-only graph query across g.
func (g *StaticCodeGraph) Query(ctx context.Context, q GraphQuery) (GraphQueryResult, error) {
	if err := ctx.Err(); err != nil {
		return GraphQueryResult{}, err
	}
	if g == nil {
		return GraphQueryResult{}, errors.New("code graph is nil")
	}
	cq := q.Clamp()
	relFilter := buildLowerSet(cq.RelationKinds)

	entityByID := make(map[string]GraphEntity, len(g.Entities))
	for _, e := range g.Entities {
		if id := strings.TrimSpace(e.ID); id != "" {
			entityByID[id] = cloneEntity(e)
		}
	}

	allowedRel := func(r GraphRelation) bool {
		if len(relFilter) == 0 {
			return true
		}
		return relFilter[strings.ToLower(strings.TrimSpace(r.Kind))]
	}

	var res GraphQueryResult
	if len(g.Provenance) > 0 {
		res.Provenance = maps.Clone(g.Provenance)
	}

	switch cq.Kind {
	case GraphQuerySummary:
		res = g.querySummary(cq, res, entityByID, allowedRel)
	case GraphQueryNeighbors:
		if cq.EntityID == "" {
			return GraphQueryResult{}, errors.New("entity_id is required for neighbors query")
		}
		res = g.queryNeighbors(cq, res, entityByID, allowedRel)
	case GraphQueryPath:
		if cq.EntityID == "" || cq.TargetID == "" {
			return GraphQueryResult{}, errors.New("entity_id and target_id are required for path query")
		}
		res = g.queryPath(cq, res, entityByID, allowedRel)
	case GraphQuerySearch:
		res = g.querySearch(cq, res, entityByID, allowedRel)
	case GraphQueryImpact:
		res = g.queryImpact(cq, res, entityByID, allowedRel)
	default:
		return GraphQueryResult{}, fmt.Errorf("unsupported graph query kind %q", cq.Kind)
	}

	enforceResultLimits(&res, cq.Limit, cq.MaxBytes)
	return res, nil
}

func (g *StaticCodeGraph) querySummary(
	cq GraphQuery,
	res GraphQueryResult,
	entityByID map[string]GraphEntity,
	allowedRel func(GraphRelation) bool,
) GraphQueryResult {
	entities := make([]GraphEntity, 0, len(entityByID))
	repoSet := make(map[string]bool)
	for _, e := range entityByID {
		if cq.Repo != "" && !strings.EqualFold(e.Repo, cq.Repo) {
			continue
		}
		entities = append(entities, e)
		if e.Repo != "" {
			repoSet[e.Repo] = true
		}
	}
	sortEntities(entities)

	includedIDs := make(map[string]bool, len(entities))
	for _, e := range entities {
		includedIDs[e.ID] = true
	}

	var rels []GraphRelation
	for _, r := range g.Relations {
		if !allowedRel(r) {
			continue
		}
		if cq.Repo != "" && !includedIDs[r.From] && !includedIDs[r.To] {
			continue
		}
		rels = append(rels, r)
	}
	sortRelations(rels)

	repos := sortedKeys(repoSet)
	res.Entities = entities
	res.Relations = rels
	if cq.Repo != "" {
		res.SummaryMarkdown = fmt.Sprintf("Summary for `%s`: %d entities, %d relations.", cq.Repo, len(entities), len(rels))
	} else {
		res.SummaryMarkdown = fmt.Sprintf("Summary across %d repositories: %d entities, %d relations.", len(repos), len(entities), len(rels))
	}
	return res
}

func (g *StaticCodeGraph) queryNeighbors(
	cq GraphQuery,
	res GraphQueryResult,
	entityByID map[string]GraphEntity,
	allowedRel func(GraphRelation) bool,
) GraphQueryResult {
	if _, ok := entityByID[cq.EntityID]; !ok {
		res.Warnings = append(res.Warnings, fmt.Sprintf("entity %q not found", cq.EntityID))
		res.SummaryMarkdown = fmt.Sprintf("No neighbors found for unknown entity `%s`.", cq.EntityID)
		return res
	}

	type adjEdge struct {
		next string
		rel  GraphRelation
	}
	adj := make(map[string][]adjEdge)
	for _, r := range g.Relations {
		if !allowedRel(r) {
			continue
		}
		adj[r.From] = append(adj[r.From], adjEdge{next: r.To, rel: r})
		adj[r.To] = append(adj[r.To], adjEdge{next: r.From, rel: r})
	}

	type queueItem struct {
		id    string
		depth int
	}
	visited := map[string]bool{cq.EntityID: true}
	seenRel := make(map[string]bool)
	queue := []queueItem{{id: cq.EntityID, depth: 0}}

	var entities []GraphEntity
	var rels []GraphRelation

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if e, ok := entityByID[cur.id]; ok {
			entities = append(entities, e)
		}
		if cur.depth >= cq.MaxHops {
			continue
		}
		for _, edge := range adj[cur.id] {
			rk := relationKey(edge.rel)
			if !seenRel[rk] {
				seenRel[rk] = true
				rels = append(rels, edge.rel)
			}
			if !visited[edge.next] {
				visited[edge.next] = true
				queue = append(queue, queueItem{id: edge.next, depth: cur.depth + 1})
			}
		}
	}

	sortEntities(entities)
	sortRelations(rels)
	res.Entities = entities
	res.Relations = rels
	res.SummaryMarkdown = fmt.Sprintf("Neighbors of `%s` (max_hops=%d): %d entities, %d relations.", cq.EntityID, cq.MaxHops, len(entities), len(rels))
	return res
}

func (g *StaticCodeGraph) queryPath(
	cq GraphQuery,
	res GraphQueryResult,
	entityByID map[string]GraphEntity,
	allowedRel func(GraphRelation) bool,
) GraphQueryResult {
	if _, ok := entityByID[cq.EntityID]; !ok {
		res.Warnings = append(res.Warnings, fmt.Sprintf("start entity %q not found", cq.EntityID))
		res.SummaryMarkdown = fmt.Sprintf("No path found: start entity `%s` not found.", cq.EntityID)
		return res
	}
	if _, ok := entityByID[cq.TargetID]; !ok {
		res.Warnings = append(res.Warnings, fmt.Sprintf("target entity %q not found", cq.TargetID))
		res.SummaryMarkdown = fmt.Sprintf("No path found: target entity `%s` not found.", cq.TargetID)
		return res
	}
	if cq.EntityID == cq.TargetID {
		res.Entities = []GraphEntity{entityByID[cq.EntityID]}
		res.SummaryMarkdown = fmt.Sprintf("Trivial path (0 hops): `%s`.", cq.EntityID)
		return res
	}

	type adjEdge struct {
		next string
		rel  GraphRelation
	}
	adj := make(map[string][]adjEdge)
	for _, r := range g.Relations {
		if !allowedRel(r) {
			continue
		}
		adj[r.From] = append(adj[r.From], adjEdge{next: r.To, rel: r})
		adj[r.To] = append(adj[r.To], adjEdge{next: r.From, rel: r})
	}
	for k := range adj {
		sort.Slice(adj[k], func(i, j int) bool {
			if adj[k][i].next != adj[k][j].next {
				return adj[k][i].next < adj[k][j].next
			}
			return adj[k][i].rel.Kind < adj[k][j].rel.Kind
		})
	}

	type parentInfo struct {
		prev string
		rel  GraphRelation
	}
	visited := map[string]bool{cq.EntityID: true}
	parents := make(map[string]parentInfo)
	type queueItem struct {
		id    string
		depth int
	}
	queue := []queueItem{{id: cq.EntityID, depth: 0}}
	found := false

	for len(queue) > 0 && !found {
		cur := queue[0]
		queue = queue[1:]
		if cur.depth >= cq.MaxHops {
			continue
		}
		for _, edge := range adj[cur.id] {
			if visited[edge.next] {
				continue
			}
			visited[edge.next] = true
			parents[edge.next] = parentInfo{prev: cur.id, rel: edge.rel}
			if edge.next == cq.TargetID {
				found = true
				break
			}
			queue = append(queue, queueItem{id: edge.next, depth: cur.depth + 1})
		}
	}

	if !found {
		res.Warnings = append(res.Warnings, fmt.Sprintf("no path from %q to %q within %d hops", cq.EntityID, cq.TargetID, cq.MaxHops))
		res.SummaryMarkdown = fmt.Sprintf("No path found from `%s` to `%s` within %d hops.", cq.EntityID, cq.TargetID, cq.MaxHops)
		return res
	}

	var nodeChain []string
	var rels []GraphRelation
	for cur := cq.TargetID; cur != cq.EntityID; {
		nodeChain = append(nodeChain, cur)
		p := parents[cur]
		rels = append(rels, p.rel)
		cur = p.prev
	}
	nodeChain = append(nodeChain, cq.EntityID)

	entities := make([]GraphEntity, 0, len(nodeChain))
	for i := len(nodeChain) - 1; i >= 0; i-- {
		if e, ok := entityByID[nodeChain[i]]; ok {
			entities = append(entities, e)
		}
	}
	for i, j := 0, len(rels)-1; i < j; i, j = i+1, j-1 {
		rels[i], rels[j] = rels[j], rels[i]
	}

	res.Entities = entities
	res.Relations = rels
	res.SummaryMarkdown = fmt.Sprintf("Shortest path from `%s` to `%s`: %d hops.", cq.EntityID, cq.TargetID, len(rels))
	return res
}

func (g *StaticCodeGraph) querySearch(
	cq GraphQuery,
	res GraphQueryResult,
	entityByID map[string]GraphEntity,
	allowedRel func(GraphRelation) bool,
) GraphQueryResult {
	needle := strings.ToLower(cq.Query)
	var entities []GraphEntity
	matchedIDs := make(map[string]bool)
	for _, e := range entityByID {
		if cq.Repo != "" && !strings.EqualFold(e.Repo, cq.Repo) {
			continue
		}
		if needle == "" || entityMatchesQuery(e, needle) {
			entities = append(entities, e)
			matchedIDs[e.ID] = true
		}
	}
	sortEntities(entities)

	var rels []GraphRelation
	for _, r := range g.Relations {
		if !allowedRel(r) {
			continue
		}
		if matchedIDs[r.From] && matchedIDs[r.To] {
			rels = append(rels, r)
		}
	}
	sortRelations(rels)

	res.Entities = entities
	res.Relations = rels
	res.SummaryMarkdown = fmt.Sprintf("Search %q matched %d entities and %d internal relations.", cq.Query, len(entities), len(rels))
	return res
}

func (g *StaticCodeGraph) queryImpact(
	cq GraphQuery,
	res GraphQueryResult,
	entityByID map[string]GraphEntity,
	allowedRel func(GraphRelation) bool,
) GraphQueryResult {
	if cq.EntityID == "" && cq.Repo == "" {
		res.Warnings = append(res.Warnings, "impact query requires repo or entity_id")
		res.SummaryMarkdown = "Impact analysis requires a target repository or entity."
		return res
	}

	revAdj := make(map[string][]GraphRelation)
	for _, r := range g.Relations {
		if !allowedRel(r) {
			continue
		}
		revAdj[r.To] = append(revAdj[r.To], r)
	}

	type queueItem struct {
		id    string
		depth int
	}
	visitedEntity := make(map[string]bool)
	var queue []queueItem

	if cq.EntityID != "" {
		if _, ok := entityByID[cq.EntityID]; ok {
			visitedEntity[cq.EntityID] = true
			queue = append(queue, queueItem{id: cq.EntityID, depth: 0})
		} else {
			res.Warnings = append(res.Warnings, fmt.Sprintf("entity %q not found", cq.EntityID))
		}
	}
	if cq.Repo != "" && cq.EntityID == "" {
		for id, e := range entityByID {
			if strings.EqualFold(e.Repo, cq.Repo) {
				visitedEntity[id] = true
				queue = append(queue, queueItem{id: id, depth: 0})
			}
		}
	}

	impactedRepoSet := make(map[string]bool)
	if cq.Repo != "" {
		impactedRepoSet[cq.Repo] = true
	}
	seenRel := make(map[string]bool)
	var entities []GraphEntity
	var rels []GraphRelation

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if e, ok := entityByID[cur.id]; ok {
			entities = append(entities, e)
			if e.Repo != "" {
				impactedRepoSet[e.Repo] = true
			}
		}
		if cur.depth >= cq.MaxHops {
			continue
		}
		for _, r := range revAdj[cur.id] {
			rk := relationKey(r)
			if !seenRel[rk] {
				seenRel[rk] = true
				rels = append(rels, r)
			}
			if !visitedEntity[r.From] {
				visitedEntity[r.From] = true
				queue = append(queue, queueItem{id: r.From, depth: cur.depth + 1})
			}
		}
	}

	revRepoDeps := make(map[string][]RepoDependency)
	for _, d := range g.Dependencies {
		if strings.TrimSpace(d.Repo) != "" && strings.TrimSpace(d.DependsOn) != "" {
			revRepoDeps[d.DependsOn] = append(revRepoDeps[d.DependsOn], d)
		}
	}
	type repoItem struct {
		repo  string
		depth int
	}
	repoQueue := make([]repoItem, 0, len(impactedRepoSet))
	for repo := range impactedRepoSet {
		repoQueue = append(repoQueue, repoItem{repo: repo, depth: 0})
	}
	sort.Slice(repoQueue, func(i, j int) bool { return repoQueue[i].repo < repoQueue[j].repo })

	for len(repoQueue) > 0 {
		cur := repoQueue[0]
		repoQueue = repoQueue[1:]
		if cur.depth >= cq.MaxHops {
			continue
		}
		for _, d := range revRepoDeps[cur.repo] {
			if !impactedRepoSet[d.Repo] {
				impactedRepoSet[d.Repo] = true
				repoQueue = append(repoQueue, repoItem{repo: d.Repo, depth: cur.depth + 1})
			}
			if d.Reason != "" {
				res.Warnings = append(res.Warnings, fmt.Sprintf("%s depends on %s (%s)", d.Repo, d.DependsOn, d.Reason))
			}
		}
	}

	sortEntities(entities)
	sortRelations(rels)
	impactedRepos := sortedKeys(impactedRepoSet)
	if len(impactedRepos) > 1 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("change impacts %d repositories", len(impactedRepos)))
	}
	sort.Strings(res.Warnings)

	res.Entities = entities
	res.Relations = rels
	res.ImpactedRepos = impactedRepos
	target := cq.EntityID
	if target == "" {
		target = cq.Repo
	}
	res.SummaryMarkdown = fmt.Sprintf("Impact of `%s` (max_hops=%d): %d impacted repos, %d entities, %d relations.",
		target, cq.MaxHops, len(impactedRepos), len(entities), len(rels))
	return res
}

// PlanStepsFromGraph resolves repository dependencies via graph and validates them into
// deterministic topological execution levels using ValidateAndSortDAG.
// Only dependencies whose endpoints are both in targetRepos are wired as step edges.
func PlanStepsFromGraph(ctx context.Context, graph CodeGraph, targetRepos []string) ([][]RepoStep, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(targetRepos))
	cleanRepos := make([]string, 0, len(targetRepos))
	for _, raw := range targetRepos {
		r := strings.TrimSpace(raw)
		if r == "" || seen[r] {
			continue
		}
		seen[r] = true
		cleanRepos = append(cleanRepos, r)
	}
	if len(cleanRepos) == 0 {
		return nil, nil
	}
	sort.Strings(cleanRepos)

	depsByRepo := make(map[string][]string, len(cleanRepos))
	if graph != nil {
		deps, err := graph.ResolveDependencies(ctx, cleanRepos)
		if err != nil {
			return nil, fmt.Errorf("resolve code graph dependencies: %w", err)
		}
		for _, d := range deps {
			repo := strings.TrimSpace(d.Repo)
			upstream := strings.TrimSpace(d.DependsOn)
			if seen[repo] && seen[upstream] {
				depsByRepo[repo] = append(depsByRepo[repo], upstream)
			}
		}
	}

	steps := make([]RepoStep, 0, len(cleanRepos))
	for _, repo := range cleanRepos {
		steps = append(steps, RepoStep{
			RepoPath:  repo,
			DependsOn: depsByRepo[repo],
		})
	}
	return ValidateAndSortDAG(steps)
}

func enforceResultLimits(res *GraphQueryResult, limit, maxBytes int) {
	if len(res.Entities) > limit {
		res.Entities = res.Entities[:limit]
		res.Truncated = true
	}
	if len(res.Relations) > limit {
		res.Relations = res.Relations[:limit]
		res.Truncated = true
	}
	if len(res.ImpactedRepos) > limit {
		res.ImpactedRepos = res.ImpactedRepos[:limit]
		res.Truncated = true
	}
	if maxBytes <= 0 {
		return
	}
	for serializedSize(*res) > maxBytes {
		res.Truncated = true
		switch {
		case len(res.Relations) > 0:
			res.Relations = res.Relations[:len(res.Relations)-1]
		case len(res.Entities) > 0:
			res.Entities = res.Entities[:len(res.Entities)-1]
		case len(res.Warnings) > 0:
			res.Warnings = res.Warnings[:len(res.Warnings)-1]
		case len(res.ImpactedRepos) > 0:
			res.ImpactedRepos = res.ImpactedRepos[:len(res.ImpactedRepos)-1]
		case len(res.SummaryMarkdown) > 128:
			res.SummaryMarkdown = res.SummaryMarkdown[:len(res.SummaryMarkdown)/2]
		default:
			res.SummaryMarkdown = ""
			res.Provenance = nil
			return
		}
	}
}

func serializedSize(res GraphQueryResult) int {
	b, err := json.Marshal(res)
	if err != nil {
		return 0
	}
	return len(b)
}

func cloneEntity(e GraphEntity) GraphEntity {
	out := e
	if e.Metadata != nil {
		out.Metadata = maps.Clone(e.Metadata)
	}
	return out
}

func entityMatchesQuery(e GraphEntity, needle string) bool {
	for _, field := range []string{e.ID, e.Name, e.Kind, e.Path, e.Repo} {
		if strings.Contains(strings.ToLower(field), needle) {
			return true
		}
	}
	for k, v := range e.Metadata {
		if strings.Contains(strings.ToLower(k), needle) || strings.Contains(strings.ToLower(v), needle) {
			return true
		}
	}
	return false
}

func buildLowerSet(items []string) map[string]bool {
	if len(items) == 0 {
		return nil
	}
	set := make(map[string]bool, len(items))
	for _, item := range items {
		if s := strings.ToLower(strings.TrimSpace(item)); s != "" {
			set[s] = true
		}
	}
	return set
}

func sortEntities(entities []GraphEntity) {
	sort.Slice(entities, func(i, j int) bool {
		if entities[i].ID != entities[j].ID {
			return entities[i].ID < entities[j].ID
		}
		return entities[i].Repo < entities[j].Repo
	})
}

func sortRelations(rels []GraphRelation) {
	sort.Slice(rels, func(i, j int) bool {
		if rels[i].From != rels[j].From {
			return rels[i].From < rels[j].From
		}
		if rels[i].To != rels[j].To {
			return rels[i].To < rels[j].To
		}
		if rels[i].Kind != rels[j].Kind {
			return rels[i].Kind < rels[j].Kind
		}
		return rels[i].Detail < rels[j].Detail
	})
}

func sortRepoDependencies(deps []RepoDependency) {
	sort.Slice(deps, func(i, j int) bool {
		if deps[i].Repo != deps[j].Repo {
			return deps[i].Repo < deps[j].Repo
		}
		return deps[i].DependsOn < deps[j].DependsOn
	})
}

func relationKey(r GraphRelation) string {
	return r.From + "\x00" + r.To + "\x00" + r.Kind + "\x00" + r.Detail
}

func sortedKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
