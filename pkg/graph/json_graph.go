package graph

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/divergedev/converge/pkg/converge"
	"golang.org/x/sync/singleflight"
)

const (
	// DefaultManifestKey is the default manifest object key.
	DefaultManifestKey = "manifest.json"
	// DefaultGlobalGraphKey is the default consolidated node-link graph object key.
	DefaultGlobalGraphKey = "global-graph.json"
	// DefaultTTL is the default manifest polling interval.
	DefaultTTL = 60 * time.Second
	// DefaultMaxObjectBytes caps graph object reads to protect memory.
	DefaultMaxObjectBytes int64 = 512 << 20
	// DefaultMaxManifestBytes caps manifest JSON reads.
	DefaultMaxManifestBytes int64 = 16 << 20
	// DefaultMaxSliceBytes caps serialized graph slices.
	DefaultMaxSliceBytes = 256 << 10
	// DefaultMaxSummaryBytes caps rendered Markdown summaries.
	DefaultMaxSummaryBytes = 3072
	// DefaultStaleThreshold marks graphs older than 24h as stale.
	DefaultStaleThreshold = 24 * time.Hour
	// DefaultMaxImpactHops bounds reverse-dependency traversal depth.
	DefaultMaxImpactHops = 2
	// defaultFailureBackoff avoids hammering upstream stores during outages.
	defaultFailureBackoff = 5 * time.Second
)

// ErrNotConfigured is returned when a JSONStoreGraph has no ByteStore configured.
var ErrNotConfigured = errors.New("code graph store is not configured")

// Metadata describes the version, provenance, and freshness of a loaded code graph snapshot.
type Metadata struct {
	Version       string    `json:"version,omitempty"`
	SourceKey     string    `json:"sourceKey,omitempty"`
	SHA256        string    `json:"sha256,omitempty"`
	GeneratedAt   time.Time `json:"generatedAt,omitempty"`
	Stale         bool      `json:"stale,omitempty"`
	NodeCount     int       `json:"nodeCount,omitempty"`
	EdgeCount     int       `json:"edgeCount,omitempty"`
	DegradedRepos []string  `json:"degradedRepos,omitempty"`
}

// ToMap formats Metadata as a string provenance map matching converge.GraphQueryResult.Provenance.
func (m Metadata) ToMap() map[string]string {
	out := make(map[string]string)
	if m.Version != "" {
		out["version"] = m.Version
	}
	if m.SourceKey != "" {
		out["source_key"] = m.SourceKey
	}
	if m.SHA256 != "" {
		out["sha256"] = m.SHA256
	}
	if !m.GeneratedAt.IsZero() {
		out["generated_at"] = m.GeneratedAt.UTC().Format(time.RFC3339)
	}
	out["stale"] = strconv.FormatBool(m.Stale)
	out["node_count"] = strconv.Itoa(m.NodeCount)
	out["edge_count"] = strconv.Itoa(m.EdgeCount)
	return out
}

// SliceRequest configures a bounded, optionally task-seeded slice of a repository subgraph.
type SliceRequest struct {
	RepoPath  string   `json:"repoPath"`
	BaseSHA   string   `json:"baseSha,omitempty"`
	MaxBytes  int      `json:"maxBytes,omitempty"`
	SeedPaths []string `json:"seedPaths,omitempty"`
	Query     string   `json:"query,omitempty"`
}

// SliceResult holds a serialized JSON subgraph slice, summary Markdown, provenance, and stats.
type SliceResult struct {
	JSON            []byte   `json:"json,omitempty"`
	SummaryMarkdown string   `json:"summaryMarkdown,omitempty"`
	Metadata        Metadata `json:"metadata"`
	Stats           SliceStats
}

// Node represents a symbol, file, route, RPC, contract, or table in a node-link code graph.
type Node struct {
	ID            string `json:"id"`
	Label         string `json:"label,omitempty"`
	Repo          string `json:"repo,omitempty"`
	LocalID       string `json:"local_id,omitempty"`
	SourceFile    string `json:"source_file,omitempty"`
	NodeKind      string `json:"node_kind,omitempty"`
	CommunityName string `json:"community_name,omitempty"`
}

// Link represents a directed edge between two nodes.
type Link struct {
	Source     string          `json:"source"`
	Target     string          `json:"target"`
	Relation   string          `json:"relation,omitempty"`
	Context    string          `json:"context,omitempty"`
	Confidence json.RawMessage `json:"confidence,omitempty"`
}

// GlobalGraph represents the consolidated node-link JSON graph payload.
type GlobalGraph struct {
	Nodes []Node `json:"nodes"`
	Links []Link `json:"links"`
}

// Manifest tracks graph state, commit SHAs, v1/v2 object keys, and SHA-256 digests.
type Manifest struct {
	Version       string            `json:"version,omitempty"`
	GeneratedAt   string            `json:"generated_at,omitempty"`
	GlobalSHA256  string            `json:"global_sha256,omitempty"`
	SnapshotKey   string            `json:"snapshot_key,omitempty"`
	DAGKey        string            `json:"dag_key,omitempty"`
	DAGSHA256     string            `json:"dag_sha256,omitempty"`
	TotalNodes    int               `json:"total_nodes,omitempty"`
	TotalEdges    int               `json:"total_edges,omitempty"`
	Repos         map[string]string `json:"repos,omitempty"`
	RepoPaths     map[string]string `json:"repo_paths,omitempty"`
	RepoRegions   map[string]string `json:"repo_regions,omitempty"`
	DegradedRepos []string          `json:"degraded_repos,omitempty"`
}

// RepoEdge describes a directed repository-level dependency where From depends on To.
// UnmarshalJSON accepts both generic {from, to, relation, weight, examples} and
// worker v2 {source_repo, target_repo, relation, count, sample_contexts} schemas.
type RepoEdge struct {
	From     string   `json:"from"`
	To       string   `json:"to"`
	Relation string   `json:"relation,omitempty"`
	Weight   int      `json:"weight,omitempty"`
	Examples []string `json:"examples,omitempty"`
}

// UnmarshalJSON accepts both generic and v2 repo-DAG edge field names.
func (e *RepoEdge) UnmarshalJSON(data []byte) error {
	var raw struct {
		From           string   `json:"from"`
		To             string   `json:"to"`
		SourceRepo     string   `json:"source_repo"`
		TargetRepo     string   `json:"target_repo"`
		Relation       string   `json:"relation"`
		Weight         int      `json:"weight"`
		Count          int      `json:"count"`
		Examples       []string `json:"examples"`
		SampleContexts []string `json:"sample_contexts"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	e.From = strings.TrimSpace(raw.From)
	if e.From == "" {
		e.From = strings.TrimSpace(raw.SourceRepo)
	}
	e.To = strings.TrimSpace(raw.To)
	if e.To == "" {
		e.To = strings.TrimSpace(raw.TargetRepo)
	}
	e.Relation = strings.TrimSpace(raw.Relation)
	e.Weight = raw.Weight
	if e.Weight == 0 {
		e.Weight = raw.Count
	}
	if len(raw.Examples) > 0 {
		e.Examples = raw.Examples
	} else {
		e.Examples = raw.SampleContexts
	}
	return nil
}

// TableLineage captures shared table/datastore writers and readers across repos.
type TableLineage struct {
	ID      string   `json:"id,omitempty"`
	Name    string   `json:"name,omitempty"`
	Table   string   `json:"table,omitempty"`
	Writers []string `json:"writers,omitempty"`
	Readers []string `json:"readers,omitempty"`
}

// MultiWriterWarning flags a table written by more than one repository or an undeclared writer.
// UnmarshalJSON accepts both {table, declared_writer, writers, message} and {table_id, name, writers}.
type MultiWriterWarning struct {
	TableID        string   `json:"table_id,omitempty"`
	Name           string   `json:"name,omitempty"`
	DeclaredWriter string   `json:"declared_writer,omitempty"`
	Writers        []string `json:"writers,omitempty"`
	Message        string   `json:"message,omitempty"`
}

// UnmarshalJSON accepts both generic and v2 multi-writer warning field names.
func (w *MultiWriterWarning) UnmarshalJSON(data []byte) error {
	var raw struct {
		TableID        string   `json:"table_id"`
		Table          string   `json:"table"`
		Name           string   `json:"name"`
		DeclaredWriter string   `json:"declared_writer"`
		Writers        []string `json:"writers"`
		Message        string   `json:"message"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	w.TableID = strings.TrimSpace(raw.TableID)
	w.Name = strings.TrimSpace(raw.Name)
	table := strings.TrimSpace(raw.Table)
	if w.TableID == "" && table != "" {
		w.TableID = "table:" + table
	}
	if w.Name == "" && table != "" {
		w.Name = table
	}
	if w.Name == "" {
		w.Name = strings.TrimPrefix(w.TableID, "table:")
	}
	w.DeclaredWriter = strings.TrimSpace(raw.DeclaredWriter)
	w.Writers = raw.Writers
	w.Message = strings.TrimSpace(raw.Message)
	return nil
}

// RepoDAG is an optional precomputed repository-level dependency graph.
type RepoDAG struct {
	Version             string               `json:"version,omitempty"`
	GeneratedAt         string               `json:"generated_at,omitempty"`
	GlobalSHA256        string               `json:"global_sha256,omitempty"`
	Edges               []RepoEdge           `json:"edges"`
	Tables              []TableLineage       `json:"tables,omitempty"`
	MultiWriterWarnings []MultiWriterWarning `json:"multi_writer_warnings,omitempty"`
}

// Snapshot holds an immutable, indexed knowledge graph snapshot suitable for lock-free reads.
type Snapshot struct {
	Manifest             Manifest
	DAG                  *RepoDAG
	SourceKey            string
	SHA256               string
	LoadedAt             time.Time
	GeneratedAt          time.Time
	Nodes                []Node
	Links                []Link
	NodesByID            map[string]Node
	NodesByRepo          map[string][]Node
	OutLinks             map[string][]Link
	InLinks              map[string][]Link
	CrossRepoLinksByRepo map[string][]Link
	Tables               map[string]*TableLineage
	MultiWriterWarnings  []MultiWriterWarning

	static      *converge.StaticCodeGraph
	repoAliases map[string][]string
}

// SnapshotStats reports telemetry passed to Config.OnLoad.
type SnapshotStats struct {
	SourceKey           string
	Version             string
	SHA256              string
	GeneratedAt         time.Time
	Nodes               int
	Links               int
	DAGLoaded           bool
	MultiWriterWarnings int
	Duration            time.Duration
}

// SliceStats reports telemetry for SliceRepo.
type SliceStats struct {
	PrimaryNodes      int
	KeptPrimaryNodes  int
	NeighborNodes     int
	KeptNeighborNodes int
	TotalLinks        int
	KeptLinks         int
	Bytes             int
	Truncated         bool
	Stale             bool
}

// Config configures a JSONStoreGraph.
type Config struct {
	Store          ByteStore
	ManifestKey    string
	GlobalGraphKey string
	TTL            time.Duration
	FailureBackoff time.Duration
	StaleThreshold time.Duration
	MaxObjectBytes int64
	Now            func() time.Time
	OnLoad         func(SnapshotStats)
	OnError        func(stage string, err error)
	OnSlice        func(repo string, stats SliceStats)
	// OnRefresh reports cache refresh outcomes ("hit", "updated", "error").
	OnRefresh func(result string)
}

// JSONStoreGraph implements converge.CodeGraph backed by a manifest-polled ByteStore.
type JSONStoreGraph struct {
	store          ByteStore
	manifestKey    string
	globalGraphKey string
	ttl            time.Duration
	failureBackoff time.Duration
	staleThreshold time.Duration
	maxObjectBytes int64
	now            func() time.Time
	onLoad         func(SnapshotStats)
	onError        func(stage string, err error)
	onSlice        func(repo string, stats SliceStats)
	onRefresh      func(result string)

	snap  atomic.Pointer[Snapshot]
	group singleflight.Group

	pollMu      sync.Mutex
	lastChecked time.Time
	lastFailed  bool
}

var _ converge.CodeGraph = (*JSONStoreGraph)(nil)

// NewJSONStoreGraph constructs a JSONStoreGraph. If cfg.Store is nil, calls return ErrNotConfigured.
func NewJSONStoreGraph(cfg Config) *JSONStoreGraph {
	manifestKey := strings.TrimLeft(strings.TrimSpace(cfg.ManifestKey), "/")
	if manifestKey == "" {
		manifestKey = DefaultManifestKey
	}
	globalKey := strings.TrimLeft(strings.TrimSpace(cfg.GlobalGraphKey), "/")
	if globalKey == "" {
		globalKey = DefaultGlobalGraphKey
	}
	ttl := cfg.TTL
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	backoff := cfg.FailureBackoff
	if backoff <= 0 {
		backoff = defaultFailureBackoff
	}
	if backoff > ttl {
		backoff = ttl
	}
	stale := cfg.StaleThreshold
	if stale <= 0 {
		stale = DefaultStaleThreshold
	}
	maxObj := cfg.MaxObjectBytes
	if maxObj <= 0 {
		maxObj = DefaultMaxObjectBytes
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &JSONStoreGraph{
		store:          cfg.Store,
		manifestKey:    manifestKey,
		globalGraphKey: globalKey,
		ttl:            ttl,
		failureBackoff: backoff,
		staleThreshold: stale,
		maxObjectBytes: maxObj,
		now:            nowFn,
		onLoad:         cfg.OnLoad,
		onError:        cfg.OnError,
		onSlice:        cfg.OnSlice,
		onRefresh:      cfg.OnRefresh,
	}
}

// Get returns the current cached Snapshot, polling the manifest when TTL has elapsed.
func (g *JSONStoreGraph) Get(ctx context.Context) (*Snapshot, error) {
	if g == nil || g.store == nil {
		return nil, ErrNotConfigured
	}
	now := g.now().UTC()
	cur := g.snap.Load()
	if cur != nil && !g.shouldPoll(now) {
		g.emitRefresh("hit")
		return cur, nil
	}
	if cur == nil && g.inFailureBackoff(now) {
		return nil, errors.New("code graph temporarily unavailable (in failure backoff)")
	}
	v, err, _ := g.group.Do("refresh", func() (any, error) {
		nowInner := g.now().UTC()
		curInner := g.snap.Load()
		if curInner != nil && !g.shouldPoll(nowInner) {
			g.emitRefresh("hit")
			return curInner, nil
		}
		refreshed, refreshErr := g.refresh(ctx, curInner, nowInner)
		g.pollMu.Lock()
		g.lastChecked = g.now().UTC()
		g.lastFailed = refreshErr != nil
		g.pollMu.Unlock()
		if refreshErr != nil {
			g.emitRefresh("error")
			if curInner != nil {
				return curInner, nil
			}
			return nil, refreshErr
		}
		if curInner != nil && refreshed.SHA256 == curInner.SHA256 && refreshed.SourceKey == curInner.SourceKey {
			g.emitRefresh("hit")
		} else {
			g.emitRefresh("updated")
		}
		return refreshed, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*Snapshot), nil
}

func (g *JSONStoreGraph) shouldPoll(now time.Time) bool {
	g.pollMu.Lock()
	defer g.pollMu.Unlock()
	if g.lastChecked.IsZero() {
		return true
	}
	interval := g.ttl
	if g.lastFailed {
		interval = g.failureBackoff
	}
	return now.Sub(g.lastChecked) >= interval
}

func (g *JSONStoreGraph) inFailureBackoff(now time.Time) bool {
	g.pollMu.Lock()
	defer g.pollMu.Unlock()
	return g.lastFailed && !g.lastChecked.IsZero() && now.Sub(g.lastChecked) < g.failureBackoff
}

func (g *JSONStoreGraph) emitError(stage string, err error) {
	if g.onError != nil && err != nil {
		g.onError(stage, err)
	}
}

func (g *JSONStoreGraph) emitRefresh(result string) {
	if g.onRefresh != nil {
		g.onRefresh(result)
	}
}

func (g *JSONStoreGraph) refresh(ctx context.Context, current *Snapshot, now time.Time) (*Snapshot, error) {
	start := g.now()
	var manifest Manifest
	manifestFound := false

	rawManifest, err := g.readObject(ctx, g.manifestKey, DefaultMaxManifestBytes)
	if err != nil {
		if !errors.Is(err, ErrNotFound) {
			g.emitError("manifest", err)
			return nil, fmt.Errorf("fetch manifest %q: %w", g.manifestKey, err)
		}
	} else {
		if err := json.Unmarshal(rawManifest, &manifest); err != nil {
			g.emitError("manifest_decode", err)
			return nil, fmt.Errorf("decode manifest %q: %w", g.manifestKey, err)
		}
		manifestFound = true
	}

	sourceKey := strings.TrimLeft(strings.TrimSpace(manifest.SnapshotKey), "/")
	if sourceKey == "" {
		sourceKey = g.globalGraphKey
	}
	expectedSHA := strings.ToLower(strings.TrimSpace(manifest.GlobalSHA256))

	if manifestFound && current != nil && expectedSHA != "" &&
		strings.EqualFold(current.SHA256, expectedSHA) &&
		current.SourceKey == sourceKey {
		return current, nil
	}

	rawGraph, err := g.readObject(ctx, sourceKey, g.maxObjectBytes)
	if err != nil && sourceKey != g.globalGraphKey && errors.Is(err, ErrNotFound) {
		sourceKey = g.globalGraphKey
		rawGraph, err = g.readObject(ctx, sourceKey, g.maxObjectBytes)
	}
	if err != nil {
		g.emitError("graph", err)
		return nil, fmt.Errorf("fetch graph %q: %w", sourceKey, err)
	}

	sum := sha256.Sum256(rawGraph)
	actualSHA := hex.EncodeToString(sum[:])
	if expectedSHA != "" && !strings.EqualFold(actualSHA, expectedSHA) {
		mismatchErr := fmt.Errorf("graph sha256 mismatch for %q: got %s, manifest expects %s", sourceKey, actualSHA, expectedSHA)
		g.emitError("sha256_verify", mismatchErr)
		return nil, mismatchErr
	}

	var parsed GlobalGraph
	if err := json.Unmarshal(rawGraph, &parsed); err != nil {
		g.emitError("graph_decode", err)
		return nil, fmt.Errorf("decode graph %q: %w", sourceKey, err)
	}

	var dag *RepoDAG
	if dagKey := strings.TrimLeft(strings.TrimSpace(manifest.DAGKey), "/"); dagKey != "" {
		rawDAG, dagErr := g.readObject(ctx, dagKey, DefaultMaxManifestBytes)
		if dagErr != nil {
			if !errors.Is(dagErr, ErrNotFound) {
				g.emitError("dag", dagErr)
			}
		} else {
			if expectedDAGSHA := strings.ToLower(strings.TrimSpace(manifest.DAGSHA256)); expectedDAGSHA != "" {
				dagSum := sha256.Sum256(rawDAG)
				actualDAGSHA := hex.EncodeToString(dagSum[:])
				if !strings.EqualFold(actualDAGSHA, expectedDAGSHA) {
					g.emitError("dag_sha256_verify", fmt.Errorf("dag sha256 mismatch: got %s, manifest %s", actualDAGSHA, expectedDAGSHA))
					rawDAG = nil
				}
			}
			if len(rawDAG) > 0 {
				var parsedDAG RepoDAG
				if err := json.Unmarshal(rawDAG, &parsedDAG); err != nil {
					g.emitError("dag_decode", err)
				} else {
					dag = &parsedDAG
				}
			}
		}
	}

	snap := BuildSnapshot(parsed, manifest, dag, sourceKey, actualSHA, now)
	g.snap.Store(snap)

	if g.onLoad != nil {
		genAt := snap.GeneratedAt
		if genAt.IsZero() {
			genAt = snap.LoadedAt
		}
		g.onLoad(SnapshotStats{
			SourceKey:           sourceKey,
			Version:             manifest.Version,
			SHA256:              actualSHA,
			GeneratedAt:         genAt,
			Nodes:               len(snap.Nodes),
			Links:               len(snap.Links),
			DAGLoaded:           dag != nil,
			MultiWriterWarnings: len(snap.MultiWriterWarnings),
			Duration:            g.now().Sub(start),
		})
	}
	return snap, nil
}

func (g *JSONStoreGraph) readObject(ctx context.Context, key string, limit int64) ([]byte, error) {
	rc, err := g.store.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	data, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("object %q exceeds max size %d bytes", key, limit)
	}
	return data, nil
}

// BuildSnapshot constructs an immutable, indexed Snapshot from a GlobalGraph, Manifest, and optional RepoDAG.
func BuildSnapshot(gg GlobalGraph, manifest Manifest, dag *RepoDAG, sourceKey, sha256Hex string, loadedAt time.Time) *Snapshot {
	snap := &Snapshot{
		Manifest:             manifest,
		DAG:                  dag,
		SourceKey:            sourceKey,
		SHA256:               strings.ToLower(strings.TrimSpace(sha256Hex)),
		LoadedAt:             loadedAt.UTC(),
		Nodes:                make([]Node, 0, len(gg.Nodes)),
		Links:                make([]Link, 0, len(gg.Links)),
		NodesByID:            make(map[string]Node, len(gg.Nodes)),
		NodesByRepo:          make(map[string][]Node),
		OutLinks:             make(map[string][]Link),
		InLinks:              make(map[string][]Link),
		CrossRepoLinksByRepo: make(map[string][]Link),
		Tables:               make(map[string]*TableLineage),
		repoAliases:          make(map[string][]string),
	}
	if ts := strings.TrimSpace(manifest.GeneratedAt); ts != "" {
		if t, err := time.Parse(time.RFC3339, ts); err == nil {
			snap.GeneratedAt = t.UTC()
		}
	}
	if snap.GeneratedAt.IsZero() && dag != nil && strings.TrimSpace(dag.GeneratedAt) != "" {
		if t, err := time.Parse(time.RFC3339, strings.TrimSpace(dag.GeneratedAt)); err == nil {
			snap.GeneratedAt = t.UTC()
		}
	}

	aliasSeen := make(map[string]map[string]bool)
	recordRepoAlias := func(canon string) {
		if canon == "" {
			return
		}
		base := strings.ToLower(path.Base(canon))
		if aliasSeen[base] == nil {
			aliasSeen[base] = make(map[string]bool)
		}
		if !aliasSeen[base][canon] {
			aliasSeen[base][canon] = true
			snap.repoAliases[base] = append(snap.repoAliases[base], canon)
		}
	}

	for _, n := range gg.Nodes {
		id := strings.TrimSpace(n.ID)
		if id == "" {
			continue
		}
		n.ID = id
		snap.Nodes = append(snap.Nodes, n)
		snap.NodesByID[id] = n
		repoKey := effectiveRepoKey(id, n)
		if repoKey != "" {
			snap.NodesByRepo[repoKey] = append(snap.NodesByRepo[repoKey], n)
			recordRepoAlias(repoKey)
		}
		if isTableNode(id, n) {
			name := strings.TrimPrefix(id, "table:")
			if name == "" {
				name = n.Label
			}
			if snap.Tables[id] == nil {
				snap.Tables[id] = &TableLineage{ID: id, Name: name}
			}
		}
	}

	tableWriters := make(map[string]map[string]bool)
	tableReaders := make(map[string]map[string]bool)
	for _, l := range gg.Links {
		src := strings.TrimSpace(l.Source)
		dst := strings.TrimSpace(l.Target)
		if src == "" || dst == "" {
			continue
		}
		l.Source = src
		l.Target = dst
		snap.Links = append(snap.Links, l)
		snap.OutLinks[src] = append(snap.OutLinks[src], l)
		snap.InLinks[dst] = append(snap.InLinks[dst], l)

		srcNode := snap.NodesByID[src]
		dstNode := snap.NodesByID[dst]
		srcRepo := effectiveRepoKey(src, srcNode)
		dstRepo := effectiveRepoKey(dst, dstNode)

		if srcRepo != "" && dstRepo != "" && !sameRepo(srcRepo, dstRepo) {
			snap.CrossRepoLinksByRepo[srcRepo] = append(snap.CrossRepoLinksByRepo[srcRepo], l)
			snap.CrossRepoLinksByRepo[dstRepo] = append(snap.CrossRepoLinksByRepo[dstRepo], l)
		}

		rel := strings.ToLower(strings.TrimSpace(l.Relation))
		if isTableNode(dst, dstNode) && srcRepo != "" {
			if snap.Tables[dst] == nil {
				snap.Tables[dst] = &TableLineage{ID: dst, Name: strings.TrimPrefix(dst, "table:")}
			}
			if rel == "writes_table" {
				if tableWriters[dst] == nil {
					tableWriters[dst] = make(map[string]bool)
				}
				tableWriters[dst][srcRepo] = true
			} else if rel == "reads_table" {
				if tableReaders[dst] == nil {
					tableReaders[dst] = make(map[string]bool)
				}
				tableReaders[dst][srcRepo] = true
			}
		}
	}

	if dag != nil {
		for _, t := range dag.Tables {
			name := strings.TrimSpace(t.Table)
			if name == "" {
				name = strings.TrimSpace(t.Name)
			}
			id := strings.TrimSpace(t.ID)
			if id == "" && name != "" {
				id = "table:" + name
			}
			if id == "" {
				continue
			}
			entry := snap.Tables[id]
			if entry == nil {
				entry = &TableLineage{ID: id, Name: name}
				snap.Tables[id] = entry
			}
			for _, w := range t.Writers {
				if tableWriters[id] == nil {
					tableWriters[id] = make(map[string]bool)
				}
				tableWriters[id][normalizeRepo(w)] = true
			}
			for _, r := range t.Readers {
				if tableReaders[id] == nil {
					tableReaders[id] = make(map[string]bool)
				}
				tableReaders[id][normalizeRepo(r)] = true
			}
		}
	}

	for id, entry := range snap.Tables {
		entry.Writers = sortedSetKeys(tableWriters[id])
		entry.Readers = sortedSetKeys(tableReaders[id])
	}

	if dag != nil && len(dag.MultiWriterWarnings) > 0 {
		snap.MultiWriterWarnings = append([]MultiWriterWarning(nil), dag.MultiWriterWarnings...)
	} else {
		for id, entry := range snap.Tables {
			if len(entry.Writers) > 1 {
				snap.MultiWriterWarnings = append(snap.MultiWriterWarnings, MultiWriterWarning{
					TableID: id,
					Name:    entry.Name,
					Writers: entry.Writers,
					Message: fmt.Sprintf("multiple repositories write to table %s: %s", entry.Name, strings.Join(entry.Writers, ", ")),
				})
			}
		}
	}
	sort.Slice(snap.MultiWriterWarnings, func(i, j int) bool {
		return snap.MultiWriterWarnings[i].Name < snap.MultiWriterWarnings[j].Name
	})

	entities := make([]converge.GraphEntity, 0, len(snap.Nodes))
	for _, n := range snap.Nodes {
		kind := strings.TrimSpace(n.NodeKind)
		if kind == "" {
			kind = "symbol"
		}
		meta := make(map[string]string)
		if n.CommunityName != "" {
			meta["community"] = n.CommunityName
		}
		if len(meta) == 0 {
			meta = nil
		}
		entities = append(entities, converge.GraphEntity{
			ID:       n.ID,
			Kind:     kind,
			Repo:     effectiveRepoKey(n.ID, n),
			Name:     n.Label,
			Path:     n.SourceFile,
			Metadata: meta,
		})
	}
	relations := make([]converge.GraphRelation, 0, len(snap.Links))
	for _, l := range snap.Links {
		relations = append(relations, converge.GraphRelation{
			From:   l.Source,
			To:     l.Target,
			Kind:   l.Relation,
			Detail: l.Context,
		})
	}
	var deps []converge.RepoDependency
	for _, e := range snap.allDependencyEdges() {
		deps = append(deps, converge.RepoDependency{
			Repo:      e.From,
			DependsOn: e.To,
			Reason:    e.Relation,
		})
	}
	snap.static = converge.NewStaticCodeGraph(entities, relations, deps)
	snap.static.Provenance = snap.metadata(loadedAt.UTC(), DefaultStaleThreshold).ToMap()

	return snap
}

// ResolveDependencies implements converge.CodeGraph.
func (g *JSONStoreGraph) ResolveDependencies(ctx context.Context, repos []string) ([]converge.RepoDependency, error) {
	snap, err := g.Get(ctx)
	if err != nil {
		return nil, err
	}
	return snap.ResolveDependencies(repos), nil
}

// Query implements converge.CodeGraph over the cached immutable Snapshot.
func (g *JSONStoreGraph) Query(ctx context.Context, q converge.GraphQuery) (converge.GraphQueryResult, error) {
	snap, err := g.Get(ctx)
	if err != nil {
		return converge.GraphQueryResult{}, err
	}
	now := g.now().UTC()
	res, err := snap.static.Query(ctx, q)
	if err != nil {
		return converge.GraphQueryResult{}, err
	}
	res.Provenance = snap.metadata(now, g.staleThreshold).ToMap()
	if q.Kind == converge.GraphQuerySummary || q.Kind == "" || q.Kind == converge.GraphQueryImpact {
		for _, w := range snap.warningsForRepo(q.Repo) {
			res.Warnings = append(res.Warnings, w)
		}
		if q.Repo != "" && q.Kind == converge.GraphQuerySummary {
			if rich := BuildSummaryMarkdown(snap, q.Repo, "", now, g.staleThreshold, q.Clamp().MaxBytes); rich != "" {
				res.SummaryMarkdown = rich
			}
		}
		if q.Kind == converge.GraphQueryImpact && q.Repo != "" {
			impSet := make(map[string]bool)
			for _, r := range res.ImpactedRepos {
				impSet[r] = true
			}
			for _, r := range snap.ImpactedRepos(q.Repo, q.Clamp().MaxHops) {
				impSet[r] = true
			}
			res.ImpactedRepos = sortedSetKeys(impSet)
		}
	}
	return res, nil
}

// ImpactedRepos returns downstream repositories that transitively depend on repoPath.
func (g *JSONStoreGraph) ImpactedRepos(ctx context.Context, repoPath string, maxHops int) ([]string, error) {
	snap, err := g.Get(ctx)
	if err != nil {
		return nil, err
	}
	return snap.ImpactedRepos(repoPath, maxHops), nil
}

// Metadata returns provenance and freshness metadata for the current cached Snapshot.
func (g *JSONStoreGraph) Metadata(ctx context.Context) (Metadata, error) {
	snap, err := g.Get(ctx)
	if err != nil {
		return Metadata{}, err
	}
	return snap.metadata(g.now().UTC(), g.staleThreshold), nil
}

// SliceRepo returns a bounded, deterministic, optionally task-seeded subgraph slice.
func (g *JSONStoreGraph) SliceRepo(ctx context.Context, req SliceRequest) (SliceResult, error) {
	snap, err := g.Get(ctx)
	if err != nil {
		return SliceResult{}, err
	}
	now := g.now().UTC()
	encoded, stats, err := snap.SliceRepo(req)
	if err != nil {
		return SliceResult{}, err
	}
	stats.Stale = snap.isStale(now, g.staleThreshold)
	if g.onSlice != nil {
		g.onSlice(req.RepoPath, stats)
	}
	return SliceResult{
		JSON:            encoded,
		SummaryMarkdown: BuildSummaryMarkdown(snap, req.RepoPath, req.BaseSHA, now, g.staleThreshold, DefaultMaxSummaryBytes),
		Metadata:        snap.metadata(now, g.staleThreshold),
		Stats:           stats,
	}, nil
}

// SummaryMarkdown returns a compact Markdown architectural summary for repoPath.
func (g *JSONStoreGraph) SummaryMarkdown(ctx context.Context, repoPath, baseSHA string, maxBytes int) string {
	snap, err := g.Get(ctx)
	if err != nil {
		return ""
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxSummaryBytes
	}
	return BuildSummaryMarkdown(snap, repoPath, baseSHA, g.now().UTC(), g.staleThreshold, maxBytes)
}

func (s *Snapshot) metadata(now time.Time, threshold time.Duration) Metadata {
	return Metadata{
		Version:       s.Manifest.Version,
		SourceKey:     s.SourceKey,
		SHA256:        s.SHA256,
		GeneratedAt:   s.GeneratedAt,
		Stale:         s.isStale(now, threshold),
		NodeCount:     len(s.Nodes),
		EdgeCount:     len(s.Links),
		DegradedRepos: append([]string(nil), s.Manifest.DegradedRepos...),
	}
}

func (s *Snapshot) isStale(now time.Time, threshold time.Duration) bool {
	if s.GeneratedAt.IsZero() || threshold <= 0 {
		return false
	}
	return now.Sub(s.GeneratedAt) > threshold
}

func (s *Snapshot) warningsForRepo(repoPath string) []string {
	var out []string
	trimmed := normalizeRepo(repoPath)
	for _, w := range s.MultiWriterWarnings {
		include := trimmed == ""
		if !include {
			for _, writer := range w.Writers {
				if sameRepo(writer, trimmed) || sameRepo(w.DeclaredWriter, trimmed) {
					include = true
					break
				}
			}
		}
		if include {
			msg := w.Message
			if msg == "" {
				msg = fmt.Sprintf("table %s has multiple writers: %s", w.Name, strings.Join(w.Writers, ", "))
			}
			out = append(out, msg)
		}
	}
	return out
}

// ResolveDependencies resolves directed cross-repo dependencies restricted to targetRepos.
func (s *Snapshot) ResolveDependencies(targetRepos []string) []converge.RepoDependency {
	targets := make([]string, 0, len(targetRepos))
	seenTarget := make(map[string]bool, len(targetRepos))
	for _, r := range targetRepos {
		norm := normalizeRepo(r)
		if norm == "" || seenTarget[norm] {
			continue
		}
		seenTarget[norm] = true
		targets = append(targets, norm)
	}
	edgeMap := make(map[string]converge.RepoDependency)
	for _, e := range s.allDependencyEdges() {
		var from, to string
		if len(targets) == 0 {
			from, to = e.From, e.To
		} else {
			from = matchTargetRepo(e.From, targets)
			to = matchTargetRepo(e.To, targets)
		}
		if from == "" || to == "" || from == to {
			continue
		}
		key := from + "\x00" + to
		if _, exists := edgeMap[key]; !exists {
			edgeMap[key] = converge.RepoDependency{
				Repo:      from,
				DependsOn: to,
				Reason:    e.Relation,
			}
		}
	}
	out := make([]converge.RepoDependency, 0, len(edgeMap))
	for _, d := range edgeMap {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Repo != out[j].Repo {
			return out[i].Repo < out[j].Repo
		}
		return out[i].DependsOn < out[j].DependsOn
	})
	return out
}

// SliceRepo extracts a bounded, deterministic, task-seeded subgraph for req.RepoPath.
func (s *Snapshot) SliceRepo(req SliceRequest) ([]byte, SliceStats, error) {
	maxBytes := req.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxSliceBytes
	}
	trimmedRepo := normalizeRepo(req.RepoPath)
	repoTag := path.Base(trimmedRepo)
	if trimmedRepo == "" || repoTag == "." || repoTag == "/" {
		return []byte(`{"nodes":[],"links":[]}`), SliceStats{}, nil
	}

	primaryNodes, primaryIDs := s.matchingNodes(trimmedRepo, repoTag)
	if len(primaryNodes) == 0 {
		return []byte(`{"nodes":[],"links":[]}`), SliceStats{}, nil
	}

	seedTokens := buildSeedTokens(req.SeedPaths, req.Query)
	seededIDs := make(map[string]bool)
	if len(seedTokens) > 0 {
		for _, n := range primaryNodes {
			if nodeMatchesSeeds(n, seedTokens) {
				seededIDs[n.ID] = true
			}
		}
	}

	neighborIDs := make(map[string]bool)
	seededNeighborIDs := make(map[string]bool)
	linkMap := make(map[string]Link)
	for _, n := range primaryNodes {
		for _, l := range s.OutLinks[n.ID] {
			linkMap[linkDedupKey(l)] = l
			if !primaryIDs[l.Target] {
				neighborIDs[l.Target] = true
				if seededIDs[n.ID] {
					seededNeighborIDs[l.Target] = true
				}
			}
		}
		for _, l := range s.InLinks[n.ID] {
			linkMap[linkDedupKey(l)] = l
			if !primaryIDs[l.Source] {
				neighborIDs[l.Source] = true
				if seededIDs[n.ID] {
					seededNeighborIDs[l.Source] = true
				}
			}
		}
	}

	allLinks := make([]Link, 0, len(linkMap))
	for _, l := range linkMap {
		allLinks = append(allLinks, l)
	}
	sortLinks(allLinks)

	nodePriority := func(n Node) int {
		if seededIDs[n.ID] {
			return 0
		}
		if isSharedContractOrTableNode(n.ID, n) {
			return 1
		}
		return 2
	}
	sort.Slice(primaryNodes, func(i, j int) bool {
		pi, pj := nodePriority(primaryNodes[i]), nodePriority(primaryNodes[j])
		if pi != pj {
			return pi < pj
		}
		return primaryNodes[i].ID < primaryNodes[j].ID
	})

	neighborNodes := make([]Node, 0, len(neighborIDs))
	for id := range neighborIDs {
		neighborNodes = append(neighborNodes, nodeOrStub(id, s.NodesByID))
	}
	neighborPriority := func(n Node) int {
		if seededNeighborIDs[n.ID] {
			return 0
		}
		if isSharedContractOrTableNode(n.ID, n) {
			return 1
		}
		return 2
	}
	sort.Slice(neighborNodes, func(i, j int) bool {
		pi, pj := neighborPriority(neighborNodes[i]), neighborPriority(neighborNodes[j])
		if pi != pj {
			return pi < pj
		}
		return neighborNodes[i].ID < neighborNodes[j].ID
	})

	return encodeBoundedGraph(primaryNodes, neighborNodes, allLinks, maxBytes)
}

func buildSeedTokens(seedPaths []string, query string) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(tok string) {
		t := strings.ToLower(strings.TrimSpace(tok))
		if len(t) < 2 || seen[t] {
			return
		}
		seen[t] = true
		out = append(out, t)
	}
	for _, p := range seedPaths {
		norm := strings.Trim(strings.ReplaceAll(strings.TrimSpace(p), "\\", "/"), "/")
		if norm == "" {
			continue
		}
		add(norm)
		add(path.Base(norm))
	}
	for _, field := range strings.FieldsFunc(query, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == ',' || r == ';' || r == '(' || r == ')' || r == ':' || r == '"' || r == '\''
	}) {
		if len(field) >= 4 {
			add(field)
		}
	}
	return out
}

func nodeMatchesSeeds(n Node, tokens []string) bool {
	haystack := strings.ToLower(n.ID + " " + n.Label + " " + n.SourceFile + " " + n.LocalID)
	for _, tok := range tokens {
		if strings.Contains(haystack, tok) {
			return true
		}
	}
	return false
}

func encodeBoundedGraph(primaryNodes, neighborNodes []Node, links []Link, maxBytes int) ([]byte, SliceStats, error) {
	stats := SliceStats{
		PrimaryNodes:  len(primaryNodes),
		NeighborNodes: len(neighborNodes),
		TotalLinks:    len(links),
	}
	allNodes := make([]Node, 0, len(primaryNodes)+len(neighborNodes))
	allNodes = append(allNodes, primaryNodes...)
	allNodes = append(allNodes, neighborNodes...)
	if encoded, ok, err := marshalWithinLimit(allNodes, links, maxBytes); err != nil {
		return nil, stats, err
	} else if ok {
		stats.KeptPrimaryNodes = len(primaryNodes)
		stats.KeptNeighborNodes = len(neighborNodes)
		stats.KeptLinks = len(links)
		stats.Bytes = len(encoded)
		return encoded, stats, nil
	}
	stats.Truncated = true

	if len(neighborNodes) > 0 {
		best := sort.Search(len(neighborNodes)+1, func(k int) bool {
			nodes, filtered := buildCandidate(primaryNodes, neighborNodes[:k], links)
			_, fits, _ := marshalWithinLimit(nodes, filtered, maxBytes)
			return !fits
		})
		if best > 0 {
			nodes, filtered := buildCandidate(primaryNodes, neighborNodes[:best-1], links)
			if encoded, ok, err := marshalWithinLimit(nodes, filtered, maxBytes); err == nil && ok {
				stats.KeptPrimaryNodes = len(primaryNodes)
				stats.KeptNeighborNodes = best - 1
				stats.KeptLinks = len(filtered)
				stats.Bytes = len(encoded)
				return encoded, stats, nil
			}
		}
	}

	_, primaryLinks := buildCandidate(primaryNodes, nil, links)
	if len(primaryLinks) > 0 {
		bestLinks := sort.Search(len(primaryLinks)+1, func(k int) bool {
			_, fits, _ := marshalWithinLimit(primaryNodes, primaryLinks[:k], maxBytes)
			return !fits
		})
		if bestLinks > 0 {
			if encoded, ok, err := marshalWithinLimit(primaryNodes, primaryLinks[:bestLinks-1], maxBytes); err == nil && ok {
				stats.KeptPrimaryNodes = len(primaryNodes)
				stats.KeptLinks = bestLinks - 1
				stats.Bytes = len(encoded)
				return encoded, stats, nil
			}
		}
	}

	bestPrimary := sort.Search(len(primaryNodes)+1, func(k int) bool {
		_, fits, _ := marshalWithinLimit(primaryNodes[:k], nil, maxBytes)
		return !fits
	})
	if bestPrimary > 0 {
		if encoded, ok, err := marshalWithinLimit(primaryNodes[:bestPrimary-1], nil, maxBytes); err == nil && ok {
			stats.KeptPrimaryNodes = bestPrimary - 1
			stats.Bytes = len(encoded)
			return encoded, stats, nil
		}
	}

	empty := []byte(`{"nodes":[],"links":[]}`)
	stats.Bytes = len(empty)
	return empty, stats, nil
}

// ImpactedRepos returns downstream repositories that transitively depend on repoPath.
func (s *Snapshot) ImpactedRepos(repoPath string, maxHops int) []string {
	if maxHops <= 0 {
		maxHops = DefaultMaxImpactHops
	}
	target := strings.ToLower(normalizeRepo(repoPath))
	targetBase := strings.ToLower(path.Base(target))
	if target == "" {
		return nil
	}
	revDeps := make(map[string][]string)
	for _, e := range s.allDependencyEdges() {
		from := strings.ToLower(normalizeRepo(e.From))
		to := strings.ToLower(normalizeRepo(e.To))
		if from == "" || to == "" || from == to {
			continue
		}
		revDeps[to] = append(revDeps[to], from)
	}

	type queueItem struct {
		repo string
		hop  int
	}
	visited := map[string]bool{target: true, targetBase: true}
	var queue []queueItem
	for _, seed := range s.matchingEdgeKeys(revDeps, target, targetBase) {
		queue = append(queue, queueItem{repo: seed, hop: 0})
		visited[seed] = true
	}
	impacted := make(map[string]bool)
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur.hop >= maxHops {
			continue
		}
		for _, dep := range revDeps[cur.repo] {
			if visited[dep] {
				continue
			}
			visited[dep] = true
			impacted[dep] = true
			queue = append(queue, queueItem{repo: dep, hop: cur.hop + 1})
		}
	}
	return sortedSetKeys(impacted)
}

// BuildSummaryMarkdown renders a compact, deterministic Markdown summary of a repo's graph context.
func BuildSummaryMarkdown(snap *Snapshot, repoPath, baseSHA string, now time.Time, staleThreshold time.Duration, maxBytes int) string {
	if snap == nil {
		return ""
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxSummaryBytes
	}
	trimmed := normalizeRepo(repoPath)
	repoTag := path.Base(trimmed)
	var b strings.Builder

	fmt.Fprintf(&b, "# Code Graph Summary: `%s`\n\n", trimmed)
	if !snap.GeneratedAt.IsZero() {
		fmt.Fprintf(&b, "- Snapshot: `%s` (generated %s)\n", shortSHA(snap.SHA256), snap.GeneratedAt.Format(time.RFC3339))
	} else if snap.SHA256 != "" {
		fmt.Fprintf(&b, "- Snapshot: `%s`\n", shortSHA(snap.SHA256))
	}
	if indexedSHA := snap.Manifest.Repos[repoTag]; indexedSHA != "" {
		if baseSHA != "" && !strings.EqualFold(indexedSHA, baseSHA) {
			fmt.Fprintf(&b, "- WARNING: indexed commit `%s` differs from workspace base `%s` (graph may lag recent changes).\n", shortSHA(indexedSHA), shortSHA(baseSHA))
		} else {
			fmt.Fprintf(&b, "- Indexed commit: `%s`\n", shortSHA(indexedSHA))
		}
	}
	if snap.isStale(now, staleThreshold) {
		fmt.Fprintf(&b, "- WARNING: graph snapshot is stale (>%s old).\n", staleThreshold)
	}

	upstream, downstream := snap.repoRelations(trimmed)
	if len(upstream) > 0 {
		b.WriteString("\n## Depends On (Upstream)\n")
		for _, e := range upstream {
			fmt.Fprintf(&b, "- `%s` (%s)\n", e.To, e.Relation)
		}
	}
	if len(downstream) > 0 {
		b.WriteString("\n## Depended On By (Downstream)\n")
		for _, e := range downstream {
			fmt.Fprintf(&b, "- `%s` (%s)\n", e.From, e.Relation)
		}
	}

	impacted := snap.ImpactedRepos(trimmed, DefaultMaxImpactHops)
	if len(impacted) > 0 {
		fmt.Fprintf(&b, "\n## Blast Radius (up to %d hops)\n- %s\n", DefaultMaxImpactHops, strings.Join(impacted, ", "))
	}

	tables := snap.tablesForRepo(trimmed)
	if len(tables) > 0 {
		b.WriteString("\n## Data Lineage & Ownership\n")
		for _, t := range tables {
			fmt.Fprintf(&b, "- Table `%s`: writers=[%s], readers=[%s]\n",
				t.Name, strings.Join(t.Writers, ", "), strings.Join(t.Readers, ", "))
		}
	}

	if warnings := snap.warningsForRepo(trimmed); len(warnings) > 0 {
		b.WriteString("\n## Multi-Writer Warnings\n")
		for _, msg := range warnings {
			fmt.Fprintf(&b, "- WARNING: %s\n", msg)
		}
	}

	return truncateUTF8Bytes(strings.TrimSpace(b.String()), maxBytes)
}

func (s *Snapshot) allDependencyEdges() []RepoEdge {
	if s.DAG != nil && len(s.DAG.Edges) > 0 {
		return s.DAG.Edges
	}
	edgeMap := make(map[string]*RepoEdge)
	for _, l := range s.Links {
		srcNode := s.NodesByID[l.Source]
		dstNode := s.NodesByID[l.Target]
		srcRepo := effectiveRepoKey(l.Source, srcNode)
		dstRepo := effectiveRepoKey(l.Target, dstNode)
		if srcRepo == "" || dstRepo == "" || sameRepo(srcRepo, dstRepo) {
			continue
		}
		from, to := srcRepo, dstRepo
		if isProviderToConsumerRelation(l.Relation) {
			from, to = dstRepo, srcRepo
		}
		key := from + "\x00" + to + "\x00" + l.Relation
		e := edgeMap[key]
		if e == nil {
			e = &RepoEdge{From: from, To: to, Relation: l.Relation}
			edgeMap[key] = e
		}
		e.Weight++
		if l.Context != "" && len(e.Examples) < 3 {
			e.Examples = append(e.Examples, l.Context)
		}
	}
	out := make([]RepoEdge, 0, len(edgeMap))
	for _, e := range edgeMap {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].From != out[j].From {
			return out[i].From < out[j].From
		}
		if out[i].To != out[j].To {
			return out[i].To < out[j].To
		}
		return out[i].Relation < out[j].Relation
	})
	return out
}

func (s *Snapshot) repoRelations(trimmedRepo string) (upstream, downstream []RepoEdge) {
	seenUp := make(map[string]bool)
	seenDown := make(map[string]bool)
	for _, e := range s.allDependencyEdges() {
		if sameRepo(e.From, trimmedRepo) && !sameRepo(e.To, trimmedRepo) {
			key := strings.ToLower(e.To) + "\x00" + e.Relation
			if !seenUp[key] {
				seenUp[key] = true
				upstream = append(upstream, e)
			}
		}
		if sameRepo(e.To, trimmedRepo) && !sameRepo(e.From, trimmedRepo) {
			key := strings.ToLower(e.From) + "\x00" + e.Relation
			if !seenDown[key] {
				seenDown[key] = true
				downstream = append(downstream, e)
			}
		}
	}
	return upstream, downstream
}

func (s *Snapshot) tablesForRepo(trimmedRepo string) []*TableLineage {
	var out []*TableLineage
	for _, t := range s.Tables {
		matched := false
		for _, w := range t.Writers {
			if sameRepo(w, trimmedRepo) {
				matched = true
				break
			}
		}
		if !matched {
			for _, r := range t.Readers {
				if sameRepo(r, trimmedRepo) {
					matched = true
					break
				}
			}
		}
		if matched {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Snapshot) matchingNodes(trimmedRepo, repoTag string) ([]Node, map[string]bool) {
	var nodes []Node
	ids := make(map[string]bool)
	for _, n := range s.Nodes {
		if matchesRepoNode(n, trimmedRepo, repoTag) {
			if !ids[n.ID] {
				ids[n.ID] = true
				nodes = append(nodes, n)
			}
		}
	}
	return nodes, ids
}

func (s *Snapshot) matchingEdgeKeys(revDeps map[string][]string, targetLower, targetBase string) []string {
	var keys []string
	for k := range revDeps {
		if k == targetLower || k == targetBase || strings.ToLower(path.Base(k)) == targetBase {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

func matchesRepoNode(n Node, trimmedRepo, repoTag string) bool {
	nodeRepo := normalizeRepo(n.Repo)
	if strings.EqualFold(nodeRepo, trimmedRepo) || strings.EqualFold(nodeRepo, repoTag) {
		return true
	}
	lowerID := strings.ToLower(n.ID)
	if strings.HasPrefix(lowerID, strings.ToLower(repoTag)+":") ||
		strings.HasPrefix(lowerID, strings.ToLower(trimmedRepo)+":") {
		return true
	}
	lowerFile := strings.ToLower(strings.TrimLeft(strings.TrimSpace(n.SourceFile), "/"))
	return strings.HasPrefix(lowerFile, strings.ToLower(repoTag)+"/") ||
		strings.HasPrefix(lowerFile, strings.ToLower(trimmedRepo)+"/")
}

func isProviderToConsumerRelation(rel string) bool {
	switch strings.ToLower(strings.TrimSpace(rel)) {
	case "publishes_to", "generates", "syncs_to", "provides_to", "feeds":
		return true
	default:
		return false
	}
}

func isTableNode(id string, n Node) bool {
	return strings.HasPrefix(strings.ToLower(id), "table:") ||
		strings.EqualFold(strings.TrimSpace(n.NodeKind), "table")
}

func isSharedContractOrTableNode(id string, n Node) bool {
	if isTableNode(id, n) {
		return true
	}
	kind := strings.ToLower(strings.TrimSpace(n.NodeKind))
	return kind == "proto" || kind == "contract" || kind == "rpc" || kind == "service" || strings.HasSuffix(strings.ToLower(n.SourceFile), ".proto")
}

func effectiveRepoKey(id string, n Node) string {
	if r := normalizeRepo(n.Repo); r != "" {
		return r
	}
	if idx := strings.IndexByte(id, ':'); idx > 0 {
		prefix := id[:idx]
		if !strings.EqualFold(prefix, "table") {
			return normalizeRepo(prefix)
		}
	}
	return ""
}

func normalizeRepo(raw string) string {
	return strings.Trim(strings.TrimSpace(raw), "/")
}

func sameRepo(a, b string) bool {
	na, nb := normalizeRepo(a), normalizeRepo(b)
	if na == "" || nb == "" {
		return false
	}
	return strings.EqualFold(na, nb) || strings.EqualFold(path.Base(na), path.Base(nb))
}

func matchTargetRepo(raw string, targets []string) string {
	norm := normalizeRepo(raw)
	if norm == "" {
		return ""
	}
	for _, t := range targets {
		if strings.EqualFold(norm, t) {
			return t
		}
	}
	for _, t := range targets {
		if strings.EqualFold(path.Base(norm), path.Base(t)) {
			return t
		}
	}
	return ""
}

func buildCandidate(primaryNodes, keptNeighbors []Node, links []Link) ([]Node, []Link) {
	keptIDs := make(map[string]bool, len(primaryNodes)+len(keptNeighbors))
	nodes := make([]Node, 0, len(primaryNodes)+len(keptNeighbors))
	for _, n := range primaryNodes {
		keptIDs[n.ID] = true
		nodes = append(nodes, n)
	}
	for _, n := range keptNeighbors {
		keptIDs[n.ID] = true
		nodes = append(nodes, n)
	}
	var filtered []Link
	for _, l := range links {
		if keptIDs[l.Source] && keptIDs[l.Target] {
			filtered = append(filtered, l)
		}
	}
	return nodes, filtered
}

func marshalWithinLimit(nodes []Node, links []Link, maxBytes int) ([]byte, bool, error) {
	if nodes == nil {
		nodes = []Node{}
	}
	if links == nil {
		links = []Link{}
	}
	encoded, err := json.Marshal(GlobalGraph{Nodes: nodes, Links: links})
	if err != nil {
		return nil, false, err
	}
	return encoded, len(encoded) <= maxBytes, nil
}

func nodeOrStub(id string, byID map[string]Node) Node {
	if n, ok := byID[id]; ok {
		return n
	}
	return Node{ID: id}
}

func sortLinks(links []Link) {
	sort.Slice(links, func(i, j int) bool {
		if links[i].Source != links[j].Source {
			return links[i].Source < links[j].Source
		}
		if links[i].Target != links[j].Target {
			return links[i].Target < links[j].Target
		}
		if links[i].Relation != links[j].Relation {
			return links[i].Relation < links[j].Relation
		}
		return links[i].Context < links[j].Context
	})
}

func linkDedupKey(l Link) string {
	return l.Source + "\x00" + l.Target + "\x00" + l.Relation + "\x00" + l.Context
}

func sortedSetKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func shortSHA(sha string) string {
	s := strings.TrimSpace(sha)
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	const suffix = "\n...(truncated)"
	limit := maxBytes - len(suffix)
	if limit <= 0 {
		return s[:maxBytes]
	}
	b := []byte(s[:limit])
	for len(b) > 0 && (b[len(b)-1]&0xC0) == 0x80 {
		b = b[:len(b)-1]
	}
	return strings.TrimRight(string(b), " \t\n") + suffix
}

// ParseGlobalGraph parses raw JSON into a Snapshot without a backing store.
func ParseGlobalGraph(raw []byte, sourceKey string) (*Snapshot, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return BuildSnapshot(GlobalGraph{}, Manifest{}, nil, sourceKey, "", time.Now().UTC()), nil
	}
	var gg GlobalGraph
	if err := json.Unmarshal(raw, &gg); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	return BuildSnapshot(gg, Manifest{}, nil, sourceKey, hex.EncodeToString(sum[:]), time.Now().UTC()), nil
}
