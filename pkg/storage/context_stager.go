package storage

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/dlp"
	"github.com/divergedev/converge/pkg/graph"
)

// ContextStagerConfig configures read-only context injection during tarball staging.
type ContextStagerConfig struct {
	ContextDir string
	Logger     *slog.Logger
	OnWarning  func(stage string, err error)
	OnManifest func(runID, repoPath string, manifest []converge.ContextManifestEntry)
}

// WrapContextTarballStager decorates inner to strip any existing ContextDir entries and inject
// bundle.Files (plus a generated README.md if omitted) at mode 0444 with deterministic epoch ModTime.
// Missing or failing context providers fail open with structured warnings while preserving base repo files.
func WrapContextTarballStager(inner TarballStager, provider converge.RepoContextProvider, cfg ContextStagerConfig) TarballStager {
	if inner == nil {
		return nil
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	defaultDir := cleanContextDir(cfg.ContextDir)
	return func(ctx context.Context, runID, repoPath, baseSHA string) ([]byte, error) {
		baseGz, err := inner(ctx, runID, repoPath, baseSHA)
		if err != nil {
			return nil, err
		}
		if provider == nil {
			return baseGz, nil
		}
		bundle, err := provider.BuildRepoContext(ctx, converge.RepoContextRequest{
			RunID:    runID,
			RepoPath: repoPath,
			BaseSHA:  baseSHA,
		})
		if err != nil {
			logger.Warn("context stager collect failed; proceeding without context bundle", "repo", repoPath, "error", err)
			if cfg.OnWarning != nil {
				cfg.OnWarning("collect", err)
			}
			return baseGz, nil
		}
		ctxDir := defaultDir
		if strings.TrimSpace(bundle.ContextDir) != "" {
			ctxDir = cleanContextDir(bundle.ContextDir)
		}
		files := make([]converge.ContextFile, 0, len(bundle.Files)+1)
		hasReadme := false
		for _, f := range bundle.Files {
			rel := cleanRelativePath(f.RelPath)
			if rel == "" {
				continue
			}
			if strings.EqualFold(rel, "README.md") {
				hasReadme = true
			}
			files = append(files, converge.ContextFile{RelPath: rel, Data: f.Data})
		}
		sort.Slice(files, func(i, j int) bool {
			return files[i].RelPath < files[j].RelPath
		})
		if !hasReadme {
			files = append(files, converge.ContextFile{
				RelPath: "README.md",
				Data:    []byte(buildDefaultContextREADME(ctxDir, repoPath, files)),
			})
			sort.Slice(files, func(i, j int) bool {
				return files[i].RelPath < files[j].RelPath
			})
		}
		if cfg.OnManifest != nil {
			cfg.OnManifest(runID, repoPath, BuildContextManifest(ctxDir, files))
		}
		out, injectErr := injectContextFiles(baseGz, ctxDir, files)
		if injectErr != nil {
			logger.Warn("context stager inject failed; returning base tarball", "repo", repoPath, "error", injectErr)
			if cfg.OnWarning != nil {
				cfg.OnWarning("inject", injectErr)
			}
			return baseGz, nil
		}
		return out, nil
	}
}

// BuildContextManifest builds a deterministic manifest of staged context files with
// byte length, approximate token count, SHA-256 digest, and inferred source category.
func BuildContextManifest(ctxDir string, files []converge.ContextFile) []converge.ContextManifestEntry {
	dir := cleanContextDir(ctxDir)
	manifest := make([]converge.ContextManifestEntry, 0, len(files))
	for _, f := range files {
		rel := cleanRelativePath(f.RelPath)
		if rel == "" {
			continue
		}
		sum := sha256.Sum256(f.Data)
		manifest = append(manifest, converge.ContextManifestEntry{
			Path:         dir + "/" + rel,
			Bytes:        len(f.Data),
			ApproxTokens: (len(f.Data) + 3) / 4,
			SHA256:       hex.EncodeToString(sum[:]),
			Source:       classifyContextSource(rel),
		})
	}
	sort.Slice(manifest, func(i, j int) bool {
		return manifest[i].Path < manifest[j].Path
	})
	return manifest
}

func classifyContextSource(relPath string) string {
	lower := strings.ToLower(relPath)
	switch {
	case strings.HasPrefix(lower, "skills/"):
		return "skill"
	case strings.HasPrefix(lower, "rules/"):
		return "rule"
	case strings.HasPrefix(lower, "openwiki/"):
		return "wiki"
	case strings.HasPrefix(lower, "graph-"):
		return "graph"
	case strings.HasPrefix(lower, "proto/"):
		return "proto"
	default:
		return "context"
	}
}

func cleanContextDir(raw string) string {
	cleaned := strings.Trim(path.Clean(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")), "/")
	if cleaned == "" || cleaned == "." || cleaned == ".." || strings.Contains(cleaned, "..") {
		return converge.DefaultContextDir
	}
	return cleaned
}

func cleanRelativePath(raw string) string {
	cleaned := strings.TrimLeft(path.Clean(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")), "/")
	if cleaned == "" || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return ""
	}
	return cleaned
}

func buildDefaultContextREADME(ctxDir, repoPath string, files []converge.ContextFile) string {
	var b strings.Builder
	b.WriteString("# Repository Context (Read-Only)\n\n")
	if strings.TrimSpace(repoPath) != "" {
		fmt.Fprintf(&b, "Repository: `%s`\n\n", strings.TrimSpace(repoPath))
	}
	fmt.Fprintf(&b, "This directory (`%s/`) is injected at staging time (mode `0444`) and must NOT be modified.\n", ctxDir)
	fmt.Fprintf(&b, "Any patch modifying files under `%s/` will be rejected by out-of-band patch inspection.\n\n", ctxDir)
	b.WriteString("## Included Files\n\n")
	for _, f := range files {
		fmt.Fprintf(&b, "- `%s/%s`\n", ctxDir, f.RelPath)
	}
	return b.String()
}

func injectContextFiles(baseGz []byte, ctxDir string, files []converge.ContextFile) ([]byte, error) {
	if len(baseGz) == 0 {
		return nil, errors.New("base tarball is empty")
	}
	gr, err := gzip.NewReader(bytes.NewReader(baseGz))
	if err != nil {
		return nil, fmt.Errorf("open base tarball gzip: %w", err)
	}
	defer func() { _ = gr.Close() }()

	tr := tar.NewReader(gr)
	var outBuf bytes.Buffer
	gw := gzip.NewWriter(&outBuf)
	tw := tar.NewWriter(gw)

	prefix := ctxDir + "/"
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read base tarball entry: %w", err)
		}
		clean := path.Clean(strings.TrimLeft(hdr.Name, "/"))
		if clean == ctxDir || strings.HasPrefix(clean, prefix) {
			continue
		}
		hdrCopy := *hdr
		if err := tw.WriteHeader(&hdrCopy); err != nil {
			return nil, err
		}
		if hdr.Size > 0 {
			if _, err := io.CopyN(tw, tr, hdr.Size); err != nil {
				return nil, err
			}
		}
	}

	dirSet := map[string]struct{}{ctxDir: {}}
	for _, f := range files {
		fullPath := prefix + f.RelPath
		for dir := path.Dir(fullPath); dir != "." && dir != "/"; dir = path.Dir(dir) {
			dirSet[dir] = struct{}{}
		}
	}
	dirs := make([]string, 0, len(dirSet))
	for dir := range dirSet {
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)

	epoch := time.Unix(0, 0).UTC()
	for _, dir := range dirs {
		if err := tw.WriteHeader(&tar.Header{
			Name:     dir + "/",
			Typeflag: tar.TypeDir,
			Mode:     0o755,
			ModTime:  epoch,
		}); err != nil {
			return nil, err
		}
	}
	for _, f := range files {
		if err := tw.WriteHeader(&tar.Header{
			Name:     prefix + f.RelPath,
			Typeflag: tar.TypeReg,
			Mode:     0o444,
			Size:     int64(len(f.Data)),
			ModTime:  epoch,
		}); err != nil {
			return nil, err
		}
		if _, err := tw.Write(f.Data); err != nil {
			return nil, err
		}
	}

	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return outBuf.Bytes(), nil
}

// RepoSlicer is optionally implemented by converge.CodeGraph backends that produce
// pre-sliced node-link JSON and Markdown summaries.
type RepoSlicer interface {
	SliceRepo(ctx context.Context, req graph.SliceRequest) (graph.SliceResult, error)
}

// GraphContextProvider adapts any converge.CodeGraph into a converge.RepoContextProvider.
type GraphContextProvider struct {
	Graph      converge.CodeGraph
	ContextDir string
	MaxBytes   int
}

var _ converge.RepoContextProvider = (*GraphContextProvider)(nil)

// BuildRepoContext emits graph-slice.json, graph-summary.md, provenance metadata, and a default preamble.
func (p *GraphContextProvider) BuildRepoContext(ctx context.Context, req converge.RepoContextRequest) (converge.RepoContextBundle, error) {
	ctxDir := cleanContextDir(p.ContextDir)
	if p == nil || p.Graph == nil {
		return converge.RepoContextBundle{ContextDir: ctxDir}, nil
	}
	maxBytes := req.MaxBytes
	if maxBytes <= 0 {
		maxBytes = p.MaxBytes
	}
	bundle := converge.RepoContextBundle{
		ContextDir:     ctxDir,
		PromptPreamble: DefaultContextPreamble(ctxDir),
	}

	if slicer, ok := p.Graph.(RepoSlicer); ok {
		res, err := slicer.SliceRepo(ctx, graph.SliceRequest{
			RepoPath:  req.RepoPath,
			BaseSHA:   req.BaseSHA,
			MaxBytes:  maxBytes,
			SeedPaths: req.SeedPaths,
			Query:     req.IntentSummary,
		})
		if err != nil {
			return converge.RepoContextBundle{ContextDir: ctxDir}, err
		}
		bundle.PlannerSummary = res.SummaryMarkdown
		bundle.Provenance = res.Metadata.ToMap()
		if len(res.JSON) > 0 {
			bundle.Files = append(bundle.Files, converge.ContextFile{
				RelPath: "graph-slice.json",
				Data:    res.JSON,
			})
		}
		if strings.TrimSpace(res.SummaryMarkdown) != "" {
			bundle.Files = append(bundle.Files, converge.ContextFile{
				RelPath: "graph-summary.md",
				Data:    []byte(res.SummaryMarkdown + "\n"),
			})
		}
		return bundle, nil
	}

	res, err := p.Graph.Query(ctx, converge.GraphQuery{
		Kind:     converge.GraphQuerySummary,
		Repo:     req.RepoPath,
		MaxBytes: maxBytes,
	})
	if err != nil {
		return converge.RepoContextBundle{ContextDir: ctxDir}, err
	}
	bundle.PlannerSummary = res.SummaryMarkdown
	bundle.Provenance = maps.Clone(res.Provenance)
	if encoded, err := json.Marshal(res); err == nil && len(encoded) > 0 {
		bundle.Files = append(bundle.Files, converge.ContextFile{
			RelPath: "graph-slice.json",
			Data:    encoded,
		})
	}
	if strings.TrimSpace(res.SummaryMarkdown) != "" {
		bundle.Files = append(bundle.Files, converge.ContextFile{
			RelPath: "graph-summary.md",
			Data:    []byte(res.SummaryMarkdown + "\n"),
		})
	}
	return bundle, nil
}

// DefaultContextPreamble returns a concise read-only instruction block pointing agents to ctxDir.
func DefaultContextPreamble(ctxDir string) string {
	dir := cleanContextDir(ctxDir)
	return fmt.Sprintf(
		"Before editing files, inspect the read-only repository context under %s/:\n"+
			"- %s/README.md (staged file index and build instructions)\n"+
			"- %s/graph-summary.md (cross-repo dependencies, blast radius, and data lineage)\n"+
			"- %s/graph-slice.json (signal-first dependency subgraph)\n"+
			"Do NOT modify, delete, or add any files under %s/.",
		dir, dir, dir, dir, dir,
	)
}

// CompositeContextProvider merges multiple RepoContextProviders, deduplicating files and
// running fail-closed DLP checks on PlannerSummary sections.
type CompositeContextProvider struct {
	ContextDir string
	Providers  []converge.RepoContextProvider
}

var _ converge.RepoContextProvider = (*CompositeContextProvider)(nil)

// BuildRepoContext invokes each child provider in order, continuing past individual errors.
func (c *CompositeContextProvider) BuildRepoContext(ctx context.Context, req converge.RepoContextRequest) (converge.RepoContextBundle, error) {
	if c == nil {
		return converge.RepoContextBundle{ContextDir: converge.DefaultContextDir}, nil
	}
	ctxDir := cleanContextDir(c.ContextDir)
	fileByPath := make(map[string]converge.ContextFile)
	provenance := make(map[string]string)
	var preambles []string
	var summaries []string
	var skillRules []string
	var errs []error

	for _, prov := range c.Providers {
		if prov == nil {
			continue
		}
		b, err := prov.BuildRepoContext(ctx, req)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, f := range b.Files {
			rel := cleanRelativePath(f.RelPath)
			if rel == "" {
				continue
			}
			fileByPath[rel] = converge.ContextFile{RelPath: rel, Data: f.Data}
		}
		for _, rule := range b.SkillRules {
			trimmed := strings.TrimSpace(rule)
			if trimmed == "" || len(dlp.CheckText(trimmed)) > 0 {
				continue
			}
			skillRules = append(skillRules, trimmed)
		}
		if p := strings.TrimSpace(b.PromptPreamble); p != "" {
			preambles = append(preambles, p)
		}
		if s := strings.TrimSpace(b.PlannerSummary); s != "" && len(dlp.CheckText(s)) == 0 {
			summaries = append(summaries, s)
		}
		for k, v := range b.Provenance {
			if _, exists := provenance[k]; !exists {
				provenance[k] = v
			}
		}
	}

	files := make([]converge.ContextFile, 0, len(fileByPath))
	for _, f := range fileByPath {
		files = append(files, f)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].RelPath < files[j].RelPath })

	if len(provenance) == 0 {
		provenance = nil
	}
	return converge.RepoContextBundle{
		ContextDir:     ctxDir,
		Files:          files,
		SkillRules:     dedupStrings(skillRules),
		PromptPreamble: strings.Join(dedupStrings(preambles), "\n\n"),
		PlannerSummary: strings.Join(dedupStrings(summaries), "\n\n"),
		Provenance:     provenance,
	}, errors.Join(errs...)
}

func dedupStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	var out []string
	for _, s := range in {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
