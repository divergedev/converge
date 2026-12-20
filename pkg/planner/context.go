package planner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/dlp"
	"github.com/divergedev/converge/pkg/ingest"
)

const (
	defaultContextSnapshotID = "converge-repo-context"
	defaultMaxSummaryLen     = 16384
)

// ContextEnrichingPlanner decorates any SpecPlanner to inject DLP-verified repository
// context and optional CodeGraph blast-radius suggestions into planning turns.
type ContextEnrichingPlanner struct {
	Inner      SpecPlanner
	Provider   converge.RepoContextProvider
	Graph      converge.CodeGraph
	SnapshotID string
	MaxBytes   int
}

var _ SpecPlanner = (*ContextEnrichingPlanner)(nil)

// NewContextEnrichingPlanner constructs a generic ContextEnrichingPlanner.
func NewContextEnrichingPlanner(inner SpecPlanner, provider converge.RepoContextProvider, codeGraph converge.CodeGraph) *ContextEnrichingPlanner {
	if inner == nil {
		inner = NewHeuristicPlanner()
	}
	return &ContextEnrichingPlanner{
		Inner:      inner,
		Provider:   provider,
		Graph:      codeGraph,
		SnapshotID: defaultContextSnapshotID,
		MaxBytes:   defaultMaxSummaryLen,
	}
}

// PlanTurn enriches req.Sources with a DLP-verified SourceSnapshot carrying repo context
// and impacted downstream repository suggestions before delegating to Inner.
func (p *ContextEnrichingPlanner) PlanTurn(ctx context.Context, req PlanRequest) (PlanResponse, error) {
	if p == nil {
		return NewHeuristicPlanner().PlanTurn(ctx, req)
	}
	inner := p.Inner
	if inner == nil {
		inner = NewHeuristicPlanner()
	}
	snapID := strings.TrimSpace(p.SnapshotID)
	if snapID == "" {
		snapID = defaultContextSnapshotID
	}
	maxBytes := p.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxSummaryLen
	}

	alreadyInjected := false
	for _, src := range req.Sources {
		if src.ID == snapID {
			alreadyInjected = true
			break
		}
	}

	repos := slices.Clone(req.TargetRepos)
	if len(repos) == 0 && req.CurrentDraft != nil {
		repos = slices.Clone(req.CurrentDraft.TargetRepos)
	}

	if !alreadyInjected && len(repos) > 0 {
		var sections []string
		var warningSet = make(map[string]bool)
		if p.Provider != nil {
			for _, repo := range repos {
				bundle, err := p.Provider.BuildRepoContext(ctx, converge.RepoContextRequest{
					RepoPath:      repo,
					DataRegion:    req.DataRegion,
					Team:          req.Team,
					TenantID:      req.TenantID,
					IntentSummary: req.Title,
					MaxBytes:      maxBytes,
				})
				if err != nil {
					continue
				}
				if s := strings.TrimSpace(bundle.PlannerSummary); s != "" && len(dlp.CheckText(s)) == 0 {
					sections = append(sections, s)
				}
			}
		}
		if p.Graph != nil {
			impactedSet := make(map[string]bool)
			targetSet := make(map[string]bool, len(repos))
			for _, r := range repos {
				targetSet[strings.ToLower(strings.Trim(r, "/"))] = true
			}
			for _, repo := range repos {
				res, err := p.Graph.Query(ctx, converge.GraphQuery{
					Kind:    converge.GraphQueryImpact,
					Repo:    repo,
					MaxHops: 2,
				})
				if err != nil {
					continue
				}
				for _, imp := range res.ImpactedRepos {
					if !targetSet[strings.ToLower(strings.Trim(imp, "/"))] {
						impactedSet[imp] = true
					}
				}
				for _, w := range res.Warnings {
					if strings.TrimSpace(w) != "" {
						warningSet[strings.TrimSpace(w)] = true
					}
				}
			}
			if len(impactedSet) > 0 {
				var list []string
				for imp := range impactedSet {
					list = append(list, imp)
				}
				sort.Strings(list)
				sections = append(sections, fmt.Sprintf("## Suggested Impacted Downstream Repositories\nConsider whether these repositories also require coordinated changes: %s", strings.Join(list, ", ")))
			}
			if len(warningSet) > 0 {
				var ws []string
				for w := range warningSet {
					ws = append(ws, "- WARNING: "+w)
				}
				sort.Strings(ws)
				sections = append(sections, "## Architecture & Ownership Warnings\n"+strings.Join(ws, "\n"))
			}
		}
		if len(sections) > 0 {
			summary := strings.Join(sections, "\n\n")
			if len(summary) > maxBytes {
				summary = summary[:maxBytes]
			}
			if len(dlp.CheckText(summary)) == 0 {
				sum := sha256.Sum256([]byte(summary))
				shaHex := hex.EncodeToString(sum[:])
				brief := summary
				if len(brief) > 512 {
					brief = brief[:512]
				}
				sources := slices.Clone(req.Sources)
				sources = append(sources, ingest.SourceSnapshot{
					ID:               snapID,
					Kind:             ingest.SourceWikiDoc,
					CanonicalURI:     "context://converge/repo-context",
					ExternalRevision: shaHex[:12],
					ContentSHA256:    shaHex,
					Title:            "Repository Architecture & Code Graph Context",
					SanitizedSummary: brief,
					RawFramedText:    ingest.FrameUntrustedContext(snapID, shaHex, summary),
					FetchedAt:        time.Now().UTC(),
				})
				req.Sources = sources
			}
		}
	}
	return inner.PlanTurn(ctx, req)
}
