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
	"unicode/utf8"

	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/dlp"
	"github.com/divergedev/converge/pkg/ingest"
)

const (
	defaultContextSnapshotID = "converge-repo-context"
	defaultMaxSummaryLen     = 16384
	defaultGraphMaxBytes     = 4096
)

// NamedContextProvider pairs a RepoContextProvider with an explicit display heading
// and byte budget so verbose providers cannot starve sibling context or CodeGraph data.
type NamedContextProvider struct {
	Name     string
	Provider converge.RepoContextProvider
	MaxBytes int
}

// ContextEnrichingPlanner decorates any SpecPlanner to inject DLP-verified repository
// context and optional CodeGraph blast-radius suggestions into planning turns.
type ContextEnrichingPlanner struct {
	Inner            SpecPlanner
	Provider         converge.RepoContextProvider
	Providers        []NamedContextProvider
	Graph            converge.CodeGraph
	SnapshotID       string
	MaxBytes         int
	ProviderMaxBytes int
	GraphMaxBytes    int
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

// truncateUTF8 truncates s to at most maxBytes without splitting a multi-byte UTF-8 rune.
func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	i := maxBytes
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i]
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
		graphBudget := 0
		if p.Graph != nil {
			if p.GraphMaxBytes > 0 {
				graphBudget = p.GraphMaxBytes
			} else {
				graphBudget = min(defaultGraphMaxBytes, maxBytes/2)
				if maxBytes >= 512 && graphBudget < 256 {
					graphBudget = 256
				}
			}
		}

		legacyBudget := maxBytes
		if p.ProviderMaxBytes > 0 {
			legacyBudget = p.ProviderMaxBytes
		} else if graphBudget > 0 {
			legacyBudget = max(256, maxBytes-graphBudget)
		}

		totalBudget := maxBytes
		explicitBudgets := len(p.Providers) > 0 || p.ProviderMaxBytes > 0 || p.GraphMaxBytes > 0
		if explicitBudgets {
			sum := graphBudget
			if p.Provider != nil {
				sum += legacyBudget
			}
			for _, entry := range p.Providers {
				if entry.Provider == nil {
					continue
				}
				entryBudget := entry.MaxBytes
				if entryBudget <= 0 {
					entryBudget = defaultMaxSummaryLen
				}
				sum += entryBudget
			}
			if sum > totalBudget {
				totalBudget = sum
			}
		}

		var sections []string
		if p.Provider != nil {
			var legacySections []string
			for _, repo := range repos {
				bundle, err := p.Provider.BuildRepoContext(ctx, converge.RepoContextRequest{
					RepoPath:      repo,
					DataRegion:    req.DataRegion,
					Team:          req.Team,
					TenantID:      req.TenantID,
					IntentSummary: req.Title,
					MaxBytes:      legacyBudget,
				})
				if err != nil {
					continue
				}
				if s := strings.TrimSpace(bundle.PlannerSummary); s != "" && len(dlp.CheckText(s)) == 0 {
					legacySections = append(legacySections, s)
				}
			}
			if len(legacySections) > 0 {
				joined := truncateUTF8(strings.Join(legacySections, "\n\n"), legacyBudget)
				if strings.TrimSpace(joined) != "" {
					sections = append(sections, joined)
				}
			}
		}

		for _, entry := range p.Providers {
			if entry.Provider == nil {
				continue
			}
			entryBudget := entry.MaxBytes
			if entryBudget <= 0 {
				entryBudget = defaultMaxSummaryLen
			}
			var entrySections []string
			for _, repo := range repos {
				bundle, err := entry.Provider.BuildRepoContext(ctx, converge.RepoContextRequest{
					RepoPath:      repo,
					DataRegion:    req.DataRegion,
					Team:          req.Team,
					TenantID:      req.TenantID,
					IntentSummary: req.Title,
					MaxBytes:      entryBudget,
				})
				if err != nil {
					continue
				}
				if s := strings.TrimSpace(bundle.PlannerSummary); s != "" && len(dlp.CheckText(s)) == 0 {
					entrySections = append(entrySections, s)
				}
			}
			if len(entrySections) > 0 {
				body := strings.Join(entrySections, "\n\n")
				name := strings.TrimSpace(entry.Name)
				if name != "" && !strings.HasPrefix(body, "#") {
					body = fmt.Sprintf("## %s\n%s", name, body)
				}
				body = truncateUTF8(body, entryBudget)
				if strings.TrimSpace(body) != "" {
					sections = append(sections, body)
				}
			}
		}

		if p.Graph != nil && graphBudget > 0 {
			impactedSet := make(map[string]bool)
			warningSet := make(map[string]bool)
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
			var graphSections []string
			if len(impactedSet) > 0 {
				var list []string
				for imp := range impactedSet {
					list = append(list, imp)
				}
				sort.Strings(list)
				graphSections = append(graphSections, fmt.Sprintf("## Suggested Impacted Downstream Repositories\nConsider whether these repositories also require coordinated changes: %s", strings.Join(list, ", ")))
			}
			if len(warningSet) > 0 {
				var ws []string
				for w := range warningSet {
					ws = append(ws, "- WARNING: "+w)
				}
				sort.Strings(ws)
				graphSections = append(graphSections, "## Architecture & Ownership Warnings\n"+strings.Join(ws, "\n"))
			}
			if len(graphSections) > 0 {
				graphBody := truncateUTF8(strings.Join(graphSections, "\n\n"), graphBudget)
				if strings.TrimSpace(graphBody) != "" && len(dlp.CheckText(graphBody)) == 0 {
					sections = append(sections, graphBody)
				}
			}
		}

		if len(sections) > 0 {
			summary := truncateUTF8(strings.Join(sections, "\n\n"), totalBudget)
			if len(dlp.CheckText(summary)) == 0 {
				sum := sha256.Sum256([]byte(summary))
				shaHex := hex.EncodeToString(sum[:])
				brief := truncateUTF8(summary, 512)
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
