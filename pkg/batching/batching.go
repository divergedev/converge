package batching

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/converge"
)

const defaultMaxBatchBudgetCents = 2500

// Chore represents a single routine maintenance item before weekly consolidation.
type Chore struct {
	RepoPath       string            `json:"repoPath"`
	Category       string            `json:"category"`
	Team           string            `json:"team,omitempty"`
	Title          string            `json:"title"`
	IntentSummary  string            `json:"intentSummary"`
	Driver         string            `json:"driver,omitempty"`
	SourceRef      string            `json:"sourceRef,omitempty"`
	BudgetCentsUSD int               `json:"budgetCentsUsd,omitempty"`
	Priority       converge.Priority `json:"priority,omitempty"`
	AllowAutoMerge bool              `json:"allowAutoMerge,omitempty"`
}

// BatchKey returns a deterministic weekly consolidation key for (repoPath, category, now).
func BatchKey(repoPath, category string, now time.Time) string {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	year, week := now.UTC().ISOWeek()
	repo := strings.Trim(strings.TrimSpace(repoPath), "/")
	cat := strings.ToLower(strings.TrimSpace(category))
	if cat == "" {
		cat = "chore"
	}
	return fmt.Sprintf("%s|%s|%04d-W%02d", repo, cat, year, week)
}

// Consolidate groups matching chores within the same ISO week into one WorkOrder per key
// to minimize human reviewer churn.
func Consolidate(chores []Chore, now time.Time) []converge.WorkOrder {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	type bucket struct {
		key    string
		repo   string
		cat    string
		team   string
		driver string
		src    string
		prio   converge.Priority
		budget int
		auto   bool
		seen   map[string]struct{}
		notes  []string
	}

	buckets := make(map[string]*bucket)
	for _, c := range chores {
		repo := strings.Trim(strings.TrimSpace(c.RepoPath), "/")
		if repo == "" {
			continue
		}
		key := BatchKey(repo, c.Category, now)
		b, ok := buckets[key]
		if !ok {
			cat := strings.ToLower(strings.TrimSpace(c.Category))
			if cat == "" {
				cat = "chore"
			}
			b = &bucket{
				key:    key,
				repo:   repo,
				cat:    cat,
				team:   strings.TrimSpace(c.Team),
				driver: strings.TrimSpace(c.Driver),
				src:    strings.TrimSpace(c.SourceRef),
				auto:   true,
				seen:   make(map[string]struct{}),
			}
			buckets[key] = b
		}
		if b.team == "" {
			b.team = strings.TrimSpace(c.Team)
		}
		if b.driver == "" {
			b.driver = strings.TrimSpace(c.Driver)
		}
		if b.src == "" {
			b.src = strings.TrimSpace(c.SourceRef)
		}
		if !c.AllowAutoMerge {
			b.auto = false
		}
		if c.Priority != converge.PriorityUnspecified && (b.prio == converge.PriorityUnspecified || c.Priority < b.prio) {
			b.prio = c.Priority
		}
		if c.BudgetCentsUSD > 0 {
			b.budget += c.BudgetCentsUSD
		}
		note := strings.TrimSpace(c.IntentSummary)
		if note == "" {
			note = strings.TrimSpace(c.Title)
		}
		if note != "" {
			if _, dup := b.seen[note]; !dup {
				b.seen[note] = struct{}{}
				b.notes = append(b.notes, note)
			}
		}
	}

	keys := make([]string, 0, len(buckets))
	for k := range buckets {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	orders := make([]converge.WorkOrder, 0, len(keys))
	for _, k := range keys {
		b := buckets[k]
		if b.budget > defaultMaxBatchBudgetCents {
			b.budget = defaultMaxBatchBudgetCents
		}
		if b.prio == converge.PriorityUnspecified {
			b.prio = converge.PriorityP2Product
		}
		sort.Strings(b.notes)
		runID := "batch-" + strings.NewReplacer("|", "-", "/", "-").Replace(b.key)
		orders = append(orders, converge.WorkOrder{
			RunID:          runID,
			Tier:           converge.AutonomyTier0Automated,
			Priority:       b.prio,
			Team:           b.team,
			Driver:         b.driver,
			SourceRef:      b.src,
			TargetRepos:    []string{b.repo},
			IntentSummary:  fmt.Sprintf("[%s] %s", b.cat, strings.Join(b.notes, "; ")),
			BudgetCentsUSD: b.budget,
			AllowAutoMerge: b.auto,
		})
	}
	return orders
}
