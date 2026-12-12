package batching

import (
	"strings"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/converge"
)

func TestConsolidate_GroupsByRepoAndISOWeek(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	chores := []Chore{
		{
			RepoPath:       "org/svc-a",
			Category:       "deps",
			IntentSummary:  "bump dep X",
			BudgetCentsUSD: 100,
			Priority:       converge.PriorityP2Product,
			AllowAutoMerge: true,
		},
		{
			RepoPath:       "org/svc-a",
			Category:       "deps",
			IntentSummary:  "bump dep Y",
			BudgetCentsUSD: 150,
			Priority:       converge.PriorityP0Security,
			AllowAutoMerge: true,
		},
		{
			RepoPath:       "org/svc-a",
			Category:       "lint",
			IntentSummary:  "fix staticcheck",
			BudgetCentsUSD: 50,
			AllowAutoMerge: true,
		},
	}

	orders := Consolidate(chores, now)
	if len(orders) != 2 {
		t.Fatalf("expected 2 consolidated work orders, got %d (%+v)", len(orders), orders)
	}
	if orders[0].Priority != converge.PriorityP0Security || orders[0].BudgetCentsUSD != 250 {
		t.Fatalf("expected highest priority P0 and summed budget 250, got %+v", orders[0])
	}
	if !strings.Contains(orders[0].IntentSummary, "bump dep X") || !strings.Contains(orders[0].IntentSummary, "bump dep Y") {
		t.Fatalf("expected combined intent summary, got %q", orders[0].IntentSummary)
	}
}
