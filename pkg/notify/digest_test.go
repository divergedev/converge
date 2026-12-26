package notify

import (
	"context"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/index"
)

func TestBuildDigestPlan_ClusteringDedupAndSLA(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	pol := NotificationPolicy{
		APIVersion:      NotificationPolicyAPIVersion,
		Kind:            NotificationPolicyKind,
		DefaultTeam:     "platform",
		ClusterMinRepos: 2,
		ClusterMinTeams: 2,
		SLARemindAfter:  "168h",
		Sinks: map[string]SinkConfig{
			"platform-issue": {Type: SinkTypeForgeIssue, RepoPath: "org/factory"},
			"octane-teams":   {Type: SinkTypeTeams, URLEnv: "OCTANE"},
			"pai-teams":      {Type: SinkTypeTeams, URLEnv: "PAI"},
		},
		Routes: []NotificationRoute{
			{Match: RouteMatch{Origin: "external", FaultDomains: []string{"systemic", "governance"}}, Mode: RouteModeDigest, RouteTo: "platform-issue"},
			{Match: RouteMatch{Origin: "external", FaultDomains: []string{"repo_local"}}, Mode: RouteModeDigest, RouteBy: "team", TeamSinks: map[string]string{"octane": "octane-teams", "pai": "pai-teams"}, FallbackSink: "platform-issue"},
			{Match: RouteMatch{ReasonCodes: []string{"prerequisite_mr_pending"}}, Mode: RouteModeSilent},
		},
	}

	runs := []index.RunRecord{
		// Silent -> dropped.
		{WorkflowID: "w1", DataRegion: "us", Origin: "external", State: "ESCALATED", RepoPath: "org/a", ChangeID: "1", ReasonCode: "prerequisite_mr_pending", Team: "octane"},
		// Systemic cluster (ci_failed across 2 teams/repos) -> promoted to platform-issue, suppressed from team sinks.
		{WorkflowID: "w2", DataRegion: "us", Origin: "external", State: "ESCALATED", RepoPath: "org/oct-1", ChangeID: "1", HeadSHA: "aaa", ReasonCode: "ci_failed", Team: "octane"},
		{WorkflowID: "w3", DataRegion: "us", Origin: "external", State: "ESCALATED", RepoPath: "org/pai-1", ChangeID: "2", HeadSHA: "bbb", ReasonCode: "ci_failed", Team: "pai"},
		// Repo-local unique -> routed to octane-teams (already delivered recently -> dedup suppressed).
		{WorkflowID: "w4", DataRegion: "us", Origin: "external", State: "ESCALATED", RepoPath: "org/oct-2", ChangeID: "3", HeadSHA: "ccc", ReasonCode: "rebase_conflict", Team: "octane"},
		// Repo-local unique -> SLA breached (>168h) -> re-notified with leads.
		{WorkflowID: "w5", DataRegion: "us", Origin: "external", State: "ESCALATED", RepoPath: "org/pai-2", ChangeID: "4", HeadSHA: "ddd", ReasonCode: "touched_protected_paths", Team: "pai"},
		// Governance -> platform-issue.
		{WorkflowID: "w6", DataRegion: "us", Origin: "external", State: "ESCALATED", RepoPath: "org/plat-1", ChangeID: "5", HeadSHA: "eee", ReasonCode: "not_mergeable:not_approved", Team: "platform"},
	}
	prev := []index.DigestDeliveryRecord{
		{DataRegion: "us", SinkKey: "octane-teams", RepoPath: "org/oct-2", ChangeID: "3", LastHeadSHA: "ccc", LastReasonCode: "rebase_conflict", FirstNotifiedAt: now.Add(-24 * time.Hour), LastNotifiedAt: now.Add(-24 * time.Hour)},
		{DataRegion: "us", SinkKey: "pai-teams", RepoPath: "org/pai-2", ChangeID: "4", LastHeadSHA: "ddd", LastReasonCode: "touched_protected_paths", FirstNotifiedAt: now.Add(-200 * time.Hour), LastNotifiedAt: now.Add(-200 * time.Hour)},
	}
	resolver := OwnerResolverFunc(func(_ context.Context, _ string, _ []string) (OwnerRef, error) {
		return OwnerRef{Team: "pai", Leads: []string{"lead-pai"}}, nil
	})

	plan, err := BuildDigestPlan(context.Background(), DigestPlanRequest{
		DataRegion:     "us",
		Origin:         "external",
		Now:            now,
		Policy:         pol,
		Runs:           runs,
		PrevDeliveries: prev,
		OwnerResolver:  resolver,
		StudioBaseURL:  "https://factory.example.com",
	})
	if err != nil {
		t.Fatalf("BuildDigestPlan: %v", err)
	}
	if plan.SuppressedSilent != 1 || plan.SuppressedDedup != 1 || plan.ClusteredItems != 2 {
		t.Fatalf("unexpected counters: %+v", plan)
	}
	if len(plan.Batches) != 2 {
		t.Fatalf("expected 2 batches (pai-teams + platform-issue), got %d: %+v", len(plan.Batches), plan.Batches)
	}
	// Sorted by SinkKey: pai-teams, platform-issue.
	pai := plan.Batches[0]
	if pai.SinkKey != "pai-teams" || pai.TotalItems != 1 || !pai.Items[0].SLABreached || len(pai.Items[0].Leads) != 1 {
		t.Fatalf("unexpected pai batch: %+v", pai)
	}
	plat := plan.Batches[1]
	if plat.SinkKey != "platform-issue" || plat.TotalItems != 3 || len(plat.Clusters) != 1 || plat.Clusters[0].NormalizedReason != "ci_failed" {
		t.Fatalf("unexpected platform batch: %+v", plat)
	}
}
