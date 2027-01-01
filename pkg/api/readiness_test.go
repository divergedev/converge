package api

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"
	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/eval"
	"github.com/divergedev/converge/pkg/index"
)

type stubCatalogLister struct {
	repos []CatalogRepo
}

func (s stubCatalogLister) ListCatalogRepos(_ context.Context, scope auth.ReadScope, team, tenantID, dataRegion, query string) ([]CatalogRepo, error) {
	return s.repos, nil
}

func TestReadinessAPI_ScopeIsolationDemotionAndChannelGates(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	runIdx := index.NewMemoryStore()
	_ = runIdx.UpsertRun(ctx, index.RunRecord{
		WorkflowID: "wf-us-1",
		RunID:      "run-us-1",
		Team:       "platform",
		DataRegion: "us",
		RepoPath:   "org/us-svc",
		Visibility: auth.VisibilityTeamScoped,
		Tier:       "tier0",
		Outcome:    "SHADOW_EVALUATED",
		Attempts:   1,
		HeadSHA:    "aaa",
		CISourceSHA: "aaa",
		UpdatedAt:  now.Add(-24 * time.Hour),
		CreatedAt:  now.Add(-24 * time.Hour),
	})

	stateStore := eval.NewMemoryAutonomyStateStore()
	provider := NewDefaultReadinessProvider(DefaultReadinessConfig{
		CatalogLister: stubCatalogLister{
			repos: []CatalogRepo{
				{RepoPath: "org/us-svc", Team: "platform", DataRegion: "us", Visibility: auth.VisibilityTeamScoped, AutoMergeAllowed: true},
				{RepoPath: "org/eu-svc", Team: "platform", DataRegion: "eu", Visibility: auth.VisibilityTeamScoped, AutoMergeAllowed: false},
				{RepoPath: "org/ha-svc", Team: "platform", DataRegion: "us", Visibility: auth.VisibilityTeamScoped, AutoMergeAllowed: false},
			},
		},
		RunIndex:   runIdx,
		StateStore: stateStore,
		CanaryTripped: func(_ context.Context, repoPath string) (bool, error) {
			return repoPath == "org/us-svc", nil
		},
		HighAssuranceBlocked: func(repoPath string) bool {
			return repoPath == "org/ha-svc"
		},
		EnablePromotionAPI: false,
		Now:                func() time.Time { return now },
	})

	// Cross-region EU scope must not see US repos or US runs.
	euScope := auth.ReadScope{ReadableTeams: []string{"platform"}, AllowedRegions: []string{"eu"}}
	euResp, err := provider.ListRepoReadiness(ctx, euScope, &convergev1.ListRepoReadinessRequest{WindowDays: 30})
	if err != nil {
		t.Fatalf("ListRepoReadiness eu: %v", err)
	}
	if len(euResp.Items) != 1 || euResp.Items[0].RepoPath != "org/eu-svc" {
		t.Fatalf("expected only EU repo in EU scope, got %+v", euResp.Items)
	}
	if _, err := provider.GetRunAutoMergeExplanation(ctx, euScope, "wf-us-1"); err == nil {
		t.Fatal("expected EU scope denied on US run explanation")
	}

	// US scope sees US + high-assurance repos, and canary trip forces fail-closed demotion to shadow.
	usScope := auth.ReadScope{ReadableTeams: []string{"platform"}, AllowedRegions: []string{"us"}}
	usResp, err := provider.ListRepoReadiness(ctx, usScope, &convergev1.ListRepoReadinessRequest{WindowDays: 30})
	if err != nil {
		t.Fatalf("ListRepoReadiness us: %v", err)
	}
	var foundUS, foundHA bool
	for _, item := range usResp.Items {
		if item.RepoPath == "org/us-svc" {
			foundUS = true
			if !item.DemotionActive || item.RecommendedStage != "shadow" || item.Action != "demote" {
				t.Fatalf("expected canary trip to demote org/us-svc, got %+v", item)
			}
		}
		if item.RepoPath == "org/ha-svc" {
			foundHA = true
			if item.PromotionEnabled || item.RecommendedStage != "shadow" {
				t.Fatalf("expected high-assurance repo locked to shadow, got %+v", item)
			}
		}
	}
	if !foundUS || !foundHA {
		t.Fatalf("missing expected US/HA items: %+v", usResp.Items)
	}

	// High-assurance repo promotion is always denied with PermissionDenied.
	_, err = provider.ApplyRepoAutonomyAction(ctx, usScope, "lead@example.com", &convergev1.ApplyRepoAutonomyActionRequest{
		RepoPath: "org/ha-svc",
		Action:   convergev1.AutonomyAction_AUTONOMY_ACTION_PROMOTE,
	})
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied for high-assurance promote, got %v", err)
	}

	// Promotion disabled flag blocks promote on normal repo while permitting demote.
	_, err = provider.ApplyRepoAutonomyAction(ctx, usScope, "lead@example.com", &convergev1.ApplyRepoAutonomyActionRequest{
		RepoPath: "org/us-svc",
		Action:   convergev1.AutonomyAction_AUTONOMY_ACTION_PROMOTE,
	})
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition when promotion API disabled, got %v", err)
	}
	demoteResp, err := provider.ApplyRepoAutonomyAction(ctx, usScope, "lead@example.com", &convergev1.ApplyRepoAutonomyActionRequest{
		RepoPath: "org/us-svc",
		Action:   convergev1.AutonomyAction_AUTONOMY_ACTION_DEMOTE,
	})
	if err != nil || !demoteResp.DemotionActive || demoteResp.EffectiveStage != "shadow" {
		t.Fatalf("expected demote allowed, got %+v err=%v", demoteResp, err)
	}

	// Explanation works for US scope on US run.
	exp, err := provider.GetRunAutoMergeExplanation(ctx, usScope, "wf-us-1")
	if err != nil || len(exp.Checks) == 0 {
		t.Fatalf("expected explanation checks for wf-us-1, got %+v err=%v", exp, err)
	}

	// Non-interactive static token callers are denied fail-closed on ApplyRepoAutonomyAction.
	srv := NewServer(Config{
		AuthToken:         "svc-secret",
		ReadinessProvider: provider,
	})
	svcReq := connect.NewRequest(&convergev1.ApplyRepoAutonomyActionRequest{
		RepoPath: "org/us-svc",
		Action:   convergev1.AutonomyAction_AUTONOMY_ACTION_DEMOTE,
	})
	svcReq.Header().Set("Authorization", "Bearer svc-secret")
	if _, err := srv.ApplyRepoAutonomyAction(ctx, svcReq); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied for non-interactive channel, got %v", err)
	}
}

func TestGetRunAutoMergeExplanation_UsesPersistedWorkOrderKind(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	runIdx := index.NewMemoryStore()
	if err := runIdx.UpsertRun(ctx, index.RunRecord{
		WorkflowID:    "wf-alert-repro-1",
		RunID:         "run-alert-repro-1",
		Kind:          "repo_task",
		WorkOrderKind: string(converge.WorkOrderKindAlertRepro),
		Team:          "platform",
		DataRegion:    "us",
		RepoPath:      "org/us-svc",
		Visibility:    auth.VisibilityTeamScoped,
		Tier:          "tier0",
		State:         "WAITING_APPROVAL",
		HeadSHA:       "abc123",
		CISourceSHA:   "abc123",
		CreatedAt:     now,
		UpdatedAt:     now,
	}); err != nil {
		t.Fatalf("upsert run: %v", err)
	}

	provider := NewDefaultReadinessProvider(DefaultReadinessConfig{
		CatalogLister: stubCatalogLister{
			repos: []CatalogRepo{
				{RepoPath: "org/us-svc", Team: "platform", DataRegion: "us", Visibility: auth.VisibilityTeamScoped, AutoMergeAllowed: true},
			},
		},
		RunIndex:   runIdx,
		StateStore: eval.NewMemoryAutonomyStateStore(),
		Now:        func() time.Time { return now },
	})

	scope := auth.ReadScope{ReadableTeams: []string{"platform"}, AllowedRegions: []string{"us"}}
	exp, err := provider.GetRunAutoMergeExplanation(ctx, scope, "wf-alert-repro-1")
	if err != nil {
		t.Fatalf("GetRunAutoMergeExplanation: %v", err)
	}
	if exp.Allowed {
		t.Fatalf("expected Allowed=false for alert_repro, got %+v", exp)
	}
	if exp.PrimaryReason != "work_order_kind_disallows_automerge" {
		t.Fatalf("expected PrimaryReason=work_order_kind_disallows_automerge, got %q", exp.PrimaryReason)
	}
	var found bool
	for _, ch := range exp.Checks {
		if ch.Name == "work_order_kind" {
			found = true
			if ch.Passed || ch.Detail != "kind=alert_repro" {
				t.Fatalf("unexpected work_order_kind check: %+v", ch)
			}
		}
	}
	if !found {
		t.Fatalf("expected work_order_kind check in explanation, got %+v", exp.Checks)
	}
}
