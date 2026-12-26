package api

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"
	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/index"
	"github.com/divergedev/converge/pkg/metrics"
	"github.com/divergedev/converge/pkg/residency"
)

type staticCatalogLister struct {
	repos []CatalogRepo
}

func (l staticCatalogLister) ListCatalogRepos(_ context.Context, _ auth.ReadScope, _, _, _, _ string) ([]CatalogRepo, error) {
	return l.repos, nil
}

func TestGetEconomicsRollup_AuthScopeValidationAndMath(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(24 * time.Hour)
	cache := 0.8

	econStore := metrics.NewMemoryEconomicsStore()
	if err := econStore.WriteRunEconomics(ctx, metrics.RunEconomicsRecord{
		RunID:               "run-alpha",
		Team:                "alpha",
		Repo:                "acme/alpha",
		Origin:              "factory",
		Outcome:             metrics.RunOutcomeMerged,
		LLMCostUSD:          2.0,
		SandboxComputeUSD:   0.5,
		PreviewComputeUSD:   0.5,
		PromptCacheHitRatio: &cache,
		CompletedAt:         now,
	}); err != nil {
		t.Fatalf("write alpha: %v", err)
	}
	if err := econStore.WriteRunEconomics(ctx, metrics.RunEconomicsRecord{
		RunID:       "run-beta",
		Team:        "beta",
		Repo:        "acme/beta",
		Origin:      "external",
		Outcome:     metrics.RunOutcomeFailed,
		LLMCostUSD:  5.0,
		CompletedAt: now,
	}); err != nil {
		t.Fatalf("write beta: %v", err)
	}

	eng, err := auth.NewPolicyEngine(auth.DefaultPolicy())
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	srv := NewServer(Config{
		AuthToken:         "tok",
		Authorizer:        eng,
		Residency:         &residency.Config{CellRegion: "us"},
		EconomicsProvider: econStore,
		CatalogLister: staticCatalogLister{repos: []CatalogRepo{
			{RepoPath: "acme/alpha", Team: "alpha", DataRegion: "us", Visibility: auth.VisibilityTeamScoped},
			{RepoPath: "acme/beta", Team: "beta", DataRegion: "us", Visibility: auth.VisibilityTeamScoped},
		}},
	})

	// Unauthenticated fails closed.
	if _, err := srv.GetEconomicsRollup(ctx, connect.NewRequest(&convergev1.GetEconomicsRollupRequest{})); err == nil {
		t.Fatal("expected unauthenticated error")
	}

	// Non-global alpha caller sees only alpha's run.
	alphaCtx := auth.WithPrincipal(ctx, auth.Principal{
		ID:          "u-alpha",
		Kind:        auth.PrincipalHuman,
		ScopedRoles: map[string]string{"team:alpha": "engineer"},
	})
	resp, err := srv.GetEconomicsRollup(alphaCtx, connect.NewRequest(&convergev1.GetEconomicsRollupRequest{
		StartDate: now.Format("2006-01-02"),
		EndDate:   now.Format("2006-01-02"),
	}))
	if err != nil {
		t.Fatalf("alpha GetEconomicsRollup: %v", err)
	}
	if resp.Msg.GetTotal().GetRunCount() != 1 || resp.Msg.GetTotal().GetTotalCombinedCostUsd() != 3.0 {
		t.Fatalf("expected alpha-only rollup (1 run, $3.00), got %+v", resp.Msg.GetTotal())
	}
	if resp.Msg.GetTotal().GetCostPerMergedRunUsd() != 3.0 {
		t.Fatalf("unexpected cost per merged run: %v", resp.Msg.GetTotal().GetCostPerMergedRunUsd())
	}
	if resp.Msg.GetDataRegion() != "us" {
		t.Fatalf("expected data_region=us, got %q", resp.Msg.GetDataRegion())
	}

	// Explicit team outside caller scope fails closed with PermissionDenied.
	_, err = srv.GetEconomicsRollup(alphaCtx, connect.NewRequest(&convergev1.GetEconomicsRollupRequest{Team: "beta"}))
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected PermissionDenied for cross-team query, got %v", err)
	}

	// Malformed date and >90d span rejected.
	_, err = srv.GetEconomicsRollup(alphaCtx, connect.NewRequest(&convergev1.GetEconomicsRollupRequest{StartDate: "bad-date"}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument for bad date, got %v", err)
	}
	_, err = srv.GetEconomicsRollup(alphaCtx, connect.NewRequest(&convergev1.GetEconomicsRollupRequest{
		StartDate: now.AddDate(0, 0, -100).Format("2006-01-02"),
		EndDate:   now.Format("2006-01-02"),
	}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument for >90d span, got %v", err)
	}

	// Nil provider returns Unimplemented.
	nilSrv := NewServer(Config{AuthToken: "tok", Authorizer: eng})
	_, err = nilSrv.GetEconomicsRollup(alphaCtx, connect.NewRequest(&convergev1.GetEconomicsRollupRequest{}))
	if connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Fatalf("expected Unimplemented when provider nil, got %v", err)
	}
}

func TestListFailureMemories_ScopingAndGraduationFilter(t *testing.T) {
	ctx := context.Background()
	memStore := index.NewMemoryStore()
	save := func(region, repo, sig, hint string, prevented int) {
		m, err := memStore.UpsertFailureMemory(ctx, index.FailureMemory{
			DataRegion:        region,
			RepoScope:         repo,
			ToolName:          "ci",
			LockfileMajorHash: "default",
			ErrorSignature:    sig,
			VerifiedFixHint:   hint,
		})
		if err != nil {
			t.Fatalf("UpsertFailureMemory: %v", err)
		}
		for range prevented {
			if err := memStore.RecordMemoryOutcome(ctx, region, m.MemoryID, true); err != nil {
				t.Fatalf("RecordMemoryOutcome: %v", err)
			}
		}
	}
	save("us", "acme/alpha", "err alpha grad", "fix alpha grad", 3)
	save("us", "acme/alpha", "err alpha low", "fix alpha low", 1)
	save("us", "acme/beta", "err beta secret", "fix beta", 4)
	save("eu", "acme/alpha", "err eu region", "fix eu", 5)

	eng, err := auth.NewPolicyEngine(auth.DefaultPolicy())
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	srv := NewServer(Config{
		AuthToken:     "tok",
		Authorizer:    eng,
		Residency:     &residency.Config{CellRegion: "us"},
		FailureMemory: memStore,
		CatalogLister: staticCatalogLister{repos: []CatalogRepo{
			{RepoPath: "acme/alpha", Team: "alpha", DataRegion: "us", Visibility: auth.VisibilityTeamScoped},
			{RepoPath: "acme/beta", Team: "beta", DataRegion: "us", Visibility: auth.VisibilityTeamScoped},
		}},
	})

	alphaCtx := auth.WithPrincipal(ctx, auth.Principal{
		ID:          "u-alpha",
		Kind:        auth.PrincipalHuman,
		ScopedRoles: map[string]string{"team:alpha": "engineer"},
	})

	resp, err := srv.ListFailureMemories(alphaCtx, connect.NewRequest(&convergev1.ListFailureMemoriesRequest{}))
	if err != nil {
		t.Fatalf("ListFailureMemories: %v", err)
	}
	if len(resp.Msg.GetMemories()) != 2 {
		t.Fatalf("expected 2 US alpha memories (no beta/eu), got %d", len(resp.Msg.GetMemories()))
	}
	if resp.Msg.GetTotalPreventedRetries() != 4 || resp.Msg.GetGraduationCandidateCount() != 1 {
		t.Fatalf("unexpected totals: prevented=%d candidates=%d", resp.Msg.GetTotalPreventedRetries(), resp.Msg.GetGraduationCandidateCount())
	}

	candResp, err := srv.ListFailureMemories(alphaCtx, connect.NewRequest(&convergev1.ListFailureMemoriesRequest{
		GraduationCandidatesOnly: true,
	}))
	if err != nil {
		t.Fatalf("ListFailureMemories(candidates): %v", err)
	}
	if len(candResp.Msg.GetMemories()) != 1 || candResp.Msg.GetMemories()[0].GetPreventedRetries() != 3 {
		t.Fatalf("expected 1 graduation candidate with 3 prevented retries, got %+v", candResp.Msg.GetMemories())
	}
}
