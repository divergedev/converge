package api

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/gen/converge/v1/convergev1connect"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/index"
	"github.com/divergedev/converge/pkg/residency"
	"github.com/divergedev/converge/pkg/workflows"
)

type stubRuleProposer struct {
	reqs []RuleProposalRequest
}

func (s *stubRuleProposer) ProposeRule(_ context.Context, req RuleProposalRequest) (RuleProposalResult, error) {
	s.reqs = append(s.reqs, req)
	return RuleProposalResult{
		ChangeID:  "77",
		ChangeURL: "https://forge.example/org/api/-/merge_requests/77",
		Branch:    "converge/rule-77",
		RulePath:  ".converge/rules/use-context.md",
	}, nil
}

func TestPhase4RPCs_RuleProposalEscalationAndSpecContributorMatrix(t *testing.T) {
	const hmacSecret = "phase4-gateway-secret"
	store := index.NewMemoryStore()
	ctx := context.Background()
	now := time.Now().UTC()

	// Seed mission and runs across two tenants.
	_ = store.UpsertMission(ctx, index.MissionRecord{
		MissionID:  "m-a",
		DataRegion: "us-central1",
		Team:       "platform",
		TenantID:   "tenant-a",
		Visibility: auth.VisibilityTeamScoped,
		Title:      "Mission A",
		TargetRepos: []string{
			"github.com/org/api",
		},
		CreatedBy: "spec@example.com",
		CreatedAt: now,
		UpdatedAt: now,
	})
	_ = store.UpsertRun(ctx, index.RunRecord{
		WorkflowID:          "wf-codemod",
		RunID:               "run-codemod",
		MissionID:           "m-a",
		DataRegion:          "us-central1",
		Team:                "platform",
		TenantID:            "tenant-a",
		RepoPath:            "github.com/org/api",
		Visibility:          auth.VisibilityTeamScoped,
		Tier:                "tier_1_scoped",
		State:               "ESCALATED",
		CodemodOnly:         true,
		BudgetLimitCentsUSD: 50,
		SnapshotJSON:        []byte(`{"rungId":"codemod"}`),
		UpdatedAt:           now,
	})
	_ = store.UpsertRun(ctx, index.RunRecord{
		WorkflowID:          "wf-flash",
		RunID:               "run-flash",
		MissionID:           "m-a",
		DataRegion:          "us-central1",
		Team:                "platform",
		TenantID:            "tenant-a",
		RepoPath:            "github.com/org/api",
		Visibility:          auth.VisibilityTeamScoped,
		Tier:                "tier_1_scoped",
		State:               "ESCALATED",
		BudgetLimitCentsUSD: 150,
		SnapshotJSON:        []byte(`{"driver":"pi","model":"gemini-2.5-flash"}`),
		UpdatedAt:           now,
	})
	_ = store.UpsertRun(ctx, index.RunRecord{
		WorkflowID:          "wf-pro",
		RunID:               "run-pro",
		MissionID:           "m-a",
		DataRegion:          "us-central1",
		Team:                "platform",
		TenantID:            "tenant-a",
		RepoPath:            "github.com/org/api",
		Visibility:          auth.VisibilityTeamScoped,
		Tier:                "tier_1_scoped",
		State:               "ESCALATED",
		BudgetLimitCentsUSD: 500,
		SnapshotJSON:        []byte(`{"driver":"pi","model":"gemini-2.5-pro"}`),
		UpdatedAt:           now,
	})
	_ = store.UpsertRun(ctx, index.RunRecord{
		WorkflowID:   "wf-other-tenant",
		RunID:        "run-b",
		DataRegion:   "us-central1",
		Team:         "platform",
		TenantID:     "tenant-b",
		RepoPath:     "github.com/org/b",
		Visibility:   auth.VisibilityTeamScoped,
		Tier:         "tier_1_scoped",
		State:        "ESCALATED",
		SnapshotJSON: []byte(`{"rungId":"codemod"}`),
		UpdatedAt:    now,
	})

	pol := auth.DefaultPolicy()
	pol.Visibility.ForceRestrictedWhen = nil
	engine, err := auth.NewPolicyEngine(pol)
	if err != nil {
		t.Fatalf("NewPolicyEngine: %v", err)
	}
	gwAuth, err := auth.NewGatewayHeaderAuthenticator(auth.GatewayHeaderConfig{HMACSecret: hmacSecret})
	if err != nil {
		t.Fatalf("NewGatewayHeaderAuthenticator: %v", err)
	}
	dir := &missionDirectory{
		principals: map[string]auth.Principal{
			"spec@example.com": {
				ID:          "spec@example.com",
				Email:       "spec@example.com",
				ScopedRoles: map[string]string{"team:platform": "spec-contributor", "tenant:tenant-a": "spec-contributor"},
			},
			"eng@example.com": {
				ID:          "eng@example.com",
				Email:       "eng@example.com",
				ScopedRoles: map[string]string{"team:platform": "engineer", "tenant:tenant-a": "engineer"},
			},
			"lead@example.com": {
				ID:          "lead@example.com",
				Email:       "lead@example.com",
				ScopedRoles: map[string]string{"team:platform": "lead", "tenant:tenant-a": "lead"},
			},
		},
		repos: map[string]auth.RepoScope{
			"github.com/org/api": {
				Team:       "platform",
				TenantID:   "tenant-a",
				DataRegion: "us-central1",
			},
		},
	}

	ctrl := &spyController{}
	proposer := &stubRuleProposer{}
	srv := NewServer(Config{
		Authenticator:  gwAuth,
		Directory:      dir,
		Authorizer:     engine,
		Residency:      &residency.Config{Mode: residency.ModeSovereignCell, CellRegion: "us-central1", AllowedOrigins: []string{"https://studio.example.com"}, Repos: residency.ReposResidencyConfig{AllowedDataRegions: []string{"us-central1"}}},
		AllowedOrigins: []string{"https://studio.example.com"},
		Controller:     ctrl,
		RunIndex:       store,
		MissionIndex:   store,
		RuleProposer:   proposer,
	})
	mux := http.NewServeMux()
	srv.Register(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	withSSO := func(email string) http.Header {
		nowStr := time.Now().UTC().Format(time.RFC3339)
		h := make(http.Header)
		h.Set("Origin", "https://studio.example.com")
		h.Set("X-Auth-Request-Email", email)
		h.Set("X-Auth-Request-User", email)
		h.Set("X-Auth-Request-Regions", "us-central1")
		h.Set("X-Auth-Request-Auth-Time", nowStr)
		h.Set("X-Converge-Proxy-Timestamp", nowStr)
		h.Set("X-Converge-Proxy-Signature", auth.SignGatewayHeaders(hmacSecret, auth.GatewaySignedHeaders{
			Timestamp: nowStr,
			Email:     email,
			Subject:   email,
			Regions:   "us-central1",
			AuthTime:  nowStr,
		}))
		return h
	}
	client := convergev1connect.NewConvergeServiceClient(ts.Client(), ts.URL)

	// 1. ProposeFactoryRule tests: spec-contributor denied, DLP rejected, cross-tenant 404, engineer happy path.
	if _, err := callWithHeaders(ctx, client.ProposeFactoryRule, withSSO("spec@example.com"), &convergev1.ProposeFactoryRuleRequest{
		MissionId:    "m-a",
		Title:        "Always pass ctx",
		RuleMarkdown: "Use context.Context",
	}); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected spec-contributor PermissionDenied on ProposeFactoryRule, got %v", err)
	}
	if _, err := callWithHeaders(ctx, client.ProposeFactoryRule, withSSO("eng@example.com"), &convergev1.ProposeFactoryRuleRequest{
		MissionId:    "m-a",
		Title:        "Secret leak",
		RuleMarkdown: "MSH|^~\\&|APP|FAC|123-45-6789",
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected DLP InvalidArgument, got %v", err)
	}
	if _, err := callWithHeaders(ctx, client.ProposeFactoryRule, withSSO("eng@example.com"), &convergev1.ProposeFactoryRuleRequest{
		WorkflowId:   "wf-other-tenant",
		Title:        "Cross-tenant rule",
		RuleMarkdown: "Valid rule",
	}); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("expected 404 NotFound for cross-tenant ProposeFactoryRule, got %v", err)
	}
	propResp, err := callWithHeaders(ctx, client.ProposeFactoryRule, withSSO("eng@example.com"), &convergev1.ProposeFactoryRuleRequest{
		MissionId:    "m-a",
		Title:        "Use structured errors",
		Category:     "errors",
		RuleMarkdown: "Wrap errors with %w.",
		Rationale:    "Preserve stack context",
	})
	if err != nil || propResp.Msg.GetChangeUrl() == "" || propResp.Msg.GetRulePath() == "" {
		t.Fatalf("ProposeFactoryRule happy path failed: %+v err=%v", propResp, err)
	}

	// 2. EscalateRun tests: codemod->flash->pro->claude, budget cap denial, cross-tenant 404, spec-contributor denied.
	if _, err := callWithHeaders(ctx, client.EscalateRun, withSSO("spec@example.com"), &convergev1.EscalateRunRequest{
		WorkflowId: "wf-codemod",
		Reason:     "Need LLM",
	}); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected spec-contributor PermissionDenied on EscalateRun, got %v", err)
	}
	if _, err := callWithHeaders(ctx, client.EscalateRun, withSSO("eng@example.com"), &convergev1.EscalateRunRequest{
		WorkflowId: "wf-other-tenant",
		Reason:     "Cross-tenant",
	}); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("expected 404 NotFound on cross-tenant EscalateRun, got %v", err)
	}

	escFlash, err := callWithHeaders(ctx, client.EscalateRun, withSSO("eng@example.com"), &convergev1.EscalateRunRequest{
		WorkflowId: "wf-codemod",
		Reason:     "Need LLM pass",
	})
	if err != nil || escFlash.Msg.GetAppliedRung().GetId() != "flash" {
		t.Fatalf("expected codemod -> flash, got %+v err=%v", escFlash, err)
	}
	escPro, err := callWithHeaders(ctx, client.EscalateRun, withSSO("eng@example.com"), &convergev1.EscalateRunRequest{
		WorkflowId: "wf-flash",
		Reason:     "Need pro reasoning",
	})
	if err != nil || escPro.Msg.GetAppliedRung().GetId() != "pro" {
		t.Fatalf("expected flash -> pro, got %+v err=%v", escPro, err)
	}
	// Engineer max_budget_cents_usd is 500, while claude default budget is 1000 -> denied; lead (max 2500) succeeds!
	if _, err := callWithHeaders(ctx, client.EscalateRun, withSSO("eng@example.com"), &convergev1.EscalateRunRequest{
		WorkflowId: "wf-pro",
		Reason:     "Try claude over engineer budget",
	}); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected BUDGET_EXCEEDED PermissionDenied for engineer -> claude, got %v", err)
	}
	escClaude, err := callWithHeaders(ctx, client.EscalateRun, withSSO("lead@example.com"), &convergev1.EscalateRunRequest{
		WorkflowId: "wf-pro",
		Reason:     "Escalate to claude",
	})
	if err != nil || escClaude.Msg.GetAppliedRung().GetId() != "claude" {
		t.Fatalf("expected pro -> claude for lead, got %+v err=%v", escClaude, err)
	}

	// 3. Full spec-contributor permission matrix & Capabilities.CanProposeRule verification.
	specPrincipal := auth.Principal{
		ID:          "spec@example.com",
		Email:       "spec@example.com",
		Kind:        auth.PrincipalHuman,
		Channel:     auth.ChannelWebInteractive,
		AuthTime:    time.Now().UTC(),
		ScopedRoles: map[string]string{"team:platform": "spec-contributor", "tenant:tenant-a": "spec-contributor"},
	}
	allowedActions := []auth.Action{
		auth.ActionMissionRead,
		auth.ActionMissionCreate,
		auth.ActionMissionChat,
		auth.ActionMissionAttachSource,
		auth.ActionMissionAnswerClarification,
		auth.ActionMissionMarkReady,
		auth.ActionArtifactRead,
	}
	for _, act := range allowedActions {
		d, err := engine.Authorize(ctx, auth.AuthzRequest{
			Principal: specPrincipal,
			Action:    act,
			Team:      "platform",
			TenantID:  "tenant-a",
			Tier:      converge.AutonomyTier1Scoped,
		})
		if err != nil || !d.Allowed {
			t.Fatalf("expected spec-contributor ALLOWED for %s, got %+v err=%v", act, d, err)
		}
	}
	deniedActions := []auth.Action{
		auth.ActionTaskSubmit,
		auth.ActionTaskSteer,
		auth.ActionTaskAbort,
		auth.ActionPlanApprove,
		auth.ActionChangeMerge,
		auth.ActionRulePropose,
		auth.ActionFlagsWrite,
		auth.ActionMissionRedact,
	}
	for _, act := range deniedActions {
		d, err := engine.Authorize(ctx, auth.AuthzRequest{
			Principal: specPrincipal,
			Action:    act,
			Team:      "platform",
			TenantID:  "tenant-a",
			Tier:      converge.AutonomyTier1Scoped,
		})
		if err != nil || d.Allowed {
			t.Fatalf("expected spec-contributor DENIED for %s, got %+v err=%v", act, d, err)
		}
	}

	// Verify GetCallerIdentity exposes CanProposeRule=false for spec-contributor and true for engineer.
	specIDResp, err := callWithHeaders(ctx, client.GetCallerIdentity, withSSO("spec@example.com"), &convergev1.GetCallerIdentityRequest{})
	if err != nil || specIDResp.Msg.GetIdentity().GetCapabilities().GetCanProposeRule() {
		t.Fatalf("expected spec-contributor CanProposeRule=false, got %+v err=%v", specIDResp, err)
	}
	if !strings.Contains(specIDResp.Msg.GetIdentity().GetCapabilities().GetElevationHints()["rule:propose"], "rule:propose") {
		t.Fatalf("expected elevation hint for rule:propose on spec-contributor, got %+v", specIDResp.Msg.GetIdentity().GetCapabilities().GetElevationHints())
	}
	engIDResp, err := callWithHeaders(ctx, client.GetCallerIdentity, withSSO("eng@example.com"), &convergev1.GetCallerIdentityRequest{})
	if err != nil || !engIDResp.Msg.GetIdentity().GetCapabilities().GetCanProposeRule() {
		t.Fatalf("expected engineer CanProposeRule=true, got %+v err=%v", engIDResp, err)
	}
}

type failScopeDirectory struct {
	*missionDirectory
	errRepo string
}

func (d *failScopeDirectory) ResolveRepoScope(ctx context.Context, repo string) (auth.RepoScope, error) {
	if repo == d.errRepo {
		return auth.RepoScope{}, errors.New("directory lookup failed")
	}
	return d.missionDirectory.ResolveRepoScope(ctx, repo)
}

func TestPhase4SecurityHardening_ProposeRuleAndEscalateRun(t *testing.T) {
	const hmacSecret = "phase4-sec-secret"
	store := index.NewMemoryStore()
	ctx := context.Background()
	now := time.Now().UTC()

	_ = store.UpsertMission(ctx, index.MissionRecord{
		MissionID:  "m-a",
		DataRegion: "us-central1",
		Team:       "platform",
		TenantID:   "tenant-a",
		Visibility: auth.VisibilityTeamScoped,
		Title:      "Mission A",
		CreatedBy:  "eng@example.com",
		CreatedAt:  now,
		UpdatedAt:  now,
	})
	_ = store.UpsertRun(ctx, index.RunRecord{
		WorkflowID:          "wf-a",
		RunID:               "run-a",
		MissionID:           "m-a",
		DataRegion:          "us-central1",
		Team:                "platform",
		TenantID:            "tenant-a",
		RepoPath:            "github.com/org/api",
		Visibility:          auth.VisibilityTeamScoped,
		Tier:                "tier_1_scoped",
		State:               "ESCALATED",
		ChangeID:            "88",
		BudgetLimitCentsUSD: 150,
		SnapshotJSON:        []byte(`{"driver":"pi","model":"gemini-2.5-flash"}`),
		UpdatedAt:           now,
	})
	_ = store.UpsertRun(ctx, index.RunRecord{
		WorkflowID:   "wf-b",
		RunID:        "run-b",
		MissionID:    "m-b",
		DataRegion:   "us-central1",
		Team:         "other",
		TenantID:     "tenant-b",
		RepoPath:     "github.com/org/other",
		Visibility:   auth.VisibilityTeamScoped,
		Tier:         "tier_1_scoped",
		State:        "ESCALATED",
		SnapshotJSON: []byte(`{"rungId":"codemod"}`),
		UpdatedAt:    now,
	})
	_ = store.UpsertRun(ctx, index.RunRecord{
		WorkflowID:   "wf-err-repo",
		RunID:        "run-err-repo",
		DataRegion:   "us-central1",
		Team:         "platform",
		TenantID:     "tenant-a",
		RepoPath:     "github.com/org/broken",
		Visibility:   auth.VisibilityTeamScoped,
		Tier:         "tier_1_scoped",
		State:        "ESCALATED",
		SnapshotJSON: []byte(`{"rungId":"codemod"}`),
		UpdatedAt:    now,
	})

	pol := auth.DefaultPolicy()
	pol.Visibility.ForceRestrictedWhen = nil
	engine, err := auth.NewPolicyEngine(pol)
	if err != nil {
		t.Fatalf("NewPolicyEngine: %v", err)
	}
	gwAuth, err := auth.NewGatewayHeaderAuthenticator(auth.GatewayHeaderConfig{HMACSecret: hmacSecret})
	if err != nil {
		t.Fatalf("NewGatewayHeaderAuthenticator: %v", err)
	}
	dir := &failScopeDirectory{
		missionDirectory: &missionDirectory{
			principals: map[string]auth.Principal{
				"eng@example.com": {
					ID:          "eng@example.com",
					Email:       "eng@example.com",
					ScopedRoles: map[string]string{"team:platform": "engineer", "tenant:tenant-a": "engineer"},
				},
			},
			repos: map[string]auth.RepoScope{
				"github.com/org/api":   {Team: "platform", TenantID: "tenant-a", DataRegion: "us-central1"},
				"github.com/org/other": {Team: "other", TenantID: "tenant-b", DataRegion: "us-central1"},
			},
		},
		errRepo: "github.com/org/broken",
	}

	ctrl := &spyController{}
	proposer := &stubRuleProposer{}
	srv := NewServer(Config{
		Authenticator:  gwAuth,
		Directory:      dir,
		Authorizer:     engine,
		Residency:      &residency.Config{Mode: residency.ModeSovereignCell, CellRegion: "us-central1", AllowedOrigins: []string{"https://studio.example.com"}, Repos: residency.ReposResidencyConfig{AllowedDataRegions: []string{"us-central1"}}},
		AllowedOrigins: []string{"https://studio.example.com"},
		Controller:     ctrl,
		RunIndex:       store,
		MissionIndex:   store,
		RuleProposer:   proposer,
	})
	mux := http.NewServeMux()
	srv.Register(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	withSSO := func(email string) http.Header {
		nowStr := time.Now().UTC().Format(time.RFC3339)
		h := make(http.Header)
		h.Set("Origin", "https://studio.example.com")
		h.Set("X-Auth-Request-Email", email)
		h.Set("X-Auth-Request-User", email)
		h.Set("X-Auth-Request-Regions", "us-central1")
		h.Set("X-Auth-Request-Auth-Time", nowStr)
		h.Set("X-Converge-Proxy-Timestamp", nowStr)
		h.Set("X-Converge-Proxy-Signature", auth.SignGatewayHeaders(hmacSecret, auth.GatewaySignedHeaders{
			Timestamp: nowStr,
			Email:     email,
			Subject:   email,
			Regions:   "us-central1",
			AuthTime:  nowStr,
		}))
		return h
	}
	client := convergev1connect.NewConvergeServiceClient(ts.Client(), ts.URL)

	// 1. ProposeFactoryRule: allowed mission_id MUST NOT mask disallowed target_repo.
	if _, err := callWithHeaders(ctx, client.ProposeFactoryRule, withSSO("eng@example.com"), &convergev1.ProposeFactoryRuleRequest{
		MissionId:    "m-a",
		Title:        "Cross-team rule",
		RuleMarkdown: "Keep interfaces small",
		TargetRepo:   "github.com/org/other",
	}); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected PermissionDenied for disallowed target_repo despite allowed mission_id, got %v", err)
	}

	// 2. ProposeFactoryRule: both mission_id and workflow_id checked (cross-tenant workflow_id -> 404).
	if _, err := callWithHeaders(ctx, client.ProposeFactoryRule, withSSO("eng@example.com"), &convergev1.ProposeFactoryRuleRequest{
		MissionId:    "m-a",
		WorkflowId:   "wf-b",
		Title:        "Rule",
		RuleMarkdown: "Keep interfaces small",
		TargetRepo:   "github.com/org/api",
	}); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("expected NotFound when workflow_id belongs to another tenant, got %v", err)
	}

	// 3. ProposeFactoryRule: DLP scans category as well.
	if _, err := callWithHeaders(ctx, client.ProposeFactoryRule, withSSO("eng@example.com"), &convergev1.ProposeFactoryRuleRequest{
		MissionId:    "m-a",
		Title:        "Clean title",
		Category:     "MSH|^~\\&|APP|FAC|123-45-6789",
		RuleMarkdown: "Keep interfaces small",
		TargetRepo:   "github.com/org/api",
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected DLP InvalidArgument on category, got %v", err)
	}

	// 4. EscalateRun: negative, int32 overflow, and MaxBudgetCentsUSD ceiling checks.
	if _, err := callWithHeaders(ctx, client.EscalateRun, withSSO("eng@example.com"), &convergev1.EscalateRunRequest{
		WorkflowId:           "wf-a",
		TargetRungId:         "pro",
		BudgetTopUpCentsUsd:  -10,
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument on negative top-up, got %v", err)
	}
	if _, err := callWithHeaders(ctx, client.EscalateRun, withSSO("eng@example.com"), &convergev1.EscalateRunRequest{
		WorkflowId:           "wf-a",
		TargetRungId:         "pro",
		BudgetTopUpCentsUsd:  math.MaxInt32,
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument on overflow top-up, got %v", err)
	}
	if _, err := callWithHeaders(ctx, client.EscalateRun, withSSO("eng@example.com"), &convergev1.EscalateRunRequest{
		WorkflowId:           "wf-a",
		TargetRungId:         "pro",
		BudgetTopUpCentsUsd:  5000,
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument exceeding rung MaxBudgetCentsUSD, got %v", err)
	}

	// 5. EscalateRun: ResolveRepoScope error fails closed.
	if _, err := callWithHeaders(ctx, client.EscalateRun, withSSO("eng@example.com"), &convergev1.EscalateRunRequest{
		WorkflowId:   "wf-err-repo",
		TargetRungId: "flash",
	}); connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("expected Internal fail-closed on ResolveRepoScope error, got %v", err)
	}

	// 6. EscalateRun with ChangeID populates ExistingBranch deterministically.
	if _, err := callWithHeaders(ctx, client.EscalateRun, withSSO("eng@example.com"), &convergev1.EscalateRunRequest{
		WorkflowId:   "wf-a",
		TargetRungId: "pro",
		Reason:       "Retry with larger context",
	}); err != nil {
		t.Fatalf("EscalateRun failed: %v", err)
	}
	if ctrl.lastTask == nil || ctrl.lastTask.ExistingChangeID != "88" || ctrl.lastTask.ExistingBranch != "converge/run-a" {
		t.Fatalf("expected ExistingChangeID=88 and ExistingBranch=converge/run-a, got %+v", ctrl.lastTask)
	}
}

func TestProposeFactoryRule_ContaminationFirewall(t *testing.T) {
	const hmacSecret = "phase4-firewall-secret"
	store := index.NewMemoryStore()
	ctx := context.Background()
	now := time.Now().UTC()

	_ = store.UpsertMission(ctx, index.MissionRecord{
		MissionID:   "m-restricted",
		DataRegion:  "us-central1",
		Team:        "platform",
		TenantID:    "tenant-a",
		Visibility:  auth.VisibilityRestricted,
		Title:       "Restricted Mission",
		TargetRepos: []string{"github.com/org/api"},
		CreatedBy:   "lead@example.com",
		CreatedAt:   now,
		UpdatedAt:   now,
	})
	_ = store.UpsertMission(ctx, index.MissionRecord{
		MissionID:   "m-team",
		DataRegion:  "us-central1",
		Team:        "platform",
		TenantID:    "tenant-a",
		Visibility:  auth.VisibilityTeamScoped,
		Title:       "Team Mission",
		TargetRepos: []string{"github.com/org/api"},
		CreatedBy:   "lead@example.com",
		CreatedAt:   now,
		UpdatedAt:   now,
	})
	_ = store.UpsertRun(ctx, index.RunRecord{
		WorkflowID: "wf-restricted-standalone",
		RunID:      "run-r1",
		DataRegion: "us-central1",
		Team:       "platform",
		TenantID:   "tenant-a",
		RepoPath:   "github.com/org/api",
		Visibility: auth.VisibilityRestricted,
		Tier:       "tier_1_scoped",
		State:      "ESCALATED",
		UpdatedAt:  now,
	})
	_ = store.UpsertRun(ctx, index.RunRecord{
		WorkflowID: "wf-restricted-under-team",
		RunID:      "run-r2",
		MissionID:  "m-team",
		DataRegion: "us-central1",
		Team:       "platform",
		TenantID:   "tenant-a",
		RepoPath:   "github.com/org/api",
		Visibility: auth.VisibilityRestricted,
		Tier:       "tier_1_scoped",
		State:      "ESCALATED",
		UpdatedAt:  now,
	})

	pol := auth.DefaultPolicy()
	pol.Visibility.ForceRestrictedWhen = nil
	engine, err := auth.NewPolicyEngine(pol)
	if err != nil {
		t.Fatalf("NewPolicyEngine: %v", err)
	}
	gwAuth, err := auth.NewGatewayHeaderAuthenticator(auth.GatewayHeaderConfig{HMACSecret: hmacSecret})
	if err != nil {
		t.Fatalf("NewGatewayHeaderAuthenticator: %v", err)
	}
	dir := &missionDirectory{
		principals: map[string]auth.Principal{
			"lead@example.com": {
				ID:          "lead@example.com",
				Email:       "lead@example.com",
				GlobalRoles: []string{"platform-admin"},
				ScopedRoles: map[string]string{
					"team:platform": "lead",
					"tenant:tenant-a": "lead",
					"tenant:tenant-b": "lead",
				},
			},
		},
		repos: map[string]auth.RepoScope{
			"github.com/org/api":    {Team: "platform", TenantID: "tenant-a", DataRegion: "us-central1"},
			"github.com/org/tenant-b": {Team: "platform", TenantID: "tenant-b", DataRegion: "us-central1"},
		},
	}

	proposer := &stubRuleProposer{}
	srv := NewServer(Config{
		Authenticator:  gwAuth,
		Directory:      dir,
		Authorizer:     engine,
		Residency:      &residency.Config{Mode: residency.ModeSovereignCell, CellRegion: "us-central1", AllowedOrigins: []string{"https://studio.example.com"}, Repos: residency.ReposResidencyConfig{AllowedDataRegions: []string{"us-central1"}}},
		AllowedOrigins: []string{"https://studio.example.com"},
		RunIndex:       store,
		MissionIndex:   store,
		RuleProposer:   proposer,
	})
	mux := http.NewServeMux()
	srv.Register(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	withSSO := func(email string) http.Header {
		nowStr := time.Now().UTC().Format(time.RFC3339)
		h := make(http.Header)
		h.Set("Origin", "https://studio.example.com")
		h.Set("X-Auth-Request-Email", email)
		h.Set("X-Auth-Request-User", email)
		h.Set("X-Auth-Request-Regions", "us-central1")
		h.Set("X-Auth-Request-Auth-Time", nowStr)
		h.Set("X-Converge-Proxy-Timestamp", nowStr)
		h.Set("X-Converge-Proxy-Signature", auth.SignGatewayHeaders(hmacSecret, auth.GatewaySignedHeaders{
			Timestamp: nowStr,
			Email:     email,
			Subject:   email,
			Regions:   "us-central1",
			AuthTime:  nowStr,
		}))
		return h
	}
	client := convergev1connect.NewConvergeServiceClient(ts.Client(), ts.URL)

	cases := []struct {
		name string
		req  *convergev1.ProposeFactoryRuleRequest
	}{
		{
			name: "restricted mission",
			req: &convergev1.ProposeFactoryRuleRequest{
				MissionId:    "m-restricted",
				Title:        "Rule from restricted mission",
				RuleMarkdown: "Keep interfaces small",
				TargetRepo:   "github.com/org/api",
			},
		},
		{
			name: "restricted standalone run",
			req: &convergev1.ProposeFactoryRuleRequest{
				WorkflowId:   "wf-restricted-standalone",
				Title:        "Rule from restricted run",
				RuleMarkdown: "Keep interfaces small",
				TargetRepo:   "github.com/org/api",
			},
		},
		{
			name: "restricted run under team mission",
			req: &convergev1.ProposeFactoryRuleRequest{
				MissionId:    "m-team",
				WorkflowId:   "wf-restricted-under-team",
				Title:        "Rule from restricted child run",
				RuleMarkdown: "Keep interfaces small",
				TargetRepo:   "github.com/org/api",
			},
		},
		{
			name: "cross-tenant target repo",
			req: &convergev1.ProposeFactoryRuleRequest{
				MissionId:    "m-team",
				Title:        "Cross-tenant rule",
				RuleMarkdown: "Keep interfaces small",
				TargetRepo:   "github.com/org/tenant-b",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := callWithHeaders(ctx, client.ProposeFactoryRule, withSSO("lead@example.com"), tc.req); connect.CodeOf(err) != connect.CodePermissionDenied {
				t.Fatalf("expected PermissionDenied for %s, got %v", tc.name, err)
			}
		})
	}
	if len(proposer.reqs) != 0 {
		t.Fatalf("expected RuleProposer never called on firewall denials, got %d calls", len(proposer.reqs))
	}
}

var _ workflows.RepoTaskInput
