package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/gen/converge/v1/convergev1connect"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/index"
	"github.com/divergedev/converge/pkg/ingest"
	"github.com/divergedev/converge/pkg/planner"
	"github.com/divergedev/converge/pkg/residency"
	"github.com/divergedev/converge/pkg/workflows"
	sdkclient "go.temporal.io/sdk/client"
)

type stubMissionCtrl struct {
	started []workflows.MissionInput
	signals []struct {
		wfID string
		name string
		arg  any
	}
}

func (c *stubMissionCtrl) StartMission(_ context.Context, in workflows.MissionInput) (sdkclient.WorkflowRun, error) {
	c.started = append(c.started, in)
	return fakeWorkflowRun{id: "wf-" + in.MissionID}, nil
}

func (c *stubMissionCtrl) SignalMission(_ context.Context, wfID, signalName string, arg any) error {
	c.signals = append(c.signals, struct {
		wfID string
		name string
		arg  any
	}{wfID: wfID, name: signalName, arg: arg})
	return nil
}

func (c *stubMissionCtrl) QueryMissionState(_ context.Context, _ string) (workflows.MissionStateSnapshot, error) {
	return workflows.MissionStateSnapshot{}, nil
}

type stubMergeExecutor struct {
	manualOnly bool
}

func (m *stubMergeExecutor) ApproveAndMerge(_ context.Context, req MergeRequest) (MergeResult, error) {
	if m.manualOnly {
		return MergeResult{
			Merged:                   false,
			RequiresManualForgeMerge: true,
			ChangeURL:                "https://forge.example/org/api/-/merge_requests/42",
			Message:                  "CODEOWNERS requires manual merge on forge",
		}, nil
	}
	return MergeResult{
		Merged:    true,
		ChangeURL: "https://forge.example/org/api/-/merge_requests/42",
		Message:   "Merged atomically at " + req.ExpectedHeadSHA,
		HeadSHA:   req.ExpectedHeadSHA,
	}, nil
}

type missionDirectory struct {
	principals map[string]auth.Principal
	repos      map[string]auth.RepoScope
}

func (d *missionDirectory) Enrich(_ context.Context, p auth.Principal) (auth.Principal, error) {
	if mapped, ok := d.principals[p.Email]; ok {
		out := p
		if mapped.ID != "" {
			out.ID = mapped.ID
		}
		if mapped.Email != "" {
			out.Email = mapped.Email
		}
		out.GlobalRoles = mapped.GlobalRoles
		out.ScopedRoles = mapped.ScopedRoles
		return out, nil
	}
	return p, nil
}

func (d *missionDirectory) ResolveRepoScope(_ context.Context, repo string) (auth.RepoScope, error) {
	if rs, ok := d.repos[repo]; ok {
		return rs, nil
	}
	return auth.RepoScope{}, nil
}

type missionFnAuth struct {
	fn func(ctx context.Context, r *http.Request) (auth.Principal, error)
}

func (a missionFnAuth) Authenticate(ctx context.Context, r *http.Request) (auth.Principal, error) {
	return a.fn(ctx, r)
}

func TestMissionRPCs_LifecycleSecurityGatesAntiIDORAndMergeFallback(t *testing.T) {
	const hmacSecret = "phase3-gateway-secret"
	store := index.NewMemoryStore()
	broker := index.NewMemoryBroker(store)
	mCtrl := &stubMissionCtrl{}
	mergeExec := &stubMergeExecutor{}

	policyYAML := `
apiVersion: converge.divergedev.io/v1alpha1
kind: AuthzPolicy
roles:
  engineer:
    scope: scoped
    allow:
      - mission:read
      - mission:create
      - mission:chat
      - mission:attach_source
      - mission:answer_clarification
      - mission:mark_ready
      - run:read
      - task:submit
      - task:steer
      - plan:approve
      - change:merge
      - fleet:control_wave
    constraints:
      max_tier: AUTONOMY_TIER_3_HIGH_ASSURANCE
  viewer:
    scope: scoped
    allow:
      - mission:read
      - run:read
guardrails:
  require_interactive_web_session:
    - plan:approve
    - change:merge
    - fleet:control_wave
    - flags:write
  require_fresh_auth_minutes:
    plan:approve: 15
    change:merge: 15
    fleet:control_wave: 15
  separation_of_duties:
    no_self_merge: true
    no_self_plan_ack_min_tier: AUTONOMY_TIER_3_HIGH_ASSURANCE
visibility:
  default_mission_visibility: team_scoped
  require_explicit_tenant_grant: true
`
	pol, err := auth.LoadPolicy([]byte(policyYAML))
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	engine, err := auth.NewPolicyEngine(pol)
	if err != nil {
		t.Fatalf("NewPolicyEngine: %v", err)
	}
	gwAuth, err := auth.NewGatewayHeaderAuthenticator(auth.GatewayHeaderConfig{HMACSecret: hmacSecret})
	if err != nil {
		t.Fatalf("NewGatewayHeaderAuthenticator: %v", err)
	}
	jwtAuth := missionFnAuth{fn: func(_ context.Context, r *http.Request) (auth.Principal, error) {
		hdr := r.Header.Get("Authorization")
		if strings.HasPrefix(hdr, "Bearer cli-") {
			email := strings.TrimPrefix(hdr, "Bearer cli-") + "@example.com"
			return auth.Principal{
				ID:       email,
				Email:    email,
				Kind:     auth.PrincipalHuman,
				Channel:  auth.ChannelCLIJWT,
				AuthMode: "oidc-jwt",
				AuthTime: time.Now().UTC(),
			}, nil
		}
		return auth.Principal{}, auth.ErrUnauthenticated
	}}

	dir := &missionDirectory{
		principals: map[string]auth.Principal{
			"alice@example.com": {
				ID:          "alice@example.com",
				Email:       "alice@example.com",
				ScopedRoles: map[string]string{"team:platform": "engineer", "tenant:tenant-a": "engineer"},
			},
			"bob@example.com": {
				ID:          "bob@example.com",
				Email:       "bob@example.com",
				ScopedRoles: map[string]string{"team:platform": "engineer", "tenant:tenant-a": "engineer"},
			},
			"eve@example.com": {
				ID:          "eve@example.com",
				Email:       "eve@example.com",
				ScopedRoles: map[string]string{"team:other": "engineer", "tenant:tenant-b": "engineer"},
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

	brokerRead := ingest.NewReadBroker([]ingest.AllowlistRule{
		{
			ID:             "docs-allow",
			ConnectorID:    "builtin-upload",
			Kind:           ingest.SourceUpload,
			AllowedTeams:   []string{"platform"},
			AllowedTenants: []string{"tenant-a"},
			AllowedRegions: []string{"us-central1"},
			ReadOnly:       true,
		},
	}, &ingest.UploadConnector{})

	srv := NewServer(Config{
		Authenticator:  &auth.ChainAuthenticator{Authenticators: []auth.Authenticator{gwAuth, jwtAuth}},
		Directory:      dir,
		Authorizer:     engine,
		Residency:      &residency.Config{Mode: residency.ModeSovereignCell, CellRegion: "us-central1", AllowedOrigins: []string{"https://studio.example.com"}, Repos: residency.ReposResidencyConfig{AllowedDataRegions: []string{"us-central1"}}},
		AllowedOrigins: []string{"https://studio.example.com"},
		RunIndex:       store,
		Stream:         broker,
		MissionIndex:   store,
		MissionStream:  broker,
		MissionController: mCtrl,
		ReadBroker:        brokerRead,
		SpecPlanner:       planner.NewHeuristicPlanner(),
		MergeExecutor:     mergeExec,
	})

	mux := http.NewServeMux()
	srv.Register(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	ctx := context.Background()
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

	// 1. Save & list template.
	tplResp, err := callWithHeaders(ctx, client.SaveTemplate, withSSO("alice@example.com"), &convergev1.SaveTemplateRequest{
		Template: &convergev1.MissionTemplate{
			Name:           "Security Patch",
			Lane:           convergev1.MissionLane_MISSION_LANE_HIGH_ASSURANCE,
			DefaultTier:    convergev1.AutonomyTier_AUTONOMY_TIER_3_HIGH_ASSURANCE,
			PromptTemplate: "Harden TLS configuration cleanly",
			TargetRepos:    []string{"github.com/org/api"},
		},
	})
	if err != nil || tplResp.Msg.GetTemplate().GetId() == "" {
		t.Fatalf("SaveTemplate failed: %v", err)
	}
	listTpl, err := callWithHeaders(ctx, client.ListTemplates, withSSO("alice@example.com"), &convergev1.ListTemplatesRequest{
		Lane: convergev1.MissionLane_MISSION_LANE_HIGH_ASSURANCE,
	})
	if err != nil || len(listTpl.Msg.GetTemplates()) != 1 {
		t.Fatalf("ListTemplates failed: %v resp=%+v", err, listTpl)
	}

	// 2. DLP rejects HL7 / PHI on CreateMission.
	if _, err := callWithHeaders(ctx, client.CreateMission, withSSO("alice@example.com"), &convergev1.CreateMissionRequest{
		Title:      "MSH|^~\\&|APP|FAC|Patient 123-45-6789",
		Team:       "platform",
		TenantId:   "tenant-a",
		DataRegion: "us-central1",
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected DLP InvalidArgument, got %v", err)
	}

	// 3. Alice creates mission using template.
	createResp, err := callWithHeaders(ctx, client.CreateMission, withSSO("alice@example.com"), &convergev1.CreateMissionRequest{
		Title:      "Rotate TLS Config",
		Team:       "platform",
		TenantId:   "tenant-a",
		DataRegion: "us-central1",
		TemplateId: tplResp.Msg.GetTemplate().GetId(),
	})
	if err != nil {
		t.Fatalf("CreateMission failed: %v", err)
	}
	missionID := createResp.Msg.GetDetail().GetSummary().GetMissionId()
	if missionID == "" || len(mCtrl.started) != 1 {
		t.Fatalf("expected started mission, got detail=%+v", createResp.Msg.GetDetail())
	}

	// 4. Eve (wrong tenant tenant-b) gets 404 NotFound anti-IDOR on GetMissionDetail and WatchMission.
	if _, err := callWithHeaders(ctx, client.GetMissionDetail, withSSO("eve@example.com"), &convergev1.GetMissionDetailRequest{
		MissionId: missionID,
	}); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("expected 404 NotFound for cross-tenant GetMissionDetail, got %v", err)
	}

	// 5. Attach source + DLP check + chat + clarification + ready + preview.
	if _, err := callWithHeaders(ctx, client.AttachMissionSource, withSSO("alice@example.com"), &convergev1.AttachMissionSourceRequest{
		MissionId: missionID,
		Kind:      "upload",
		Title:     "Spec Doc",
		Content:   "Must disable TLS 1.0.",
	}); err != nil {
		t.Fatalf("AttachMissionSource failed: %v", err)
	}
	chatResp, err := callWithHeaders(ctx, client.SendMissionChat, withSSO("alice@example.com"), &convergev1.SendMissionChatRequest{
		MissionId:    missionID,
		BodyMarkdown: "Ensure zero downtime.",
	})
	if err != nil || chatResp.Msg.GetPlannerReply().GetSeq() == 0 {
		t.Fatalf("SendMissionChat failed: %v", err)
	}
	if _, err := callWithHeaders(ctx, client.AnswerClarification, withSSO("alice@example.com"), &convergev1.AnswerClarificationRequest{
		MissionId:        missionID,
		QuestionId:       "q-rollout",
		SelectedOptionId: "opt-staged",
	}); err != nil {
		t.Fatalf("AnswerClarification failed: %v", err)
	}
	readyResp, err := callWithHeaders(ctx, client.MarkMissionReady, withSSO("alice@example.com"), &convergev1.MarkMissionReadyRequest{
		MissionId: missionID,
	})
	if err != nil || !readyResp.Msg.GetFrozenSpec().GetDraft().GetFrozen() {
		t.Fatalf("MarkMissionReady failed: %v", err)
	}
	specSHA := readyResp.Msg.GetFrozenSpec().GetSpecSha256()

	previewResp, err := callWithHeaders(ctx, client.PreviewWorkOrder, withSSO("alice@example.com"), &convergev1.PreviewWorkOrderRequest{
		MissionId: missionID,
	})
	if err != nil || previewResp.Msg.GetSpecSha256() != specSHA {
		t.Fatalf("PreviewWorkOrder failed: %v", err)
	}

	// 6. RevisePlan & re-freeze.
	if _, err := callWithHeaders(ctx, client.RevisePlan, withSSO("alice@example.com"), &convergev1.RevisePlanRequest{
		MissionId: missionID,
		Feedback:  "Include staging smoke check",
	}); err != nil {
		t.Fatalf("RevisePlan failed: %v", err)
	}
	readyResp, err = callWithHeaders(ctx, client.MarkMissionReady, withSSO("alice@example.com"), &convergev1.MarkMissionReadyRequest{
		MissionId: missionID,
	})
	if err != nil {
		t.Fatalf("second MarkMissionReady failed: %v", err)
	}
	specSHA = readyResp.Msg.GetFrozenSpec().GetSpecSha256()

	// 7. Critical gates: CLI_JWT rejected with HUMAN_CONFIRMATION_REQUIRED; Alice self-approve rejected; Bob WEB_INTERACTIVE succeeds.
	cliHdr := http.Header{"Authorization": []string{"Bearer cli-bob"}}
	if _, err := callWithHeaders(ctx, client.ApprovePlan, cliHdr, &convergev1.ApprovePlanRequest{
		MissionId:          missionID,
		ExpectedSpecSha256: specSHA,
	}); connect.CodeOf(err) != connect.CodePermissionDenied || !strings.Contains(err.Error(), "HUMAN_CONFIRMATION_REQUIRED") {
		t.Fatalf("expected CLI_JWT HUMAN_CONFIRMATION_REQUIRED, got %v", err)
	}
	if _, err := callWithHeaders(ctx, client.ApprovePlan, withSSO("alice@example.com"), &convergev1.ApprovePlanRequest{
		MissionId:          missionID,
		ExpectedSpecSha256: specSHA,
	}); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected self-approval denial on HIGH_ASSURANCE, got %v", err)
	}
	if _, err := callWithHeaders(ctx, client.ApprovePlan, withSSO("bob@example.com"), &convergev1.ApprovePlanRequest{
		MissionId:          missionID,
		ExpectedSpecSha256: specSHA,
	}); err != nil {
		t.Fatalf("ApprovePlan by bob failed: %v", err)
	}

	// 8. WatchMission streams existing/new messages.
	wCtx, wCancel := context.WithTimeout(ctx, 2*time.Second)
	defer wCancel()
	wReq := connect.NewRequest(&convergev1.WatchMissionRequest{MissionId: missionID, AfterSeq: 0})
	for k, vs := range withSSO("bob@example.com") {
		wReq.Header()[k] = vs
	}
	wStream, err := client.WatchMission(wCtx, wReq)
	if err != nil {
		t.Fatalf("WatchMission failed: %v", err)
	}
	if !wStream.Receive() || wStream.Msg().GetMessage().GetSeq() == 0 {
		t.Fatalf("expected streamed mission message, err=%v", wStream.Err())
	}
	_ = wStream.Close()

	// 9. ReviewThread + SteerTask + ControlRollout + ApproveAndMerge (manual forge fallback -> atomic merge).
	if _, err := callWithHeaders(ctx, client.CreateReviewThread, withSSO("bob@example.com"), &convergev1.CreateReviewThreadRequest{
		MissionId:  missionID,
		AnchorKind: "diff",
		AnchorRef:  "tls.go:10",
		Body:       "Looks clean",
	}); err != nil {
		t.Fatalf("CreateReviewThread failed: %v", err)
	}
	if _, err := callWithHeaders(ctx, client.SteerTask, withSSO("bob@example.com"), &convergev1.SteerTaskRequest{
		MissionId:       missionID,
		ExpectedHeadSha: "sha-1",
		Instructions:    "Re-run integration tests",
	}); err != nil {
		t.Fatalf("SteerTask failed: %v", err)
	}
	if _, err := callWithHeaders(ctx, client.ControlRollout, withSSO("bob@example.com"), &convergev1.ControlRolloutRequest{
		MissionId: missionID,
		Action:    "pause",
		Reason:    "Checking canary",
	}); err != nil {
		t.Fatalf("ControlRollout pause failed: %v", err)
	}

	// Self-merge forbidden for Alice; manual forge fallback when CODEOWNERS required; atomic merge by Bob succeeds.
	if _, err := callWithHeaders(ctx, client.ApproveAndMerge, withSSO("alice@example.com"), &convergev1.ApproveAndMergeRequest{
		MissionId: missionID,
	}); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected self-merge PermissionDenied, got %v", err)
	}

	mergeExec.manualOnly = true
	manualResp, err := callWithHeaders(ctx, client.ApproveAndMerge, withSSO("bob@example.com"), &convergev1.ApproveAndMergeRequest{
		MissionId:       missionID,
		RepoPath:        "github.com/org/api",
		ChangeId:        "42",
		ExpectedHeadSha: "sha-2",
	})
	if err != nil || manualResp.Msg.GetMerged() || !manualResp.Msg.GetRequiresManualForgeMerge() {
		t.Fatalf("expected manual forge merge response, got %+v err=%v", manualResp, err)
	}

	mergeExec.manualOnly = false
	mergedResp, err := callWithHeaders(ctx, client.ApproveAndMerge, withSSO("bob@example.com"), &convergev1.ApproveAndMergeRequest{
		MissionId:       missionID,
		RepoPath:        "github.com/org/api",
		ChangeId:        "42",
		ExpectedHeadSha: "sha-2",
	})
	if err != nil || !mergedResp.Msg.GetMerged() || mergedResp.Msg.GetSummary().GetState() != convergev1.MissionState_MISSION_STATE_CONVERGED {
		t.Fatalf("expected merged CONVERGED response, got %+v err=%v", mergedResp, err)
	}
}

type errMissionCtrl struct {
	stubMissionCtrl
	signalErr error
}

func (c *errMissionCtrl) SignalMission(ctx context.Context, wfID, signalName string, arg any) error {
	if c.signalErr != nil {
		return c.signalErr
	}
	return c.stubMissionCtrl.SignalMission(ctx, wfID, signalName, arg)
}

func TestMissionSecurityHardening_SoDTemplatesScopeAndSteer(t *testing.T) {
	const hmacSecret = "mission-sec-secret"
	store := index.NewMemoryStore()
	ctx := context.Background()
	now := time.Now().UTC()

	pol := auth.DefaultPolicy()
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
			"alice@example.com": {
				ID:          "alice@example.com",
				Email:       "alice@example.com",
				ScopedRoles: map[string]string{"team:platform": "lead", "tenant:tenant-a": "lead"},
			},
			"bob@example.com": {
				ID:          "bob@example.com",
				Email:       "bob@example.com",
				GlobalRoles: []string{"security-auditor", "factory-fleet-operator"},
				ScopedRoles: map[string]string{"team:platform": "lead", "tenant:tenant-a": "lead"},
			},
			"eve@example.com": {
				ID:          "eve@example.com",
				Email:       "eve@example.com",
				ScopedRoles: map[string]string{"team:other": "lead", "tenant:tenant-b": "lead"},
			},
		},
		repos: map[string]auth.RepoScope{
			"github.com/org/api":      {Team: "platform", TenantID: "tenant-a", DataRegion: "us-central1"},
			"github.com/org/other":    {Team: "other", TenantID: "tenant-b", DataRegion: "us-central1"},
			"github.com/org/tier3api": {Team: "platform", TenantID: "tenant-a", DataRegion: "us-central1", TierFloor: converge.AutonomyTier3HighAssurance},
		},
	}

	mCtrl := &errMissionCtrl{}
	srv := NewServer(Config{
		Authenticator:     gwAuth,
		Directory:         dir,
		Authorizer:        engine,
		Residency:         &residency.Config{Mode: residency.ModeSovereignCell, CellRegion: "us-central1", AllowedOrigins: []string{"https://studio.example.com"}, Repos: residency.ReposResidencyConfig{AllowedDataRegions: []string{"us-central1"}}},
		AllowedOrigins:    []string{"https://studio.example.com"},
		RunIndex:          store,
		MissionIndex:      store,
		MissionController: mCtrl,
		MergeExecutor:     &stubMergeExecutor{},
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

	// 1. SaveTemplate overwrite blocked for unauthorized caller; CreateMission applies template auth + ForceRestrictedWhen + TierFloor.
	if err := store.SaveTemplate(ctx, index.MissionTemplateRecord{
		ID:             "tpl-other",
		Name:           "Other Team Template",
		Lane:           "SPEC",
		DefaultTier:    "tier_1_scoped",
		PromptTemplate: "Do work",
		TargetRepos:    []string{"github.com/org/other"},
		CreatedBy:      "eve@example.com",
		UpdatedAt:      now,
	}); err != nil {
		t.Fatalf("SaveTemplate seed: %v", err)
	}
	if _, err := callWithHeaders(ctx, client.SaveTemplate, withSSO("alice@example.com"), &convergev1.SaveTemplateRequest{
		Template: &convergev1.MissionTemplate{
			Id:             "tpl-other",
			Name:           "Hijacked",
			PromptTemplate: "Hijacked",
			TargetRepos:    []string{"github.com/org/api"},
		},
	}); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected PermissionDenied overwriting another team's template, got %v", err)
	}
	if _, err := callWithHeaders(ctx, client.CreateMission, withSSO("alice@example.com"), &convergev1.CreateMissionRequest{
		Title:       "From disallowed template",
		TemplateId:  "tpl-other",
		Team:        "platform",
		TenantId:    "tenant-a",
		DataRegion:  "us-central1",
		TargetRepos: []string{"github.com/org/api"},
	}); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected PermissionDenied applying template with disallowed target repo, got %v", err)
	}

	created, err := callWithHeaders(ctx, client.CreateMission, withSSO("alice@example.com"), &convergev1.CreateMissionRequest{
		Title:       "Tier3 floor + ForceRestricted",
		Team:        "platform",
		TenantId:    "tenant-a",
		DataRegion:  "us-central1",
		Environment: "dev",
		Tier:        convergev1.AutonomyTier_AUTONOMY_TIER_1_SCOPED,
		TargetRepos: []string{"github.com/org/tier3api"},
	})
	if err != nil {
		t.Fatalf("CreateMission failed: %v", err)
	}
	mSummary := created.Msg.GetDetail().GetSummary()
	if mSummary.GetTier() != convergev1.AutonomyTier_AUTONOMY_TIER_3_HIGH_ASSURANCE {
		t.Fatalf("expected TierFloor Tier3, got %v", mSummary.GetTier())
	}
	if mSummary.GetVisibility() != auth.VisibilityRestricted {
		t.Fatalf("expected VisibilityRestricted via ForceRestrictedWhen (tenant_id / tier_3), got %q", mSummary.GetVisibility())
	}

	// 2. Non-latest SpecVersion author (bob) MUST be blocked from self-approving plan & merge (alice authored v2).
	mID := mSummary.GetMissionId()
	_ = store.SaveSpecVersion(ctx, index.MissionSpecVersionRecord{
		MissionID:   mID,
		Version:     1,
		SpecSHA256:  "sha-v1",
		SpecJSON:    []byte(`{"draft":{"problemStatement":"v1","targetRepos":["github.com/org/tier3api"],"specSha256":"sha-v1","frozen":false},"plan":{"effectiveTier":4}}`),
		AuthorActor: "bob@example.com",
	})
	_ = store.SaveSpecVersion(ctx, index.MissionSpecVersionRecord{
		MissionID:   mID,
		Version:     2,
		SpecSHA256:  "sha-v2",
		SpecJSON:    []byte(`{"draft":{"problemStatement":"v2","targetRepos":["github.com/org/tier3api"],"specSha256":"sha-v2","frozen":true},"plan":{"effectiveTier":4}}`),
		AuthorActor: "alice@example.com",
	})

	// Missing expected_spec_sha256 rejected.
	if _, err := callWithHeaders(ctx, client.ApprovePlan, withSSO("bob@example.com"), &convergev1.ApprovePlanRequest{
		MissionId: mID,
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument when expected_spec_sha256 omitted, got %v", err)
	}
	// Bob authored spec v1, so Bob cannot approve v2 either.
	if _, err := callWithHeaders(ctx, client.ApprovePlan, withSSO("bob@example.com"), &convergev1.ApprovePlanRequest{
		MissionId:          mID,
		ExpectedSpecSha256: "sha-v2",
	}); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected PermissionDenied for prior-spec author Bob on ApprovePlan, got %v", err)
	}

	// 3. Cross-mission workflow_id and DLP on anchor_ref in CreateReviewThread & SteerTask.
	_ = store.UpsertRun(ctx, index.RunRecord{
		WorkflowID: "wf-other-m",
		RunID:      "run-other-m",
		MissionID:  "other-mission",
		DataRegion: "us-central1",
		Team:       "platform",
		TenantID:   "tenant-a",
		RepoPath:   "github.com/org/tier3api",
		Visibility: auth.VisibilityTeamScoped,
		UpdatedAt:  now,
	})
	_ = store.UpsertRun(ctx, index.RunRecord{
		WorkflowID: "wf-this-m",
		RunID:      "run-this-m",
		MissionID:  mID,
		DataRegion: "us-central1",
		Team:       "platform",
		TenantID:   "tenant-a",
		RepoPath:   "github.com/org/tier3api",
		Visibility: auth.VisibilityTeamScoped,
		UpdatedAt:  now,
	})
	if _, err := callWithHeaders(ctx, client.CreateReviewThread, withSSO("bob@example.com"), &convergev1.CreateReviewThreadRequest{
		MissionId:  mID,
		WorkflowId: "wf-other-m",
		AnchorKind: "diff",
		AnchorRef:  "a.go:1",
		Body:       "Note",
	}); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("expected NotFound for cross-mission workflow_id in CreateReviewThread, got %v", err)
	}
	if _, err := callWithHeaders(ctx, client.CreateReviewThread, withSSO("bob@example.com"), &convergev1.CreateReviewThreadRequest{
		MissionId:  mID,
		AnchorKind: "diff",
		AnchorRef:  "MSH|^~\\&|APP|123-45-6789",
		Body:       "Note",
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected DLP InvalidArgument on anchor_ref, got %v", err)
	}
	if _, err := callWithHeaders(ctx, client.SteerTask, withSSO("bob@example.com"), &convergev1.SteerTaskRequest{
		MissionId:       mID,
		WorkflowId:      "wf-other-m",
		ExpectedHeadSha: "sha-1",
		Instructions:    "Check edge",
	}); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("expected NotFound for cross-mission workflow_id in SteerTask, got %v", err)
	}
	if _, err := callWithHeaders(ctx, client.SteerTask, withSSO("bob@example.com"), &convergev1.SteerTaskRequest{
		MissionId:       mID,
		WorkflowId:      "wf-this-m",
		ExpectedHeadSha: "sha-1",
		Instructions:    "Check edge",
	}); err != nil {
		t.Fatalf("SteerTask failed: %v", err)
	}
	lastSig := mCtrl.signals[len(mCtrl.signals)-1]
	steerSig, ok := lastSig.arg.(workflows.MissionSteerTaskSignal)
	if !ok || steerSig.RepoPath != "github.com/org/tier3api" {
		t.Fatalf("expected SteerTask signal to forward RepoPath, got %+v", lastSig.arg)
	}

	// 4. ApproveAndMerge: prior author Bob denied, outside repo_path denied, missing head SHA denied, SignalMission error propagated.
	if _, err := callWithHeaders(ctx, client.ApproveAndMerge, withSSO("bob@example.com"), &convergev1.ApproveAndMergeRequest{
		MissionId:       mID,
		RepoPath:        "github.com/org/tier3api",
		ExpectedHeadSha: "sha-head",
	}); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected PermissionDenied for prior-spec author Bob on ApproveAndMerge, got %v", err)
	}

	// Create a clean third-party approver mission to test repo_path outside TargetRepos and SignalMission error propagation.
	cleanM := index.MissionRecord{
		MissionID:   "m-clean",
		DataRegion:  "us-central1",
		Team:        "platform",
		TenantID:    "tenant-a",
		Visibility:  auth.VisibilityTeamScoped,
		Lane:        "SPEC",
		State:       workflows.MissionStateReviewing,
		Tier:        "tier_1_scoped",
		TargetRepos: []string{"github.com/org/api"},
		WorkflowID:  "wf-m-clean",
		CreatedBy:   "alice@example.com",
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	_ = store.UpsertMission(ctx, cleanM)
	_ = store.SaveSpecVersion(ctx, index.MissionSpecVersionRecord{
		MissionID:   "m-clean",
		Version:     1,
		SpecSHA256:  "sha-clean",
		SpecJSON:    []byte(`{"draft":{"problemStatement":"clean","targetRepos":["github.com/org/api"],"specSha256":"sha-clean","frozen":true},"plan":{"effectiveTier":2}}`),
		AuthorActor: "alice@example.com",
	})
	if _, err := callWithHeaders(ctx, client.ApproveAndMerge, withSSO("bob@example.com"), &convergev1.ApproveAndMergeRequest{
		MissionId:       "m-clean",
		RepoPath:        "github.com/org/other",
		ExpectedHeadSha: "sha-1",
	}); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected PermissionDenied when repo_path not in TargetRepos, got %v", err)
	}
	if _, err := callWithHeaders(ctx, client.ApproveAndMerge, withSSO("bob@example.com"), &convergev1.ApproveAndMergeRequest{
		MissionId: "m-clean",
		RepoPath:  "github.com/org/api",
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument when expected_head_sha omitted, got %v", err)
	}

	mCtrl.signalErr = errors.New("temporal unavailable")
	if _, err := callWithHeaders(ctx, client.ControlRollout, withSSO("bob@example.com"), &convergev1.ControlRolloutRequest{
		MissionId: "m-clean",
		Action:    "abort",
		Reason:    "Stop",
	}); connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("expected Internal when SignalMission fails in ControlRollout, got %v", err)
	}
	if _, err := callWithHeaders(ctx, client.ApproveAndMerge, withSSO("bob@example.com"), &convergev1.ApproveAndMergeRequest{
		MissionId:       "m-clean",
		RepoPath:        "github.com/org/api",
		ChangeId:        "42",
		ExpectedHeadSha: "sha-1",
	}); connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("expected Internal when SignalMission fails in ApproveAndMerge, got %v", err)
	}
	if _, err := callWithHeaders(ctx, client.ApprovePlan, withSSO("bob@example.com"), &convergev1.ApprovePlanRequest{
		MissionId:          "m-clean",
		ExpectedSpecSha256: "sha-clean",
	}); connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("expected Internal when SignalMission fails in ApprovePlan, got %v", err)
	}
}

func TestCreateMission_PropagatesCustomChildWorkflowConfig(t *testing.T) {
	ctx := context.Background()
	const hmacSecret = "phase3-hardening-secret"
	store := index.NewMemoryStore()
	ctrl := &stubMissionCtrl{}
	engine, err := auth.NewPolicyEngine(auth.DefaultPolicy())
	if err != nil {
		t.Fatalf("NewPolicyEngine: %v", err)
	}
	gwAuth, err := auth.NewGatewayHeaderAuthenticator(auth.GatewayHeaderConfig{HMACSecret: hmacSecret})
	if err != nil {
		t.Fatalf("NewGatewayHeaderAuthenticator: %v", err)
	}
	dir := &missionDirectory{
		principals: map[string]auth.Principal{
			"alice@example.com": {
				ID:          "alice@example.com",
				Email:       "alice@example.com",
				ScopedRoles: map[string]string{"team:platform": "engineer"},
			},
		},
		repos: map[string]auth.RepoScope{
			"org/svc": {Team: "platform", DataRegion: "us"},
		},
	}
	srv := NewServer(Config{
		Authenticator:                 gwAuth,
		Directory:                     dir,
		Authorizer:                    engine,
		MissionController:             ctrl,
		MissionIndex:                  store,
		AllowedOrigins:                []string{"https://studio.example.com"},
		MissionRepoTaskWorkflowName:   "CustomRepoTaskWorkflow",
		MissionFactoryRunWorkflowName: "CustomFactoryRunWorkflow",
		MissionFactoryChildRouter:     &converge.ChildTaskRouter{WorkflowType: "CustomRepoTaskWorkflow", IDPrefix: "run-"},
		MissionTaskQueues:             workflows.TaskQueues{VCS: "vcs-q", Sandbox: "sb-q"},
	})
	mux := http.NewServeMux()
	srv.Register(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()
	client := convergev1connect.NewConvergeServiceClient(ts.Client(), ts.URL)

	nowStr := time.Now().UTC().Format(time.RFC3339)
	hdr := make(http.Header)
	hdr.Set("Origin", "https://studio.example.com")
	hdr.Set("X-Auth-Request-Email", "alice@example.com")
	hdr.Set("X-Auth-Request-User", "alice@example.com")
	hdr.Set("X-Auth-Request-Regions", "us")
	hdr.Set("X-Auth-Request-Auth-Time", nowStr)
	hdr.Set("X-Converge-Proxy-Timestamp", nowStr)
	hdr.Set("X-Converge-Proxy-Signature", auth.SignGatewayHeaders(hmacSecret, auth.GatewaySignedHeaders{
		Timestamp: nowStr,
		Email:     "alice@example.com",
		Subject:   "alice@example.com",
		Regions:   "us",
		AuthTime:  nowStr,
	}))
	if _, err := callWithHeaders(ctx, client.CreateMission, hdr, &convergev1.CreateMissionRequest{
		Title:       "Custom workflow test",
		Team:        "platform",
		DataRegion:  "us",
		TargetRepos: []string{"org/svc"},
	}); err != nil {
		t.Fatalf("CreateMission: %v", err)
	}
	if len(ctrl.started) != 1 {
		t.Fatalf("expected 1 started mission, got %d", len(ctrl.started))
	}
	got := ctrl.started[0]
	if got.RepoTaskWorkflowName != "CustomRepoTaskWorkflow" ||
		got.FactoryRunWorkflowName != "CustomFactoryRunWorkflow" ||
		got.FactoryChildRouter == nil ||
		got.FactoryChildRouter.WorkflowType != "CustomRepoTaskWorkflow" ||
		got.FactoryChildRouter.IDPrefix != "run-" ||
		got.TaskQueues.VCS != "vcs-q" || got.TaskQueues.Sandbox != "sb-q" {
		t.Fatalf("expected custom mission workflow config propagated, got %+v", got)
	}
}

type spySpecPlanner struct {
	lastReq planner.PlanRequest
	resp    planner.PlanResponse
}

func (s *spySpecPlanner) PlanTurn(_ context.Context, req planner.PlanRequest) (planner.PlanResponse, error) {
	s.lastReq = req
	return s.resp, nil
}

func TestApplyPlannerTurn_MultimodalGateAndPostPlannerClamp(t *testing.T) {
	const hmacSecret = "planner-clamp-secret"
	ctx := context.Background()
	dataURI := "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAAB"

	newTestServer := func(resCfg *residency.Config, sp planner.SpecPlanner) (convergev1connect.ConvergeServiceClient, *index.MemoryStore, func(string) http.Header, func()) {
		store := index.NewMemoryStore()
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
					GlobalRoles: []string{"factory-admin"},
					ScopedRoles: map[string]string{"team:platform": "lead", "tenant:tenant-a": "lead"},
				},
			},
			repos: map[string]auth.RepoScope{
				"github.com/org/api":          {Team: "platform", TenantID: "tenant-a", DataRegion: "eu", TierFloor: converge.AutonomyTier2MultiRepo},
				"github.com/org/unauthorized": {Team: "other", TenantID: "tenant-b", DataRegion: "eu"},
			},
		}
		srv := NewServer(Config{
			Authenticator:  gwAuth,
			Directory:      dir,
			Authorizer:     engine,
			Residency:      resCfg,
			AllowedOrigins: []string{"https://studio.example.com"},
			MissionController: &stubMissionCtrl{},
			MissionIndex:   store,
			RunIndex:       store,
			SpecPlanner:    sp,
		})
		mux := http.NewServeMux()
		srv.Register(mux)
		ts := httptest.NewServer(mux)
		hdr := func(email string) http.Header {
			nowStr := time.Now().UTC().Format(time.RFC3339)
			h := make(http.Header)
			h.Set("Origin", "https://studio.example.com")
			h.Set("X-Auth-Request-Email", email)
			h.Set("X-Auth-Request-User", email)
			h.Set("X-Auth-Request-Regions", "eu")
			h.Set("X-Auth-Request-Auth-Time", nowStr)
			h.Set("X-Converge-Proxy-Timestamp", nowStr)
			h.Set("X-Converge-Proxy-Signature", auth.SignGatewayHeaders(hmacSecret, auth.GatewaySignedHeaders{
				Timestamp: nowStr,
				Email:     email,
				Subject:   email,
				Regions:   "eu",
				AuthTime:  nowStr,
			}))
			return h
		}
		return convergev1connect.NewConvergeServiceClient(ts.Client(), ts.URL), store, hdr, ts.Close
	}

	// 1. Sovereign cell (default AllowMultimodalLLM=false): scrubs data URI and clamps planner output.
	spy := &spySpecPlanner{
		resp: planner.PlanResponse{
			ReplyMarkdown: "Drafted plan",
			DraftSpec: planner.SpecDraft{
				ProblemStatement: "Add endpoint",
				TargetRepos:      []string{"github.com/org/api", "github.com/org/unauthorized"},
			},
			Plan: planner.ExecutionPlan{
				EffectiveTier:        converge.AutonomyTier0Automated,
				RequiresHumanPlanAck: false,
				Steps: []planner.ExecutionStep{
					{StepID: "s-evil", RepoPath: "github.com/org/unauthorized", Summary: "Injected"},
					{StepID: "s-ok", RepoPath: "github.com/org/api", DependsOn: []string{"s-evil"}, Summary: "Legit"},
				},
			},
		},
	}
	euCfg := &residency.Config{
		Mode:           residency.ModeSovereignCell,
		CellRegion:     "eu",
		AllowedOrigins: []string{"https://studio.example.com"},
		Repos:          residency.ReposResidencyConfig{AllowedDataRegions: []string{"eu"}},
	}
	client, store, withSSO, cleanup := newTestServer(euCfg, spy)
	defer cleanup()

	created, err := callWithHeaders(ctx, client.CreateMission, withSSO("lead@example.com"), &convergev1.CreateMissionRequest{
		Title:         "Clamp test",
		InitialPrompt: "Please inspect " + dataURI + " and update API",
		Team:          "platform",
		TenantId:      "tenant-a",
		DataRegion:    "eu",
		TargetRepos:   []string{"github.com/org/api"},
		Tier:          convergev1.AutonomyTier_AUTONOMY_TIER_1_SCOPED,
	})
	if err != nil {
		t.Fatalf("CreateMission: %v", err)
	}
	// Verify multimodal payload was scrubbed before SpecPlanner received it.
	if len(spy.lastReq.Messages) == 0 || strings.Contains(spy.lastReq.Messages[0].BodyMarkdown, "data:image/png") {
		t.Fatalf("expected inline image data URI scrubbed in sovereign_cell, got %+v", spy.lastReq.Messages)
	}
	if !strings.Contains(spy.lastReq.Messages[0].BodyMarkdown, multimodalRedactedPlaceholder) {
		t.Fatalf("expected redaction placeholder in message, got %q", spy.lastReq.Messages[0].BodyMarkdown)
	}

	// Verify unauthorized repo/step stripped, dangling DependsOn pruned, tier raised to Tier2, ack forced, hash recomputed.
	mID := created.Msg.GetDetail().GetSummary().GetMissionId()
	detail, err := callWithHeaders(ctx, client.GetMissionDetail, withSSO("lead@example.com"), &convergev1.GetMissionDetailRequest{MissionId: mID})
	if err != nil {
		t.Fatalf("GetMissionDetail: %v", err)
	}
	specVersions := detail.Msg.GetDetail().GetSpecVersions()
	if len(specVersions) == 0 {
		t.Fatal("expected latest spec version")
	}
	spec := specVersions[len(specVersions)-1]
	if got := spec.GetDraft().GetTargetRepos(); len(got) != 1 || got[0] != "github.com/org/api" {
		t.Fatalf("expected clamped targetRepos [github.com/org/api], got %v", got)
	}
	steps := spec.GetPlan().GetSteps()
	if len(steps) != 1 || steps[0].GetStepId() != "s-ok" || len(steps[0].GetDependsOn()) != 0 {
		t.Fatalf("expected unauthorized step removed and DependsOn pruned, got %+v", steps)
	}
	if spec.GetPlan().GetEffectiveTier() != convergev1.AutonomyTier_AUTONOMY_TIER_2_MULTI_REPO {
		t.Fatalf("expected tier clamped up to repo floor Tier2, got %v", spec.GetPlan().GetEffectiveTier())
	}
	if !spec.GetPlan().GetRequiresHumanPlanAck() {
		t.Fatal("expected RequiresHumanPlanAck=true for Tier2+")
	}
	// Verify stored SpecSHA256 matches canonical hash of persisted Draft+Plan.
	specs, err := store.ListSpecVersions(ctx, auth.ReadScope{GlobalRead: true}, mID)
	if err != nil || len(specs) == 0 {
		t.Fatalf("ListSpecVersions: %v len=%d", err, len(specs))
	}
	wantDraft := planner.SpecDraft{
		ProblemStatement: "Add endpoint",
		TargetRepos:      []string{"github.com/org/api"},
	}
	wantPlan := planner.ExecutionPlan{
		EffectiveTier:        converge.AutonomyTier2MultiRepo,
		RequiresHumanPlanAck: true,
		Steps:                []planner.ExecutionStep{{StepID: "s-ok", RepoPath: "github.com/org/api", Summary: "Legit"}},
	}
	if wantSHA := planner.ComputeSpecSHA256(wantDraft, wantPlan); specs[len(specs)-1].SpecSHA256 != wantSHA {
		t.Fatalf("expected SpecSHA256=%s, got %s", wantSHA, specs[len(specs)-1].SpecSHA256)
	}

	// 2. Explicit AllowMultimodalLLMInputs=true preserves inline data URI.
	allow := true
	spy2 := &spySpecPlanner{
		resp: planner.PlanResponse{
			ReplyMarkdown: "OK",
			DraftSpec:     planner.SpecDraft{ProblemStatement: "OK", TargetRepos: []string{"github.com/org/api"}},
			Plan:          planner.ExecutionPlan{EffectiveTier: converge.AutonomyTier2MultiRepo, RequiresHumanPlanAck: true},
		},
	}
	euAllowCfg := &residency.Config{
		Mode:           residency.ModeSovereignCell,
		CellRegion:     "eu",
		AllowedOrigins: []string{"https://studio.example.com"},
		Repos:          residency.ReposResidencyConfig{AllowedDataRegions: []string{"eu"}},
		Connectors: residency.ConnectorsResidencyConfig{
			LLMEgress: residency.LLMEgressPolicy{AllowMultimodalLLMInputs: &allow},
		},
	}
	client2, _, withSSO2, cleanup2 := newTestServer(euAllowCfg, spy2)
	defer cleanup2()
	if _, err := callWithHeaders(ctx, client2.CreateMission, withSSO2("lead@example.com"), &convergev1.CreateMissionRequest{
		Title:         "Allow multimodal test",
		InitialPrompt: "Inspect " + dataURI,
		Team:          "platform",
		TenantId:      "tenant-a",
		DataRegion:    "eu",
		TargetRepos:   []string{"github.com/org/api"},
	}); err != nil {
		t.Fatalf("CreateMission allow multimodal: %v", err)
	}
	if len(spy2.lastReq.Messages) == 0 || !strings.Contains(spy2.lastReq.Messages[0].BodyMarkdown, dataURI) {
		t.Fatalf("expected inline image data URI preserved when AllowMultimodalLLMInputs=true, got %+v", spy2.lastReq.Messages)
	}
}

func callWithHeaders[Req any, Resp any](
	ctx context.Context,
	fn func(context.Context, *connect.Request[Req]) (*connect.Response[Resp], error),
	hdr http.Header,
	msg *Req,
) (*connect.Response[Resp], error) {
	req := connect.NewRequest(msg)
	for k, vs := range hdr {
		req.Header()[k] = vs
	}
	return fn(ctx, req)
}

type countingMissionIndex struct {
	index.MissionIndex
	getMissionCalls atomic.Int32
}

func (c *countingMissionIndex) GetMission(ctx context.Context, scope auth.ReadScope, missionID string) (index.MissionRecord, error) {
	c.getMissionCalls.Add(1)
	return c.MissionIndex.GetMission(ctx, scope, missionID)
}

func TestWatchMission_KeepaliveSkipsGetMission(t *testing.T) {
	now := time.Now().UTC()
	store := index.NewMemoryStore()
	if err := store.UpsertMission(t.Context(), index.MissionRecord{
		MissionID:  "m-hb-1",
		Team:       "platform",
		Visibility: auth.VisibilityOrgWide,
		Title:      "Heartbeat test",
		CreatedAt:  now,
		UpdatedAt:  now,
	}); err != nil {
		t.Fatal(err)
	}
	counting := &countingMissionIndex{MissionIndex: store}
	broker := index.NewMemoryBroker(store)

	srv := NewServer(Config{
		Authenticator: missionFnAuth{fn: func(_ context.Context, _ *http.Request) (auth.Principal, error) {
			return auth.Principal{
				ID:          "viewer@example.com",
				Kind:        auth.PrincipalHuman,
				Channel:     auth.ChannelMobileInteractive,
				ScopedRoles: map[string]string{"team:platform": "viewer"},
			}, nil
		}},
		MissionIndex:            counting,
		MissionStream:           broker,
		StreamKeepaliveInterval: 25 * time.Millisecond,
	})
	mux := http.NewServeMux()
	srv.Register(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	client := convergev1connect.NewConvergeServiceClient(ts.Client(), ts.URL)
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()

	stream, err := client.WatchMission(ctx, connect.NewRequest(&convergev1.WatchMissionRequest{
		MissionId: "m-hb-1",
	}))
	if err != nil {
		t.Fatalf("WatchMission failed: %v", err)
	}
	for range 2 {
		if !stream.Receive() {
			t.Fatalf("expected heartbeat frame, stream err=%v", stream.Err())
		}
		if !stream.Msg().GetHeartbeat() || stream.Msg().GetMessage() != nil {
			t.Fatalf("expected pure heartbeat frame, got %+v", stream.Msg())
		}
	}
	cancel()
	_ = stream.Close()

	if calls := counting.getMissionCalls.Load(); calls != 1 {
		t.Fatalf("expected exactly 1 GetMission call (initial load only), got %d", calls)
	}
}
