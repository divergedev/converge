package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/gen/converge/v1/convergev1connect"
	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/index"
	"github.com/divergedev/converge/pkg/residency"
	"google.golang.org/protobuf/types/known/durationpb"
)

type stubStudioDeps struct {
	paused          bool
	autoMergePaused bool
	canaryOpen      bool
	canaryReset     bool
	diff            RunDiff
	artifacts       map[string]RunArtifact
	auditRes        AuditVerifyResult
	leases          []LeaseInfo
	repos           []CatalogRepo
}

func (s *stubStudioDeps) GetControlFlags(_ context.Context) (activities.ControlFlags, error) {
	return activities.ControlFlags{Paused: s.paused, AutoMergePaused: s.autoMergePaused}, nil
}

func (s *stubStudioDeps) SetControlFlags(_ context.Context, paused, autoMergePaused bool, _, _ string) (activities.ControlFlags, error) {
	s.paused = paused
	s.autoMergePaused = autoMergePaused
	return activities.ControlFlags{Paused: paused, AutoMergePaused: autoMergePaused}, nil
}

func (s *stubStudioDeps) ResetCanaryCircuit(_ context.Context, _, _ string) error {
	s.canaryOpen = false
	s.canaryReset = true
	return nil
}

func (s *stubStudioDeps) IsCanaryCircuitOpen(_ context.Context) (bool, error) {
	return s.canaryOpen, nil
}

func (s *stubStudioDeps) VerifyAuditChain(_ context.Context, _ AuditVerifyRequest) (AuditVerifyResult, error) {
	return s.auditRes, nil
}

func (s *stubStudioDeps) ReadRunDiff(_ context.Context, _ index.RunRecord, _ string, _ int) (RunDiff, error) {
	return s.diff, nil
}

func (s *stubStudioDeps) ReadRunArtifact(_ context.Context, _ index.RunRecord, artifactID string) (RunArtifact, error) {
	art, ok := s.artifacts[artifactID]
	if !ok {
		return RunArtifact{}, index.ErrNotFound
	}
	return art, nil
}

func (s *stubStudioDeps) ListLeases(_ context.Context, _ auth.ReadScope, _ string) ([]LeaseInfo, error) {
	return s.leases, nil
}

func (s *stubStudioDeps) ListCatalogRepos(_ context.Context, _ auth.ReadScope, _, _, _, _ string) ([]CatalogRepo, error) {
	return s.repos, nil
}

type staticStudioDirectory struct {
	principals map[string]auth.Principal
}

func (d *staticStudioDirectory) Enrich(_ context.Context, p auth.Principal) (auth.Principal, error) {
	if mapped, ok := d.principals[p.Email]; ok {
		mapped.Channel = p.Channel
		mapped.AuthMode = p.AuthMode
		mapped.AuthTime = p.AuthTime
		return mapped, nil
	}
	return p, nil
}

func (d *staticStudioDirectory) ResolveRepoScope(_ context.Context, _ string) (auth.RepoScope, error) {
	return auth.RepoScope{}, nil
}

func newStudioTestServer(t *testing.T, now time.Time) (*Server, *index.MemoryStore, *index.MemoryBroker, *stubStudioDeps, *httptest.Server) {
	t.Helper()
	store := index.NewMemoryStore()
	broker := index.NewMemoryBroker(store)
	pngBytes := []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
	pngSum := sha256.Sum256(pngBytes)
	pngSHA := hex.EncodeToString(pngSum[:])

	deps := &stubStudioDeps{
		canaryOpen: true,
		diff: RunDiff{
			WorkflowID: "wf-tenant-a",
			RepoPath:   "github.com/org/a",
			BaseSHA:    "base-1",
			HeadSHA:    "head-1",
			Files:      []DiffFile{{Path: "main.go", Status: "modified", Additions: 3}},
			TotalFiles: 1,
		},
		artifacts: map[string]RunArtifact{
			"shot-png": {
				WorkflowID:  "wf-tenant-a",
				ArtifactID:  "shot-png",
				Name:        "preview.png",
				ContentType: "image/png",
				Data:        pngBytes,
				SHA256:      pngSHA,
				SizeBytes:   int64(len(pngBytes)),
				CreatedAt:   now,
			},
			"bad-svg": {
				WorkflowID:  "wf-tenant-a",
				ArtifactID:  "bad-svg",
				Name:        "xss.svg",
				ContentType: "image/svg+xml",
				Data:        []byte("<svg onload=alert(1)/>"),
			},
			"bad-html": {
				WorkflowID:  "wf-tenant-a",
				ArtifactID:  "bad-html",
				Name:        "xss.html",
				ContentType: "text/html; charset=utf-8",
				Data:        []byte("<script>alert(1)</script>"),
			},
		},
		auditRes: AuditVerifyResult{
			Valid:            true,
			RecordsChecked:   12,
			LatestRecordHash: "deadbeef",
			SchemaVersion:    "converge.v1.AuditChainRecord.v2",
		},
		leases: []LeaseInfo{
			{RepoPath: "github.com/org/a", HolderWorkflowID: "wf-tenant-a", Team: "platform", DataRegion: "us-central1"},
			{RepoPath: "github.com/org/eu", HolderWorkflowID: "wf-eu", Team: "payments", DataRegion: "eu-west1"},
		},
		repos: []CatalogRepo{
			{RepoPath: "github.com/org/a", Team: "platform", TenantID: "tenant-a", DataRegion: "us-central1", Visibility: auth.VisibilityTeamScoped},
			{RepoPath: "github.com/org/b", Team: "platform", TenantID: "tenant-b", DataRegion: "us-central1", Visibility: auth.VisibilityTeamScoped},
		},
	}

	ctx := context.Background()
	_ = store.UpsertRun(ctx, index.RunRecord{
		WorkflowID: "wf-tenant-a", RunID: "r1", MissionID: "m-tenant-a",
		Kind: "repo_task", DataRegion: "us-central1", Team: "platform", TenantID: "tenant-a",
		RepoPath: "github.com/org/a", Visibility: auth.VisibilityTeamScoped,
		State: "WAITING_APPROVAL", WaitingOn: "lead", SpendCentsUSD: 250, Attempts: 1,
		HeadSHA: "head-1", SnapshotJSON: []byte(`{"state":"WAITING_APPROVAL","changeUrl":"https://github.com/org/a/pull/1"}`),
		StateVersion: 1, UpdatedAt: now,
	})
	_ = store.UpsertRun(ctx, index.RunRecord{
		WorkflowID: "wf-tenant-b", RunID: "r2", MissionID: "m-tenant-b",
		Kind: "repo_task", DataRegion: "us-central1", Team: "platform", TenantID: "tenant-b",
		RepoPath: "github.com/org/b", Visibility: auth.VisibilityOrgWide,
		State: "ESCALATED", WaitingOn: "lead", SpendCentsUSD: 999, Attempts: 2,
		HeadSHA: "head-2", StateVersion: 1, UpdatedAt: now,
	})
	_, _ = store.AppendRunEvent(ctx, "wf-tenant-a", "StartRun", []byte(`{"state":"INIT"}`))

	eng, err := auth.NewPolicyEngine(auth.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	gwAuth, err := auth.NewGatewayHeaderAuthenticator(auth.GatewayHeaderConfig{
		TrustedCIDRs:          []string{"127.0.0.1/32"},
		FallbackAuthTimeToNow: true,
		Now:                   func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	staticAuth := auth.NewStaticTokenAuthenticator("svc-token")
	staticAuth.Template = newStaticServiceTemplate([]string{"us-central1"})
	dir := &staticStudioDirectory{
		principals: map[string]auth.Principal{
			"eng@example.com": {
				ID:             "eng@example.com",
				Email:          "eng@example.com",
				Kind:           auth.PrincipalHuman,
				ScopedRoles:    map[string]string{"team:platform": "engineer", "tenant:tenant-a": "engineer"},
				AllowedRegions: []string{"us-central1"},
			},
			"admin@example.com": {
				ID:             "admin@example.com",
				Email:          "admin@example.com",
				Kind:           auth.PrincipalHuman,
				GlobalRoles:    []string{"platform-admin"},
				ScopedRoles:    map[string]string{"team:platform": "platform-admin", "tenant:tenant-a": "platform-admin"},
				AllowedRegions: []string{"us-central1"},
			},
			"auditor@example.com": {
				ID:             "auditor@example.com",
				Email:          "auditor@example.com",
				Kind:           auth.PrincipalHuman,
				GlobalRoles:    []string{"security-auditor"},
				AllowedRegions: []string{"us-central1"},
			},
		},
	}

	srv := NewServer(Config{
		Authenticator:      &auth.ChainAuthenticator{Authenticators: []auth.Authenticator{staticAuth, gwAuth}},
		Directory:          dir,
		Authorizer:         eng,
		Residency:          &residency.Config{Mode: residency.ModeSovereignCell, CellRegion: "us-central1", AllowedOrigins: []string{"https://studio.example.com"}},
		AllowedOrigins:     []string{"https://studio.example.com"},
		RunIndex:           store,
		Stream:             broker,
		ControlFlags:       deps,
		ControlFlagsWriter: deps,
		CanaryResetter:     deps,
		AuditVerifier:      deps,
		DiffReader:         deps,
		ArtifactReader:     deps,
		LeaseLister:        deps,
		CatalogLister:      deps,
	})
	mux := http.NewServeMux()
	srv.Register(mux)
	httpSrv := httptest.NewServer(mux)
	t.Cleanup(httpSrv.Close)
	return srv, store, broker, deps, httpSrv
}

func TestStudioRPCsReadScoping404MaskingAndRasterAllowlist(t *testing.T) {
	now := time.Now().UTC()
	_, _, _, _, httpSrv := newStudioTestServer(t, now)
	client := convergev1connect.NewConvergeServiceClient(httpSrv.Client(), httpSrv.URL)

	withHeaders := func(email string, req http.Header) {
		req.Set("X-Auth-Request-Email", email)
		req.Set("Origin", "https://studio.example.com")
	}

	// 1. ListRuns scoped to tenant:tenant-a
	listReq := connect.NewRequest(&convergev1.ListRunsRequest{})
	withHeaders("eng@example.com", listReq.Header())
	listResp, err := client.ListRuns(context.Background(), listReq)
	if err != nil {
		t.Fatalf("ListRuns: %v", err)
	}
	if listResp.Msg.TotalCount != 1 || len(listResp.Msg.Runs) != 1 || listResp.Msg.Runs[0].WorkflowId != "wf-tenant-a" {
		t.Fatalf("unexpected ListRuns response: %+v", listResp.Msg)
	}

	// 2. GetRunDetail, GetRunDiff, GetRunArtifact across tenant -> 404 NotFound (anti-IDOR masking)
	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"GetRunDetail", func() error {
			r := connect.NewRequest(&convergev1.GetRunDetailRequest{WorkflowId: "wf-tenant-b"})
			withHeaders("eng@example.com", r.Header())
			_, e := client.GetRunDetail(context.Background(), r)
			return e
		}},
		{"GetRunDiff", func() error {
			r := connect.NewRequest(&convergev1.GetRunDiffRequest{WorkflowId: "wf-tenant-b"})
			withHeaders("eng@example.com", r.Header())
			_, e := client.GetRunDiff(context.Background(), r)
			return e
		}},
		{"GetRunArtifact", func() error {
			r := connect.NewRequest(&convergev1.GetRunArtifactRequest{WorkflowId: "wf-tenant-b", ArtifactId: "shot-png"})
			withHeaders("eng@example.com", r.Header())
			_, e := client.GetRunArtifact(context.Background(), r)
			return e
		}},
	} {
		err := tc.call()
		if connect.CodeOf(err) != connect.CodeNotFound {
			t.Fatalf("%s cross-tenant expected CodeNotFound, got %v (%v)", tc.name, connect.CodeOf(err), err)
		}
	}

	// 3. Authorized GetRunDetail + GetRunDiff + ActionInbox + Leases + Catalog + FactorySummary
	detReq := connect.NewRequest(&convergev1.GetRunDetailRequest{WorkflowId: "wf-tenant-a"})
	withHeaders("eng@example.com", detReq.Header())
	detResp, err := client.GetRunDetail(context.Background(), detReq)
	if err != nil || detResp.Msg.Detail.Summary.WorkflowId != "wf-tenant-a" || len(detResp.Msg.Detail.RecentEvents) != 1 {
		t.Fatalf("GetRunDetail failed: %+v err=%v", detResp, err)
	}

	diffReq := connect.NewRequest(&convergev1.GetRunDiffRequest{WorkflowId: "wf-tenant-a"})
	withHeaders("eng@example.com", diffReq.Header())
	diffResp, err := client.GetRunDiff(context.Background(), diffReq)
	if err != nil || len(diffResp.Msg.Diff.Files) != 1 {
		t.Fatalf("GetRunDiff failed: %+v err=%v", diffResp, err)
	}

	inboxReq := connect.NewRequest(&convergev1.ListActionInboxRequest{Limit: 10})
	withHeaders("eng@example.com", inboxReq.Header())
	inboxResp, err := client.ListActionInbox(context.Background(), inboxReq)
	if err != nil || len(inboxResp.Msg.Items) != 1 || inboxResp.Msg.Items[0].Run.WorkflowId != "wf-tenant-a" {
		t.Fatalf("ListActionInbox failed: %+v err=%v", inboxResp, err)
	}

	leaseReq := connect.NewRequest(&convergev1.ListLeasesRequest{})
	withHeaders("eng@example.com", leaseReq.Header())
	leaseResp, err := client.ListLeases(context.Background(), leaseReq)
	if err != nil || len(leaseResp.Msg.Leases) != 1 || leaseResp.Msg.Leases[0].RepoPath != "github.com/org/a" {
		t.Fatalf("ListLeases leaked EU lease or failed: %+v err=%v", leaseResp, err)
	}

	catReq := connect.NewRequest(&convergev1.ListCatalogReposRequest{})
	withHeaders("eng@example.com", catReq.Header())
	catResp, err := client.ListCatalogRepos(context.Background(), catReq)
	if err != nil || len(catResp.Msg.Repos) != 1 || catResp.Msg.Repos[0].RepoPath != "github.com/org/a" {
		t.Fatalf("ListCatalogRepos leaked tenant-b or failed: %+v err=%v", catResp, err)
	}

	sumReq := connect.NewRequest(&convergev1.GetFactorySummaryRequest{Window: durationpb.New(time.Hour)})
	withHeaders("eng@example.com", sumReq.Header())
	sumResp, err := client.GetFactorySummary(context.Background(), sumReq)
	if err != nil || sumResp.Msg.Summary.TotalRuns != 1 || sumResp.Msg.Summary.SpendCentsUsd != 250 || !sumResp.Msg.Summary.CanaryCircuitOpen {
		t.Fatalf("GetFactorySummary unexpected: %+v err=%v", sumResp, err)
	}

	// 4. GetRunArtifact raster allowlist: png allowed, svg+html rejected with CodeFailedPrecondition.
	okArt := connect.NewRequest(&convergev1.GetRunArtifactRequest{WorkflowId: "wf-tenant-a", ArtifactId: "shot-png"})
	withHeaders("eng@example.com", okArt.Header())
	if _, err := client.GetRunArtifact(context.Background(), okArt); err != nil {
		t.Fatalf("expected png artifact allowed, got %v", err)
	}
	for _, disallowed := range []string{"bad-svg", "bad-html"} {
		badArt := connect.NewRequest(&convergev1.GetRunArtifactRequest{WorkflowId: "wf-tenant-a", ArtifactId: disallowed})
		withHeaders("eng@example.com", badArt.Header())
		if _, err := client.GetRunArtifact(context.Background(), badArt); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("%s expected CodeFailedPrecondition, got %v (%v)", disallowed, connect.CodeOf(err), err)
		}
	}
}

func TestStudioWatchRunEventsStreamingAndIsolation(t *testing.T) {
	now := time.Now().UTC()
	_, store, broker, _, httpSrv := newStudioTestServer(t, now)
	client := convergev1connect.NewConvergeServiceClient(httpSrv.Client(), httpSrv.URL)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Cross-tenant WatchRunEvents returns CodeNotFound.
	deniedReq := connect.NewRequest(&convergev1.WatchRunEventsRequest{WorkflowId: "wf-tenant-b"})
	deniedReq.Header().Set("X-Auth-Request-Email", "eng@example.com")
	deniedReq.Header().Set("Origin", "https://studio.example.com")
	deniedStream, err := client.WatchRunEvents(ctx, deniedReq)
	if err == nil {
		if deniedStream.Receive() {
			t.Fatal("expected stream error for cross-tenant WatchRunEvents")
		}
		err = deniedStream.Err()
	}
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("expected CodeNotFound on cross-tenant WatchRunEvents, got %v (%v)", connect.CodeOf(err), err)
	}

	// Authorized WatchRunEvents receives replayed seq 1 + live seq 2.
	okReq := connect.NewRequest(&convergev1.WatchRunEventsRequest{WorkflowId: "wf-tenant-a", AfterSeq: 0})
	okReq.Header().Set("X-Auth-Request-Email", "eng@example.com")
	okReq.Header().Set("Origin", "https://studio.example.com")
	stream, err := client.WatchRunEvents(ctx, okReq)
	if err != nil {
		t.Fatalf("WatchRunEvents: %v", err)
	}
	defer func() { _ = stream.Close() }()

	if !stream.Receive() {
		t.Fatalf("expected initial replayed event, err=%v", stream.Err())
	}
	if stream.Msg().GetEvent().GetSeq() != 1 {
		t.Fatalf("expected seq 1, got %+v", stream.Msg())
	}

	ev2, err := store.AppendRunEvent(ctx, "wf-tenant-a", "BeginPublishMR", []byte(`{"state":"PUBLISHING"}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := broker.Publish(ctx, "wf-tenant-a", ev2); err != nil {
		t.Fatal(err)
	}
	if !stream.Receive() {
		t.Fatalf("expected live streamed event seq 2, err=%v", stream.Err())
	}
	if stream.Msg().GetEvent().GetSeq() != 2 || stream.Msg().GetEvent().GetEventType() != "BeginPublishMR" {
		t.Fatalf("unexpected live event: %+v", stream.Msg())
	}
}

func TestStudioStrictInteractiveOpsFlagsCanaryAuditAndRedaction(t *testing.T) {
	now := time.Now().UTC()
	srv, store, _, deps, httpSrv := newStudioTestServer(t, now)
	client := convergev1connect.NewConvergeServiceClient(httpSrv.Client(), httpSrv.URL)

	// Service bearer token (SERVICE, not HUMAN/WEB_INTERACTIVE) MUST be rejected on SetControlFlags, ResetCanaryCircuit, RedactMissionContent.
	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"SetControlFlags", func() error {
			r := connect.NewRequest(&convergev1.SetControlFlagsRequest{Paused: true, Reason: "maintenance"})
			r.Header().Set("Authorization", "Bearer svc-token")
			_, e := client.SetControlFlags(context.Background(), r)
			return e
		}},
		{"ResetCanaryCircuit", func() error {
			r := connect.NewRequest(&convergev1.ResetCanaryCircuitRequest{Reason: "recovered"})
			r.Header().Set("Authorization", "Bearer svc-token")
			_, e := client.ResetCanaryCircuit(context.Background(), r)
			return e
		}},
		{"RedactMissionContent", func() error {
			r := connect.NewRequest(&convergev1.RedactMissionContentRequest{TargetId: "wf-tenant-a", Reason: "pii"})
			r.Header().Set("Authorization", "Bearer svc-token")
			_, e := client.RedactMissionContent(context.Background(), r)
			return e
		}},
	} {
		err := tc.call()
		if connect.CodeOf(err) != connect.CodePermissionDenied || !strings.Contains(err.Error(), "HUMAN_PRINCIPAL_REQUIRED") {
			t.Fatalf("%s expected HUMAN_PRINCIPAL_REQUIRED, got %v (%v)", tc.name, connect.CodeOf(err), err)
		}
	}

	// Non-interactive HUMAN caller (CLI_JWT / AGENT_OBO) MUST be rejected with HUMAN_CONFIRMATION_REQUIRED.
	cliAdminCtx := auth.WithPrincipal(context.Background(), auth.Principal{
		ID:             "admin@example.com",
		Kind:           auth.PrincipalHuman,
		Channel:        auth.ChannelCLIJWT,
		AuthTime:       now,
		GlobalRoles:    []string{"platform-admin"},
		AllowedRegions: []string{"us-central1"},
	})
	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"SetControlFlags", func() error {
			_, e := srv.SetControlFlags(cliAdminCtx, connect.NewRequest(&convergev1.SetControlFlagsRequest{Paused: true, Reason: "cli"}))
			return e
		}},
		{"ResetCanaryCircuit", func() error {
			_, e := srv.ResetCanaryCircuit(cliAdminCtx, connect.NewRequest(&convergev1.ResetCanaryCircuitRequest{Reason: "cli"}))
			return e
		}},
		{"RedactMissionContent", func() error {
			_, e := srv.RedactMissionContent(cliAdminCtx, connect.NewRequest(&convergev1.RedactMissionContentRequest{TargetId: "wf-tenant-a", Reason: "cli"}))
			return e
		}},
	} {
		err := tc.call()
		if connect.CodeOf(err) != connect.CodePermissionDenied || !strings.Contains(err.Error(), "HUMAN_CONFIRMATION_REQUIRED") {
			t.Fatalf("%s (CLI_JWT) expected HUMAN_CONFIRMATION_REQUIRED, got %v (%v)", tc.name, connect.CodeOf(err), err)
		}
	}

	// Stale AuthTime on WEB_INTERACTIVE must fail with FRESH_AUTH_REQUIRED.
	staleWebCtx := auth.WithPrincipal(context.Background(), auth.Principal{
		ID:             "admin@example.com",
		Kind:           auth.PrincipalHuman,
		Channel:        auth.ChannelWebInteractive,
		AuthTime:       now.Add(-2 * time.Hour),
		GlobalRoles:    []string{"platform-admin"},
		AllowedRegions: []string{"us-central1"},
	})
	if _, err := srv.SetControlFlags(staleWebCtx, connect.NewRequest(&convergev1.SetControlFlagsRequest{Paused: true, Reason: "stale"})); connect.CodeOf(err) != connect.CodePermissionDenied || !strings.Contains(err.Error(), "FRESH_AUTH_REQUIRED") {
		t.Fatalf("expected FRESH_AUTH_REQUIRED on stale AuthTime, got %v (%v)", connect.CodeOf(err), err)
	}

	// Interactive SSO WITHOUT Origin/CSRF must fail.
	noCSRF := connect.NewRequest(&convergev1.SetControlFlagsRequest{Paused: true, Reason: "csrf test"})
	noCSRF.Header().Set("X-Auth-Request-Email", "admin@example.com")
	if _, err := client.SetControlFlags(context.Background(), noCSRF); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CSRF failure without Origin, got %v", err)
	}

	// Interactive admin WITH Origin succeeds on SetControlFlags, ResetCanaryCircuit, RedactMissionContent.
	flagsReq := connect.NewRequest(&convergev1.SetControlFlagsRequest{Paused: true, AutoMergePaused: true, Reason: "incident"})
	flagsReq.Header().Set("X-Auth-Request-Email", "admin@example.com")
	flagsReq.Header().Set("Origin", "https://studio.example.com")
	flagsResp, err := client.SetControlFlags(context.Background(), flagsReq)
	if err != nil || !flagsResp.Msg.Flags.Paused || !deps.paused {
		t.Fatalf("SetControlFlags failed: %+v err=%v", flagsResp, err)
	}

	resetReq := connect.NewRequest(&convergev1.ResetCanaryCircuitRequest{Reason: "fixed"})
	resetReq.Header().Set("X-Auth-Request-Email", "admin@example.com")
	resetReq.Header().Set("Origin", "https://studio.example.com")
	resetResp, err := client.ResetCanaryCircuit(context.Background(), resetReq)
	if err != nil || !resetResp.Msg.CircuitReset || !deps.canaryReset {
		t.Fatalf("ResetCanaryCircuit failed: %+v err=%v", resetResp, err)
	}

	// Auditor verifies audit chain.
	verReq := connect.NewRequest(&convergev1.VerifyAuditChainRequest{Date: "2026-12-17", MaxRecords: 100})
	verReq.Header().Set("X-Auth-Request-Email", "auditor@example.com")
	verReq.Header().Set("Origin", "https://studio.example.com")
	verResp, err := client.VerifyAuditChain(context.Background(), verReq)
	if err != nil || !verResp.Msg.Valid || verResp.Msg.RecordsChecked != 12 {
		t.Fatalf("VerifyAuditChain failed: %+v err=%v", verResp, err)
	}

	// Admin redacts wf-tenant-a.
	redReq := connect.NewRequest(&convergev1.RedactMissionContentRequest{TargetId: "wf-tenant-a", Reason: "pii_cleanup"})
	redReq.Header().Set("X-Auth-Request-Email", "admin@example.com")
	redReq.Header().Set("Origin", "https://studio.example.com")
	redResp, err := client.RedactMissionContent(context.Background(), redReq)
	if err != nil || !redResp.Msg.Redacted || redResp.Msg.RowsAffected == 0 {
		t.Fatalf("RedactMissionContent failed: %+v err=%v", redResp, err)
	}
	got, _ := store.GetRun(context.Background(), auth.ReadScope{GlobalRead: true}, "wf-tenant-a")
	if !got.ContentRedacted || string(got.SnapshotJSON) != "{}" {
		t.Fatalf("expected redacted run in store, got %+v", got)
	}
}

func TestStudioSecurityHardening_Group5(t *testing.T) {
	now := time.Now().UTC()
	store := index.NewMemoryStore()
	mBroker := index.NewMemoryBroker(store)
	ctx := context.Background()

	// Seed mission without any RunRecord (testing RedactMissionContent fallback & WatchMission ReadScope), plus multi-tenant leases.
	_ = store.UpsertMission(ctx, index.MissionRecord{
		MissionID:  "m-only-a",
		DataRegion: "us-central1",
		Team:       "platform",
		TenantID:   "tenant-a",
		Visibility: auth.VisibilityTeamScoped,
		Title:      "Sensitive Mission Only",
		CreatedAt:  now,
		UpdatedAt:  now,
	})
	_ = store.UpsertMission(ctx, index.MissionRecord{
		MissionID:  "m-only-b",
		DataRegion: "us-central1",
		Team:       "other",
		TenantID:   "tenant-b",
		Visibility: auth.VisibilityTeamScoped,
		Title:      "Other Tenant Mission",
		CreatedAt:  now,
		UpdatedAt:  now,
	})

	deps := &stubStudioDeps{
		leases: []LeaseInfo{
			{RepoPath: "github.com/org/a", Team: "platform", TenantID: "tenant-a", DataRegion: "us-central1", HolderWorkflowID: "wf-a"},
			{RepoPath: "github.com/org/b", Team: "platform", TenantID: "tenant-b", DataRegion: "us-central1", HolderWorkflowID: "wf-b"},
		},
	}
	pol := auth.DefaultPolicy()
	pol.Visibility.ForceRestrictedWhen = nil
	engine, err := auth.NewPolicyEngine(pol)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(Config{
		AuthToken:          "unused-test-token",
		Authorizer:         engine,
		Residency:          &residency.Config{Mode: residency.ModeSovereignCell, CellRegion: "us-central1", AllowedOrigins: []string{"https://studio.example.com"}, Repos: residency.ReposResidencyConfig{AllowedDataRegions: []string{"us-central1"}}},
		RunIndex:           store,
		MissionIndex:       store,
		MissionStream:      mBroker,
		LeaseLister:        deps,
		ControlFlags:       deps,
		ControlFlagsWriter: deps,
	})

	// 1. GetFactorySummary denies spec-contributor (lacks run:read).
	specCtx := auth.WithPrincipal(ctx, auth.Principal{
		ID:          "spec@example.com",
		Kind:        auth.PrincipalHuman,
		Channel:     auth.ChannelWebInteractive,
		AuthTime:    now,
		ScopedRoles: map[string]string{"team:platform": "spec-contributor", "tenant:tenant-a": "spec-contributor"},
	})
	if _, err := srv.GetFactorySummary(specCtx, connect.NewRequest(&convergev1.GetFactorySummaryRequest{Window: durationpb.New(time.Hour)})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected spec-contributor PermissionDenied on GetFactorySummary, got %v", err)
	}

	// 2. ListLeases enforces LeaseInfo.TenantID isolation.
	engCtx := auth.WithPrincipal(ctx, auth.Principal{
		ID:          "eng@example.com",
		Kind:        auth.PrincipalHuman,
		Channel:     auth.ChannelWebInteractive,
		AuthTime:    now,
		ScopedRoles: map[string]string{"team:platform": "viewer", "tenant:tenant-a": "viewer"},
	})
	leaseResp, err := srv.ListLeases(engCtx, connect.NewRequest(&convergev1.ListLeasesRequest{}))
	if err != nil || len(leaseResp.Msg.GetLeases()) != 1 || leaseResp.Msg.GetLeases()[0].GetRepoPath() != "github.com/org/a" {
		t.Fatalf("expected only tenant-a lease, got %+v err=%v", leaseResp, err)
	}

	// 3. Direct serverMCPBridge enforces ChannelAgentOBO even if caller context held WEB_INTERACTIVE principal.
	adminWebCtx := auth.WithPrincipal(ctx, auth.Principal{
		ID:          "admin@example.com",
		Kind:        auth.PrincipalHuman,
		Channel:     auth.ChannelWebInteractive,
		AuthTime:    now,
		GlobalRoles: []string{"platform-admin"},
	})
	if _, err := srv.MCPHandler("").SetControlFlags(adminWebCtx, &convergev1.SetControlFlagsRequest{Paused: true, Reason: "mcp"}); connect.CodeOf(err) != connect.CodePermissionDenied || !strings.Contains(err.Error(), "AGENT_OBO") {
		t.Fatalf("expected serverMCPBridge to enforce AGENT_OBO denial, got %v", err)
	}

	// 4. RedactMissionContent resolves MissionIndex when no RunRecord exists (cross-tenant -> 404, same-tenant/admin -> redacted).
	if _, err := srv.RedactMissionContent(adminWebCtx, connect.NewRequest(&convergev1.RedactMissionContentRequest{
		TargetId: "m-only-a",
		Reason:   "cleanup",
	})); err != nil {
		t.Fatalf("RedactMissionContent on mission-only target failed: %v", err)
	}
	gotM, err := store.GetMission(ctx, auth.ReadScope{GlobalRead: true}, "m-only-a")
	if err != nil || !gotM.ContentRedacted {
		t.Fatalf("expected mission m-only-a marked ContentRedacted, got %+v err=%v", gotM, err)
	}
	// Non-admin factory-operator in wrong region cannot redact cross-region/missing mission -> 404 NotFound.
	euOpCtx := auth.WithPrincipal(ctx, auth.Principal{
		ID:             "op@example.com",
		Kind:           auth.PrincipalHuman,
		Channel:        auth.ChannelWebInteractive,
		AuthTime:       now,
		GlobalRoles:    []string{"factory-operator"},
		AllowedRegions: []string{"eu"},
	})
	if _, err := srv.RedactMissionContent(euOpCtx, connect.NewRequest(&convergev1.RedactMissionContentRequest{
		TargetId: "m-only-b",
		Reason:   "probe",
	})); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("expected 404 NotFound on cross-region RedactMissionContent, got %v", err)
	}

	// 5. WatchMission HTTP streaming enforces caller ReadScope (never GlobalRead:true).
	mux := http.NewServeMux()
	srv.Register(mux)
	httpSrv := httptest.NewServer(mux)
	defer httpSrv.Close()
	client := convergev1connect.NewConvergeServiceClient(httpSrv.Client(), httpSrv.URL)

	// Configure a minimal authenticator for HTTP WatchMission test.
	srv.cfg.Authenticator = missionFnAuth{fn: func(_ context.Context, r *http.Request) (auth.Principal, error) {
		return auth.Principal{
			ID:             "eng@example.com",
			Kind:           auth.PrincipalHuman,
			Channel:        auth.ChannelWebInteractive,
			AuthTime:       now,
			ScopedRoles:    map[string]string{"team:platform": "viewer", "tenant:tenant-a": "viewer"},
			AllowedRegions: []string{"us-central1"},
		}, nil
	}}
	wCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	wReq := connect.NewRequest(&convergev1.WatchMissionRequest{MissionId: "m-only-b"})
	wReq.Header().Set("Origin", "https://studio.example.com")
	stream, err := client.WatchMission(wCtx, wReq)
	if err == nil && stream.Receive() {
		t.Fatal("expected WatchMission on cross-tenant mission m-only-b to fail")
	}
	if err == nil && connect.CodeOf(stream.Err()) != connect.CodeNotFound {
		t.Fatalf("expected WatchMission 404 CodeNotFound for m-only-b, got %v", stream.Err())
	}
	if err != nil && connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("expected WatchMission 404 CodeNotFound for m-only-b, got %v", err)
	}
}

type stubCommenter struct {
	calls []struct{ repo, changeID, body string }
	err   error
}

func (s *stubCommenter) PostChangeComment(_ context.Context, repoPath, changeID, body string) error {
	s.calls = append(s.calls, struct{ repo, changeID, body string }{repoPath, changeID, body})
	return s.err
}

type phase6MergeExecutor struct {
	calls []MergeRequest
	res   MergeResult
	err   error
}

func (s *phase6MergeExecutor) ApproveAndMerge(_ context.Context, req MergeRequest) (MergeResult, error) {
	s.calls = append(s.calls, req)
	return s.res, s.err
}

func TestPhase6_MultiCellIdentityCommentOnChangeAndStandaloneMerge(t *testing.T) {
	ctx := t.Context()
	now := time.Now().UTC()
	store := index.NewMemoryStore()
	broker := index.NewMemoryBroker(store)
	defer func() { _ = store.Close() }()

	if err := store.UpsertRun(ctx, index.RunRecord{
		WorkflowID: "wf-p6-1",
		RunID:      "run-p6-1",
		MissionID:  "m-p6-1",
		Kind:       "task",
		DataRegion: "us",
		Team:       "platform",
		RepoPath:   "org/svc",
		Visibility: "team_scoped",
		Tier:       "AUTONOMY_TIER_1_SCOPED",
		State:      "WAITING_REVIEW",
		ChangeID:   "77",
		ChangeURL:  "https://vcs.example.com/org/svc/mr/77",
		HeadSHA:    "head-sha-1",
		Actor:      "author@example.com",
		CreatedAt:  now,
		UpdatedAt:  now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertMission(ctx, index.MissionRecord{
		MissionID:   "m-p6-1",
		Title:       "Phase 6 Mission",
		DataRegion:  "us",
		Team:        "platform",
		Visibility:  "team_scoped",
		Tier:        "AUTONOMY_TIER_1_SCOPED",
		State:       "REVIEWING",
		TargetRepos: []string{"org/svc"},
		CreatedBy:   "author@example.com",
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatal(err)
	}

	commenter := &stubCommenter{}
	merger := &phase6MergeExecutor{
		res: MergeResult{
			Merged:    true,
			HeadSHA:   "head-sha-1",
			ChangeURL: "https://vcs.example.com/org/svc/mr/77",
			Message:   "Merged",
		},
	}
	resCfg := &residency.Config{
		Mode:        residency.ModeSovereignCell,
		CellRegion:  "us",
		DisplayName: "US (us-central1)",
		PeerCells: []residency.PeerCell{
			{Region: "eu", DisplayName: "EU (europe-west4)", StudioURL: "https://studio.eu.example.com"},
			{Region: "ap", DisplayName: "AP (asia-east1)", StudioURL: "https://studio.ap.example.com"},
		},
	}
	eng, err := auth.NewPolicyEngine(auth.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(Config{
		AuthToken:       "test-token",
		Authorizer:      eng,
		Residency:       resCfg,
		RunIndex:        store,
		MissionIndex:    store,
		Stream:          broker,
		ChangeCommenter: commenter,
		MergeExecutor:   merger,
		AllowedOrigins:  []string{"https://studio.example.com"},
	})

	leadUS := auth.WithPrincipal(ctx, auth.Principal{
		ID:             "lead@example.com",
		Kind:           auth.PrincipalHuman,
		Channel:        auth.ChannelWebInteractive,
		AuthTime:       now,
		ScopedRoles:    map[string]string{"team:platform": "lead"},
		AllowedRegions: []string{"us", "eu"},
	})

	// 1. GetCallerIdentity filters AvailableCells by AllowedRegions (us current + eu peer; ap excluded).
	idRes, err := srv.GetCallerIdentity(leadUS, connect.NewRequest(&convergev1.GetCallerIdentityRequest{}))
	if err != nil {
		t.Fatalf("GetCallerIdentity failed: %v", err)
	}
	if idRes.Msg.GetIdentity().GetCellDisplayName() != "US (us-central1)" {
		t.Fatalf("unexpected cell display name: %q", idRes.Msg.GetIdentity().GetCellDisplayName())
	}
	cells := idRes.Msg.GetIdentity().GetAvailableCells()
	if len(cells) != 2 || cells[0].GetRegion() != "us" || !cells[0].GetCurrent() || cells[1].GetRegion() != "eu" || cells[1].GetCurrent() {
		t.Fatalf("unexpected filtered available_cells: %+v", cells)
	}

	// 2. CommentOnChange posts to VCS, records RunEvent, and creates Mission diff ReviewThread.
	cRes, err := srv.CommentOnChange(leadUS, connect.NewRequest(&convergev1.CommentOnChangeRequest{
		WorkflowId:      "wf-p6-1",
		FilePath:        "pkg/service/handler.go",
		Line:            42,
		Body:            "Please check the context deadline before retrying.",
		ExpectedHeadSha: "head-sha-1",
		RequestChanges:  true,
	}))
	if err != nil || !cRes.Msg.GetPostedToVcs() || cRes.Msg.GetCommentId() == "" {
		t.Fatalf("CommentOnChange failed: res=%+v err=%v", cRes, err)
	}
	if len(commenter.calls) != 1 || !strings.Contains(commenter.calls[0].body, "[CHANGES REQUESTED]") || !strings.Contains(commenter.calls[0].body, "pkg/service/handler.go:42") {
		t.Fatalf("unexpected VCS comment calls: %+v", commenter.calls)
	}
	threads, err := store.ListReviewThreads(ctx, auth.ReadScope{GlobalRead: true}, "m-p6-1")
	if err != nil || len(threads) != 1 || threads[0].AnchorRef != "pkg/service/handler.go:42" {
		t.Fatalf("expected mission diff thread created, got %+v err=%v", threads, err)
	}

	// Reject traversal, DLP hit, and stale head SHA.
	if _, err := srv.CommentOnChange(leadUS, connect.NewRequest(&convergev1.CommentOnChangeRequest{
		WorkflowId: "wf-p6-1",
		FilePath:   "../secret.go",
		Body:       "bad path",
	})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument on path traversal, got %v", err)
	}
	if _, err := srv.CommentOnChange(leadUS, connect.NewRequest(&convergev1.CommentOnChangeRequest{
		WorkflowId: "wf-p6-1",
		Body:       "SSN 123-45-6789 leaked",
	})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument on DLP hit, got %v", err)
	}
	if _, err := srv.CommentOnChange(leadUS, connect.NewRequest(&convergev1.CommentOnChangeRequest{
		WorkflowId:      "wf-p6-1",
		Body:            "stale check",
		ExpectedHeadSha: "old-sha",
	})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected FailedPrecondition on stale SHA, got %v", err)
	}

	// Zero-data MR body residency policy suppresses external VCS posting while recording in Studio.
	resCfg.VCS.RequireZeroDataMRBody = true
	zeroRes, err := srv.CommentOnChange(leadUS, connect.NewRequest(&convergev1.CommentOnChangeRequest{
		WorkflowId: "wf-p6-1",
		FilePath:   "pkg/service/handler.go",
		Body:       "Internal sovereign comment only",
	}))
	if err != nil || zeroRes.Msg.GetPostedToVcs() || len(commenter.calls) != 1 {
		t.Fatalf("expected zero-data mode to suppress VCS post, got res=%+v calls=%d err=%v", zeroRes, len(commenter.calls), err)
	}

	// 3. Standalone ApproveAndMerge: rejects self-merge, rejects stale SHA, succeeds for peer lead & updates RunIndex.
	authorUS := auth.WithPrincipal(ctx, auth.Principal{
		ID:             "author@example.com",
		Kind:           auth.PrincipalHuman,
		Channel:        auth.ChannelWebInteractive,
		AuthTime:       now,
		ScopedRoles:    map[string]string{"team:platform": "lead"},
		AllowedRegions: []string{"us"},
	})
	if _, err := srv.ApproveAndMerge(authorUS, connect.NewRequest(&convergev1.ApproveAndMergeRequest{
		WorkflowId:      "wf-p6-1",
		ExpectedHeadSha: "head-sha-1",
	})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected SELF_APPROVAL_FORBIDDEN on standalone merge, got %v", err)
	}
	if _, err := srv.ApproveAndMerge(leadUS, connect.NewRequest(&convergev1.ApproveAndMergeRequest{
		WorkflowId:      "wf-p6-1",
		ExpectedHeadSha: "stale-sha",
	})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected FailedPrecondition on stale merge SHA, got %v", err)
	}
	mRes, err := srv.ApproveAndMerge(leadUS, connect.NewRequest(&convergev1.ApproveAndMergeRequest{
		WorkflowId:      "wf-p6-1",
		ExpectedHeadSha: "head-sha-1",
		Comment:         "LGTM from Studio",
	}))
	if err != nil || !mRes.Msg.GetMerged() || len(merger.calls) != 1 {
		t.Fatalf("standalone ApproveAndMerge failed: res=%+v err=%v", mRes, err)
	}
	updatedRun, err := store.GetRun(ctx, auth.ReadScope{GlobalRead: true}, "wf-p6-1")
	if err != nil || updatedRun.State != "MERGED" {
		t.Fatalf("expected run state MERGED, got %+v err=%v", updatedRun, err)
	}

	// Cross-region caller gets NotFound anti-IDOR on both RPCs.
	euOnly := auth.WithPrincipal(ctx, auth.Principal{
		ID:             "eu-lead@example.com",
		Kind:           auth.PrincipalHuman,
		Channel:        auth.ChannelWebInteractive,
		AuthTime:       now,
		ScopedRoles:    map[string]string{"team:platform": "lead"},
		AllowedRegions: []string{"eu"},
	})
	if _, err := srv.CommentOnChange(euOnly, connect.NewRequest(&convergev1.CommentOnChangeRequest{
		WorkflowId: "wf-p6-1",
		Body:       "cross region probe",
	})); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("expected 404 NotFound on cross-region CommentOnChange, got %v", err)
	}
	if _, err := srv.ApproveAndMerge(euOnly, connect.NewRequest(&convergev1.ApproveAndMergeRequest{
		WorkflowId:      "wf-p6-1",
		ExpectedHeadSha: "head-sha-1",
	})); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("expected 404 NotFound on cross-region ApproveAndMerge, got %v", err)
	}
}

func TestWatchRunEvents_KeepaliveHeartbeats(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct {
		name       string
		withBroker bool
	}{
		{name: "stream_broker", withBroker: true},
		{name: "polling_fallback", withBroker: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := index.NewMemoryStore()
			if err := store.UpsertRun(t.Context(), index.RunRecord{
				WorkflowID: "wf-hb-1",
				RunID:      "run-hb-1",
				State:      "RUNNING",
				Team:       "platform",
				Visibility: auth.VisibilityOrgWide,
				UpdatedAt:  now,
			}); err != nil {
				t.Fatal(err)
			}
			var broker index.StreamBroker
			if tc.withBroker {
				broker = index.NewMemoryBroker(store)
			}
			srv := NewServer(Config{
				Authenticator: missionFnAuth{fn: func(_ context.Context, _ *http.Request) (auth.Principal, error) {
					return auth.Principal{
						ID:          "viewer@example.com",
						Kind:        auth.PrincipalHuman,
						Channel:     auth.ChannelMobileInteractive,
						ScopedRoles: map[string]string{"team:platform": "viewer"},
					}, nil
				}},
				RunIndex:                store,
				Stream:                  broker,
				StreamKeepaliveInterval: 25 * time.Millisecond,
			})
			mux := http.NewServeMux()
			srv.Register(mux)
			ts := httptest.NewServer(mux)
			defer ts.Close()

			client := convergev1connect.NewConvergeServiceClient(ts.Client(), ts.URL)
			ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
			defer cancel()
			stream, err := client.WatchRunEvents(ctx, connect.NewRequest(&convergev1.WatchRunEventsRequest{
				WorkflowId: "wf-hb-1",
			}))
			if err != nil {
				t.Fatalf("WatchRunEvents failed: %v", err)
			}
			if !stream.Receive() {
				t.Fatalf("expected keepalive heartbeat frame, stream err=%v", stream.Err())
			}
			if !stream.Msg().GetHeartbeat() || stream.Msg().GetEvent() != nil {
				t.Fatalf("expected empty heartbeat frame, got %+v", stream.Msg())
			}
			cancel()
			_ = stream.Close()
		})
	}
}

func TestListRunsAndMissions_ActionSpecificReadScope(t *testing.T) {
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Second)
	store := index.NewMemoryStore()
	if err := store.UpsertRun(ctx, index.RunRecord{
		WorkflowID: "wf-tenant-a-restricted",
		RunID:      "run-a-1",
		DataRegion: "us-central1",
		Team:       "platform",
		TenantID:   "tenant-a",
		Visibility: auth.VisibilityRestricted,
		State:      "WAITING_APPROVAL",
		WaitingOn:  "lead",
		UpdatedAt:  now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertMission(ctx, index.MissionRecord{
		MissionID:  "m-tenant-a-restricted",
		DataRegion: "us-central1",
		Team:       "platform",
		TenantID:   "tenant-a",
		Visibility: auth.VisibilityRestricted,
		State:      "DRAFT",
		UpdatedAt:  now,
	}); err != nil {
		t.Fatal(err)
	}

	eng, err := auth.NewPolicyEngine(auth.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	specPrincipal := auth.Principal{
		ID:             "spec@example.com",
		Kind:           auth.PrincipalHuman,
		Channel:        auth.ChannelWebInteractive,
		ScopedRoles:    map[string]string{"tenant:tenant-a": "spec-contributor"},
		AllowedRegions: []string{"us-central1"},
	}
	srv := NewServer(Config{
		Authorizer:   eng,
		RunIndex:     store,
		MissionIndex: store,
		Authenticator: missionFnAuth{fn: func(_ context.Context, _ *http.Request) (auth.Principal, error) {
			return specPrincipal, nil
		}},
	})

	specCtx := auth.WithPrincipal(ctx, specPrincipal)
	if _, err := srv.ListRuns(specCtx, connect.NewRequest(&convergev1.ListRunsRequest{})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected ListRuns PermissionDenied for tenant spec-contributor without run:read, got %v", err)
	}
	inboxRes, err := srv.ListActionInbox(specCtx, connect.NewRequest(&convergev1.ListActionInboxRequest{}))
	if err != nil {
		t.Fatalf("ListActionInbox returned unexpected error: %v", err)
	}
	if len(inboxRes.Msg.GetItems()) != 0 {
		t.Fatalf("expected empty action inbox for tenant spec-contributor without run:read, got %+v", inboxRes.Msg.GetItems())
	}
	missionsRes, err := srv.ListMissions(specCtx, connect.NewRequest(&convergev1.ListMissionsRequest{}))
	if err != nil {
		t.Fatalf("ListMissions failed for tenant spec-contributor: %v", err)
	}
	if len(missionsRes.Msg.GetMissions()) != 1 || missionsRes.Msg.GetMissions()[0].GetMissionId() != "m-tenant-a-restricted" {
		t.Fatalf("expected tenant spec-contributor to list m-tenant-a-restricted, got %+v", missionsRes.Msg.GetMissions())
	}

	// Combined global sre + tenant:tenant-a spec-contributor can list non-restricted tenant-a runs,
	// while still excluding restricted tenant-a and ungranted tenant-b runs.
	if err := store.UpsertRun(ctx, index.RunRecord{
		WorkflowID: "wf-tenant-a-team",
		RunID:      "run-a-team",
		DataRegion: "us-central1",
		Team:       "platform",
		TenantID:   "tenant-a",
		Visibility: auth.VisibilityTeamScoped,
		State:      "WAITING_APPROVAL",
		WaitingOn:  "lead",
		UpdatedAt:  now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertRun(ctx, index.RunRecord{
		WorkflowID: "wf-tenant-b-team",
		RunID:      "run-b-team",
		DataRegion: "us-central1",
		Team:       "platform",
		TenantID:   "tenant-b",
		Visibility: auth.VisibilityTeamScoped,
		State:      "WAITING_APPROVAL",
		WaitingOn:  "lead",
		UpdatedAt:  now,
	}); err != nil {
		t.Fatal(err)
	}
	combinedPrincipal := auth.Principal{
		ID:             "sre-spec@example.com",
		Kind:           auth.PrincipalHuman,
		Channel:        auth.ChannelWebInteractive,
		GlobalRoles:    []string{"sre"},
		ScopedRoles:    map[string]string{"tenant:tenant-a": "spec-contributor"},
		AllowedRegions: []string{"us-central1"},
	}
	combinedSrv := NewServer(Config{
		Authorizer:   eng,
		RunIndex:     store,
		MissionIndex: store,
		Authenticator: missionFnAuth{fn: func(_ context.Context, _ *http.Request) (auth.Principal, error) {
			return combinedPrincipal, nil
		}},
	})
	combinedCtx := auth.WithPrincipal(ctx, combinedPrincipal)
	runsRes, err := combinedSrv.ListRuns(combinedCtx, connect.NewRequest(&convergev1.ListRunsRequest{}))
	if err != nil {
		t.Fatalf("ListRuns failed for combined sre + tenant spec-contributor: %v", err)
	}
	if len(runsRes.Msg.GetRuns()) != 1 || runsRes.Msg.GetRuns()[0].GetWorkflowId() != "wf-tenant-a-team" {
		t.Fatalf("expected only wf-tenant-a-team from ListRuns, got %+v", runsRes.Msg.GetRuns())
	}
	cInboxRes, err := combinedSrv.ListActionInbox(combinedCtx, connect.NewRequest(&convergev1.ListActionInboxRequest{}))
	if err != nil {
		t.Fatalf("ListActionInbox failed for combined sre + tenant spec-contributor: %v", err)
	}
	if len(cInboxRes.Msg.GetItems()) != 1 || cInboxRes.Msg.GetItems()[0].GetRun().GetWorkflowId() != "wf-tenant-a-team" {
		t.Fatalf("expected only wf-tenant-a-team from ListActionInbox, got %+v", cInboxRes.Msg.GetItems())
	}
	cSummaryRes, err := combinedSrv.GetFactorySummary(combinedCtx, connect.NewRequest(&convergev1.GetFactorySummaryRequest{}))
	if err != nil {
		t.Fatalf("GetFactorySummary failed for combined sre + tenant spec-contributor: %v", err)
	}
	if cSummaryRes.Msg.GetSummary().GetTotalRuns() != 1 {
		t.Fatalf("expected TotalRuns=1 from GetFactorySummary, got %d", cSummaryRes.Msg.GetSummary().GetTotalRuns())
	}
}

func TestListActionInboxSummaryFilteringAndOrigin(t *testing.T) {
	ctx := context.Background()
	store := index.NewMemoryStore()
	t.Cleanup(func() { _ = store.Close() })
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)

	if err := store.UpsertRun(ctx, index.RunRecord{
		WorkflowID: "adopt-org-api-mr-1",
		RunID:      "ext-1",
		Kind:       "adopt_external_change",
		Origin:     "external",
		DataRegion: "us-central1",
		Team:       "platform",
		RepoPath:   "org/api",
		Visibility: auth.VisibilityTeamScoped,
		State:      "ESCALATED",
		ReasonCode: "ci_failed",
		ChangeURL:  "https://example.com/org/api/-/merge_requests/1",
		UpdatedAt:  now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertRun(ctx, index.RunRecord{
		WorkflowID: "adopt-org-api-mr-2",
		RunID:      "ext-2",
		Kind:       "adopt_external_change",
		Origin:     "external",
		DataRegion: "us-central1",
		Team:       "platform",
		RepoPath:   "org/api",
		Visibility: auth.VisibilityTeamScoped,
		State:      "ESCALATED",
		ReasonCode: "review_timeout",
		UpdatedAt:  now.Add(-time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertRun(ctx, index.RunRecord{
		WorkflowID: "wf-factory-paused-1",
		RunID:      "fp-1",
		Kind:       "repo_task",
		Origin:     "factory",
		DataRegion: "us-central1",
		Team:       "platform",
		RepoPath:   "org/api",
		Visibility: auth.VisibilityTeamScoped,
		State:      "PAUSED",
		UpdatedAt:  now.Add(-3 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	eng, err := auth.NewPolicyEngine(auth.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	p := auth.Principal{
		ID:             "u-1",
		Kind:           auth.PrincipalHuman,
		Channel:        auth.ChannelWebInteractive,
		GlobalRoles:    []string{"sre"},
		AllowedRegions: []string{"us-central1"},
	}
	srv := NewServer(Config{
		Authorizer: eng,
		RunIndex:   store,
		Authenticator: missionFnAuth{fn: func(_ context.Context, _ *http.Request) (auth.Principal, error) {
			return p, nil
		}},
	})
	pCtx := auth.WithPrincipal(ctx, p)

	res, err := srv.ListActionInbox(pCtx, connect.NewRequest(&convergev1.ListActionInboxRequest{Limit: 1}))
	if err != nil {
		t.Fatalf("ListActionInbox(all): %v", err)
	}
	if len(res.Msg.GetItems()) != 1 || res.Msg.GetTotalCount() != 3 || res.Msg.GetNextPageToken() != "1" {
		t.Fatalf("unexpected paging metadata: len=%d total=%d next=%q", len(res.Msg.GetItems()), res.Msg.GetTotalCount(), res.Msg.GetNextPageToken())
	}
	item := res.Msg.GetItems()[0]
	if item.GetRun().GetOrigin() != "external" || item.GetRequiredAction() != "review_mr" {
		t.Fatalf("unexpected external item metadata: origin=%q action=%q", item.GetRun().GetOrigin(), item.GetRequiredAction())
	}
	sum := res.Msg.GetSummary()
	if sum == nil || sum.GetTotalCount() != 3 || sum.GetExternalCount() != 2 || sum.GetPausedCount() != 1 || sum.GetEscalatedCount() != 0 {
		t.Fatalf("unexpected summary: %+v", sum)
	}
	if !sum.GetOldestSince().AsTime().Equal(now.Add(-3 * time.Hour)) {
		t.Fatalf("unexpected oldest_since: %v", sum.GetOldestSince().AsTime())
	}

	pausedRes, err := srv.ListActionInbox(pCtx, connect.NewRequest(&convergev1.ListActionInboxRequest{Filter: "paused", Limit: 10}))
	if err != nil {
		t.Fatalf("ListActionInbox(paused): %v", err)
	}
	if len(pausedRes.Msg.GetItems()) != 1 || pausedRes.Msg.GetItems()[0].GetRun().GetWorkflowId() != "wf-factory-paused-1" {
		t.Fatalf("unexpected paused items: %+v", pausedRes.Msg.GetItems())
	}

	if _, err := srv.ListActionInbox(pCtx, connect.NewRequest(&convergev1.ListActionInboxRequest{Filter: "invalid"})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected CodeInvalidArgument for invalid filter, got %v", err)
	}
}

type legacyOnlyRunIndex struct {
	inner index.RunIndex
}

func (l legacyOnlyRunIndex) UpsertRun(ctx context.Context, rec index.RunRecord) error {
	return l.inner.UpsertRun(ctx, rec)
}
func (l legacyOnlyRunIndex) GetRun(ctx context.Context, scope auth.ReadScope, workflowID string) (index.RunRecord, error) {
	return l.inner.GetRun(ctx, scope, workflowID)
}
func (l legacyOnlyRunIndex) ListRuns(ctx context.Context, scope auth.ReadScope, filter index.ListRunsFilter) (index.ListRunsPage, error) {
	return l.inner.ListRuns(ctx, scope, filter)
}
func (l legacyOnlyRunIndex) ListActionInbox(ctx context.Context, scope auth.ReadScope, limit int) ([]index.ActionInboxItem, error) {
	return l.inner.ListActionInbox(ctx, scope, limit)
}
func (l legacyOnlyRunIndex) GetFactorySummary(ctx context.Context, scope auth.ReadScope, window time.Duration) (index.FactorySummary, error) {
	return l.inner.GetFactorySummary(ctx, scope, window)
}
func (l legacyOnlyRunIndex) AppendRunEvent(ctx context.Context, workflowID, eventType string, payload []byte) (index.RunEvent, error) {
	return l.inner.AppendRunEvent(ctx, workflowID, eventType, payload)
}
func (l legacyOnlyRunIndex) ListRunEvents(ctx context.Context, scope auth.ReadScope, workflowID string, afterSeq int64, limit int) ([]index.RunEvent, error) {
	return l.inner.ListRunEvents(ctx, scope, workflowID, afterSeq, limit)
}
func (l legacyOnlyRunIndex) AppendAuthzAudit(ctx context.Context, ev index.AuthzAuditEvent) error {
	return l.inner.AppendAuthzAudit(ctx, ev)
}
func (l legacyOnlyRunIndex) RedactMissionContent(ctx context.Context, scope auth.ReadScope, targetID, actor, reason string) (index.RedactResult, error) {
	return l.inner.RedactMissionContent(ctx, scope, targetID, actor, reason)
}
func (l legacyOnlyRunIndex) PurgeExpiredContent(ctx context.Context, now time.Time) (int64, error) {
	return l.inner.PurgeExpiredContent(ctx, now)
}
func (l legacyOnlyRunIndex) Close() error {
	return l.inner.Close()
}

func TestListActionInbox_LegacyNonPagerRejectsFilterAndPageToken(t *testing.T) {
	ctx := context.Background()
	store := index.NewMemoryStore()
	t.Cleanup(func() { _ = store.Close() })
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	if err := store.UpsertRun(ctx, index.RunRecord{
		WorkflowID: "wf-legacy-1",
		RunID:      "r-1",
		DataRegion: "us-central1",
		Team:       "platform",
		RepoPath:   "org/api",
		Visibility: auth.VisibilityTeamScoped,
		State:      "WAITING_APPROVAL",
		WaitingOn:  "lead",
		UpdatedAt:  now,
	}); err != nil {
		t.Fatal(err)
	}
	eng, err := auth.NewPolicyEngine(auth.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	p := auth.Principal{
		ID:             "u-1",
		Kind:           auth.PrincipalHuman,
		Channel:        auth.ChannelWebInteractive,
		GlobalRoles:    []string{"sre"},
		AllowedRegions: []string{"us-central1"},
	}
	srv := NewServer(Config{
		Authorizer: eng,
		RunIndex:   legacyOnlyRunIndex{inner: store},
		Authenticator: missionFnAuth{fn: func(_ context.Context, _ *http.Request) (auth.Principal, error) {
			return p, nil
		}},
	})
	pCtx := auth.WithPrincipal(ctx, p)

	if _, err := srv.ListActionInbox(pCtx, connect.NewRequest(&convergev1.ListActionInboxRequest{Filter: "paused"})); connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Fatalf("expected CodeUnimplemented for non-pager filter=paused, got %v", err)
	}
	if _, err := srv.ListActionInbox(pCtx, connect.NewRequest(&convergev1.ListActionInboxRequest{PageToken: "10"})); connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Fatalf("expected CodeUnimplemented for non-pager page_token, got %v", err)
	}
	for _, filter := range []string{"", "all"} {
		res, err := srv.ListActionInbox(pCtx, connect.NewRequest(&convergev1.ListActionInboxRequest{Filter: filter}))
		if err != nil {
			t.Fatalf("ListActionInbox(legacy, filter=%q): %v", filter, err)
		}
		if len(res.Msg.GetItems()) != 1 || res.Msg.GetItems()[0].GetRun().GetWorkflowId() != "wf-legacy-1" {
			t.Fatalf("unexpected legacy items for filter=%q: %+v", filter, res.Msg.GetItems())
		}
	}
}
