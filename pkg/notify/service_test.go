package notify

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/index"
)

type spyDigestSink struct {
	name      string
	batches   []DigestBatch
	returnErr error
}

func (s *spyDigestSink) Name() string { return s.name }

func (s *spyDigestSink) DeliverDigest(_ context.Context, batch DigestBatch) error {
	if s.returnErr != nil {
		return s.returnErr
	}
	s.batches = append(s.batches, batch)
	return nil
}

func TestEscalationService_PersistsOnlySucceededCheckpoints(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	store := index.NewMemoryStore()
	_ = store.UpsertRun(ctx, index.RunRecord{
		WorkflowID: "wf-ok",
		RunID:      "wf-ok",
		DataRegion: "us",
		Team:       "octane",
		RepoPath:   "org/svc-a",
		ChangeID:   "1",
		HeadSHA:    "sha1",
		State:      "ESCALATED",
		Outcome:    "ESCALATED",
		ReasonCode: "rebase_conflict",
		Origin:     "external",
	})
	_ = store.UpsertRun(ctx, index.RunRecord{
		WorkflowID: "wf-fail",
		RunID:      "wf-fail",
		DataRegion: "us",
		Team:       "platform",
		RepoPath:   "org/svc-b",
		ChangeID:   "2",
		HeadSHA:    "sha2",
		State:      "ESCALATED",
		Outcome:    "ESCALATED",
		ReasonCode: "not_mergeable:not_approved",
		Origin:     "external",
	})

	okSink := &spyDigestSink{name: "octane-teams"}
	failSink := &spyDigestSink{name: "platform-issue", returnErr: errors.New("boom")}
	var deliveries []string
	svc := &EscalationService{
		RunIndex:   store,
		Deliveries: store,
		Policy: NotificationPolicy{
			APIVersion:      NotificationPolicyAPIVersion,
			Kind:            NotificationPolicyKind,
			DefaultTeam:     "platform",
			ClusterMinRepos: 5,
			ClusterMinTeams: 2,
			Sinks: map[string]SinkConfig{
				"octane-teams":   {Type: SinkTypeTeams, URLEnv: "OCTANE"},
				"platform-issue": {Type: SinkTypeForgeIssue, RepoPath: "org/factory"},
			},
			Routes: []NotificationRoute{
				{Match: RouteMatch{Origin: "external", FaultDomains: []string{"governance", "systemic"}}, Mode: RouteModeDigest, RouteTo: "platform-issue"},
				{Match: RouteMatch{Origin: "external", FaultDomains: []string{"repo_local"}}, Mode: RouteModeDigest, RouteBy: "team", TeamSinks: map[string]string{"octane": "octane-teams"}, FallbackSink: "platform-issue"},
			},
		},
		Sinks: map[string]DigestSink{
			"octane-teams":   okSink,
			"platform-issue": failSink,
		},
		OnDelivery: func(sink, outcome string) { deliveries = append(deliveries, sink+":"+outcome) },
	}

	res, err := svc.RunEscalationDigest(ctx, activities.RunEscalationDigestRequest{
		DataRegion: "us",
		Origin:     "external",
		Now:        now,
	})
	if err == nil {
		t.Fatal("expected error when platform-issue fails")
	}
	if res.BatchesDelivered != 1 || res.BatchesFailed != 1 {
		t.Fatalf("unexpected delivery counts: %+v", res)
	}
	cps, err := store.ListDigestDeliveries(ctx, "us")
	if err != nil {
		t.Fatalf("ListDigestDeliveries: %v", err)
	}
	if len(cps) != 1 || cps[0].SinkKey != "octane-teams" {
		t.Fatalf("expected only octane-teams checkpoint persisted, got %+v", cps)
	}
	if res.EscalatedRepos["rebase_conflict"] != 1 || res.EscalatedRepos["not_approved"] != 1 {
		t.Fatalf("unexpected escalated repos snapshot: %+v", res.EscalatedRepos)
	}
}

func TestEscalationService_ImmediateSecurity(t *testing.T) {
	secSink := &spyDigestSink{name: "security-ce"}
	svc := &EscalationService{
		Policy: NotificationPolicy{
			APIVersion:  NotificationPolicyAPIVersion,
			Kind:        NotificationPolicyKind,
			DefaultTeam: "platform",
			Sinks:       map[string]SinkConfig{"security-ce": {Type: SinkTypeCloudEvents, URLEnv: "SEC"}},
			Routes: []NotificationRoute{
				{Match: RouteMatch{Origin: "external", FaultDomains: []string{"security"}}, Mode: RouteModeImmediate, RouteTo: "security-ce"},
			},
		},
		Sinks: map[string]DigestSink{"security-ce": secSink},
	}
	if err := svc.SendImmediateEscalation(context.Background(), activities.ImmediateEscalationRequest{
		WorkflowID: "wf-sec",
		DataRegion: "us",
		Team:       "octane",
		RepoPath:   "org/svc",
		ChangeID:   "9",
		HeadSHA:    "abcdef1234567890",
		Origin:     "external",
		Priority:   "PRIORITY_P0_SECURITY",
		ReasonCode: "ci_failed",
	}); err != nil {
		t.Fatalf("SendImmediateEscalation: %v", err)
	}
	if len(secSink.batches) != 1 || !secSink.batches[0].Immediate || secSink.batches[0].TotalItems != 1 {
		t.Fatalf("expected 1 immediate batch, got %+v", secSink.batches)
	}
}

type spyAlertSink struct {
	name        string
	granularity string
	batches     []DigestBatch
	resolved    []string
}

func (s *spyAlertSink) Name() string        { return s.name }
func (s *spyAlertSink) Granularity() string { return s.granularity }
func (s *spyAlertSink) DeliverDigest(_ context.Context, b DigestBatch) error {
	s.batches = append(s.batches, b)
	return nil
}
func (s *spyAlertSink) FireAlert(_ context.Context, _ AlertPayload) error { return nil }
func (s *spyAlertSink) ResolveAlert(_ context.Context, dedupKey string) error {
	s.resolved = append(s.resolved, dedupKey)
	return nil
}

func TestEscalationService_HumanGateSLABreachAndAutoResolve(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
	store := index.NewMemoryStore()
	_ = store.UpsertRun(ctx, index.RunRecord{
		WorkflowID:     "adopt-org-infra-mr-1",
		RunID:          "r-1",
		DataRegion:     "us",
		Team:           "platform",
		RepoPath:       "org/infra",
		ChangeID:       "1",
		HeadSHA:        "sha-1",
		State:          "ESCALATED",
		Outcome:        "ESCALATED",
		ReasonCode:     "human_merge_ready",
		ProofsVerified: true,
		Origin:         "external",
		CreatedAt:      t0,
		UpdatedAt:      t0,
	})
	_ = store.UpsertRun(ctx, index.RunRecord{
		WorkflowID:     "adopt-org-infra-mr-2",
		RunID:          "r-2",
		DataRegion:     "us",
		Team:           "platform",
		RepoPath:       "org/infra",
		ChangeID:       "2",
		HeadSHA:        "sha-2",
		State:          "ESCALATED",
		Outcome:        "ESCALATED",
		ReasonCode:     "human_merge_ready",
		ProofsVerified: true,
		Origin:         "external",
		CreatedAt:      t0,
		UpdatedAt:      t0,
	})

	slaTrue := true
	teams := &spyDigestSink{name: "platform-teams"}
	queue := &spyAlertSink{name: "platform-goalert-queue", granularity: GranularityBatch}
	var resolutions []string
	svc := &EscalationService{
		RunIndex:   store,
		Deliveries: store,
		Policy: NotificationPolicy{
			APIVersion:     NotificationPolicyAPIVersion,
			Kind:           NotificationPolicyKind,
			DefaultTeam:    "platform",
			SLARemindAfter: "168h",
			Sinks: map[string]SinkConfig{
				"platform-teams":         {Type: SinkTypeTeams, URLEnv: "TEAMS"},
				"platform-goalert-queue": {Type: SinkTypeGoAlert, URLEnv: "GOALERT", Granularity: GranularityBatch},
			},
			Routes: []NotificationRoute{
				{Match: RouteMatch{Origin: "external", FaultDomains: []string{"human_gate"}}, Mode: RouteModeDigest, RouteTo: "platform-teams"},
				{Match: RouteMatch{Origin: "external", FaultDomains: []string{"human_gate"}, SLABreached: &slaTrue}, Mode: RouteModeDigest, SLARemindAfter: "24h", RouteTo: "platform-goalert-queue"},
			},
		},
		Sinks: map[string]DigestSink{
			"platform-teams":         teams,
			"platform-goalert-queue": queue,
		},
		StudioBaseURL:     "https://factory.example.com",
		OnAlertResolution: func(sink, outcome string) { resolutions = append(resolutions, sink+":"+outcome) },
	}

	// T=0: Teams fires, GoAlert does NOT fire yet.
	if _, err := svc.RunEscalationDigest(ctx, activities.RunEscalationDigestRequest{DataRegion: "us", Origin: "external", Now: t0}); err != nil {
		t.Fatalf("t0 digest: %v", err)
	}
	if len(teams.batches) != 1 || len(queue.batches) != 0 {
		t.Fatalf("at t0 expected teams=1 queue=0, got teams=%d queue=%d", len(teams.batches), len(queue.batches))
	}

	// T=25h: Teams deduped, GoAlert fires 1 batched alert containing both MRs.
	t25 := t0.Add(25 * time.Hour)
	if _, err := svc.RunEscalationDigest(ctx, activities.RunEscalationDigestRequest{DataRegion: "us", Origin: "external", Now: t25}); err != nil {
		t.Fatalf("t25 digest: %v", err)
	}
	if len(teams.batches) != 1 || len(queue.batches) != 1 || queue.batches[0].TotalItems != 2 {
		t.Fatalf("at t25 expected teams=1 queue=1(2 items), got teams=%d queue=%d", len(teams.batches), len(queue.batches))
	}

	// T=26h: GoAlert deduped AND MUST NOT auto-close.
	t26 := t0.Add(26 * time.Hour)
	if _, err := svc.RunEscalationDigest(ctx, activities.RunEscalationDigestRequest{DataRegion: "us", Origin: "external", Now: t26}); err != nil {
		t.Fatalf("t26 digest: %v", err)
	}
	if len(queue.resolved) != 0 {
		t.Fatalf("expected 0 premature resolves at t26, got %+v", queue.resolved)
	}

	// Resolve MR #1: batch alert MUST stay open because MR #2 is still active.
	if err := svc.ResolveChangeAlerts(ctx, activities.ResolveChangeAlertsRequest{
		DataRegion: "us", RepoPath: "org/infra", ChangeID: "1", Reason: "merge", Now: t26,
	}); err != nil {
		t.Fatalf("resolve mr 1: %v", err)
	}
	if len(queue.resolved) != 0 {
		t.Fatalf("expected batch alert to stay open while mr 2 active, got %+v", queue.resolved)
	}

	// Reconcile with empty open set closes MR #2 and finally resolves the batch alert!
	if err := svc.ReconcileClosedExternalAlerts(ctx, activities.ReconcileClosedExternalAlertsRequest{
		DataRegion:   "us",
		ScannedRepos: []string{"org/infra"},
		OpenChanges:  nil,
		Now:          t26,
	}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if len(queue.resolved) != 1 || queue.resolved[0] != "converge:us:batch:platform-goalert-queue:platform" {
		t.Fatalf("expected batch alert resolved once queue empty, got %+v", queue.resolved)
	}
	if len(resolutions) != 1 || resolutions[0] != "platform-goalert-queue:ok" {
		t.Fatalf("unexpected resolution metrics: %+v", resolutions)
	}
}
