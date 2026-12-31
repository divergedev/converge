package notify

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/auth"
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

	// Reconcile with confirmed closed MR #2 finally resolves the batch alert!
	if err := svc.ReconcileClosedExternalAlerts(ctx, activities.ReconcileClosedExternalAlertsRequest{
		DataRegion:      "us",
		ConfirmedClosed: []activities.ClosedChangeRef{{RepoPath: "org/infra", ChangeID: "2", State: "merged"}},
		Now:             t26,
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

type failingItemAlertSink struct {
	name      string
	failID    string
	delivered []string
	resolved  []string
	failClose bool
}

func (s *failingItemAlertSink) Name() string        { return s.name }
func (s *failingItemAlertSink) Granularity() string { return GranularityPerItem }
func (s *failingItemAlertSink) DeliverDigest(_ context.Context, b DigestBatch) error {
	for _, it := range b.Items {
		if it.ChangeID == s.failID {
			return errors.New("delivery failed for " + it.ChangeID)
		}
		s.delivered = append(s.delivered, it.ChangeID)
	}
	return nil
}
func (s *failingItemAlertSink) FireAlert(_ context.Context, _ AlertPayload) error { return nil }
func (s *failingItemAlertSink) ResolveAlert(_ context.Context, dedupKey string) error {
	if s.failClose {
		return errors.New("close failed")
	}
	s.resolved = append(s.resolved, dedupKey)
	return nil
}

type flakeyBatchAlertSink struct {
	name      string
	batches   []DigestBatch
	resolved  []string
	failClose bool
}

func (s *flakeyBatchAlertSink) Name() string        { return s.name }
func (s *flakeyBatchAlertSink) Granularity() string { return GranularityBatch }
func (s *flakeyBatchAlertSink) DeliverDigest(_ context.Context, b DigestBatch) error {
	s.batches = append(s.batches, b)
	return nil
}
func (s *flakeyBatchAlertSink) FireAlert(_ context.Context, _ AlertPayload) error { return nil }
func (s *flakeyBatchAlertSink) ResolveAlert(_ context.Context, dedupKey string) error {
	if s.failClose {
		return errors.New("batch close failed")
	}
	s.resolved = append(s.resolved, dedupKey)
	return nil
}

func TestEscalationService_ReviewRegressions(t *testing.T) {
	t.Run("SLA-only GoAlert route stays active at 25h and 26h", func(t *testing.T) {
		ctx := context.Background()
		t0 := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
		store := index.NewMemoryStore()
		_ = store.UpsertRun(ctx, index.RunRecord{
			WorkflowID: "wf-sla", RunID: "r-sla", DataRegion: "us", Team: "platform",
			RepoPath: "org/infra", ChangeID: "1", HeadSHA: "sha-1",
			State: "ESCALATED", Outcome: "ESCALATED", ReasonCode: "human_merge_ready",
			ProofsVerified: true, Origin: "external", CreatedAt: t0, UpdatedAt: t0,
		})
		slaTrue := true
		queue := &spyAlertSink{name: "queue", granularity: GranularityBatch}
		svc := &EscalationService{
			RunIndex: store, Deliveries: store,
			Policy: NotificationPolicy{
				APIVersion: NotificationPolicyAPIVersion, Kind: NotificationPolicyKind, DefaultTeam: "platform",
				Sinks: map[string]SinkConfig{"queue": {Type: SinkTypeGoAlert, URLEnv: "G", Granularity: GranularityBatch}},
				Routes: []NotificationRoute{
					{Match: RouteMatch{Origin: "external", FaultDomains: []string{"human_gate"}, SLABreached: &slaTrue}, Mode: RouteModeDigest, SLARemindAfter: "24h", RouteTo: "queue"},
				},
			},
			Sinks: map[string]DigestSink{"queue": queue},
		}
		if _, err := svc.RunEscalationDigest(ctx, activities.RunEscalationDigestRequest{DataRegion: "us", Origin: "external", Now: t0.Add(25 * time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.RunEscalationDigest(ctx, activities.RunEscalationDigestRequest{DataRegion: "us", Origin: "external", Now: t0.Add(26 * time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if len(queue.batches) != 1 || len(queue.resolved) != 0 {
			t.Fatalf("expected 1 fire and 0 premature resolves, got batches=%d resolved=%v", len(queue.batches), queue.resolved)
		}
	})

	t.Run("immediate-only GoAlert route is retained by subsequent digest", func(t *testing.T) {
		ctx := context.Background()
		t0 := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
		store := index.NewMemoryStore()
		_ = store.UpsertRun(ctx, index.RunRecord{
			WorkflowID: "wf-p0", RunID: "r-p0", DataRegion: "us", Team: "platform",
			RepoPath: "org/svc", ChangeID: "9", HeadSHA: "sha-9", Priority: "PRIORITY_P0_SECURITY",
			State: "ESCALATED", Outcome: "ESCALATED", ReasonCode: "ci_failed",
			Origin: "external", CreatedAt: t0, UpdatedAt: t0,
		})
		oncall := &spyAlertSink{name: "oncall", granularity: GranularityPerItem}
		svc := &EscalationService{
			RunIndex: store, Deliveries: store,
			Policy: NotificationPolicy{
				APIVersion: NotificationPolicyAPIVersion, Kind: NotificationPolicyKind, DefaultTeam: "platform",
				Sinks: map[string]SinkConfig{"oncall": {Type: SinkTypeGoAlert, URLEnv: "O", Granularity: GranularityPerItem}},
				Routes: []NotificationRoute{
					{Match: RouteMatch{Origin: "external", FaultDomains: []string{"security"}}, Mode: RouteModeImmediate, RouteTo: "oncall"},
				},
			},
			Sinks: map[string]DigestSink{"oncall": oncall},
		}
		if err := svc.SendImmediateEscalation(ctx, activities.ImmediateEscalationRequest{
			WorkflowID: "wf-p0", DataRegion: "us", Team: "platform", RepoPath: "org/svc", ChangeID: "9",
			HeadSHA: "sha-9", Origin: "external", Priority: "PRIORITY_P0_SECURITY", ReasonCode: "ci_failed", Timestamp: t0,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.RunEscalationDigest(ctx, activities.RunEscalationDigestRequest{DataRegion: "us", Origin: "external", Now: t0.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if len(oncall.resolved) != 0 {
			t.Fatalf("expected immediate P0 alert to remain open, got resolved=%v", oncall.resolved)
		}
	})

	t.Run("moved batch change retires old batch key and failed close stays retryable", func(t *testing.T) {
		ctx := context.Background()
		t0 := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
		store := index.NewMemoryStore()
		_ = store.UpsertRun(ctx, index.RunRecord{
			WorkflowID: "wf-m", RunID: "r-m", DataRegion: "us", Team: "product",
			RepoPath: "org/app", ChangeID: "5", HeadSHA: "sha-5",
			State: "ESCALATED", Outcome: "ESCALATED", ReasonCode: "ci_failed",
			Origin: "external", CreatedAt: t0, UpdatedAt: t0,
		})
		queue := &flakeyBatchAlertSink{name: "queue"}
		svc := &EscalationService{
			RunIndex: store, Deliveries: store,
			Policy: NotificationPolicy{
				APIVersion: NotificationPolicyAPIVersion, Kind: NotificationPolicyKind, DefaultTeam: "platform",
				Sinks: map[string]SinkConfig{"queue": {Type: SinkTypeGoAlert, URLEnv: "G", Granularity: GranularityBatch}},
				Routes: []NotificationRoute{
					{Match: RouteMatch{Origin: "external", FaultDomains: []string{"repo_local", "governance"}}, Mode: RouteModeDigest, RouteTo: "queue"},
				},
			},
			Sinks: map[string]DigestSink{"queue": queue},
		}
		if _, err := svc.RunEscalationDigest(ctx, activities.RunEscalationDigestRequest{DataRegion: "us", Origin: "external", Now: t0}); err != nil {
			t.Fatal(err)
		}
		oldKey := BatchDedupKey("us", "queue", "product")
		newKey := BatchDedupKey("us", "queue", "platform")

		// Transition from repo_local (product batch) to governance (platform batch).
		_ = store.UpsertRun(ctx, index.RunRecord{
			WorkflowID: "wf-m", RunID: "r-m", DataRegion: "us", Team: "product",
			RepoPath: "org/app", ChangeID: "5", HeadSHA: "sha-5",
			State: "ESCALATED", Outcome: "ESCALATED", ReasonCode: "not_mergeable:not_approved",
			Origin: "external", CreatedAt: t0, UpdatedAt: t0.Add(time.Minute),
		})
		if _, err := svc.RunEscalationDigest(ctx, activities.RunEscalationDigestRequest{DataRegion: "us", Origin: "external", Now: t0.Add(2 * time.Minute)}); err != nil {
			t.Fatal(err)
		}
		if len(queue.resolved) != 1 || queue.resolved[0] != oldKey {
			t.Fatalf("expected old batch %q retired, got %v", oldKey, queue.resolved)
		}

		// Failed close MUST keep checkpoint active for retry.
		queue.failClose = true
		if err := svc.ResolveChangeAlerts(ctx, activities.ResolveChangeAlertsRequest{
			DataRegion: "us", RepoPath: "org/app", ChangeID: "5", Reason: "merge", Now: t0.Add(3 * time.Minute),
		}); err == nil {
			t.Fatal("expected error when batch close fails")
		}
		active, _ := store.ListActiveDigestDeliveries(ctx, "us")
		if len(active) != 1 || active[0].AlertDedupKey != newKey {
			t.Fatalf("expected active checkpoint retained for retry, got %+v", active)
		}
		// Run itself must already have transitioned to MERGED.
		runs, _ := store.ListRuns(ctx, auth.ReadScope{GlobalRead: true}, index.ListRunsFilter{Origin: "external", DataRegion: "us"})
		if len(runs.Runs) != 1 || runs.Runs[0].State != "MERGED" {
			t.Fatalf("expected run transitioned to MERGED, got %+v", runs.Runs)
		}
		// Retry succeeds and marks checkpoint resolved.
		queue.failClose = false
		if err := svc.ResolveChangeAlerts(ctx, activities.ResolveChangeAlertsRequest{
			DataRegion: "us", RepoPath: "org/app", ChangeID: "5", Reason: "merge", Now: t0.Add(4 * time.Minute),
		}); err != nil {
			t.Fatalf("retry ResolveChangeAlerts: %v", err)
		}
		active, _ = store.ListActiveDigestDeliveries(ctx, "us")
		if len(active) != 0 {
			t.Fatalf("expected 0 active checkpoints after retry, got %+v", active)
		}
	})

	t.Run("per-item partial delivery persists succeeded checkpoint", func(t *testing.T) {
		ctx := context.Background()
		t0 := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
		store := index.NewMemoryStore()
		for _, id := range []string{"1", "2"} {
			_ = store.UpsertRun(ctx, index.RunRecord{
				WorkflowID: "wf-" + id, RunID: "r-" + id, DataRegion: "us", Team: "platform",
				RepoPath: "org/svc", ChangeID: id, HeadSHA: "sha-" + id,
				State: "ESCALATED", Outcome: "ESCALATED", ReasonCode: "human_merge_ready",
				ProofsVerified: true, Origin: "external", CreatedAt: t0, UpdatedAt: t0,
			})
		}
		sink := &failingItemAlertSink{name: "items", failID: "2"}
		svc := &EscalationService{
			RunIndex: store, Deliveries: store,
			Policy: NotificationPolicy{
				APIVersion: NotificationPolicyAPIVersion, Kind: NotificationPolicyKind, DefaultTeam: "platform",
				Sinks: map[string]SinkConfig{"items": {Type: SinkTypeGoAlert, URLEnv: "I", Granularity: GranularityPerItem}},
				Routes: []NotificationRoute{
					{Match: RouteMatch{Origin: "external", FaultDomains: []string{"human_gate"}}, Mode: RouteModeDigest, RouteTo: "items"},
				},
			},
			Sinks: map[string]DigestSink{"items": sink},
		}
		if _, err := svc.RunEscalationDigest(ctx, activities.RunEscalationDigestRequest{DataRegion: "us", Origin: "external", Now: t0}); err == nil {
			t.Fatal("expected partial failure error")
		}
		active, _ := store.ListActiveDigestDeliveries(ctx, "us")
		if len(active) != 1 || active[0].ChangeID != "1" {
			t.Fatalf("expected item 1 checkpoint persisted despite item 2 failure, got %+v", active)
		}
	})

	t.Run("ci_failed invalidates ProofsVerified and omission without CompleteInventory is ignored", func(t *testing.T) {
		ctx := context.Background()
		t0 := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
		store := index.NewMemoryStore()
		_ = store.UpsertRun(ctx, index.RunRecord{
			WorkflowID: "wf-ci", RunID: "r-ci", DataRegion: "us", Team: "platform",
			RepoPath: "org/infra", ChangeID: "7", HeadSHA: "sha-7", LastEvaluatedHeadSHA: "sha-7",
			State: "ESCALATED", Outcome: "ESCALATED", ReasonCode: "human_merge_ready",
			ProofsVerified: true, Origin: "external", StateVersion: 1, CreatedAt: t0, UpdatedAt: t0,
		})
		_ = store.UpsertDigestDeliveries(ctx, []index.DigestDeliveryRecord{{
			DataRegion: "us", SinkKey: "queue", RepoPath: "org/infra", ChangeID: "7",
			LastHeadSHA: "sha-7", LastReasonCode: "human_merge_ready", AlertDedupKey: "k7",
			FirstNotifiedAt: t0, LastNotifiedAt: t0,
		}})
		queue := &spyAlertSink{name: "queue", granularity: GranularityBatch}
		svc := &EscalationService{RunIndex: store, Deliveries: store, Sinks: map[string]DigestSink{"queue": queue}}

		// Omission without CompleteInventory MUST NOT close alerts.
		if err := svc.ReconcileClosedExternalAlerts(ctx, activities.ReconcileClosedExternalAlertsRequest{
			DataRegion: "us", ScannedRepos: []string{"org/infra"}, OpenChanges: nil, Now: t0.Add(time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
		if len(queue.resolved) != 0 {
			t.Fatalf("expected omission without CompleteInventory ignored, got %v", queue.resolved)
		}

		// ListUnseenAlertChanges returns unseen change even when OpenChanges is empty.
		unseen, err := svc.ListUnseenAlertChanges(ctx, activities.ListUnseenAlertChangesRequest{
			DataRegion: "us", Groups: []string{"org"}, OpenChanges: nil,
		})
		if err != nil || len(unseen) != 1 || unseen[0].ChangeID != "7" {
			t.Fatalf("expected unseen change 7, got %+v err=%v", unseen, err)
		}

		// CI failure invalidates ProofsVerified and clears LastEvaluatedHeadSHA.
		if err := svc.ResolveChangeAlerts(ctx, activities.ResolveChangeAlertsRequest{
			DataRegion: "us", RepoPath: "org/infra", ChangeID: "7", Reason: "ci_failed", Now: t0.Add(2 * time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
		runs, _ := store.ListRuns(ctx, auth.ReadScope{GlobalRead: true}, index.ListRunsFilter{Origin: "external", DataRegion: "us"})
		if len(runs.Runs) != 1 || runs.Runs[0].ProofsVerified || runs.Runs[0].ReasonCode != "ci_failed" || runs.Runs[0].LastEvaluatedHeadSHA != "" {
			t.Fatalf("expected ProofsVerified invalidated and reason=ci_failed, got %+v", runs.Runs)
		}
		if len(queue.resolved) != 1 {
			t.Fatalf("expected alert resolved on ci_failed, got %v", queue.resolved)
		}
	})
}

func TestEscalationService_BusinessHoursQuietHoursMinItemsAndBatchRefresh(t *testing.T) {
	loc, err := time.LoadLocation("America/Los_Angeles")
	if err != nil {
		t.Fatal(err)
	}
	bh := &BusinessHoursConfig{Timezone: "America/Los_Angeles", Start: "09:00", End: "17:00"}

	t.Run("business_hours SLA pauses over weekend and suppress_off_hours preserves open alerts", func(t *testing.T) {
		ctx := context.Background()
		fri := time.Date(2026, time.January, 9, 16, 0, 0, 0, loc)
		sat := time.Date(2026, time.January, 10, 12, 0, 0, 0, loc)
		mon := time.Date(2026, time.January, 12, 10, 0, 0, 0, loc) // 2 business hours
		wed := time.Date(2026, time.January, 14, 10, 0, 0, 0, loc) // 1 + 8 + 8 + 1 = 18 business hours

		store := index.NewMemoryStore()
		_ = store.UpsertRun(ctx, index.RunRecord{
			WorkflowID: "wf-bh", RunID: "r-bh", DataRegion: "us", Team: "platform",
			RepoPath: "org/infra", ChangeID: "1", HeadSHA: "sha-1",
			State: "ESCALATED", Outcome: "ESCALATED", ReasonCode: "human_merge_ready",
			ProofsVerified: true, Origin: "external", CreatedAt: fri, UpdatedAt: fri,
		})
		slaTrue := true
		queue := &spyAlertSink{name: "queue", granularity: GranularityBatch}
		svc := &EscalationService{
			RunIndex: store, Deliveries: store,
			Policy: NotificationPolicy{
				APIVersion: NotificationPolicyAPIVersion, Kind: NotificationPolicyKind,
				DefaultTeam: "platform", BusinessHours: bh,
				Sinks: map[string]SinkConfig{"queue": {Type: SinkTypeGoAlert, URLEnv: "G", Granularity: GranularityBatch}},
				Routes: []NotificationRoute{
					{
						Match:            RouteMatch{Origin: "external", FaultDomains: []string{"human_gate"}, SLABreached: &slaTrue},
						Mode:             RouteModeDigest,
						SLARemindAfter:   "16h",
						SLAClock:         SLAClockBusinessHours,
						SuppressOffHours: true,
						RouteTo:          "queue",
					},
				},
			},
			Sinks: map[string]DigestSink{"queue": queue},
		}
		if _, err := svc.RunEscalationDigest(ctx, activities.RunEscalationDigestRequest{DataRegion: "us", Origin: "external", Now: mon}); err != nil {
			t.Fatal(err)
		}
		if len(queue.batches) != 0 {
			t.Fatalf("expected 0 batches at Mon 10:00 (only 2 business hours elapsed), got %d", len(queue.batches))
		}
		if _, err := svc.RunEscalationDigest(ctx, activities.RunEscalationDigestRequest{DataRegion: "us", Origin: "external", Now: wed}); err != nil {
			t.Fatal(err)
		}
		if len(queue.batches) != 1 {
			t.Fatalf("expected 1 batch at Wed 10:00 (18 business hours elapsed), got %d", len(queue.batches))
		}
		// Following Saturday MUST NOT auto-close the open alert!
		nextSat := sat.AddDate(0, 0, 7)
		if _, err := svc.RunEscalationDigest(ctx, activities.RunEscalationDigestRequest{DataRegion: "us", Origin: "external", Now: nextSat}); err != nil {
			t.Fatal(err)
		}
		if len(queue.resolved) != 0 {
			t.Fatalf("expected open alert retained during off-hours, got resolved=%v", queue.resolved)
		}
	})

	t.Run("min_items suppresses below threshold and head_advanced leaves shared batch alert open with writable state", func(t *testing.T) {
		ctx := context.Background()
		t0 := time.Date(2026, time.January, 12, 10, 0, 0, 0, loc)
		store := index.NewMemoryStore()
		addRun := func(id string) {
			_ = store.UpsertRun(ctx, index.RunRecord{
				WorkflowID: "wf-" + id, RunID: "r-" + id, DataRegion: "us", Team: "platform",
				RepoPath: "org/svc", ChangeID: id, HeadSHA: "sha-" + id,
				State: "ESCALATED", Outcome: "ESCALATED", ReasonCode: "human_merge_ready",
				ProofsVerified: true, Origin: "external", StateVersion: 2, LastEvaluatedHeadSHA: "sha-" + id,
				CreatedAt: t0, UpdatedAt: t0,
			})
		}
		addRun("1")
		addRun("2")

		queue := &spyAlertSink{name: "queue", granularity: GranularityBatch}
		svc := &EscalationService{
			RunIndex: store, Deliveries: store,
			Policy: NotificationPolicy{
				APIVersion: NotificationPolicyAPIVersion, Kind: NotificationPolicyKind, DefaultTeam: "platform",
				Sinks: map[string]SinkConfig{"queue": {Type: SinkTypeGoAlert, URLEnv: "G", Granularity: GranularityBatch}},
				Routes: []NotificationRoute{
					{Match: RouteMatch{Origin: "external", FaultDomains: []string{"human_gate"}}, Mode: RouteModeDigest, MinItems: 3, RouteTo: "queue"},
				},
			},
			Sinks: map[string]DigestSink{"queue": queue},
		}
		if _, err := svc.RunEscalationDigest(ctx, activities.RunEscalationDigestRequest{DataRegion: "us", Origin: "external", Now: t0}); err != nil {
			t.Fatal(err)
		}
		if len(queue.batches) != 0 {
			t.Fatalf("expected 0 batches with 2 < min_items(3), got %d", len(queue.batches))
		}

		addRun("3")
		if _, err := svc.RunEscalationDigest(ctx, activities.RunEscalationDigestRequest{DataRegion: "us", Origin: "external", Now: t0.Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
		if len(queue.batches) != 1 || queue.batches[0].TotalItems != 3 {
			t.Fatalf("expected 1 batch of 3 items, got %+v", queue.batches)
		}

		// Resolve MR #1 via head_advanced: keeps shared GoAlert alert open without no-op re-POST,
		// clears ProofsVerified, and resets StateVersion to 0 so the replacement workflow's writes succeed.
		tAdv := t0.Add(2 * time.Minute)
		if err := svc.ResolveChangeAlerts(ctx, activities.ResolveChangeAlertsRequest{
			DataRegion: "us", RepoPath: "org/svc", ChangeID: "1", Reason: "head_advanced", Now: tAdv,
		}); err != nil {
			t.Fatal(err)
		}
		if len(queue.resolved) != 0 {
			t.Fatalf("expected shared batch alert kept open with 2 remaining members, got resolved=%v", queue.resolved)
		}
		if len(queue.batches) != 1 {
			t.Fatalf("expected no re-POST for shrunk GoAlert batch, got %d batches", len(queue.batches))
		}
		runs, _ := store.ListRuns(ctx, auth.ReadScope{GlobalRead: true}, index.ListRunsFilter{Origin: "external", DataRegion: "us", ChangeID: "1"})
		if len(runs.Runs) != 1 || runs.Runs[0].ProofsVerified || runs.Runs[0].ReasonCode != "head_advanced" || runs.Runs[0].LastEvaluatedHeadSHA != "" || runs.Runs[0].StateVersion != 0 {
			t.Fatalf("expected ProofsVerified cleared and StateVersion=0 on head_advanced, got %+v", runs.Runs)
		}

		// Replacement workflow starts at StateVersion 1 and completes at StateVersion 2.
		if err := store.UpsertRun(ctx, index.RunRecord{
			WorkflowID: "wf-1", RunID: "r-1-new", DataRegion: "us", Team: "platform",
			RepoPath: "org/svc", ChangeID: "1", HeadSHA: "sha-1-new",
			State: "PUBLISHED", Outcome: "", ReasonCode: "evaluating",
			Origin: "external", StateVersion: 1, CreatedAt: tAdv.Add(time.Second), UpdatedAt: tAdv.Add(time.Second),
		}); err != nil {
			t.Fatal(err)
		}
		if err := store.UpsertRun(ctx, index.RunRecord{
			WorkflowID: "wf-1", RunID: "r-1-new", DataRegion: "us", Team: "platform",
			RepoPath: "org/svc", ChangeID: "1", HeadSHA: "sha-1-new",
			State: "ESCALATED", Outcome: "ESCALATED", ReasonCode: "human_merge_ready",
			ProofsVerified: true, Origin: "external", StateVersion: 2, LastEvaluatedHeadSHA: "sha-1-new",
			CreatedAt: tAdv.Add(time.Second), UpdatedAt: tAdv.Add(2 * time.Second),
		}); err != nil {
			t.Fatal(err)
		}
		after, _ := store.ListRuns(ctx, auth.ReadScope{GlobalRead: true}, index.ListRunsFilter{Origin: "external", DataRegion: "us", ChangeID: "1"})
		if len(after.Runs) != 1 || after.Runs[0].HeadSHA != "sha-1-new" || after.Runs[0].LastEvaluatedHeadSHA != "sha-1-new" || after.Runs[0].StateVersion != 2 {
			t.Fatalf("expected replacement workflow snapshot accepted, got %+v", after.Runs)
		}
	})

	t.Run("mixed-clock SLA reminders evaluate independently of route order", func(t *testing.T) {
		ctx := context.Background()
		friEnd := time.Date(2026, time.January, 9, 17, 0, 0, 0, time.UTC)
		satNoon := time.Date(2026, time.January, 10, 12, 0, 0, 0, time.UTC)
		utcBH := &BusinessHoursConfig{Timezone: "UTC", Start: "09:00", End: "17:00"}

		wallRoute := NotificationRoute{
			Match:          RouteMatch{Origin: "external", FaultDomains: []string{"human_gate"}},
			Mode:           RouteModeDigest,
			SLARemindAfter: "2h",
			SLAClock:       SLAClockWall,
			RouteTo:        "queue",
		}
		bhRoute := NotificationRoute{
			Match:          RouteMatch{Origin: "external", FaultDomains: []string{"human_gate"}},
			Mode:           RouteModeDigest,
			SLARemindAfter: "1h",
			SLAClock:       SLAClockBusinessHours,
			RouteTo:        "queue",
		}
		for _, tc := range []struct {
			name   string
			routes []NotificationRoute
		}{
			{"wall_first", []NotificationRoute{wallRoute, bhRoute}},
			{"bh_first", []NotificationRoute{bhRoute, wallRoute}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				store := index.NewMemoryStore()
				_ = store.UpsertRun(ctx, index.RunRecord{
					WorkflowID: "wf-1", RunID: "r-1", DataRegion: "us", Team: "platform",
					RepoPath: "org/svc", ChangeID: "1", HeadSHA: "sha-1",
					State: "ESCALATED", Outcome: "ESCALATED", ReasonCode: "human_merge_ready",
					ProofsVerified: true, Origin: "external", StateVersion: 1, CreatedAt: friEnd, UpdatedAt: friEnd,
				})
				queue := &spyAlertSink{name: "queue", granularity: GranularityBatch}
				svc := &EscalationService{
					RunIndex: store, Deliveries: store,
					Policy: NotificationPolicy{
						APIVersion: NotificationPolicyAPIVersion, Kind: NotificationPolicyKind,
						DefaultTeam: "platform", BusinessHours: utcBH,
						Sinks:  map[string]SinkConfig{"queue": {Type: SinkTypeGoAlert, URLEnv: "G", Granularity: GranularityBatch}},
						Routes: tc.routes,
					},
					Sinks: map[string]DigestSink{"queue": queue},
				}
				if _, err := svc.RunEscalationDigest(ctx, activities.RunEscalationDigestRequest{DataRegion: "us", Origin: "external", Now: friEnd}); err != nil {
					t.Fatal(err)
				}
				if len(queue.batches) != 1 {
					t.Fatalf("expected initial batch, got %d", len(queue.batches))
				}
				// Saturday noon: 19h wall elapsed (>= 2h wall), 0h business elapsed (< 1h bh).
				if _, err := svc.RunEscalationDigest(ctx, activities.RunEscalationDigestRequest{DataRegion: "us", Origin: "external", Now: satNoon}); err != nil {
					t.Fatal(err)
				}
				if len(queue.batches) != 2 {
					t.Fatalf("expected wall-clock reminder on Saturday, got %d total batches", len(queue.batches))
				}
			})
		}
	})

	t.Run("off-hours suppressed route does not disable another route min_items", func(t *testing.T) {
		ctx := context.Background()
		satNoon := time.Date(2026, time.January, 10, 12, 0, 0, 0, loc)
		runs := []index.RunRecord{
			{
				WorkflowID: "wf-gate", RunID: "r-gate", DataRegion: "us", Team: "platform",
				RepoPath: "org/svc", ChangeID: "1", HeadSHA: "sha-1",
				State: "ESCALATED", Outcome: "ESCALATED", ReasonCode: "human_merge_ready",
				ProofsVerified: true, Origin: "external", StateVersion: 1, CreatedAt: satNoon, UpdatedAt: satNoon,
			},
			{
				WorkflowID: "wf-gov", RunID: "r-gov", DataRegion: "us", Team: "platform",
				RepoPath: "org/svc", ChangeID: "2", HeadSHA: "sha-2",
				State: "ESCALATED", Outcome: "ESCALATED", ReasonCode: "not_mergeable:not_approved",
				Origin: "external", StateVersion: 1, CreatedAt: satNoon, UpdatedAt: satNoon,
			},
		}
		pol := NotificationPolicy{
			APIVersion: NotificationPolicyAPIVersion, Kind: NotificationPolicyKind,
			DefaultTeam: "platform", BusinessHours: bh,
			Sinks: map[string]SinkConfig{"queue": {Type: SinkTypeGoAlert, URLEnv: "G", Granularity: GranularityBatch}},
			Routes: []NotificationRoute{
				{Match: RouteMatch{Origin: "external", FaultDomains: []string{"human_gate"}}, Mode: RouteModeDigest, MinItems: 3, RouteTo: "queue"},
				{Match: RouteMatch{Origin: "external", FaultDomains: []string{"governance"}}, Mode: RouteModeDigest, SuppressOffHours: true, RouteTo: "queue"},
			},
		}
		plan, err := BuildDigestPlan(ctx, DigestPlanRequest{
			DataRegion: "us",
			Origin:     "external",
			Now:        satNoon,
			Policy:     pol,
			Runs:       runs,
		})
		if err != nil {
			t.Fatal(err)
		}
		if plan.SuppressedOffHours != 1 {
			t.Fatalf("expected 1 off-hours suppressed item, got %+v", plan)
		}
		if len(plan.Batches) != 0 {
			t.Fatalf("expected 0 batches because off-hours route must not reset min_items=3, got %+v", plan.Batches)
		}
	})

	t.Run("moved item does not bypass new batch min_items threshold", func(t *testing.T) {
		ctx := context.Background()
		t0 := time.Date(2026, time.January, 12, 10, 0, 0, 0, loc)
		store := index.NewMemoryStore()
		for _, id := range []string{"1", "2", "3"} {
			_ = store.UpsertRun(ctx, index.RunRecord{
				WorkflowID: "wf-" + id, RunID: "r-" + id, DataRegion: "us", Team: "product",
				RepoPath: "org/svc", ChangeID: id, HeadSHA: "sha-" + id,
				State: "ESCALATED", Outcome: "ESCALATED", ReasonCode: "build_failed",
				Origin: "external", StateVersion: 1, CreatedAt: t0, UpdatedAt: t0,
			})
		}
		queue := &spyAlertSink{name: "queue", granularity: GranularityBatch}
		svc := &EscalationService{
			RunIndex: store, Deliveries: store,
			Policy: NotificationPolicy{
				APIVersion: NotificationPolicyAPIVersion, Kind: NotificationPolicyKind, DefaultTeam: "platform",
				Sinks: map[string]SinkConfig{"queue": {Type: SinkTypeGoAlert, URLEnv: "G", Granularity: GranularityBatch}},
				Routes: []NotificationRoute{
					{Match: RouteMatch{Origin: "external"}, Mode: RouteModeDigest, MinItems: 3, RouteTo: "queue"},
				},
			},
			Sinks: map[string]DigestSink{"queue": queue},
		}
		if _, err := svc.RunEscalationDigest(ctx, activities.RunEscalationDigestRequest{DataRegion: "us", Origin: "external", Now: t0}); err != nil {
			t.Fatal(err)
		}
		if len(queue.batches) != 1 || queue.batches[0].Team != "product" || queue.batches[0].TotalItems != 3 {
			t.Fatalf("expected initial product batch of 3 items, got %+v", queue.batches)
		}

		// Move item 1 into governance domain (routes to default team "platform", forming a new batch key).
		_ = store.UpsertRun(ctx, index.RunRecord{
			WorkflowID: "wf-1", RunID: "r-1", DataRegion: "us", Team: "product",
			RepoPath: "org/svc", ChangeID: "1", HeadSHA: "sha-1",
			State: "ESCALATED", Outcome: "ESCALATED", ReasonCode: "not_mergeable:not_approved",
			Origin: "external", StateVersion: 2, CreatedAt: t0, UpdatedAt: t0.Add(time.Minute),
		})
		if _, err := svc.RunEscalationDigest(ctx, activities.RunEscalationDigestRequest{DataRegion: "us", Origin: "external", Now: t0.Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
		if len(queue.batches) != 1 {
			t.Fatalf("expected moved item in 1-item platform batch suppressed by min_items=3, got %+v", queue.batches)
		}
	})

	t.Run("SendImmediateEscalation enforces suppress_off_hours using request timestamp", func(t *testing.T) {
		ctx := context.Background()
		satNoon := time.Date(2026, time.January, 10, 12, 0, 0, 0, loc)
		monNoon := time.Date(2026, time.January, 12, 12, 0, 0, 0, loc)
		queue := &spyAlertSink{name: "queue", granularity: GranularityPerItem}
		svc := &EscalationService{
			Policy: NotificationPolicy{
				APIVersion: NotificationPolicyAPIVersion, Kind: NotificationPolicyKind,
				DefaultTeam: "platform", BusinessHours: bh,
				Sinks: map[string]SinkConfig{"queue": {Type: SinkTypeGoAlert, URLEnv: "G", Granularity: GranularityPerItem}},
				Routes: []NotificationRoute{
					{Match: RouteMatch{Origin: "external", FaultDomains: []string{"security"}}, Mode: RouteModeImmediate, SuppressOffHours: true, RouteTo: "queue"},
				},
			},
			Sinks: map[string]DigestSink{"queue": queue},
		}
		if err := svc.SendImmediateEscalation(ctx, activities.ImmediateEscalationRequest{
			DataRegion: "us", RepoPath: "org/svc", ChangeID: "1", HeadSHA: "sha-1",
			Origin: "external", Priority: "P0", ReasonCode: "security_cve", Timestamp: satNoon,
		}); err != nil {
			t.Fatal(err)
		}
		if len(queue.batches) != 0 {
			t.Fatalf("expected immediate route suppressed off-hours, got %d batches", len(queue.batches))
		}
		if err := svc.SendImmediateEscalation(ctx, activities.ImmediateEscalationRequest{
			DataRegion: "us", RepoPath: "org/svc", ChangeID: "1", HeadSHA: "sha-1",
			Origin: "external", Priority: "P0", ReasonCode: "security_cve", Timestamp: monNoon,
		}); err != nil {
			t.Fatal(err)
		}
		if len(queue.batches) != 1 {
			t.Fatalf("expected immediate route delivered during business hours, got %d batches", len(queue.batches))
		}
	})
}
