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
