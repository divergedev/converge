package notify

import (
	"context"
	"errors"
	"testing"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/index"
)

type recordedPush struct {
	device  index.PushDeviceRecord
	payload PushPayload
}

type spyPushNotifier struct {
	sent   []recordedPush
	errFor map[string]error
	onSend func(ctx context.Context, dev index.PushDeviceRecord)
}

func (s *spyPushNotifier) SendPush(ctx context.Context, dev index.PushDeviceRecord, payload PushPayload) error {
	if s.onSend != nil {
		s.onSend(ctx, dev)
	}
	if err, ok := s.errFor[dev.PushToken]; ok {
		return err
	}
	s.sent = append(s.sent, recordedPush{device: dev, payload: payload})
	return nil
}

type spyMilestone struct {
	events []activities.MilestoneEvent
}

func (s *spyMilestone) NotifyMilestone(_ context.Context, ev activities.MilestoneEvent) error {
	s.events = append(s.events, ev)
	return nil
}

func TestPushPayload_Validate(t *testing.T) {
	valid := []PushPayload{
		{CellID: "us", Kind: PushKindPlanApproval, TargetID: "mission-123"},
		{CellID: "eu-west4", Kind: PushKindEscalation, TargetID: "wf:run_42.a"},
	}
	for _, p := range valid {
		if err := p.Validate(); err != nil {
			t.Fatalf("expected valid payload %+v, got %v", p, err)
		}
	}

	invalid := []PushPayload{
		{CellID: "", Kind: PushKindPlanApproval, TargetID: "m-1"},
		{CellID: "US", Kind: PushKindPlanApproval, TargetID: "m-1"},
		{CellID: "us", Kind: "free_text", TargetID: "m-1"},
		{CellID: "us", Kind: PushKindEscalation, TargetID: ""},
		{CellID: "us", Kind: PushKindEscalation, TargetID: "../secret"},
		{CellID: "us", Kind: PushKindEscalation, TargetID: "runs/123"},
		{CellID: "us", Kind: PushKindEscalation, TargetID: "patient john doe"},
	}
	for _, p := range invalid {
		if err := p.Validate(); err == nil {
			t.Fatalf("expected invalid payload %+v to fail validation", p)
		}
	}
}

func TestDispatcher_RegionPinningDedupAndPrune(t *testing.T) {
	ctx := context.Background()
	store := index.NewMemoryStore()
	_ = store.UpsertPushDevice(ctx, index.PushDeviceRecord{
		PrincipalID: "alice", DataRegion: "eu", DeviceID: "d-eu", Platform: "ios", PushToken: "tok-eu-1111111111",
	})
	_ = store.UpsertPushDevice(ctx, index.PushDeviceRecord{
		PrincipalID: "alice", DataRegion: "us", DeviceID: "d-us", Platform: "android", PushToken: "tok-us-1111111111",
	})
	_ = store.UpsertPushDevice(ctx, index.PushDeviceRecord{
		PrincipalID: "bob", DataRegion: "eu", DeviceID: "d-dead", Platform: "ios", PushToken: "tok-dead-11111111",
	})

	spy := &spyPushNotifier{
		errFor: map[string]error{
			"tok-dead-11111111": ErrInvalidDeviceToken,
		},
	}
	d := &Dispatcher{Store: store, Notifier: spy}
	report, err := d.NotifyPrincipals(ctx, []string{"alice", "alice", "bob"}, PushPayload{
		CellID:   "eu",
		Kind:     PushKindPlanApproval,
		TargetID: "mission-99",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if report.Attempted != 2 || report.Sent != 1 || report.PrunedTokens != 1 || report.Failed != 0 {
		t.Fatalf("unexpected report: %+v", report)
	}
	if len(spy.sent) != 1 || spy.sent[0].device.DataRegion != "eu" || spy.sent[0].device.DeviceID != "d-eu" {
		t.Fatalf("expected only alice eu device to receive push, got %+v", spy.sent)
	}
	bobRemaining, _ := store.ListPushDevices(ctx, "bob", "eu")
	if len(bobRemaining) != 0 {
		t.Fatalf("expected invalid token pruned, got %+v", bobRemaining)
	}
	// Non-fatal transient error reported without pruning.
	spy.errFor["tok-eu-1111111111"] = errors.New("temporary 503")
	report, err = d.NotifyPrincipals(ctx, []string{"alice"}, PushPayload{
		CellID: "eu", Kind: PushKindRunMerged, TargetID: "wf-1",
	})
	if err == nil || report.Failed != 1 || report.PrunedTokens != 0 {
		t.Fatalf("expected transient error without pruning, got report=%+v err=%v", report, err)
	}
	aliceRemaining, _ := store.ListPushDevices(ctx, "alice", "eu")
	if len(aliceRemaining) != 1 {
		t.Fatalf("expected alice eu token retained on transient failure, got %+v", aliceRemaining)
	}
}

func TestPushMilestoneNotifier_MapsAllStagesAndForwardsInner(t *testing.T) {
	ctx := context.Background()
	store := index.NewMemoryStore()
	_ = store.UpsertPushDevice(ctx, index.PushDeviceRecord{
		PrincipalID: "lead-1", DataRegion: "us", DeviceID: "d1", Platform: "ios", PushToken: "tok-lead-11111111",
	})
	inner := &spyMilestone{}
	spy := &spyPushNotifier{}
	n := &PushMilestoneNotifier{
		Inner:         inner,
		Dispatcher:    &Dispatcher{Store: store, Notifier: spy},
		DefaultRegion: "us",
		ResolveRecipients: func(context.Context, activities.MilestoneEvent) ([]string, error) {
			return []string{"lead-1"}, nil
		},
	}

	cases := []struct {
		ev         activities.MilestoneEvent
		wantKind   PushEventKind
		wantTarget string
	}{
		{activities.MilestoneEvent{Stage: activities.MilestoneStagePlanReady, MissionID: "m-1", WorkflowID: "wf-m-1"}, PushKindPlanApproval, "m-1"},
		{activities.MilestoneEvent{Stage: activities.MilestoneStageEscalated, MissionID: "m-2", WorkflowID: "wf-m-2"}, PushKindMissionEscalated, "m-2"},
		{activities.MilestoneEvent{Stage: activities.MilestoneStageMerged, MissionID: "m-3", WorkflowID: "wf-m-3"}, PushKindMissionMerged, "m-3"},
		{activities.MilestoneEvent{Stage: activities.MilestoneStageConverged, MissionID: "m-4", WorkflowID: "wf-m-4"}, PushKindMissionConverged, "m-4"},
		{activities.MilestoneEvent{Stage: activities.MilestoneStageEscalated, WorkflowID: "wf-2"}, PushKindEscalation, "wf-2"},
		{activities.MilestoneEvent{Stage: activities.MilestoneStageMerged, WorkflowID: "wf-3"}, PushKindRunMerged, "wf-3"},
		{activities.MilestoneEvent{Stage: activities.MilestoneStageConverged, WorkflowID: "wf-4"}, PushKindRunConverged, "wf-4"},
	}
	for _, tc := range cases {
		if err := n.NotifyMilestone(ctx, tc.ev); err != nil {
			t.Fatalf("stage %s: %v", tc.ev.Stage, err)
		}
	}
	// PlanReady without a mission ID must not route a non-mission workflow ID to /missions/.
	if err := n.NotifyMilestone(ctx, activities.MilestoneEvent{Stage: activities.MilestoneStagePlanReady, WorkflowID: "wf-only"}); err != nil {
		t.Fatalf("stage plan ready without mission: %v", err)
	}
	if len(inner.events) != len(cases)+1 || len(spy.sent) != len(cases) {
		t.Fatalf("expected %d inner and %d push events, got inner=%d push=%d", len(cases)+1, len(cases), len(inner.events), len(spy.sent))
	}
	for i, tc := range cases {
		got := spy.sent[i].payload
		if got.CellID != "us" || got.Kind != tc.wantKind || got.TargetID != tc.wantTarget {
			t.Fatalf("case %d: got %+v, want kind=%s target=%s", i, got, tc.wantKind, tc.wantTarget)
		}
	}
}

func TestDispatcher_StaleInvalidTokenDoesNotPruneRotatedToken(t *testing.T) {
	ctx := context.Background()
	store := index.NewMemoryStore()
	_ = store.UpsertPushDevice(ctx, index.PushDeviceRecord{
		PrincipalID: "alice", DataRegion: "eu", DeviceID: "d-1", Platform: "ios", PushToken: "tok-old-1111111111",
	})

	spy := &spyPushNotifier{
		errFor: map[string]error{"tok-old-1111111111": ErrInvalidDeviceToken},
		onSend: func(sendCtx context.Context, dev index.PushDeviceRecord) {
			// Simulate concurrent token rotation before provider responds with ErrInvalidDeviceToken.
			_ = store.UpsertPushDevice(sendCtx, index.PushDeviceRecord{
				PrincipalID: dev.PrincipalID, DataRegion: dev.DataRegion, DeviceID: dev.DeviceID, Platform: dev.Platform, PushToken: "tok-new-2222222222",
			})
		},
	}
	d := &Dispatcher{Store: store, Notifier: spy}
	report, err := d.NotifyPrincipals(ctx, []string{"alice"}, PushPayload{
		CellID: "eu", Kind: PushKindPlanApproval, TargetID: "m-10",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if report.PrunedTokens != 0 {
		t.Fatalf("expected PrunedTokens=0 when token already rotated, got %+v", report)
	}
	devices, err := store.ListPushDevices(ctx, "alice", "eu")
	if err != nil || len(devices) != 1 || devices[0].PushToken != "tok-new-2222222222" {
		t.Fatalf("expected rotated token preserved, got %+v err=%v", devices, err)
	}
}
