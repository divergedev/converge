package client

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/workflows"
	"go.temporal.io/api/enums/v1"
	"go.temporal.io/api/serviceerror"
	sdkclient "go.temporal.io/sdk/client"
	"go.temporal.io/sdk/temporal"
)

type fakeScheduleClient struct {
	created []sdkclient.ScheduleOptions
	err     error
}

func (f *fakeScheduleClient) Create(ctx context.Context, options sdkclient.ScheduleOptions) (sdkclient.ScheduleHandle, error) {
	f.created = append(f.created, options)
	return nil, f.err
}

func TestEnsureJanitorSchedule_DefaultsAndIdempotency(t *testing.T) {
	ctx := t.Context()

	if err := EnsureJanitorSchedule(ctx, nil, JanitorScheduleConfig{}); err == nil {
		t.Fatal("expected error for nil schedule client")
	}

	fc := &fakeScheduleClient{}
	err := EnsureJanitorSchedule(ctx, fc, JanitorScheduleConfig{
		Input: workflows.JanitorInput{
			MaxAge:                24 * time.Hour,
			EnableOrphanDrafts:    true,
			EnableOrphanSandboxes: true,
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(fc.created) != 1 {
		t.Fatalf("expected 1 created schedule, got %d", len(fc.created))
	}
	opt := fc.created[0]
	if opt.ID != defaultJanitorScheduleID || opt.Overlap != enums.SCHEDULE_OVERLAP_POLICY_SKIP {
		t.Fatalf("unexpected schedule opts: %+v", opt)
	}
	if len(opt.Spec.Intervals) != 1 || opt.Spec.Intervals[0].Every != defaultJanitorInterval {
		t.Fatalf("unexpected schedule intervals: %+v", opt.Spec.Intervals)
	}
	act, ok := opt.Action.(*sdkclient.ScheduleWorkflowAction)
	if !ok || act.TaskQueue != defaultTaskQueue {
		t.Fatalf("unexpected action: %#v", opt.Action)
	}

	// Idempotent on ErrScheduleAlreadyRunning and serviceerror.AlreadyExists
	for _, alreadyErr := range []error{
		temporal.ErrScheduleAlreadyRunning,
		serviceerror.NewAlreadyExists("exists"),
	} {
		fc2 := &fakeScheduleClient{err: alreadyErr}
		if err := EnsureJanitorSchedule(ctx, fc2, JanitorScheduleConfig{}); err != nil {
			t.Fatalf("expected nil on %T, got %v", alreadyErr, err)
		}
	}

	// Other errors propagate
	fcErr := &fakeScheduleClient{err: errors.New("rpc unavailable")}
	if err := EnsureJanitorSchedule(ctx, fcErr, JanitorScheduleConfig{}); err == nil {
		t.Fatal("expected non-already-exists error to propagate")
	}
}

type fakeUpdatingScheduleClient struct {
	fakeScheduleClient
	handle *fakeScheduleHandle
	gotID  string
}

func (f *fakeUpdatingScheduleClient) GetHandle(_ context.Context, scheduleID string) sdkclient.ScheduleHandle {
	f.gotID = scheduleID
	return f.handle
}

type fakeScheduleHandle struct {
	sdkclient.ScheduleHandle
	updated *sdkclient.Schedule
}

func (h *fakeScheduleHandle) Update(_ context.Context, options sdkclient.ScheduleUpdateOptions) error {
	upd, err := options.DoUpdate(sdkclient.ScheduleUpdateInput{
		Description: sdkclient.ScheduleDescription{
			Schedule: sdkclient.Schedule{},
		},
	})
	if err != nil {
		return err
	}
	h.updated = upd.Schedule
	return nil
}

func TestEnsureJanitorSchedule_UpdatesExistingSchedule(t *testing.T) {
	ctx := t.Context()
	handle := &fakeScheduleHandle{}
	fc := &fakeUpdatingScheduleClient{
		fakeScheduleClient: fakeScheduleClient{err: serviceerror.NewAlreadyExists("exists")},
		handle:             handle,
	}
	wantIn := workflows.JanitorInput{
		MaxAge:                    12 * time.Hour,
		EnableOrphanDrafts:        true,
		EnableExpiredContentPurge: true,
		EnableDailyAuditManifest:  true,
	}
	if err := EnsureJanitorSchedule(ctx, fc, JanitorScheduleConfig{
		ScheduleID: "janitor-prod",
		Interval:   2 * time.Hour,
		TaskQueue:  "custom-q",
		Input:      wantIn,
	}); err != nil {
		t.Fatalf("EnsureJanitorSchedule update failed: %v", err)
	}
	if fc.gotID != "janitor-prod" || handle.updated == nil {
		t.Fatalf("expected Update on janitor-prod, gotID=%q updated=%v", fc.gotID, handle.updated)
	}
	act, ok := handle.updated.Action.(*sdkclient.ScheduleWorkflowAction)
	if !ok || act.TaskQueue != "custom-q" || len(act.Args) != 1 {
		t.Fatalf("unexpected updated action: %#v", handle.updated.Action)
	}
	gotIn, ok := act.Args[0].(workflows.JanitorInput)
	if !ok || !gotIn.EnableExpiredContentPurge || !gotIn.EnableDailyAuditManifest || gotIn.MaxAge != 12*time.Hour {
		t.Fatalf("unexpected updated JanitorInput: %#v", act.Args[0])
	}
}

func TestEnsureExternalTriageSchedule_DefaultsAndUpdate(t *testing.T) {
	ctx := t.Context()

	if err := EnsureExternalTriageSchedule(ctx, nil, ExternalTriageScheduleConfig{}); err == nil {
		t.Fatal("expected error for nil schedule client")
	}

	fc := &fakeScheduleClient{}
	if err := EnsureExternalTriageSchedule(ctx, fc, ExternalTriageScheduleConfig{
		Input: workflows.ExternalTriageInput{
			Groups:                     []string{"org"},
			Authors:                    []string{"renovate-bot"},
			EnableShadowReconciliation: true,
		},
	}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(fc.created) != 1 {
		t.Fatalf("expected 1 created schedule, got %d", len(fc.created))
	}
	opt := fc.created[0]
	if opt.ID != defaultExternalTriageScheduleID || opt.Overlap != enums.SCHEDULE_OVERLAP_POLICY_SKIP {
		t.Fatalf("unexpected schedule opts: %+v", opt)
	}
	if len(opt.Spec.Intervals) != 1 || opt.Spec.Intervals[0].Every != defaultExternalTriageInterval {
		t.Fatalf("unexpected schedule intervals: %+v", opt.Spec.Intervals)
	}
	act, ok := opt.Action.(*sdkclient.ScheduleWorkflowAction)
	if !ok || act.TaskQueue != defaultTaskQueue {
		t.Fatalf("unexpected action: %#v", opt.Action)
	}

	// Idempotent update on already-exists.
	handle := &fakeScheduleHandle{}
	fcUpd := &fakeUpdatingScheduleClient{
		fakeScheduleClient: fakeScheduleClient{err: serviceerror.NewAlreadyExists("exists")},
		handle:             handle,
	}
	wantIn := workflows.ExternalTriageInput{
		Groups:                     []string{"org"},
		Authors:                    []string{"renovate-bot", "dependabot[bot]"},
		EnableShadowReconciliation: true,
	}
	if err := EnsureExternalTriageSchedule(ctx, fcUpd, ExternalTriageScheduleConfig{
		ScheduleID: "triage-prod",
		Interval:   15 * time.Minute,
		TaskQueue:  "ext-q",
		Input:      wantIn,
	}); err != nil {
		t.Fatalf("EnsureExternalTriageSchedule update failed: %v", err)
	}
	if fcUpd.gotID != "triage-prod" || handle.updated == nil {
		t.Fatalf("expected Update on triage-prod, gotID=%q updated=%v", fcUpd.gotID, handle.updated)
	}
	updAct, ok := handle.updated.Action.(*sdkclient.ScheduleWorkflowAction)
	if !ok || updAct.TaskQueue != "ext-q" || len(updAct.Args) != 1 {
		t.Fatalf("unexpected updated action: %#v", handle.updated.Action)
	}
	gotIn, ok := updAct.Args[0].(workflows.ExternalTriageInput)
	if !ok || !gotIn.EnableShadowReconciliation || len(gotIn.Authors) != 2 {
		t.Fatalf("unexpected updated ExternalTriageInput: %#v", updAct.Args[0])
	}

	// Non-already-exists errors propagate.
	fcErr := &fakeScheduleClient{err: errors.New("rpc unavailable")}
	if err := EnsureExternalTriageSchedule(ctx, fcErr, ExternalTriageScheduleConfig{}); err == nil {
		t.Fatal("expected non-already-exists error to propagate")
	}
}

func TestEnsureEscalationDigestSchedule_DefaultsIdempotencyAndUpdate(t *testing.T) {
	ctx := t.Context()
	if err := EnsureEscalationDigestSchedule(ctx, nil, EscalationDigestScheduleConfig{}); err == nil {
		t.Fatal("expected error for nil schedule client")
	}
	fc := &fakeScheduleClient{}
	if err := EnsureEscalationDigestSchedule(ctx, fc, EscalationDigestScheduleConfig{
		Input: workflows.EscalationDigestInput{DataRegion: "us", Origin: "external"},
	}); err != nil {
		t.Fatalf("unexpected create error: %v", err)
	}
	if len(fc.created) != 1 || fc.created[0].ID != defaultEscalationDigestScheduleID {
		t.Fatalf("unexpected created schedule: %+v", fc.created)
	}
	if fc.created[0].Spec.Intervals[0].Every != defaultEscalationDigestInterval {
		t.Fatalf("expected default interval %s, got %s", defaultEscalationDigestInterval, fc.created[0].Spec.Intervals[0].Every)
	}
	handle := &fakeScheduleHandle{}
	fcUpd := &fakeUpdatingScheduleClient{
		fakeScheduleClient: fakeScheduleClient{err: serviceerror.NewAlreadyExists("exists")},
		handle:             handle,
	}
	if err := EnsureEscalationDigestSchedule(ctx, fcUpd, EscalationDigestScheduleConfig{
		ScheduleID: "digest-us",
		Interval:   12 * time.Hour,
		TaskQueue:  "digest-q",
		Input:      workflows.EscalationDigestInput{DataRegion: "us", Origin: "external"},
	}); err != nil {
		t.Fatalf("unexpected update error: %v", err)
	}
	if fcUpd.gotID != "digest-us" || handle.updated == nil {
		t.Fatalf("expected Update on digest-us, gotID=%q updated=%v", fcUpd.gotID, handle.updated)
	}
	if err := EnsureEscalationDigestSchedule(ctx, &fakeScheduleClient{err: errors.New("rpc unavailable")}, EscalationDigestScheduleConfig{}); err == nil {
		t.Fatal("expected error to propagate")
	}
}
