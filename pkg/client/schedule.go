package client

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/workflows"
	"go.temporal.io/api/enums/v1"
	"go.temporal.io/api/serviceerror"
	sdkclient "go.temporal.io/sdk/client"
	"go.temporal.io/sdk/temporal"
)

const (
	defaultJanitorScheduleID          = "converge-janitor"
	defaultJanitorInterval            = 6 * time.Hour
	defaultExternalTriageScheduleID   = "converge-external-triage"
	defaultExternalTriageInterval     = 30 * time.Minute
	defaultEscalationDigestScheduleID = "converge-escalation-digest"
	defaultEscalationDigestInterval   = 24 * time.Hour
)

// ScheduleClient captures the subset of Temporal SDK ScheduleClient used to register recurring sweeps.
type ScheduleClient interface {
	Create(ctx context.Context, options sdkclient.ScheduleOptions) (sdkclient.ScheduleHandle, error)
}

// ScheduleHandleGetter is optionally implemented by ScheduleClient values (including Temporal SDK's
// ScheduleClient) so EnsureJanitorSchedule can reconcile Spec/Action on already-existing schedules.
type ScheduleHandleGetter interface {
	GetHandle(ctx context.Context, scheduleID string) sdkclient.ScheduleHandle
}

// JanitorScheduleConfig configures the recurring Temporal schedule for JanitorWorkflow.
type JanitorScheduleConfig struct {
	ScheduleID string
	Interval   time.Duration
	TaskQueue  string
	Input      workflows.JanitorInput
}

// ExternalTriageScheduleConfig configures the recurring Temporal schedule for ExternalTriageWorkflow.
type ExternalTriageScheduleConfig struct {
	ScheduleID string
	Interval   time.Duration
	TaskQueue  string
	Input      workflows.ExternalTriageInput
}

// EscalationDigestScheduleConfig configures the recurring Temporal schedule for EscalationDigestWorkflow.
type EscalationDigestScheduleConfig struct {
	ScheduleID string
	Interval   time.Duration
	TaskQueue  string
	Input      workflows.EscalationDigestInput
}

// EnsureEscalationDigestSchedule registers a recurring Temporal schedule for EscalationDigestWorkflow and,
// when the schedule already exists and sc implements ScheduleHandleGetter, reconciles it in place.
func EnsureEscalationDigestSchedule(ctx context.Context, sc ScheduleClient, cfg EscalationDigestScheduleConfig) error {
	return ensureIntervalSchedule(
		ctx,
		sc,
		cfg.ScheduleID,
		defaultEscalationDigestScheduleID,
		cfg.Interval,
		defaultEscalationDigestInterval,
		cfg.TaskQueue,
		workflows.EscalationDigestWorkflow,
		cfg.Input,
	)
}

// EnsureExternalTriageSchedule registers a recurring Temporal schedule for ExternalTriageWorkflow and,
// when the schedule already exists and sc implements ScheduleHandleGetter, updates its
// interval, task queue, overlap policy, and ExternalTriageInput payload in place.
func EnsureExternalTriageSchedule(ctx context.Context, sc ScheduleClient, cfg ExternalTriageScheduleConfig) error {
	return ensureIntervalSchedule(
		ctx,
		sc,
		cfg.ScheduleID,
		defaultExternalTriageScheduleID,
		cfg.Interval,
		defaultExternalTriageInterval,
		cfg.TaskQueue,
		workflows.ExternalTriageWorkflow,
		cfg.Input,
	)
}

// EnsureJanitorSchedule registers a recurring Temporal schedule for JanitorWorkflow and,
// when the schedule already exists and sc implements ScheduleHandleGetter, updates its
// interval, task queue, overlap policy, and JanitorInput payload in place.
func EnsureJanitorSchedule(ctx context.Context, sc ScheduleClient, cfg JanitorScheduleConfig) error {
	return ensureIntervalSchedule(
		ctx,
		sc,
		cfg.ScheduleID,
		defaultJanitorScheduleID,
		cfg.Interval,
		defaultJanitorInterval,
		cfg.TaskQueue,
		workflows.JanitorWorkflow,
		cfg.Input,
	)
}

func ensureIntervalSchedule(
	ctx context.Context,
	sc ScheduleClient,
	rawID string,
	defaultID string,
	interval time.Duration,
	defaultInterval time.Duration,
	rawTaskQueue string,
	wf interface{},
	input interface{},
) error {
	if sc == nil {
		return errors.New("schedule client is required")
	}
	id := strings.TrimSpace(rawID)
	if id == "" {
		id = defaultID
	}
	if interval <= 0 {
		interval = defaultInterval
	}
	tq := strings.TrimSpace(rawTaskQueue)
	if tq == "" {
		tq = defaultTaskQueue
	}

	spec := sdkclient.ScheduleSpec{
		Intervals: []sdkclient.ScheduleIntervalSpec{
			{Every: interval},
		},
	}
	action := &sdkclient.ScheduleWorkflowAction{
		ID:        id + "-run",
		Workflow:  wf,
		Args:      []any{input},
		TaskQueue: tq,
	}

	_, err := sc.Create(ctx, sdkclient.ScheduleOptions{
		ID:      id,
		Spec:    spec,
		Action:  action,
		Overlap: enums.SCHEDULE_OVERLAP_POLICY_SKIP,
	})
	if err == nil {
		return nil
	}
	var alreadyExists *serviceerror.AlreadyExists
	if !errors.Is(err, temporal.ErrScheduleAlreadyRunning) && !errors.As(err, &alreadyExists) {
		return err
	}
	getter, ok := sc.(ScheduleHandleGetter)
	if !ok {
		return nil
	}
	handle := getter.GetHandle(ctx, id)
	if handle == nil {
		return nil
	}
	return handle.Update(ctx, sdkclient.ScheduleUpdateOptions{
		DoUpdate: func(in sdkclient.ScheduleUpdateInput) (*sdkclient.ScheduleUpdate, error) {
			sched := in.Description.Schedule
			sched.Spec = &spec
			sched.Action = action
			if sched.Policy == nil {
				sched.Policy = &sdkclient.SchedulePolicies{}
			}
			sched.Policy.Overlap = enums.SCHEDULE_OVERLAP_POLICY_SKIP
			return &sdkclient.ScheduleUpdate{Schedule: &sched}, nil
		},
	})
}
