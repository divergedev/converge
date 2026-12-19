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
	defaultJanitorScheduleID = "converge-janitor"
	defaultJanitorInterval   = 6 * time.Hour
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

// EnsureJanitorSchedule registers a recurring Temporal schedule for JanitorWorkflow and,
// when the schedule already exists and sc implements ScheduleHandleGetter, updates its
// interval, task queue, overlap policy, and JanitorInput payload in place.
func EnsureJanitorSchedule(ctx context.Context, sc ScheduleClient, cfg JanitorScheduleConfig) error {
	if sc == nil {
		return errors.New("schedule client is required")
	}
	id := strings.TrimSpace(cfg.ScheduleID)
	if id == "" {
		id = defaultJanitorScheduleID
	}
	interval := cfg.Interval
	if interval <= 0 {
		interval = defaultJanitorInterval
	}
	tq := strings.TrimSpace(cfg.TaskQueue)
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
		Workflow:  workflows.JanitorWorkflow,
		Args:      []any{cfg.Input},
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
