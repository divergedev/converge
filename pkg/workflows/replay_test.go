package workflows

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	commonpb "go.temporal.io/api/common/v1"
	enumspb "go.temporal.io/api/enums/v1"
	historypb "go.temporal.io/api/history/v1"
	taskqueuepb "go.temporal.io/api/taskqueue/v1"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/converter"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/worker"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/index"
)

func mustPayloads(t *testing.T, vals ...any) *commonpb.Payloads {
	t.Helper()
	p, err := converter.GetDefaultDataConverter().ToPayloads(vals...)
	if err != nil {
		t.Fatalf("ToPayloads: %v", err)
	}
	return p
}

func TestWorkflowReplayer_V015HistoriesBackwardCompat(t *testing.T) {
	ts := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

	t.Run("RepoTaskWorkflow replays v0.15.0 history without repo-task-data-region marker", func(t *testing.T) {
		in := RepoTaskInput{
			Order: converge.WorkOrder{
				RunID:      "v15-task-1",
				Team:       "platform",
				DataRegion: "eu", // Even with DataRegion set in input, v0.15 history has DefaultVersion so ValidateRepoRegion is skipped.
			},
			RepoPath: "acme/svc",
		}
		flags := activities.ControlFlags{Paused: true}

		hist := &historypb.History{
			Events: []*historypb.HistoryEvent{
				{
					EventId:   1,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_EXECUTION_STARTED,
					Attributes: &historypb.HistoryEvent_WorkflowExecutionStartedEventAttributes{
						WorkflowExecutionStartedEventAttributes: &historypb.WorkflowExecutionStartedEventAttributes{
							WorkflowType: &commonpb.WorkflowType{Name: "RepoTaskWorkflow"},
							TaskQueue:    &taskqueuepb.TaskQueue{Name: "converge-control-plane"},
							Input:        mustPayloads(t, in),
						},
					},
				},
				{
					EventId:   2,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_SCHEDULED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskScheduledEventAttributes{
						WorkflowTaskScheduledEventAttributes: &historypb.WorkflowTaskScheduledEventAttributes{
							TaskQueue: &taskqueuepb.TaskQueue{Name: "converge-control-plane"},
						},
					},
				},
				{
					EventId:   3,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_STARTED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskStartedEventAttributes{
						WorkflowTaskStartedEventAttributes: &historypb.WorkflowTaskStartedEventAttributes{
							ScheduledEventId: 2,
						},
					},
				},
				{
					EventId:   4,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_COMPLETED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskCompletedEventAttributes{
						WorkflowTaskCompletedEventAttributes: &historypb.WorkflowTaskCompletedEventAttributes{
							ScheduledEventId: 2,
							StartedEventId:   3,
						},
					},
				},
				{
					EventId:   5,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_ACTIVITY_TASK_SCHEDULED,
					Attributes: &historypb.HistoryEvent_ActivityTaskScheduledEventAttributes{
						ActivityTaskScheduledEventAttributes: &historypb.ActivityTaskScheduledEventAttributes{
							ActivityId:   "5",
							ActivityType: &commonpb.ActivityType{Name: "CheckControlFlags"},
							TaskQueue:    &taskqueuepb.TaskQueue{Name: "converge-control-plane"},
						},
					},
				},
				{
					EventId:   6,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_ACTIVITY_TASK_STARTED,
					Attributes: &historypb.HistoryEvent_ActivityTaskStartedEventAttributes{
						ActivityTaskStartedEventAttributes: &historypb.ActivityTaskStartedEventAttributes{
							ScheduledEventId: 5,
						},
					},
				},
				{
					EventId:   7,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_ACTIVITY_TASK_COMPLETED,
					Attributes: &historypb.HistoryEvent_ActivityTaskCompletedEventAttributes{
						ActivityTaskCompletedEventAttributes: &historypb.ActivityTaskCompletedEventAttributes{
							ScheduledEventId: 5,
							StartedEventId:   6,
							Result:           mustPayloads(t, flags),
						},
					},
				},
				{
					EventId:   8,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_SCHEDULED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskScheduledEventAttributes{
						WorkflowTaskScheduledEventAttributes: &historypb.WorkflowTaskScheduledEventAttributes{
							TaskQueue: &taskqueuepb.TaskQueue{Name: "converge-control-plane"},
						},
					},
				},
				{
					EventId:   9,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_STARTED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskStartedEventAttributes{
						WorkflowTaskStartedEventAttributes: &historypb.WorkflowTaskStartedEventAttributes{
							ScheduledEventId: 8,
						},
					},
				},
				{
					EventId:   10,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_COMPLETED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskCompletedEventAttributes{
						WorkflowTaskCompletedEventAttributes: &historypb.WorkflowTaskCompletedEventAttributes{
							ScheduledEventId: 8,
							StartedEventId:   9,
						},
					},
				},
				{
					EventId:   11,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_ACTIVITY_TASK_SCHEDULED,
					Attributes: &historypb.HistoryEvent_ActivityTaskScheduledEventAttributes{
						ActivityTaskScheduledEventAttributes: &historypb.ActivityTaskScheduledEventAttributes{
							ActivityId:   "11",
							ActivityType: &commonpb.ActivityType{Name: "RecordTraceEvent"},
							TaskQueue:    &taskqueuepb.TaskQueue{Name: "converge-control-plane"},
						},
					},
				},
				{
					EventId:   12,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_ACTIVITY_TASK_STARTED,
					Attributes: &historypb.HistoryEvent_ActivityTaskStartedEventAttributes{
						ActivityTaskStartedEventAttributes: &historypb.ActivityTaskStartedEventAttributes{
							ScheduledEventId: 11,
						},
					},
				},
				{
					EventId:   13,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_ACTIVITY_TASK_COMPLETED,
					Attributes: &historypb.HistoryEvent_ActivityTaskCompletedEventAttributes{
						ActivityTaskCompletedEventAttributes: &historypb.ActivityTaskCompletedEventAttributes{
							ScheduledEventId: 11,
							StartedEventId:   12,
						},
					},
				},
				{
					EventId:   14,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_SCHEDULED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskScheduledEventAttributes{
						WorkflowTaskScheduledEventAttributes: &historypb.WorkflowTaskScheduledEventAttributes{
							TaskQueue: &taskqueuepb.TaskQueue{Name: "converge-control-plane"},
						},
					},
				},
				{
					EventId:   15,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_STARTED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskStartedEventAttributes{
						WorkflowTaskStartedEventAttributes: &historypb.WorkflowTaskStartedEventAttributes{
							ScheduledEventId: 14,
						},
					},
				},
				{
					EventId:   16,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_COMPLETED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskCompletedEventAttributes{
						WorkflowTaskCompletedEventAttributes: &historypb.WorkflowTaskCompletedEventAttributes{
							ScheduledEventId: 14,
							StartedEventId:   15,
						},
					},
				},
				{
					EventId:   17,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_ACTIVITY_TASK_SCHEDULED,
					Attributes: &historypb.HistoryEvent_ActivityTaskScheduledEventAttributes{
						ActivityTaskScheduledEventAttributes: &historypb.ActivityTaskScheduledEventAttributes{
							ActivityId:   "17",
							ActivityType: &commonpb.ActivityType{Name: "RecordAudit"},
							TaskQueue:    &taskqueuepb.TaskQueue{Name: "converge-control-plane"},
						},
					},
				},
				{
					EventId:   18,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_ACTIVITY_TASK_STARTED,
					Attributes: &historypb.HistoryEvent_ActivityTaskStartedEventAttributes{
						ActivityTaskStartedEventAttributes: &historypb.ActivityTaskStartedEventAttributes{
							ScheduledEventId: 17,
						},
					},
				},
				{
					EventId:   19,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_ACTIVITY_TASK_COMPLETED,
					Attributes: &historypb.HistoryEvent_ActivityTaskCompletedEventAttributes{
						ActivityTaskCompletedEventAttributes: &historypb.ActivityTaskCompletedEventAttributes{
							ScheduledEventId: 17,
							StartedEventId:   18,
						},
					},
				},
				{
					EventId:   20,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_SCHEDULED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskScheduledEventAttributes{
						WorkflowTaskScheduledEventAttributes: &historypb.WorkflowTaskScheduledEventAttributes{
							TaskQueue: &taskqueuepb.TaskQueue{Name: "converge-control-plane"},
						},
					},
				},
				{
					EventId:   21,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_STARTED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskStartedEventAttributes{
						WorkflowTaskStartedEventAttributes: &historypb.WorkflowTaskStartedEventAttributes{
							ScheduledEventId: 20,
						},
					},
				},
				{
					EventId:   22,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_COMPLETED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskCompletedEventAttributes{
						WorkflowTaskCompletedEventAttributes: &historypb.WorkflowTaskCompletedEventAttributes{
							ScheduledEventId: 20,
							StartedEventId:   21,
						},
					},
				},
				{
					EventId:   23,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_EXECUTION_COMPLETED,
					Attributes: &historypb.HistoryEvent_WorkflowExecutionCompletedEventAttributes{
						WorkflowExecutionCompletedEventAttributes: &historypb.WorkflowExecutionCompletedEventAttributes{
							WorkflowTaskCompletedEventId: 22,
							Result:                       mustPayloads(t, RepoTaskResult{RunID: "v15-task-1", RepoPath: "acme/svc", Outcome: "CANCELLED", Reason: "factory_paused"}),
						},
					},
				},
			},
		}

		replayer := worker.NewWorkflowReplayer()
		replayer.RegisterWorkflow(RepoTaskWorkflow)
		if err := replayer.ReplayWorkflowHistory(nil, hist); err != nil {
			t.Fatalf("ReplayWorkflowHistory(RepoTaskWorkflow) failed: %v", err)
		}
	})

	t.Run("FleetRolloutWorkflow replays v0.15.0 history without fleet-rollout-data-region marker", func(t *testing.T) {
		in := FleetRolloutInput{
			Order: converge.WorkOrder{
				RunID:       "v15-fleet-1",
				Team:        "platform",
				TargetRepos: []string{"acme/svc"},
				DataRegion:  "eu",
			},
		}
		flags := activities.ControlFlags{Paused: true}

		hist := &historypb.History{
			Events: []*historypb.HistoryEvent{
				{
					EventId:   1,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_EXECUTION_STARTED,
					Attributes: &historypb.HistoryEvent_WorkflowExecutionStartedEventAttributes{
						WorkflowExecutionStartedEventAttributes: &historypb.WorkflowExecutionStartedEventAttributes{
							WorkflowType: &commonpb.WorkflowType{Name: "FleetRolloutWorkflow"},
							TaskQueue:    &taskqueuepb.TaskQueue{Name: "converge-control-plane"},
							Input:        mustPayloads(t, in),
						},
					},
				},
				{
					EventId:   2,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_SCHEDULED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskScheduledEventAttributes{
						WorkflowTaskScheduledEventAttributes: &historypb.WorkflowTaskScheduledEventAttributes{
							TaskQueue: &taskqueuepb.TaskQueue{Name: "converge-control-plane"},
						},
					},
				},
				{
					EventId:   3,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_STARTED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskStartedEventAttributes{
						WorkflowTaskStartedEventAttributes: &historypb.WorkflowTaskStartedEventAttributes{
							ScheduledEventId: 2,
						},
					},
				},
				{
					EventId:   4,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_COMPLETED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskCompletedEventAttributes{
						WorkflowTaskCompletedEventAttributes: &historypb.WorkflowTaskCompletedEventAttributes{
							ScheduledEventId: 2,
							StartedEventId:   3,
						},
					},
				},
				{
					EventId:   5,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_ACTIVITY_TASK_SCHEDULED,
					Attributes: &historypb.HistoryEvent_ActivityTaskScheduledEventAttributes{
						ActivityTaskScheduledEventAttributes: &historypb.ActivityTaskScheduledEventAttributes{
							ActivityId:   "5",
							ActivityType: &commonpb.ActivityType{Name: "CheckControlFlags"},
							TaskQueue:    &taskqueuepb.TaskQueue{Name: "converge-control-plane"},
						},
					},
				},
				{
					EventId:   6,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_ACTIVITY_TASK_STARTED,
					Attributes: &historypb.HistoryEvent_ActivityTaskStartedEventAttributes{
						ActivityTaskStartedEventAttributes: &historypb.ActivityTaskStartedEventAttributes{
							ScheduledEventId: 5,
						},
					},
				},
				{
					EventId:   7,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_ACTIVITY_TASK_COMPLETED,
					Attributes: &historypb.HistoryEvent_ActivityTaskCompletedEventAttributes{
						ActivityTaskCompletedEventAttributes: &historypb.ActivityTaskCompletedEventAttributes{
							ScheduledEventId: 5,
							StartedEventId:   6,
							Result:           mustPayloads(t, flags),
						},
					},
				},
				{
					EventId:   8,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_SCHEDULED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskScheduledEventAttributes{
						WorkflowTaskScheduledEventAttributes: &historypb.WorkflowTaskScheduledEventAttributes{
							TaskQueue: &taskqueuepb.TaskQueue{Name: "converge-control-plane"},
						},
					},
				},
				{
					EventId:   9,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_STARTED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskStartedEventAttributes{
						WorkflowTaskStartedEventAttributes: &historypb.WorkflowTaskStartedEventAttributes{
							ScheduledEventId: 8,
						},
					},
				},
				{
					EventId:   10,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_COMPLETED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskCompletedEventAttributes{
						WorkflowTaskCompletedEventAttributes: &historypb.WorkflowTaskCompletedEventAttributes{
							ScheduledEventId: 8,
							StartedEventId:   9,
						},
					},
				},
				{
					EventId:   11,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_EXECUTION_COMPLETED,
					Attributes: &historypb.HistoryEvent_WorkflowExecutionCompletedEventAttributes{
						WorkflowExecutionCompletedEventAttributes: &historypb.WorkflowExecutionCompletedEventAttributes{
							WorkflowTaskCompletedEventId: 10,
							Result: mustPayloads(t, FleetRolloutResult{
								Snapshot: RolloutStateSnapshot{RunID: "v15-fleet-1", TotalRepos: 1, HaltedReason: "factory_paused"},
							}),
						},
					},
				},
			},
		}

		replayer := worker.NewWorkflowReplayer()
		replayer.RegisterWorkflow(FleetRolloutWorkflow)
		if err := replayer.ReplayWorkflowHistory(nil, hist); err != nil {
			t.Fatalf("ReplayWorkflowHistory(FleetRolloutWorkflow) failed: %v", err)
		}
	})

	t.Run("FactoryRunWorkflow replays v0.23.0 history without rollout-live-control-v1 marker", func(t *testing.T) {
		in := FactoryRunInput{
			Order: converge.WorkOrder{
				RunID: "v23-factory-1",
				Team:  "platform",
			},
		}
		hist := &historypb.History{
			Events: []*historypb.HistoryEvent{
				{
					EventId:   1,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_EXECUTION_STARTED,
					Attributes: &historypb.HistoryEvent_WorkflowExecutionStartedEventAttributes{
						WorkflowExecutionStartedEventAttributes: &historypb.WorkflowExecutionStartedEventAttributes{
							WorkflowType: &commonpb.WorkflowType{Name: "FactoryRunWorkflow"},
							TaskQueue:    &taskqueuepb.TaskQueue{Name: "converge-control-plane"},
							Input:        mustPayloads(t, in),
						},
					},
				},
				{
					EventId:   2,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_SCHEDULED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskScheduledEventAttributes{
						WorkflowTaskScheduledEventAttributes: &historypb.WorkflowTaskScheduledEventAttributes{
							TaskQueue: &taskqueuepb.TaskQueue{Name: "converge-control-plane"},
						},
					},
				},
				{
					EventId:   3,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_STARTED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskStartedEventAttributes{
						WorkflowTaskStartedEventAttributes: &historypb.WorkflowTaskStartedEventAttributes{
							ScheduledEventId: 2,
						},
					},
				},
				{
					EventId:   4,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_COMPLETED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskCompletedEventAttributes{
						WorkflowTaskCompletedEventAttributes: &historypb.WorkflowTaskCompletedEventAttributes{
							ScheduledEventId: 2,
							StartedEventId:   3,
						},
					},
				},
				{
					EventId:   5,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_EXECUTION_COMPLETED,
					Attributes: &historypb.HistoryEvent_WorkflowExecutionCompletedEventAttributes{
						WorkflowExecutionCompletedEventAttributes: &historypb.WorkflowExecutionCompletedEventAttributes{
							WorkflowTaskCompletedEventId: 4,
							Result: mustPayloads(t, FactoryRunResult{
								Snapshot: RolloutStateSnapshot{RunID: "v23-factory-1"},
							}),
						},
					},
				},
			},
		}
		replayer := worker.NewWorkflowReplayer()
		replayer.RegisterWorkflow(FactoryRunWorkflow)
		if err := replayer.ReplayWorkflowHistory(nil, hist); err != nil {
			t.Fatalf("ReplayWorkflowHistory(FactoryRunWorkflow) failed: %v", err)
		}
	})

	t.Run("MissionWorkflow replays v0.23.0 history without mission-nonblocking-child-v1 marker", func(t *testing.T) {
		in := MissionInput{
			MissionID: "v23-mission-1",
			Title:     "Legacy mission",
			Lane:      "SPEC",
			Team:      "platform",
			CreatedBy: "alice",
		}
		abortSig := MissionAbortSignal{
			Reason:        "done",
			Actor:         "bob",
			CallerKind:    "HUMAN",
			CallerChannel: "WEB_INTERACTIVE",
		}
		hist := &historypb.History{
			Events: []*historypb.HistoryEvent{
				{
					EventId:   1,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_EXECUTION_STARTED,
					Attributes: &historypb.HistoryEvent_WorkflowExecutionStartedEventAttributes{
						WorkflowExecutionStartedEventAttributes: &historypb.WorkflowExecutionStartedEventAttributes{
							WorkflowType: &commonpb.WorkflowType{Name: "MissionWorkflow"},
							TaskQueue:    &taskqueuepb.TaskQueue{Name: "converge-control-plane"},
							Input:        mustPayloads(t, in),
						},
					},
				},
				{
					EventId:   2,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_SCHEDULED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskScheduledEventAttributes{
						WorkflowTaskScheduledEventAttributes: &historypb.WorkflowTaskScheduledEventAttributes{
							TaskQueue: &taskqueuepb.TaskQueue{Name: "converge-control-plane"},
						},
					},
				},
				{
					EventId:   3,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_STARTED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskStartedEventAttributes{
						WorkflowTaskStartedEventAttributes: &historypb.WorkflowTaskStartedEventAttributes{
							ScheduledEventId: 2,
						},
					},
				},
				{
					EventId:   4,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_COMPLETED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskCompletedEventAttributes{
						WorkflowTaskCompletedEventAttributes: &historypb.WorkflowTaskCompletedEventAttributes{
							ScheduledEventId: 2,
							StartedEventId:   3,
						},
					},
				},
				{
					EventId:   5,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_ACTIVITY_TASK_SCHEDULED,
					Attributes: &historypb.HistoryEvent_ActivityTaskScheduledEventAttributes{
						ActivityTaskScheduledEventAttributes: &historypb.ActivityTaskScheduledEventAttributes{
							ActivityId:   "5",
							ActivityType: &commonpb.ActivityType{Name: "UpsertMissionSnapshot"},
							TaskQueue:    &taskqueuepb.TaskQueue{Name: "converge-control-plane"},
						},
					},
				},
				{
					EventId:   6,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_ACTIVITY_TASK_STARTED,
					Attributes: &historypb.HistoryEvent_ActivityTaskStartedEventAttributes{
						ActivityTaskStartedEventAttributes: &historypb.ActivityTaskStartedEventAttributes{
							ScheduledEventId: 5,
						},
					},
				},
				{
					EventId:   7,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_ACTIVITY_TASK_COMPLETED,
					Attributes: &historypb.HistoryEvent_ActivityTaskCompletedEventAttributes{
						ActivityTaskCompletedEventAttributes: &historypb.ActivityTaskCompletedEventAttributes{
							ScheduledEventId: 5,
							StartedEventId:   6,
						},
					},
				},
				{
					EventId:   8,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_EXECUTION_SIGNALED,
					Attributes: &historypb.HistoryEvent_WorkflowExecutionSignaledEventAttributes{
						WorkflowExecutionSignaledEventAttributes: &historypb.WorkflowExecutionSignaledEventAttributes{
							SignalName: SignalMissionAbort,
							Input:      mustPayloads(t, abortSig),
						},
					},
				},
				{
					EventId:   9,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_SCHEDULED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskScheduledEventAttributes{
						WorkflowTaskScheduledEventAttributes: &historypb.WorkflowTaskScheduledEventAttributes{
							TaskQueue: &taskqueuepb.TaskQueue{Name: "converge-control-plane"},
						},
					},
				},
				{
					EventId:   10,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_STARTED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskStartedEventAttributes{
						WorkflowTaskStartedEventAttributes: &historypb.WorkflowTaskStartedEventAttributes{
							ScheduledEventId: 9,
						},
					},
				},
				{
					EventId:   11,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_COMPLETED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskCompletedEventAttributes{
						WorkflowTaskCompletedEventAttributes: &historypb.WorkflowTaskCompletedEventAttributes{
							ScheduledEventId: 9,
							StartedEventId:   10,
						},
					},
				},
				{
					EventId:   12,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_ACTIVITY_TASK_SCHEDULED,
					Attributes: &historypb.HistoryEvent_ActivityTaskScheduledEventAttributes{
						ActivityTaskScheduledEventAttributes: &historypb.ActivityTaskScheduledEventAttributes{
							ActivityId:   "12",
							ActivityType: &commonpb.ActivityType{Name: "UpsertMissionSnapshot"},
							TaskQueue:    &taskqueuepb.TaskQueue{Name: "converge-control-plane"},
						},
					},
				},
				{
					EventId:   13,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_ACTIVITY_TASK_STARTED,
					Attributes: &historypb.HistoryEvent_ActivityTaskStartedEventAttributes{
						ActivityTaskStartedEventAttributes: &historypb.ActivityTaskStartedEventAttributes{
							ScheduledEventId: 12,
						},
					},
				},
				{
					EventId:   14,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_ACTIVITY_TASK_COMPLETED,
					Attributes: &historypb.HistoryEvent_ActivityTaskCompletedEventAttributes{
						ActivityTaskCompletedEventAttributes: &historypb.ActivityTaskCompletedEventAttributes{
							ScheduledEventId: 12,
							StartedEventId:   13,
						},
					},
				},
				{
					EventId:   15,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_SCHEDULED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskScheduledEventAttributes{
						WorkflowTaskScheduledEventAttributes: &historypb.WorkflowTaskScheduledEventAttributes{
							TaskQueue: &taskqueuepb.TaskQueue{Name: "converge-control-plane"},
						},
					},
				},
				{
					EventId:   16,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_STARTED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskStartedEventAttributes{
						WorkflowTaskStartedEventAttributes: &historypb.WorkflowTaskStartedEventAttributes{
							ScheduledEventId: 15,
						},
					},
				},
				{
					EventId:   17,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_COMPLETED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskCompletedEventAttributes{
						WorkflowTaskCompletedEventAttributes: &historypb.WorkflowTaskCompletedEventAttributes{
							ScheduledEventId: 15,
							StartedEventId:   16,
						},
					},
				},
				{
					EventId:   18,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_ACTIVITY_TASK_SCHEDULED,
					Attributes: &historypb.HistoryEvent_ActivityTaskScheduledEventAttributes{
						ActivityTaskScheduledEventAttributes: &historypb.ActivityTaskScheduledEventAttributes{
							ActivityId:   "18",
							ActivityType: &commonpb.ActivityType{Name: "AppendMissionEvent"},
							TaskQueue:    &taskqueuepb.TaskQueue{Name: "converge-control-plane"},
						},
					},
				},
				{
					EventId:   19,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_ACTIVITY_TASK_STARTED,
					Attributes: &historypb.HistoryEvent_ActivityTaskStartedEventAttributes{
						ActivityTaskStartedEventAttributes: &historypb.ActivityTaskStartedEventAttributes{
							ScheduledEventId: 18,
						},
					},
				},
				{
					EventId:   20,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_ACTIVITY_TASK_COMPLETED,
					Attributes: &historypb.HistoryEvent_ActivityTaskCompletedEventAttributes{
						ActivityTaskCompletedEventAttributes: &historypb.ActivityTaskCompletedEventAttributes{
							ScheduledEventId: 18,
							StartedEventId:   19,
						},
					},
				},
				{
					EventId:   21,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_SCHEDULED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskScheduledEventAttributes{
						WorkflowTaskScheduledEventAttributes: &historypb.WorkflowTaskScheduledEventAttributes{
							TaskQueue: &taskqueuepb.TaskQueue{Name: "converge-control-plane"},
						},
					},
				},
				{
					EventId:   22,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_STARTED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskStartedEventAttributes{
						WorkflowTaskStartedEventAttributes: &historypb.WorkflowTaskStartedEventAttributes{
							ScheduledEventId: 21,
						},
					},
				},
				{
					EventId:   23,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_COMPLETED,
					Attributes: &historypb.HistoryEvent_WorkflowTaskCompletedEventAttributes{
						WorkflowTaskCompletedEventAttributes: &historypb.WorkflowTaskCompletedEventAttributes{
							ScheduledEventId: 21,
							StartedEventId:   22,
						},
					},
				},
				{
					EventId:   24,
					EventTime: timestamppb.New(ts),
					EventType: enumspb.EVENT_TYPE_WORKFLOW_EXECUTION_COMPLETED,
					Attributes: &historypb.HistoryEvent_WorkflowExecutionCompletedEventAttributes{
						WorkflowExecutionCompletedEventAttributes: &historypb.WorkflowExecutionCompletedEventAttributes{
							WorkflowTaskCompletedEventId: 23,
							Result: mustPayloads(t, MissionResult{
								MissionID: "v23-mission-1",
								State:     MissionStateAborted,
								Outcome:   "ABORTED",
								Reason:    "done",
							}),
						},
					},
				},
			},
		}
		replayer := worker.NewWorkflowReplayer()
		replayer.RegisterWorkflow(MissionWorkflow)
		if err := replayer.ReplayWorkflowHistory(nil, hist); err != nil {
			t.Fatalf("ReplayWorkflowHistory(MissionWorkflow) failed: %v", err)
		}
	})
}

func TestRepoTaskWorkflow_ProjectsRunIndexAndRoutesTaskQueues(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()

	store := index.NewMemoryStore()
	broker := index.NewMemoryBroker(store)
	acts := &activities.Activities{
		RunIndex: store,
		Stream:   broker,
	}
	env.RegisterActivity(acts)
	env.OnActivity(acts.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
	env.OnActivity(acts.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(converge.RepoPolicy{
		RepoPath:       "github.com/org/svc",
		AllowAutoMerge: false,
	}, nil)
	env.OnActivity(acts.CreateTaskBudget, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.DeleteTaskBudget, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.PrepareWorkspace, mock.Anything, mock.Anything).Return(activities.PrepareWorkspaceResult{
		BaseSHA:     "base-1",
		MainBaseSHA: "base-1",
	}, nil)
	env.OnActivity(acts.ExecuteSandbox, mock.Anything, mock.Anything).Return(converge.SandboxResult{
		ExitCode: 0,
		PatchURI: "mem://patch",
	}, nil)
	env.OnActivity(acts.InspectDiffAndPush, mock.Anything, mock.Anything).Return(activities.DiffInspectAndPushResult{
		HeadSHA: "head-1",
	}, nil)
	env.OnActivity(acts.OpenDraftChange, mock.Anything, mock.Anything).Return(activities.OpenDraftChangeResult{
		ChangeID: "42",
	}, nil)
	env.OnActivity(acts.PollChangeStatus, mock.Anything, mock.Anything).Return(activities.ChangeStatusResult{
		CIFinished:        true,
		CIGreen:           true,
		HasReviewDecision: true,
		Review: converge.ReviewDecision{
			Verdict:     converge.VerdictApproved,
			ApprovedSHA: "head-1",
		},
	}, nil).Maybe()
	env.OnActivity(acts.MarkChangeReady, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.CollectCIProofs, mock.Anything, mock.Anything).Return([]converge.CriterionProof{}, nil).Maybe()
	env.OnActivity(acts.UpdateChangeBody, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(acts.RecordAudit, mock.Anything, mock.Anything).Return(nil)
	wireLeaseGrantCallbacks(env)

	taskQueues := make(map[string]string)
	env.SetOnActivityStartedListener(func(info *activity.Info, _ context.Context, _ converter.EncodedValues) {
		if info != nil {
			taskQueues[info.ActivityType.Name] = info.TaskQueue
		}
	})

	in := RepoTaskInput{
		Order: converge.WorkOrder{
			RunID:         "run-idx-1",
			Team:          "platform",
			TenantID:      "tenant-a",
			Environment:   "prod",
			DataRegion:    "us-central1",
			MissionID:     "mission-9",
			IntentSummary: "Upgrade TLS config",
		},
		RepoPath:      "github.com/org/svc",
		EffectiveTier: converge.AutonomyTier1Scoped,
		TaskQueues: TaskQueues{
			VCS:     "converge-edge-vcs",
			Sandbox: "converge-edge-sandbox",
		},
	}

	env.ExecuteWorkflow(RepoTaskWorkflow, in)
	if !env.IsWorkflowCompleted() {
		t.Fatal("expected workflow to complete")
	}
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow failed: %v", err)
	}

	if taskQueues["PrepareWorkspace"] != "converge-edge-vcs" {
		t.Fatalf("expected PrepareWorkspace on converge-edge-vcs, got %q", taskQueues["PrepareWorkspace"])
	}
	if taskQueues["OpenDraftChange"] != "converge-edge-vcs" {
		t.Fatalf("expected OpenDraftChange on converge-edge-vcs, got %q", taskQueues["OpenDraftChange"])
	}
	if taskQueues["ExecuteSandbox"] != "converge-edge-sandbox" {
		t.Fatalf("expected ExecuteSandbox on converge-edge-sandbox, got %q", taskQueues["ExecuteSandbox"])
	}
	if taskQueues["UpsertRunSnapshot"] != "default-test-taskqueue" {
		t.Fatalf("expected UpsertRunSnapshot on control queue, got %q", taskQueues["UpsertRunSnapshot"])
	}

	scope := auth.ReadScope{GlobalRead: true}
	page, err := store.ListRuns(context.Background(), scope, index.ListRunsFilter{MissionID: "mission-9"})
	if err != nil || page.TotalCount != 1 {
		t.Fatalf("expected 1 projected run for mission-9, got total=%d err=%v", page.TotalCount, err)
	}
	rec := page.Runs[0]
	if rec.State != "ESCALATED" || rec.DataRegion != "us-central1" || rec.TenantID != "tenant-a" || rec.IntentSummarySHA256 == "" {
		t.Fatalf("unexpected projected run record: %+v", rec)
	}
	evs, err := store.ListRunEvents(context.Background(), scope, rec.WorkflowID, 0, 50)
	if err != nil || len(evs) < 3 {
		t.Fatalf("expected >= 3 projected run events, got %d err=%v", len(evs), err)
	}
}
