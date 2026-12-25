package workflows

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/workflow"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
)

func TestFleetRolloutWorkflow_CanaryHaltsOnFailureThresholdAndEmitsOneDigest(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}
	env.RegisterActivity(acts)

	env.RegisterWorkflow(RepoTaskWorkflow)
	env.OnActivity(acts.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
	env.OnActivity(acts.PublishWaveDigest, mock.Anything, mock.Anything).Return("https://vcs.example/issues/99", nil)

	// Wave 1 runs repo-1 (FAILS) -> 100% failure > 15% halts Wave 2/3 cleanly with 1 digest issue!
	env.OnWorkflow(RepoTaskWorkflow, mock.Anything, mock.Anything).Return(RepoTaskResult{
		RunID:    "wave-1/0",
		RepoPath: "team-a/repo-1",
		Outcome:  "FAILED",
		Reason:   "ci_failed:hash1",
	}, nil)

	env.ExecuteWorkflow(FleetRolloutWorkflow, FleetRolloutInput{
		Order: converge.WorkOrder{
			RunID:       "wave-1",
			Tier:        converge.AutonomyTier0Automated,
			Priority:    converge.PriorityP1Fleet,
			Team:        "team-a",
			SourceRef:   "SEC-9",
			TargetRepos: []string{"team-a/repo-1", "team-a/repo-2", "team-a/repo-3", "team-a/repo-4"},
		},
		CodemodOnly:        true,
		MaxWaveFailPercent: 15,
	})
	if err := env.GetWorkflowError(); err != nil {
		t.Fatal(err)
	}
	var res FleetRolloutResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Snapshot.Completed != 1 || res.Snapshot.Failed != 1 {
		t.Fatalf("expected halt after wave 1 (1 repo), got %+v", res.Snapshot)
	}
	if res.DigestIssueURL != "https://vcs.example/issues/99" || len(res.Failures) != 1 {
		t.Fatalf("expected single consolidated digest issue, got url=%q failures=%v", res.DigestIssueURL, res.Failures)
	}
}

func TestFactoryRunWorkflow_RejectsCyclicDAG(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()

	env.ExecuteWorkflow(FactoryRunWorkflow, FactoryRunInput{
		Order:         converge.WorkOrder{RunID: "dag-cycle"},
		EffectiveTier: converge.AutonomyTier2MultiRepo,
		Steps: []converge.RepoStep{
			{RepoPath: "org/a", DependsOn: []string{"org/b"}},
			{RepoPath: "org/b", DependsOn: []string{"org/a"}},
		},
	})
	var appErr *temporal.ApplicationError
	if !errors.As(env.GetWorkflowError(), &appErr) || appErr.Type() != "ERR_INVALID_DAG" || !appErr.NonRetryable() {
		t.Fatalf("got err=%v, want non-retryable ERR_INVALID_DAG", env.GetWorkflowError())
	}
}

func TestFactoryRunWorkflow_CancelsDownstreamWhenUpstreamEscalates(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}
	env.RegisterActivity(acts)
	env.RegisterWorkflow(RepoTaskWorkflow)

	env.OnWorkflow(RepoTaskWorkflow, mock.Anything, mock.MatchedBy(func(in RepoTaskInput) bool {
		return in.RepoPath == "org/contracts"
	})).Return(RepoTaskResult{
		RunID:    "dag-1/org/contracts",
		RepoPath: "org/contracts",
		Outcome:  "ESCALATED",
		Reason:   "human_review_required",
	}, nil)

	env.ExecuteWorkflow(FactoryRunWorkflow, FactoryRunInput{
		Order:         converge.WorkOrder{RunID: "dag-1"},
		EffectiveTier: converge.AutonomyTier2MultiRepo,
		Steps: []converge.RepoStep{
			{RepoPath: "org/contracts"},
			{RepoPath: "org/service-a", DependsOn: []string{"org/contracts"}},
		},
	})
	if err := env.GetWorkflowError(); err != nil {
		t.Fatal(err)
	}
	var res FactoryRunResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Snapshot.Escalated != 1 || res.Snapshot.Cancelled != 1 {
		t.Fatalf("expected 1 escalated + 1 cancelled downstream, got %+v", res.Snapshot)
	}
}

func TestPartitionCanaryWavesByGroup(t *testing.T) {
	repos := []string{
		"org/platform/svc-a",
		"org/platform/svc-b",
		"org/pods/auto/w-1",
		"org/pods/auto/w-2",
		"org/pods/auto/w-3",
		"org/pods/auto/w-4",
		"org/pods/oct/app-1",
		"org/pods/oct/app-2",
	}
	waves := PartitionCanaryWavesByGroup(repos, nil)
	if len(waves) != 3 {
		t.Fatalf("expected 3 waves, got %d: %v", len(waves), waves)
	}
	if len(waves[0]) != 3 {
		t.Fatalf("expected wave 1 to pick 1 repo per group (3), got %v", waves[0])
	}
	if len(waves[1]) != 2 {
		t.Fatalf("expected wave 2 to pick ceil(25%% of 5)=2 repos, got %v", waves[1])
	}
	if len(waves[2]) != 3 {
		t.Fatalf("expected wave 3 remainder=3 repos, got %v", waves[2])
	}
}

func TestFactoryRunWorkflow_CapsConcurrency(t *testing.T) {
	runCase := func(t *testing.T, totalRepos, requestedConcurrency int, wantWaves []int, legacyReplay bool) {
		t.Helper()
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		acts := &activities.Activities{}
		env.RegisterActivity(acts)
		env.RegisterWorkflow(RepoTaskWorkflow)
		if legacyReplay {
			env.OnGetVersion("factory-run-concurrency-batching", workflow.DefaultVersion, 1).Return(workflow.DefaultVersion)
		}

		var mu sync.Mutex
		waveCounts := make(map[time.Time]int)

		env.OnWorkflow(RepoTaskWorkflow, mock.Anything, mock.Anything).Return(func(ctx workflow.Context, in RepoTaskInput) (RepoTaskResult, error) {
			startedAt := workflow.Now(ctx).UTC()
			mu.Lock()
			waveCounts[startedAt]++
			mu.Unlock()

			// Advance virtual clock deterministically per child wave so consecutive
			// batches start at strictly increasing timestamps.
			_ = workflow.Sleep(ctx, time.Minute)

			return RepoTaskResult{
				RunID:    in.Order.RunID,
				RepoPath: in.RepoPath,
				Outcome:  "MERGED",
			}, nil
		})

		steps := make([]converge.RepoStep, totalRepos)
		for i := range totalRepos {
			steps[i] = converge.RepoStep{RepoPath: fmt.Sprintf("org/svc-%02d", i)}
		}

		env.ExecuteWorkflow(FactoryRunWorkflow, FactoryRunInput{
			Order:         converge.WorkOrder{RunID: "cap-test"},
			EffectiveTier: converge.AutonomyTier2MultiRepo,
			Steps:         steps,
			Concurrency:   requestedConcurrency,
		})
		if err := env.GetWorkflowError(); err != nil {
			t.Fatal(err)
		}
		var res FactoryRunResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if res.Snapshot.Completed != totalRepos || res.Snapshot.Merged != totalRepos {
			t.Fatalf("expected all %d merged, got %+v", totalRepos, res.Snapshot)
		}

		times := make([]time.Time, 0, len(waveCounts))
		for ts := range waveCounts {
			times = append(times, ts)
		}
		sort.Slice(times, func(i, j int) bool { return times[i].Before(times[j]) })

		gotWaves := make([]int, len(times))
		for i, ts := range times {
			gotWaves[i] = waveCounts[ts]
		}
		if fmt.Sprint(gotWaves) != fmt.Sprint(wantWaves) {
			t.Fatalf("virtual-time child waves = %v, want %v", gotWaves, wantWaves)
		}
	}

	t.Run("explicit concurrency limit 3 across 7 repos", func(t *testing.T) {
		runCase(t, 7, 3, []int{3, 3, 1}, false)
	})
	t.Run("default concurrency limit 6 across 9 repos", func(t *testing.T) {
		runCase(t, 9, 0, []int{6, 3}, false)
	})
	t.Run("legacy GetVersion DefaultVersion preserves launch-all replay across 8 repos", func(t *testing.T) {
		runCase(t, 8, 3, []int{8}, true)
	})
}

func TestFactoryRunWorkflow_DraftTrainMode(t *testing.T) {
	t.Run("draft_train launches downstream when upstream escalates with ChangeID and propagates deps and prompt context", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		acts := &activities.Activities{}
		env.RegisterActivity(acts)
		env.RegisterWorkflow(RepoTaskWorkflow)

		var gotDownstreamInput RepoTaskInput
		var downstreamLaunched bool

		env.OnWorkflow(RepoTaskWorkflow, mock.Anything, mock.MatchedBy(func(in RepoTaskInput) bool {
			return in.RepoPath == "org/upstream"
		})).Return(RepoTaskResult{
			RunID:    "train-1/org/upstream",
			RepoPath: "org/upstream",
			Outcome:  "ESCALATED",
			ChangeID: "42",
			Reason:   "human_review_required",
		}, nil)

		env.OnWorkflow(RepoTaskWorkflow, mock.Anything, mock.MatchedBy(func(in RepoTaskInput) bool {
			return in.RepoPath == "org/other-upstream"
		})).Return(RepoTaskResult{
			RunID:    "train-1/org/other-upstream",
			RepoPath: "org/other-upstream",
			Outcome:  "MERGED",
			ChangeID: "org/other-upstream!99",
		}, nil)

		env.OnWorkflow(RepoTaskWorkflow, mock.Anything, mock.MatchedBy(func(in RepoTaskInput) bool {
			return in.RepoPath == "org/downstream"
		})).Return(func(_ workflow.Context, in RepoTaskInput) (RepoTaskResult, error) {
			downstreamLaunched = true
			gotDownstreamInput = in
			return RepoTaskResult{
				RunID:    in.Order.RunID,
				RepoPath: in.RepoPath,
				Outcome:  "MERGED",
				ChangeID: "105",
			}, nil
		})

		env.ExecuteWorkflow(FactoryRunWorkflow, FactoryRunInput{
			Order:         converge.WorkOrder{RunID: "train-1"},
			EffectiveTier: converge.AutonomyTier2MultiRepo,
			TrainMode:     "draft_train",
			Steps: []converge.RepoStep{
				{RepoPath: "org/upstream"},
				{RepoPath: "org/other-upstream"},
				{RepoPath: "org/downstream", DependsOn: []string{"org/upstream", "org/other-upstream"}},
			},
			StepPromptContexts: map[string]string{
				"org/downstream": "Use contract updates from upstream MRs",
			},
		})
		if err := env.GetWorkflowError(); err != nil {
			t.Fatal(err)
		}
		var res FactoryRunResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if !downstreamLaunched {
			t.Fatal("expected downstream step to launch in draft_train mode")
		}
		wantDeps := []string{"org/other-upstream!99", "org/upstream!42"}
		if !slices.Equal(gotDownstreamInput.DependsOnChanges, wantDeps) {
			t.Fatalf("DependsOnChanges = %v, want %v", gotDownstreamInput.DependsOnChanges, wantDeps)
		}
		if gotDownstreamInput.ExtraPromptContext != "Use contract updates from upstream MRs" {
			t.Fatalf("ExtraPromptContext = %q, want prompt context", gotDownstreamInput.ExtraPromptContext)
		}
		if res.Snapshot.Escalated != 1 || res.Snapshot.Merged != 2 || res.Snapshot.Cancelled != 0 {
			t.Fatalf("unexpected snapshot: %+v", res.Snapshot)
		}
	})

	t.Run("draft_train cancels downstream when upstream escalates without ChangeID", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		acts := &activities.Activities{}
		env.RegisterActivity(acts)
		env.RegisterWorkflow(RepoTaskWorkflow)

		env.OnWorkflow(RepoTaskWorkflow, mock.Anything, mock.MatchedBy(func(in RepoTaskInput) bool {
			return in.RepoPath == "org/upstream"
		})).Return(RepoTaskResult{
			RunID:    "train-2/org/upstream",
			RepoPath: "org/upstream",
			Outcome:  "ESCALATED",
			ChangeID: "",
			Reason:   "human_review_required",
		}, nil)

		env.ExecuteWorkflow(FactoryRunWorkflow, FactoryRunInput{
			Order:         converge.WorkOrder{RunID: "train-2"},
			EffectiveTier: converge.AutonomyTier2MultiRepo,
			TrainMode:     "draft_train",
			Steps: []converge.RepoStep{
				{RepoPath: "org/upstream"},
				{RepoPath: "org/downstream", DependsOn: []string{"org/upstream"}},
			},
		})
		if err := env.GetWorkflowError(); err != nil {
			t.Fatal(err)
		}
		var res FactoryRunResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if res.Snapshot.Escalated != 1 || res.Snapshot.Cancelled != 1 {
			t.Fatalf("expected 1 escalated + 1 cancelled downstream, got %+v", res.Snapshot)
		}
	})

	t.Run("draft_train cancels downstream when upstream fails", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		acts := &activities.Activities{}
		env.RegisterActivity(acts)
		env.RegisterWorkflow(RepoTaskWorkflow)

		env.OnWorkflow(RepoTaskWorkflow, mock.Anything, mock.MatchedBy(func(in RepoTaskInput) bool {
			return in.RepoPath == "org/upstream"
		})).Return(RepoTaskResult{
			RunID:    "train-3/org/upstream",
			RepoPath: "org/upstream",
			Outcome:  "FAILED",
			ChangeID: "42",
			Reason:   "ci_failed",
		}, nil)

		env.ExecuteWorkflow(FactoryRunWorkflow, FactoryRunInput{
			Order:         converge.WorkOrder{RunID: "train-3"},
			EffectiveTier: converge.AutonomyTier2MultiRepo,
			TrainMode:     "draft_train",
			Steps: []converge.RepoStep{
				{RepoPath: "org/upstream"},
				{RepoPath: "org/downstream", DependsOn: []string{"org/upstream"}},
			},
		})
		if err := env.GetWorkflowError(); err != nil {
			t.Fatal(err)
		}
		var res FactoryRunResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if res.Snapshot.Failed != 1 || res.Snapshot.Cancelled != 1 {
			t.Fatalf("expected 1 failed + 1 cancelled downstream, got %+v", res.Snapshot)
		}
	})

	t.Run("strict_merge cancels downstream when upstream escalates even with ChangeID", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		acts := &activities.Activities{}
		env.RegisterActivity(acts)
		env.RegisterWorkflow(RepoTaskWorkflow)

		env.OnWorkflow(RepoTaskWorkflow, mock.Anything, mock.MatchedBy(func(in RepoTaskInput) bool {
			return in.RepoPath == "org/upstream"
		})).Return(RepoTaskResult{
			RunID:    "train-4/org/upstream",
			RepoPath: "org/upstream",
			Outcome:  "ESCALATED",
			ChangeID: "42",
			Reason:   "human_review_required",
		}, nil)

		env.ExecuteWorkflow(FactoryRunWorkflow, FactoryRunInput{
			Order:         converge.WorkOrder{RunID: "train-4"},
			EffectiveTier: converge.AutonomyTier2MultiRepo,
			TrainMode:     "strict_merge",
			Steps: []converge.RepoStep{
				{RepoPath: "org/upstream"},
				{RepoPath: "org/downstream", DependsOn: []string{"org/upstream"}},
			},
		})
		if err := env.GetWorkflowError(); err != nil {
			t.Fatal(err)
		}
		var res FactoryRunResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if res.Snapshot.Escalated != 1 || res.Snapshot.Cancelled != 1 {
			t.Fatalf("expected strict_merge to cancel downstream on ESCALATED, got %+v", res.Snapshot)
		}
	})
}

func TestFleetRolloutWorkflow_ExtensionHooks(t *testing.T) {
	t.Run("ChildRouter, SelectSandboxPool, and ResolveTeamWIPCap customize dispatch", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		acts := &activities.Activities{}
		env.RegisterActivity(acts)

		var gotChildID string
		var gotInput RepoTaskInput
		customChild := func(ctx workflow.Context, in RepoTaskInput) (RepoTaskResult, error) {
			gotChildID = workflow.GetInfo(ctx).WorkflowExecution.ID
			gotInput = in
			return RepoTaskResult{
				RunID:    in.Order.RunID,
				RepoPath: in.RepoPath,
				Outcome:  "MERGED",
			}, nil
		}
		env.RegisterWorkflowWithOptions(customChild, workflow.RegisterOptions{Name: "CustomRepoTaskWorkflow"})

		env.OnActivity(acts.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
		env.OnActivity(acts.ResolveTeamWIPCap, mock.Anything, activities.ResolveTeamWIPCapRequest{Team: "team-x"}).Return(4, nil)
		env.OnActivity(acts.CountOpenHumanReviews, mock.Anything, activities.CountOpenHumanReviewsRequest{Team: "team-x"}).Return(2, nil)
		env.OnActivity(acts.SelectSandboxPool, mock.Anything, activities.SelectSandboxPoolRequest{RepoPath: "team-x/svc-a"}).Return("pool-gpu-1", nil)

		env.ExecuteWorkflow(FleetRolloutWorkflow, FleetRolloutInput{
			Order: converge.WorkOrder{
				RunID:          "hook-fleet-1",
				Team:           "team-x",
				Priority:       converge.PriorityP1Fleet,
				AllowAutoMerge: false,
				TargetRepos:    []string{"team-x/svc-a"},
			},
			ChildRouter: &converge.ChildTaskRouter{
				WorkflowType: "CustomRepoTaskWorkflow",
				IDPrefix:     "custom-",
			},
		})
		if err := env.GetWorkflowError(); err != nil {
			t.Fatal(err)
		}
		var res FleetRolloutResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if res.Snapshot.Merged != 1 {
			t.Fatalf("expected 1 merged, got %+v", res.Snapshot)
		}
		if gotChildID != "custom-hook-fleet-1/0" {
			t.Fatalf("child workflow ID = %q, want %q", gotChildID, "custom-hook-fleet-1/0")
		}
		if gotInput.SandboxPoolRef != "pool-gpu-1" {
			t.Fatalf("SandboxPoolRef = %q, want %q", gotInput.SandboxPoolRef, "pool-gpu-1")
		}
	})

	t.Run("ResolveTeamWIPCap halts rollout when open reviews meet dynamic cap", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		acts := &activities.Activities{}
		env.RegisterActivity(acts)

		env.OnActivity(acts.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
		env.OnActivity(acts.ResolveTeamWIPCap, mock.Anything, activities.ResolveTeamWIPCapRequest{Team: "team-y"}).Return(2, nil)
		env.OnActivity(acts.CountOpenHumanReviews, mock.Anything, activities.CountOpenHumanReviewsRequest{Team: "team-y"}).Return(2, nil)

		env.ExecuteWorkflow(FleetRolloutWorkflow, FleetRolloutInput{
			Order: converge.WorkOrder{
				RunID:       "hook-fleet-wip",
				Team:        "team-y",
				Priority:    converge.PriorityP1Fleet,
				TargetRepos: []string{"team-y/svc-a"},
			},
		})
		if err := env.GetWorkflowError(); err != nil {
			t.Fatal(err)
		}
		var res FleetRolloutResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if res.Snapshot.HaltedReason != "human_review_wip_cap_reached:2>=2" {
			t.Fatalf("HaltedReason = %q, want human_review_wip_cap_reached:2>=2", res.Snapshot.HaltedReason)
		}
		if res.Snapshot.Completed != 0 {
			t.Fatalf("expected 0 completed repos, got %+v", res.Snapshot)
		}
	})

	t.Run("ResolveTeamWIPCap falls back to default cap on error", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		acts := &activities.Activities{}
		env.RegisterActivity(acts)

		env.OnActivity(acts.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
		env.OnActivity(acts.ResolveTeamWIPCap, mock.Anything, activities.ResolveTeamWIPCapRequest{Team: "team-z"}).Return(0, errors.New("resolver down"))
		env.OnActivity(acts.CountOpenHumanReviews, mock.Anything, activities.CountOpenHumanReviewsRequest{Team: "team-z"}).Return(defaultMaxOpenHumanReviews, nil)

		env.ExecuteWorkflow(FleetRolloutWorkflow, FleetRolloutInput{
			Order: converge.WorkOrder{
				RunID:       "hook-fleet-wip-fallback",
				Team:        "team-z",
				Priority:    converge.PriorityP1Fleet,
				TargetRepos: []string{"team-z/svc-a"},
			},
		})
		if err := env.GetWorkflowError(); err != nil {
			t.Fatal(err)
		}
		var res FleetRolloutResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		wantReason := fmt.Sprintf("human_review_wip_cap_reached:%d>=%d", defaultMaxOpenHumanReviews, defaultMaxOpenHumanReviews)
		if res.Snapshot.HaltedReason != wantReason {
			t.Fatalf("HaltedReason = %q, want %q", res.Snapshot.HaltedReason, wantReason)
		}
	})
}

func TestFactoryRunWorkflow_ExtensionHooks(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	acts := &activities.Activities{}
	env.RegisterActivity(acts)

	var (
		mu          sync.Mutex
		childIDs    = make(map[string]string)
		childInputs = make(map[string]RepoTaskInput)
		hookEvents  []string
	)
	recordEvent := func(ev string) {
		mu.Lock()
		hookEvents = append(hookEvents, ev)
		mu.Unlock()
	}

	customChild := func(ctx workflow.Context, in RepoTaskInput) (RepoTaskResult, error) {
		mu.Lock()
		childIDs[in.RepoPath] = workflow.GetInfo(ctx).WorkflowExecution.ID
		childInputs[in.RepoPath] = in
		mu.Unlock()
		if in.RepoPath == "org/upstream" {
			_ = workflow.Sleep(ctx, 20*time.Second)
		}
		return RepoTaskResult{
			RunID:    in.Order.RunID,
			RepoPath: in.RepoPath,
			Outcome:  "MERGED",
			ChangeID: "77",
			HeadSHA:  "sha-" + in.RepoPath,
		}, nil
	}
	env.RegisterWorkflowWithOptions(customChild, workflow.RegisterOptions{Name: "CustomTrainChildWorkflow"})

	env.OnActivity(acts.SelectSandboxPool, mock.Anything, mock.MatchedBy(func(req activities.SelectSandboxPoolRequest) bool {
		return req.RepoPath == "org/upstream"
	})).Return("pool-upstream", nil)
	env.OnActivity(acts.SelectSandboxPool, mock.Anything, mock.MatchedBy(func(req activities.SelectSandboxPoolRequest) bool {
		return req.RepoPath == "org/downstream"
	})).Return("pool-downstream", nil)

	env.OnActivity(acts.TrainBeforeStep, mock.Anything, mock.MatchedBy(func(req converge.TrainStepHookRequest) bool {
		return req.RepoPath == "org/upstream"
	})).Run(func(mock.Arguments) {
		recordEvent("before:org/upstream")
	}).Return(converge.TrainStepHookResult{
		ExtraPromptContext: "upstream hook context",
	}, nil)
	env.OnActivity(acts.TrainBeforeStep, mock.Anything, mock.MatchedBy(func(req converge.TrainStepHookRequest) bool {
		return req.RepoPath == "org/downstream"
	})).Run(func(args mock.Arguments) {
		req := args.Get(1).(converge.TrainStepHookRequest)
		recordEvent("before:org/downstream:" + req.PromptContext)
	}).Return(converge.TrainStepHookResult{
		SandboxPoolRef:     "pool-downstream-override",
		ExtraPromptContext: "downstream hook context",
	}, nil)

	env.OnActivity(acts.TrainAfterStep, mock.Anything, mock.MatchedBy(func(req converge.TrainStepHookRequest) bool {
		return req.RepoPath == "org/upstream"
	})).Run(func(mock.Arguments) {
		recordEvent("after:org/upstream")
	}).Return(converge.TrainStepHookResult{
		DownstreamPromptContext: "propagated from upstream",
	}, nil)
	env.OnActivity(acts.TrainAfterStep, mock.Anything, mock.MatchedBy(func(req converge.TrainStepHookRequest) bool {
		return req.RepoPath == "org/downstream"
	})).Run(func(mock.Arguments) {
		recordEvent("after:org/downstream")
	}).Return(converge.TrainStepHookResult{}, nil)

	var pauseReq converge.TrainStepHookRequest
	env.OnActivity(acts.TrainOnPause, mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
		pauseReq = args.Get(1).(converge.TrainStepHookRequest)
		recordEvent("pause")
	}).Return(nil)

	var completeReq converge.TrainStepHookRequest
	env.OnActivity(acts.TrainOnComplete, mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
		completeReq = args.Get(1).(converge.TrainStepHookRequest)
		recordEvent("complete")
	}).Return(nil)

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalRolloutPause, RolloutControlSignal{Reason: "check", Actor: "op"})
	}, 10*time.Second)
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalRolloutResume, RolloutControlSignal{Reason: "continue", Actor: "op"})
	}, 30*time.Second)

	env.ExecuteWorkflow(FactoryRunWorkflow, FactoryRunInput{
		Order:         converge.WorkOrder{RunID: "train-hooks-1", Team: "platform"},
		EffectiveTier: converge.AutonomyTier2MultiRepo,
		TrainMode:     "draft_train",
		Steps: []converge.RepoStep{
			{RepoPath: "org/upstream"},
			{RepoPath: "org/downstream", DependsOn: []string{"org/upstream"}},
		},
		StepPromptContexts: map[string]string{
			"org/downstream": "static downstream context",
		},
		ChildRouter: &converge.ChildTaskRouter{
			WorkflowType: "CustomTrainChildWorkflow",
			IDPrefix:     "tr-",
		},
	})
	if err := env.GetWorkflowError(); err != nil {
		t.Fatal(err)
	}
	var res FactoryRunResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Snapshot.Merged != 2 {
		t.Fatalf("expected 2 merged, got %+v", res.Snapshot)
	}
	if childIDs["org/upstream"] != "tr-train-hooks-1/org/upstream" || childIDs["org/downstream"] != "tr-train-hooks-1/org/downstream" {
		t.Fatalf("unexpected child IDs: %+v", childIDs)
	}
	if childInputs["org/upstream"].SandboxPoolRef != "pool-upstream" {
		t.Fatalf("upstream SandboxPoolRef = %q, want pool-upstream", childInputs["org/upstream"].SandboxPoolRef)
	}
	if childInputs["org/upstream"].ExtraPromptContext != "upstream hook context" {
		t.Fatalf("upstream ExtraPromptContext = %q, want upstream hook context", childInputs["org/upstream"].ExtraPromptContext)
	}
	if childInputs["org/downstream"].SandboxPoolRef != "pool-downstream-override" {
		t.Fatalf("downstream SandboxPoolRef = %q, want pool-downstream-override", childInputs["org/downstream"].SandboxPoolRef)
	}
	wantDownstreamPrompt := "static downstream context\n\npropagated from upstream\n\ndownstream hook context"
	if childInputs["org/downstream"].ExtraPromptContext != wantDownstreamPrompt {
		t.Fatalf("downstream ExtraPromptContext = %q, want %q", childInputs["org/downstream"].ExtraPromptContext, wantDownstreamPrompt)
	}
	if pauseReq.RunID != "train-hooks-1" || pauseReq.Completed != 1 {
		t.Fatalf("unexpected TrainOnPause req: %+v", pauseReq)
	}
	if completeReq.RunID != "train-hooks-1" || completeReq.Completed != 2 || completeReq.TotalRepos != 2 {
		t.Fatalf("unexpected TrainOnComplete req: %+v", completeReq)
	}
	wantEvents := []string{
		"before:org/upstream",
		"after:org/upstream",
		"pause",
		"before:org/downstream:static downstream context\n\npropagated from upstream",
		"after:org/downstream",
		"complete",
	}
	if !slices.Equal(hookEvents, wantEvents) {
		t.Fatalf("hookEvents = %v, want %v", hookEvents, wantEvents)
	}
}

func TestExtensionHookContext_BoundsTimeoutsAndRetries(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()

	var (
		gotStartToClose    time.Duration
		gotScheduleToClose time.Duration
	)
	wf := func(ctx workflow.Context) error {
		extCtx := extensionHookContext(ctx)
		opts := workflow.GetActivityOptions(extCtx)
		gotStartToClose = opts.StartToCloseTimeout
		gotScheduleToClose = opts.ScheduleToCloseTimeout
		if opts.RetryPolicy == nil || opts.RetryPolicy.MaximumAttempts != extensionHookMaxAttempts {
			return fmt.Errorf("unexpected RetryPolicy: %+v", opts.RetryPolicy)
		}
		return nil
	}
	env.ExecuteWorkflow(wf)
	if err := env.GetWorkflowError(); err != nil {
		t.Fatal(err)
	}
	if gotStartToClose != extensionHookStartToCloseTimeout {
		t.Fatalf("StartToCloseTimeout = %v, want %v", gotStartToClose, extensionHookStartToCloseTimeout)
	}
	if gotScheduleToClose != extensionHookScheduleToCloseTimeout {
		t.Fatalf("ScheduleToCloseTimeout = %v, want %v", gotScheduleToClose, extensionHookScheduleToCloseTimeout)
	}
}
