package workflows

import (
	"errors"
	"fmt"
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
