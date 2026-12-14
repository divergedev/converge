package workflows

import (
	"fmt"
	"math"
	"path"
	"sort"
	"time"

	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
)

const (
	defaultWaveConcurrency     = 6
	defaultMaxWaveFailPercent  = 15
	defaultMaxOpenHumanReviews = 5
)

// FleetRolloutInput configures a staged canary fleet rollout across a team's repositories.
type FleetRolloutInput struct {
	Order               converge.WorkOrder `json:"order"`
	CodemodOnly         bool               `json:"codemodOnly"`
	Command             string             `json:"command,omitempty"`
	Model               string             `json:"model,omitempty"`
	Concurrency         int                `json:"concurrency,omitempty"`
	MaxWaveFailPercent  int                `json:"maxWaveFailPercent,omitempty"`
	MaxOpenHumanReviews int                `json:"maxOpenHumanReviews,omitempty"`
}

// FleetRolloutResult summarizes wave outcomes and any consolidated failure digest issue.
type FleetRolloutResult struct {
	Snapshot       RolloutStateSnapshot         `json:"snapshot"`
	DigestIssueURL string                       `json:"digestIssueUrl,omitempty"`
	Results        []RepoTaskResult             `json:"results"`
	Failures       []activities.WaveFailureItem `json:"failures,omitempty"`
}

// FleetRolloutWorkflow executes canary waves (Wave 1: 1 repo -> Wave 2: 25% -> Wave 3: 100%)
// with bounded concurrency, auto-halting when failure rate exceeds MaxWaveFailPercent,
// enforcing per-team human-review WIP caps (P0 exempt), and opening 1 wave digest issue on failures.
func FleetRolloutWorkflow(ctx workflow.Context, in FleetRolloutInput) (FleetRolloutResult, error) {
	actRef := &activities.Activities{}
	shortCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 30 * time.Second,
	})

	repos := append([]string(nil), in.Order.TargetRepos...)
	if len(repos) == 0 {
		if err := workflow.ExecuteActivity(shortCtx, actRef.ResolveTeamRepos, activities.ResolveTeamReposRequest{
			Team: in.Order.Team,
		}).Get(ctx, &repos); err != nil {
			return FleetRolloutResult{}, err
		}
	}
	sort.Strings(repos)

	concurrency := in.Concurrency
	if concurrency <= 0 {
		concurrency = defaultWaveConcurrency
	}
	maxFailPct := in.MaxWaveFailPercent
	if maxFailPct <= 0 {
		maxFailPct = defaultMaxWaveFailPercent
	}
	wipCap := in.MaxOpenHumanReviews
	if wipCap <= 0 {
		wipCap = defaultMaxOpenHumanReviews
	}

	snap := RolloutStateSnapshot{
		RunID:      in.Order.RunID,
		TotalRepos: len(repos),
	}
	if err := workflow.SetQueryHandler(ctx, QueryRolloutState, func() (RolloutStateSnapshot, error) {
		return snap, nil
	}); err != nil {
		return FleetRolloutResult{}, err
	}

	waves := PartitionCanaryWavesByGroup(repos, nil)
	out := FleetRolloutResult{}

	for waveIdx, waveRepos := range waves {
		var flags activities.ControlFlags
		if err := workflow.ExecuteActivity(shortCtx, actRef.CheckControlFlags).Get(ctx, &flags); err != nil {
			return out, err
		}
		if flags.Paused {
			snap.HaltedReason = "factory_paused"
			break
		}

		// Respect per-team human-review WIP cap when escalation could add review load (P0 exempt).
		if in.Order.Priority != converge.PriorityP0Security && (!in.Order.AllowAutoMerge || !in.CodemodOnly) {
			var openReviews int
			if err := workflow.ExecuteActivity(shortCtx, actRef.CountOpenHumanReviews, activities.CountOpenHumanReviewsRequest{
				Team: in.Order.Team,
			}).Get(ctx, &openReviews); err == nil && openReviews >= wipCap {
				snap.HaltedReason = fmt.Sprintf("human_review_wip_cap_reached:%d>=%d", openReviews, wipCap)
				break
			}
		}

		waveResults, waveFailures := runWaveBatch(ctx, in, waveRepos, concurrency)
		for _, r := range waveResults {
			snap.Completed++
			switch r.Outcome {
			case "MERGED":
				snap.Merged++
			case "ESCALATED":
				snap.Escalated++
			case "CANCELLED":
				snap.Cancelled++
			case "FAILED":
				snap.Failed++
			}
			out.Results = append(out.Results, r)
		}
		out.Failures = append(out.Failures, waveFailures...)

		if len(waveRepos) > 0 && (len(waveFailures)*100) > (len(waveRepos)*maxFailPct) && waveIdx < len(waves)-1 {
			snap.HaltedReason = fmt.Sprintf("wave_%d_failure_threshold_exceeded:%d/%d", waveIdx+1, len(waveFailures), len(waveRepos))
			break
		}
	}

	if len(out.Failures) > 0 {
		issueURL, err := "", error(nil)
		err = workflow.ExecuteActivity(shortCtx, actRef.PublishWaveDigest, activities.DigestRequest{
			WaveID:    in.Order.RunID,
			SourceRef: in.Order.SourceRef,
			Team:      in.Order.Team,
			Failures:  out.Failures,
		}).Get(ctx, &issueURL)
		if err == nil {
			out.DigestIssueURL = issueURL
		}
	}

	out.Snapshot = snap
	return out, nil
}

func runWaveBatch(ctx workflow.Context, in FleetRolloutInput, waveRepos []string, concurrency int) ([]RepoTaskResult, []activities.WaveFailureItem) {
	results := make([]RepoTaskResult, 0, len(waveRepos))
	var failures []activities.WaveFailureItem

	for start := 0; start < len(waveRepos); start += concurrency {
		end := start + concurrency
		if end > len(waveRepos) {
			end = len(waveRepos)
		}
		chunk := waveRepos[start:end]

		futures := make([]workflow.ChildWorkflowFuture, len(chunk))
		subOrders := make([]converge.WorkOrder, len(chunk))
		for i, repo := range chunk {
			subOrder := in.Order
			subOrder.RunID = fmt.Sprintf("%s/%d", in.Order.RunID, start+i)
			subOrder.TargetRepos = []string{repo}
			subOrders[i] = subOrder

			cwo := workflow.ChildWorkflowOptions{
				WorkflowID:        subOrder.RunID,
				ParentClosePolicy: enumspb.PARENT_CLOSE_POLICY_REQUEST_CANCEL,
			}
			cCtx := workflow.WithChildOptions(ctx, cwo)
			futures[i] = workflow.ExecuteChildWorkflow(cCtx, RepoTaskWorkflow, RepoTaskInput{
				Order:         subOrder,
				RepoPath:      repo,
				EffectiveTier: converge.AutonomyTier0Automated,
				CodemodOnly:   in.CodemodOnly,
				Command:       in.Command,
				Model:         in.Model,
			})
		}

		for i, fut := range futures {
			var r RepoTaskResult
			if err := fut.Get(ctx, &r); err != nil {
				failures = append(failures, activities.WaveFailureItem{
					RepoPath: chunk[i],
					RunID:    subOrders[i].RunID,
					Reason:   err.Error(),
				})
				results = append(results, RepoTaskResult{
					RunID:    subOrders[i].RunID,
					RepoPath: chunk[i],
					Outcome:  "FAILED",
					Reason:   err.Error(),
				})
				continue
			}
			results = append(results, r)
			if r.Outcome == "FAILED" {
				failures = append(failures, activities.WaveFailureItem{
					RepoPath: chunk[i],
					RunID:    subOrders[i].RunID,
					Reason:   r.Reason,
				})
			}
		}
	}
	return results, failures
}

// PartitionCanaryWavesByGroup splits sorted repos into Wave 1 (1 repo per group),
// Wave 2 (ceil 25% of remaining), and Wave 3 (remainder) using deterministic slice iteration
// so Temporal workflowcheck sees zero map iterations.
func PartitionCanaryWavesByGroup(repos []string, groupOf func(string) string) [][]string {
	n := len(repos)
	if n == 0 {
		return nil
	}
	if n == 1 {
		return [][]string{append([]string(nil), repos...)}
	}
	if groupOf == nil {
		groupOf = path.Dir
	}

	sorted := append([]string(nil), repos...)
	sort.Strings(sorted)

	seenGroups := make([]string, 0, len(sorted))
	wave1 := make([]string, 0, len(sorted))
	remaining := make([]string, 0, len(sorted))

	for _, repo := range sorted {
		grp := groupOf(repo)
		seen := false
		for _, g := range seenGroups {
			if g == grp {
				seen = true
				break
			}
		}
		if !seen {
			seenGroups = append(seenGroups, grp)
			wave1 = append(wave1, repo)
		} else {
			remaining = append(remaining, repo)
		}
	}

	if len(remaining) == 0 {
		return [][]string{wave1}
	}
	w2Count := int(math.Ceil(float64(len(remaining)) * 0.25))
	if w2Count < 1 {
		w2Count = 1
	}
	if w2Count > len(remaining) {
		w2Count = len(remaining)
	}
	waves := [][]string{wave1, remaining[:w2Count]}
	if w2Count < len(remaining) {
		waves = append(waves, remaining[w2Count:])
	}
	return waves
}

// DefaultFactoryRunConcurrency bounds the number of concurrent child RepoTaskWorkflows launched per batch.
const DefaultFactoryRunConcurrency = 6

// FactoryRunInput describes a dependency-ordered multi-repo ExecutionPlan run.
type FactoryRunInput struct {
	Order         converge.WorkOrder    `json:"order"`
	EffectiveTier converge.AutonomyTier `json:"effectiveTier"`
	Steps         []converge.RepoStep   `json:"steps"`
	CodemodOnly   bool                  `json:"codemodOnly"`
	Command       string                `json:"command,omitempty"`
	Model         string                `json:"model,omitempty"`
	Concurrency   int                   `json:"concurrency,omitempty"`
}

// FactoryRunResult summarizes a DAG execution, including cancelled downstream steps if an upstream failed.
type FactoryRunResult struct {
	Snapshot RolloutStateSnapshot `json:"snapshot"`
	Results  []RepoTaskResult     `json:"results"`
}

// FactoryRunWorkflow validates an ExecutionPlan DAG with Kahn's algorithm (failing closed
// with ErrCyclicDependency on any cycle), runs topological levels concurrently, and
// executes CancelBlockedDownstream whenever an upstream dependency fails to converge.
func FactoryRunWorkflow(ctx workflow.Context, in FactoryRunInput) (FactoryRunResult, error) {
	levels, err := converge.ValidateAndSortDAG(in.Steps)
	if err != nil {
		return FactoryRunResult{}, temporal.NewNonRetryableApplicationError(err.Error(), "ERR_INVALID_DAG", err)
	}

	snap := RolloutStateSnapshot{
		RunID:      in.Order.RunID,
		TotalRepos: len(in.Steps),
	}
	if err := workflow.SetQueryHandler(ctx, QueryRolloutState, func() (RolloutStateSnapshot, error) {
		return snap, nil
	}); err != nil {
		return FactoryRunResult{}, err
	}

	actRef := &activities.Activities{}
	shortCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 30 * time.Second,
	})

	repoOutcome := make(map[string]string, len(in.Steps))
	var results []RepoTaskResult
	batchVersion := workflow.GetVersion(ctx, "factory-run-concurrency-batching", workflow.DefaultVersion, 1)

	for _, level := range levels {
		var runnable []converge.RepoStep
		for _, step := range level {
			blocked := false
			for _, dep := range step.DependsOn {
				if out := repoOutcome[dep]; out != "MERGED" {
					blocked = true
					break
				}
			}
			if blocked {
				stepID := fmt.Sprintf("%s/%s", in.Order.RunID, step.RepoPath)
				repoOutcome[step.RepoPath] = "CANCELLED"
				snap.Completed++
				snap.Cancelled++
				_ = workflow.ExecuteActivity(shortCtx, actRef.RecordTraceEvent, converge.TraceEvent{
					Timestamp: workflow.Now(ctx),
					RunID:     stepID,
					Action:    "CancelBlockedDownstream",
					State:     "CANCELLED",
					Repo:      step.RepoPath,
				}).Get(ctx, nil)
				results = append(results, RepoTaskResult{
					RunID:    stepID,
					RepoPath: step.RepoPath,
					Outcome:  "CANCELLED",
					Reason:   "upstream_dependency_not_merged",
				})
				continue
			}
			runnable = append(runnable, step)
		}

		if len(runnable) == 0 {
			continue
		}

		var maxConcurrent int
		if batchVersion == workflow.DefaultVersion {
			// Preserve launch-all command sequence when replaying pre-version histories.
			maxConcurrent = len(runnable)
		} else {
			maxConcurrent = in.Concurrency
			if maxConcurrent <= 0 {
				maxConcurrent = DefaultFactoryRunConcurrency
			}
		}

		for start := 0; start < len(runnable); start += maxConcurrent {
			end := start + maxConcurrent
			if end > len(runnable) {
				end = len(runnable)
			}
			batch := runnable[start:end]

			futures := make([]workflow.ChildWorkflowFuture, len(batch))
			subOrders := make([]converge.WorkOrder, len(batch))
			for i, step := range batch {
				subOrder := in.Order
				subOrder.RunID = fmt.Sprintf("%s/%s", in.Order.RunID, step.RepoPath)
				subOrder.TargetRepos = []string{step.RepoPath}
				subOrders[i] = subOrder

				cwo := workflow.ChildWorkflowOptions{
					WorkflowID:        subOrder.RunID,
					ParentClosePolicy: enumspb.PARENT_CLOSE_POLICY_REQUEST_CANCEL,
				}
				cCtx := workflow.WithChildOptions(ctx, cwo)
				futures[i] = workflow.ExecuteChildWorkflow(cCtx, RepoTaskWorkflow, RepoTaskInput{
					Order:         subOrder,
					RepoPath:      step.RepoPath,
					EffectiveTier: in.EffectiveTier,
					CodemodOnly:   in.CodemodOnly,
					Command:       in.Command,
					Model:         in.Model,
				})
			}

			for i, fut := range futures {
				repo := batch[i].RepoPath
				var r RepoTaskResult
				if err := fut.Get(ctx, &r); err != nil {
					repoOutcome[repo] = "FAILED"
					snap.Completed++
					snap.Failed++
					results = append(results, RepoTaskResult{
						RunID:    subOrders[i].RunID,
						RepoPath: repo,
						Outcome:  "FAILED",
						Reason:   err.Error(),
					})
					continue
				}
				repoOutcome[repo] = r.Outcome
				snap.Completed++
				switch r.Outcome {
				case "MERGED":
					snap.Merged++
				case "ESCALATED":
					snap.Escalated++
				case "CANCELLED":
					snap.Cancelled++
				case "FAILED":
					snap.Failed++
				}
				results = append(results, r)
			}
		}
	}

	return FactoryRunResult{
		Snapshot: snap,
		Results:  results,
	}, nil
}
