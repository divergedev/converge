package workflows

import (
	"fmt"
	"math"
	"path"
	"sort"
	"strings"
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

	extensionHookStartToCloseTimeout    = 5 * time.Second
	extensionHookScheduleToCloseTimeout = 10 * time.Second
	extensionHookMaxAttempts            = 2
)

// extensionHookContext bounds optional extension hook calls so slow or failing
// adapters fall back promptly without stalling wave dispatch or control signals.
func extensionHookContext(ctx workflow.Context) workflow.Context {
	return workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout:    extensionHookStartToCloseTimeout,
		ScheduleToCloseTimeout: extensionHookScheduleToCloseTimeout,
		RetryPolicy: &temporal.RetryPolicy{
			MaximumAttempts: extensionHookMaxAttempts,
		},
	})
}

// FleetRolloutInput configures a staged canary fleet rollout across a team's repositories.
type FleetRolloutInput struct {
	Order               converge.WorkOrder        `json:"order"`
	CodemodOnly         bool                      `json:"codemodOnly"`
	Command             string                    `json:"command,omitempty"`
	Model               string                    `json:"model,omitempty"`
	Concurrency         int                       `json:"concurrency,omitempty"`
	MaxWaveFailPercent  int                       `json:"maxWaveFailPercent,omitempty"`
	MaxOpenHumanReviews int                       `json:"maxOpenHumanReviews,omitempty"`
	TaskQueues          TaskQueues                `json:"taskQueues,omitempty"`
	ChildRouter         *converge.ChildTaskRouter `json:"childRouter,omitempty"`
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
	extCtx := extensionHookContext(ctx)

	if workflow.GetVersion(ctx, "fleet-rollout-data-region", workflow.DefaultVersion, 1) != workflow.DefaultVersion {
		if region := strings.TrimSpace(in.Order.DataRegion); region != "" {
			if err := workflow.ExecuteActivity(shortCtx, actRef.ValidateRepoRegion, activities.ValidateRepoRegionRequest{
				DataRegion: region,
			}).Get(ctx, nil); err != nil {
				return FleetRolloutResult{}, err
			}
		}
	}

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
	hooksEnabled := workflow.GetVersion(ctx, "rollout-extension-hooks-v1", workflow.DefaultVersion, 1) != workflow.DefaultVersion
	wipCap := in.MaxOpenHumanReviews
	if wipCap <= 0 {
		wipCap = defaultMaxOpenHumanReviews
		if hooksEnabled {
			var resolvedCap int
			if err := workflow.ExecuteActivity(extCtx, actRef.ResolveTeamWIPCap, activities.ResolveTeamWIPCapRequest{
				Team: in.Order.Team,
			}).Get(ctx, &resolvedCap); err == nil && resolvedCap > 0 {
				wipCap = resolvedCap
			}
		}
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

	rolloutControlVer := workflow.GetVersion(ctx, "rollout-live-control-v1", workflow.DefaultVersion, 1)
	liveControl := rolloutControlVer != workflow.DefaultVersion
	var (
		rolloutPauseCh  workflow.ReceiveChannel
		rolloutResumeCh workflow.ReceiveChannel
		rolloutAbortCh  workflow.ReceiveChannel
		rolloutAborted  bool
		rolloutFrozen   bool
	)
	if liveControl {
		rolloutPauseCh = workflow.GetSignalChannel(ctx, SignalRolloutPause)
		rolloutResumeCh = workflow.GetSignalChannel(ctx, SignalRolloutResume)
		rolloutAbortCh = workflow.GetSignalChannel(ctx, SignalRolloutAbort)
	}

	waitIfRolloutPaused := func() {
		if !liveControl || !snap.Paused || rolloutAborted {
			return
		}
		for snap.Paused && !rolloutAborted {
			sel := workflow.NewSelector(ctx)
			sel.AddReceive(rolloutResumeCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig RolloutControlSignal
				c.Receive(ctx, &sig)
				snap.Paused = false
			})
			sel.AddReceive(rolloutAbortCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig RolloutControlSignal
				c.Receive(ctx, &sig)
				rolloutAborted = true
				snap.Paused = false
				snap.HaltedReason = "operator_abort"
			})
			sel.AddReceive(rolloutPauseCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig RolloutControlSignal
				c.Receive(ctx, &sig)
				snap.Paused = true
			})
			sel.Select(ctx)
		}
	}

	waves := PartitionCanaryWavesByGroup(repos, nil)
	out := FleetRolloutResult{}

	for waveIdx, waveRepos := range waves {
		if liveControl {
			var sigAbort RolloutControlSignal
			if rolloutAbortCh.ReceiveAsync(&sigAbort) {
				rolloutAborted = true
				snap.HaltedReason = "operator_abort"
				break
			}
			var sigPause RolloutControlSignal
			if rolloutPauseCh.ReceiveAsync(&sigPause) {
				snap.Paused = true
			}
			waitIfRolloutPaused()
			if rolloutAborted {
				break
			}
		}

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

		var (
			waveResults  []RepoTaskResult
			waveFailures []activities.WaveFailureItem
		)
		if !liveControl {
			waveResults, waveFailures = runWaveBatch(ctx, extCtx, actRef, in, waveRepos, concurrency, hooksEnabled)
		} else {
			waveResults, waveFailures = runWaveBatchControlled(ctx, extCtx, actRef, in, waveRepos, concurrency, hooksEnabled, &snap, &rolloutAborted, &rolloutFrozen, rolloutPauseCh, rolloutResumeCh, rolloutAbortCh)
		}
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

		if rolloutAborted {
			break
		}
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

func resolveChildTaskTarget(router *converge.ChildTaskRouter, defaultID string) (workflowType any, workflowID string) {
	workflowType = RepoTaskWorkflow
	workflowID = defaultID
	if router == nil {
		return workflowType, workflowID
	}
	if wt := strings.TrimSpace(router.WorkflowType); wt != "" {
		workflowType = wt
	}
	if prefix := strings.TrimSpace(router.IDPrefix); prefix != "" {
		workflowID = prefix + defaultID
	}
	return workflowType, workflowID
}

func mergePromptContext(parts ...string) string {
	var nonEmpty []string
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			nonEmpty = append(nonEmpty, trimmed)
		}
	}
	return strings.Join(nonEmpty, "\n\n")
}

func runWaveBatch(
	ctx workflow.Context,
	extCtx workflow.Context,
	actRef *activities.Activities,
	in FleetRolloutInput,
	waveRepos []string,
	concurrency int,
	hooksEnabled bool,
) ([]RepoTaskResult, []activities.WaveFailureItem) {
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

			var poolRef string
			if hooksEnabled {
				var selected string
				if err := workflow.ExecuteActivity(extCtx, actRef.SelectSandboxPool, activities.SelectSandboxPoolRequest{
					RepoPath: repo,
				}).Get(ctx, &selected); err == nil {
					poolRef = strings.TrimSpace(selected)
				}
			}

			childType, childID := resolveChildTaskTarget(in.ChildRouter, subOrder.RunID)
			cwo := workflow.ChildWorkflowOptions{
				WorkflowID:        childID,
				ParentClosePolicy: enumspb.PARENT_CLOSE_POLICY_REQUEST_CANCEL,
			}
			cCtx := workflow.WithChildOptions(ctx, cwo)
			futures[i] = workflow.ExecuteChildWorkflow(cCtx, childType, RepoTaskInput{
				Order:          subOrder,
				RepoPath:       repo,
				EffectiveTier:  converge.AutonomyTier0Automated,
				CodemodOnly:    in.CodemodOnly,
				Command:        in.Command,
				Model:          in.Model,
				SandboxPoolRef: poolRef,
				TaskQueues:     in.TaskQueues,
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

func runWaveBatchControlled(
	ctx workflow.Context,
	extCtx workflow.Context,
	actRef *activities.Activities,
	in FleetRolloutInput,
	waveRepos []string,
	concurrency int,
	hooksEnabled bool,
	snap *RolloutStateSnapshot,
	rolloutAborted *bool,
	rolloutFrozen *bool,
	pauseCh, resumeCh, abortCh workflow.ReceiveChannel,
) ([]RepoTaskResult, []activities.WaveFailureItem) {
	results := make([]RepoTaskResult, 0, len(waveRepos))
	var failures []activities.WaveFailureItem

	for start := 0; start < len(waveRepos); start += concurrency {
		for snap.Paused && !*rolloutAborted {
			sel := workflow.NewSelector(ctx)
			sel.AddReceive(resumeCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig RolloutControlSignal
				c.Receive(ctx, &sig)
				snap.Paused = false
				*rolloutFrozen = false
			})
			sel.AddReceive(abortCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig RolloutControlSignal
				c.Receive(ctx, &sig)
				*rolloutAborted = true
				snap.Paused = false
				snap.HaltedReason = "operator_abort"
			})
			sel.Select(ctx)
		}
		if *rolloutAborted {
			break
		}

		end := start + concurrency
		if end > len(waveRepos) {
			end = len(waveRepos)
		}
		chunk := waveRepos[start:end]

		futures := make([]workflow.ChildWorkflowFuture, len(chunk))
		subOrders := make([]converge.WorkOrder, len(chunk))
		childIDs := make([]string, len(chunk))
		settled := make([]bool, len(chunk))
		for i, repo := range chunk {
			subOrder := in.Order
			subOrder.RunID = fmt.Sprintf("%s/%d", in.Order.RunID, start+i)
			subOrder.TargetRepos = []string{repo}
			subOrders[i] = subOrder

			var poolRef string
			if hooksEnabled {
				var selected string
				if err := workflow.ExecuteActivity(extCtx, actRef.SelectSandboxPool, activities.SelectSandboxPoolRequest{
					RepoPath: repo,
				}).Get(ctx, &selected); err == nil {
					poolRef = strings.TrimSpace(selected)
				}
			}

			childType, childID := resolveChildTaskTarget(in.ChildRouter, subOrder.RunID)
			childIDs[i] = childID
			cwo := workflow.ChildWorkflowOptions{
				WorkflowID:        childID,
				ParentClosePolicy: enumspb.PARENT_CLOSE_POLICY_REQUEST_CANCEL,
			}
			cCtx := workflow.WithChildOptions(ctx, cwo)
			futures[i] = workflow.ExecuteChildWorkflow(cCtx, childType, RepoTaskInput{
				Order:          subOrder,
				RepoPath:       repo,
				EffectiveTier:  converge.AutonomyTier0Automated,
				CodemodOnly:    in.CodemodOnly,
				Command:        in.Command,
				Model:          in.Model,
				SandboxPoolRef: poolRef,
				TaskQueues:     in.TaskQueues,
			})
		}

		remaining := len(chunk)
		batchResults := make([]RepoTaskResult, len(chunk))
		batchFailed := make([]bool, len(chunk))
		batchFailReason := make([]string, len(chunk))
		for remaining > 0 {
			sel := workflow.NewSelector(ctx)
			for i := range futures {
				if settled[i] {
					continue
				}
				idx := i
				sel.AddFuture(futures[idx], func(f workflow.Future) {
					settled[idx] = true
					remaining--
					var r RepoTaskResult
					if err := f.Get(ctx, &r); err != nil {
						batchFailed[idx] = true
						batchFailReason[idx] = err.Error()
						batchResults[idx] = RepoTaskResult{
							RunID:    subOrders[idx].RunID,
							RepoPath: chunk[idx],
							Outcome:  "FAILED",
							Reason:   err.Error(),
						}
						return
					}
					batchResults[idx] = r
					if r.Outcome == "FAILED" {
						batchFailed[idx] = true
						batchFailReason[idx] = r.Reason
					}
				})
			}
			sel.AddReceive(pauseCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig RolloutControlSignal
				c.Receive(ctx, &sig)
				snap.Paused = true
				if strings.EqualFold(strings.TrimSpace(sig.Mode), "freeze_all") {
					*rolloutFrozen = true
					for i := range futures {
						if !settled[i] {
							_ = workflow.SignalExternalWorkflow(ctx, childIDs[i], "", SignalTaskPause, PauseSignal{
								Reason: sig.Reason,
								Actor:  sig.Actor,
							}).Get(ctx, nil)
						}
					}
				}
			})
			sel.AddReceive(resumeCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig RolloutControlSignal
				c.Receive(ctx, &sig)
				snap.Paused = false
				if *rolloutFrozen {
					*rolloutFrozen = false
					for i := range futures {
						if !settled[i] {
							_ = workflow.SignalExternalWorkflow(ctx, childIDs[i], "", SignalTaskResume, ResumeSignal{
								Reason: sig.Reason,
								Actor:  sig.Actor,
							}).Get(ctx, nil)
						}
					}
				}
			})
			sel.AddReceive(abortCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig RolloutControlSignal
				c.Receive(ctx, &sig)
				if !*rolloutAborted {
					*rolloutAborted = true
					snap.Paused = false
					snap.HaltedReason = "operator_abort"
					for i := range futures {
						if !settled[i] {
							_ = workflow.SignalExternalWorkflow(ctx, childIDs[i], "", SignalAbort, AbortSignal{
								Reason: sig.Reason,
								Actor:  sig.Actor,
							}).Get(ctx, nil)
						}
					}
				}
			})
			sel.Select(ctx)
		}

		for i := range chunk {
			results = append(results, batchResults[i])
			if batchFailed[i] {
				failures = append(failures, activities.WaveFailureItem{
					RepoPath: chunk[i],
					RunID:    subOrders[i].RunID,
					Reason:   batchFailReason[i],
				})
			}
		}
		if *rolloutAborted {
			break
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
	Order              converge.WorkOrder        `json:"order"`
	EffectiveTier      converge.AutonomyTier     `json:"effectiveTier"`
	Steps              []converge.RepoStep       `json:"steps"`
	CodemodOnly        bool                      `json:"codemodOnly"`
	Command            string                    `json:"command,omitempty"`
	Model              string                    `json:"model,omitempty"`
	Concurrency        int                       `json:"concurrency,omitempty"`
	TrainMode          string                    `json:"trainMode,omitempty"`
	StepPromptContexts map[string]string         `json:"stepPromptContexts,omitempty"`
	TaskQueues         TaskQueues                `json:"taskQueues,omitempty"`
	ChildRouter        *converge.ChildTaskRouter `json:"childRouter,omitempty"`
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
	extCtx := extensionHookContext(ctx)

	if workflow.GetVersion(ctx, "factory-run-data-region", workflow.DefaultVersion, 1) != workflow.DefaultVersion {
		if region := strings.TrimSpace(in.Order.DataRegion); region != "" {
			if err := workflow.ExecuteActivity(shortCtx, actRef.ValidateRepoRegion, activities.ValidateRepoRegionRequest{
				DataRegion: region,
			}).Get(ctx, nil); err != nil {
				return FactoryRunResult{}, err
			}
		}
	}

	repoOutcome := make(map[string]string, len(in.Steps))
	repoChangeRef := make(map[string]string, len(in.Steps))
	repoHeadSHA := make(map[string]string, len(in.Steps))
	downstreamPromptContexts := make(map[string]string, len(in.Steps))
	var results []RepoTaskResult
	batchVersion := workflow.GetVersion(ctx, "factory-run-concurrency-batching", workflow.DefaultVersion, 1)
	draftTrainVersion := workflow.GetVersion(ctx, "factory-run-draft-train", workflow.DefaultVersion, 1)
	rolloutControlVer := workflow.GetVersion(ctx, "rollout-live-control-v1", workflow.DefaultVersion, 1)
	liveControl := rolloutControlVer != workflow.DefaultVersion
	hooksEnabled := workflow.GetVersion(ctx, "rollout-extension-hooks-v1", workflow.DefaultVersion, 1) != workflow.DefaultVersion
	var (
		rolloutPauseCh  workflow.ReceiveChannel
		rolloutResumeCh workflow.ReceiveChannel
		rolloutAbortCh  workflow.ReceiveChannel
		rolloutAborted  bool
		rolloutFrozen   bool
	)
	if liveControl {
		rolloutPauseCh = workflow.GetSignalChannel(ctx, SignalRolloutPause)
		rolloutResumeCh = workflow.GetSignalChannel(ctx, SignalRolloutResume)
		rolloutAbortCh = workflow.GetSignalChannel(ctx, SignalRolloutAbort)
	}

	markStaleUpstream := func(repo string) {
		for _, existing := range snap.StaleUpstreamRepos {
			if existing == repo {
				return
			}
		}
		snap.StaleUpstreamRepos = append(snap.StaleUpstreamRepos, repo)
		sort.Strings(snap.StaleUpstreamRepos)
	}

	waitIfFactoryPaused := func() {
		if !liveControl || !snap.Paused || rolloutAborted {
			return
		}
		if hooksEnabled {
			_ = workflow.ExecuteActivity(extCtx, actRef.TrainOnPause, converge.TrainStepHookRequest{
				RunID:      in.Order.RunID,
				Team:       in.Order.Team,
				TrainMode:  in.TrainMode,
				Completed:  snap.Completed,
				Failed:     snap.Failed,
				Cancelled:  snap.Cancelled,
				TotalRepos: snap.TotalRepos,
			}).Get(ctx, nil)
		}
		for snap.Paused && !rolloutAborted {
			sel := workflow.NewSelector(ctx)
			sel.AddReceive(rolloutResumeCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig RolloutControlSignal
				c.Receive(ctx, &sig)
				snap.Paused = false
				rolloutFrozen = false
			})
			sel.AddReceive(rolloutAbortCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig RolloutControlSignal
				c.Receive(ctx, &sig)
				rolloutAborted = true
				snap.Paused = false
				snap.HaltedReason = "operator_abort"
			})
			sel.AddReceive(rolloutPauseCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig RolloutControlSignal
				c.Receive(ctx, &sig)
				snap.Paused = true
			})
			sel.Select(ctx)
		}
	}

	for _, level := range levels {
		if rolloutAborted {
			break
		}
		var runnable []converge.RepoStep
		for _, step := range level {
			blocked := false
			for _, dep := range step.DependsOn {
				out := repoOutcome[dep]
				if draftTrainVersion == workflow.DefaultVersion {
					if out != "MERGED" {
						blocked = true
						break
					}
					continue
				}
				if !isUpstreamStepSatisfied(in.TrainMode, out, repoChangeRef[dep]) {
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
			if liveControl {
				var sigAbort RolloutControlSignal
				if rolloutAbortCh.ReceiveAsync(&sigAbort) {
					rolloutAborted = true
					snap.HaltedReason = "operator_abort"
					break
				}
				var sigPause RolloutControlSignal
				if rolloutPauseCh.ReceiveAsync(&sigPause) {
					snap.Paused = true
				}
				waitIfFactoryPaused()
				if rolloutAborted {
					break
				}
			}

			end := start + maxConcurrent
			if end > len(runnable) {
				end = len(runnable)
			}
			batch := runnable[start:end]

			futures := make([]workflow.ChildWorkflowFuture, len(batch))
			subOrders := make([]converge.WorkOrder, len(batch))
			childIDs := make([]string, len(batch))
			upstreamSnapshot := make(map[string]map[string]string, len(batch))
			for i, step := range batch {
				subOrder := in.Order
				subOrder.RunID = fmt.Sprintf("%s/%s", in.Order.RunID, step.RepoPath)
				subOrder.TargetRepos = []string{step.RepoPath}
				subOrders[i] = subOrder
				if in.TrainMode == "draft_train" && len(step.DependsOn) > 0 {
					depSHAs := make(map[string]string, len(step.DependsOn))
					for _, dep := range step.DependsOn {
						depSHAs[dep] = repoHeadSHA[dep]
					}
					upstreamSnapshot[step.RepoPath] = depSHAs
				}

				var dependsOnChanges []string
				var extraPromptContext string
				if draftTrainVersion != workflow.DefaultVersion {
					dependsOnChanges = buildDependsOnChanges(step.DependsOn, repoChangeRef)
					extraPromptContext = in.StepPromptContexts[step.RepoPath]
				}
				var poolRef string
				if hooksEnabled {
					sortedDeps := append([]string(nil), step.DependsOn...)
					sort.Strings(sortedDeps)
					promptParts := []string{extraPromptContext}
					for _, dep := range sortedDeps {
						if propagated := downstreamPromptContexts[dep]; propagated != "" {
							promptParts = append(promptParts, propagated)
						}
					}
					extraPromptContext = mergePromptContext(promptParts...)

					var selected string
					if err := workflow.ExecuteActivity(extCtx, actRef.SelectSandboxPool, activities.SelectSandboxPoolRequest{
						RepoPath: step.RepoPath,
						BaseSHA:  repoHeadSHA[step.RepoPath],
					}).Get(ctx, &selected); err == nil {
						poolRef = strings.TrimSpace(selected)
					}

					var beforeRes converge.TrainStepHookResult
					if err := workflow.ExecuteActivity(extCtx, actRef.TrainBeforeStep, converge.TrainStepHookRequest{
						RunID:         subOrder.RunID,
						Team:          in.Order.Team,
						RepoPath:      step.RepoPath,
						TrainMode:     in.TrainMode,
						DependsOn:     sortedDeps,
						PromptContext: extraPromptContext,
						Completed:     snap.Completed,
						Failed:        snap.Failed,
						Cancelled:     snap.Cancelled,
						TotalRepos:    snap.TotalRepos,
					}).Get(ctx, &beforeRes); err == nil {
						extraPromptContext = mergePromptContext(extraPromptContext, beforeRes.ExtraPromptContext)
						if overridePool := strings.TrimSpace(beforeRes.SandboxPoolRef); overridePool != "" {
							poolRef = overridePool
						}
					}
				}

				childType, childID := resolveChildTaskTarget(in.ChildRouter, subOrder.RunID)
				childIDs[i] = childID
				cwo := workflow.ChildWorkflowOptions{
					WorkflowID:        childID,
					ParentClosePolicy: enumspb.PARENT_CLOSE_POLICY_REQUEST_CANCEL,
				}
				cCtx := workflow.WithChildOptions(ctx, cwo)
				futures[i] = workflow.ExecuteChildWorkflow(cCtx, childType, RepoTaskInput{
					Order:              subOrder,
					RepoPath:           step.RepoPath,
					EffectiveTier:      in.EffectiveTier,
					CodemodOnly:        in.CodemodOnly,
					Command:            in.Command,
					Model:              in.Model,
					SandboxPoolRef:     poolRef,
					DependsOnChanges:   dependsOnChanges,
					ExtraPromptContext: extraPromptContext,
					TaskQueues:         in.TaskQueues,
				})
			}

			recordChild := func(idx int, r RepoTaskResult, childErr error) {
				repo := batch[idx].RepoPath
				callAfterStep := func(outcome, changeID, headSHA, reason string) {
					if !hooksEnabled {
						return
					}
					sortedDeps := append([]string(nil), batch[idx].DependsOn...)
					sort.Strings(sortedDeps)
					var afterRes converge.TrainStepHookResult
					if err := workflow.ExecuteActivity(extCtx, actRef.TrainAfterStep, converge.TrainStepHookRequest{
						RunID:      subOrders[idx].RunID,
						Team:       in.Order.Team,
						RepoPath:   repo,
						TrainMode:  in.TrainMode,
						DependsOn:  sortedDeps,
						Outcome:    outcome,
						ChangeID:   changeID,
						HeadSHA:    headSHA,
						Reason:     reason,
						Completed:  snap.Completed,
						Failed:     snap.Failed,
						Cancelled:  snap.Cancelled,
						TotalRepos: snap.TotalRepos,
					}).Get(ctx, &afterRes); err == nil {
						if propagated := strings.TrimSpace(afterRes.DownstreamPromptContext); propagated != "" {
							downstreamPromptContexts[repo] = propagated
						}
					}
				}
				if childErr != nil {
					repoOutcome[repo] = "FAILED"
					snap.Completed++
					snap.Failed++
					results = append(results, RepoTaskResult{
						RunID:    subOrders[idx].RunID,
						RepoPath: repo,
						Outcome:  "FAILED",
						Reason:   childErr.Error(),
					})
					callAfterStep("FAILED", "", "", childErr.Error())
					return
				}
				repoOutcome[repo] = r.Outcome
				if prevSHA, had := repoHeadSHA[repo]; had && r.HeadSHA != "" && prevSHA != "" && prevSHA != r.HeadSHA {
					for _, st := range in.Steps {
						for _, dep := range st.DependsOn {
							if dep == repo {
								markStaleUpstream(st.RepoPath)
							}
						}
					}
				}
				if r.HeadSHA != "" {
					repoHeadSHA[repo] = r.HeadSHA
				}
				if depSHAs, ok := upstreamSnapshot[repo]; ok {
					for dep, snapSHA := range depSHAs {
						if liveSHA := repoHeadSHA[dep]; liveSHA != "" && snapSHA != "" && liveSHA != snapSHA {
							markStaleUpstream(repo)
						}
					}
				}
				if changeID := strings.TrimSpace(r.ChangeID); changeID != "" {
					if strings.Contains(changeID, "!") {
						repoChangeRef[repo] = changeID
					} else {
						repoChangeRef[repo] = fmt.Sprintf("%s!%s", repo, changeID)
					}
				}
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
				callAfterStep(r.Outcome, r.ChangeID, r.HeadSHA, r.Reason)
			}

			if !liveControl {
				for i, fut := range futures {
					var r RepoTaskResult
					childErr := fut.Get(ctx, &r)
					recordChild(i, r, childErr)
				}
				continue
			}

			settled := make([]bool, len(batch))
			batchResults := make([]RepoTaskResult, len(batch))
			batchErrs := make([]error, len(batch))
			remaining := len(batch)
			for remaining > 0 {
				sel := workflow.NewSelector(ctx)
				for i := range futures {
					if settled[i] {
						continue
					}
					idx := i
					sel.AddFuture(futures[idx], func(f workflow.Future) {
						settled[idx] = true
						remaining--
						var r RepoTaskResult
						err := f.Get(ctx, &r)
						batchResults[idx] = r
						batchErrs[idx] = err
					})
				}
				sel.AddReceive(rolloutPauseCh, func(c workflow.ReceiveChannel, _ bool) {
					var sig RolloutControlSignal
					c.Receive(ctx, &sig)
					snap.Paused = true
					if strings.EqualFold(strings.TrimSpace(sig.Mode), "freeze_all") {
						rolloutFrozen = true
						for i := range futures {
							if !settled[i] {
								_ = workflow.SignalExternalWorkflow(ctx, childIDs[i], "", SignalTaskPause, PauseSignal{
									Reason: sig.Reason,
									Actor:  sig.Actor,
								}).Get(ctx, nil)
							}
						}
					}
				})
				sel.AddReceive(rolloutResumeCh, func(c workflow.ReceiveChannel, _ bool) {
					var sig RolloutControlSignal
					c.Receive(ctx, &sig)
					snap.Paused = false
					if rolloutFrozen {
						rolloutFrozen = false
						for i := range futures {
							if !settled[i] {
								_ = workflow.SignalExternalWorkflow(ctx, childIDs[i], "", SignalTaskResume, ResumeSignal{
									Reason: sig.Reason,
									Actor:  sig.Actor,
								}).Get(ctx, nil)
							}
						}
					}
				})
				sel.AddReceive(rolloutAbortCh, func(c workflow.ReceiveChannel, _ bool) {
					var sig RolloutControlSignal
					c.Receive(ctx, &sig)
					if !rolloutAborted {
						rolloutAborted = true
						snap.Paused = false
						snap.HaltedReason = "operator_abort"
						for i := range futures {
							if !settled[i] {
								_ = workflow.SignalExternalWorkflow(ctx, childIDs[i], "", SignalAbort, AbortSignal{
									Reason: sig.Reason,
									Actor:  sig.Actor,
								}).Get(ctx, nil)
							}
						}
					}
				})
				sel.Select(ctx)
			}
			for i := range batch {
				recordChild(i, batchResults[i], batchErrs[i])
			}
			if rolloutAborted {
				break
			}
		}
	}

	if hooksEnabled {
		_ = workflow.ExecuteActivity(extCtx, actRef.TrainOnComplete, converge.TrainStepHookRequest{
			RunID:      in.Order.RunID,
			Team:       in.Order.Team,
			TrainMode:  in.TrainMode,
			Reason:     snap.HaltedReason,
			Completed:  snap.Completed,
			Failed:     snap.Failed,
			Cancelled:  snap.Cancelled,
			TotalRepos: snap.TotalRepos,
		}).Get(ctx, nil)
	}

	return FactoryRunResult{
		Snapshot: snap,
		Results:  results,
	}, nil
}

func isUpstreamStepSatisfied(trainMode, outcome, changeRef string) bool {
	if outcome == "MERGED" {
		return true
	}
	if trainMode == "draft_train" && outcome == "ESCALATED" && changeRef != "" {
		return true
	}
	return false
}

func buildDependsOnChanges(dependsOn []string, repoChangeRef map[string]string) []string {
	if len(dependsOn) == 0 {
		return nil
	}
	deps := append([]string(nil), dependsOn...)
	sort.Strings(deps)
	var refs []string
	for _, dep := range deps {
		if ref := repoChangeRef[dep]; ref != "" {
			refs = append(refs, ref)
		}
	}
	return refs
}
