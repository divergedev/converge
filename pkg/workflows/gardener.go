package workflows

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
)

const (
	defaultGardenerBotLabel           = "converge"
	defaultGardenerMaxMRs             = 2
	defaultGardenerTeamWIPCap         = 3
	defaultGardenerMinAcceptPct       = 60
	defaultGardenerMinSamplesForPause = 3
	defaultGardenerBudgetCents        = 250
	defaultGardenerLookbackDays       = 14
	defaultGardenerMinSamples         = 20
)

// EntropyGardenerInput configures one scheduled flake-repair gardener pass for a team.
type EntropyGardenerInput struct {
	RunIDPrefix        string     `json:"runIdPrefix"`
	Team               string     `json:"team"`
	BotLabel           string     `json:"botLabel,omitempty"`
	DataRegion         string     `json:"dataRegion,omitempty"`
	Environment        string     `json:"environment,omitempty"`
	TenantID           string     `json:"tenantId,omitempty"`
	Model              string     `json:"model,omitempty"`
	ReviewerIDs        []string   `json:"reviewerIds,omitempty"`
	MaxGardenerMRs     int        `json:"maxGardenerMrs,omitempty"`
	TeamWIPCap         int        `json:"teamWipCap,omitempty"`
	MinAcceptPct       int        `json:"minAcceptPct,omitempty"`
	MinSamplesForPause int        `json:"minSamplesForPause,omitempty"`
	BudgetCentsUSD     int        `json:"budgetCentsUsd,omitempty"`
	LookbackDays       int        `json:"lookbackDays,omitempty"`
	MinSamples         int        `json:"minSamples,omitempty"`
	TaskQueues         TaskQueues `json:"taskQueues,omitempty"`
	HardBlockedPatterns []string  `json:"hardBlockedPatterns,omitempty"`
}

// EntropyGardenerResult summarizes one completed gardener pass.
type EntropyGardenerResult struct {
	Team       string           `json:"team"`
	Paused     bool             `json:"paused,omitempty"`
	Reason     string           `json:"reason,omitempty"`
	Slack      int              `json:"slack"`
	Dispatched int              `json:"dispatched"`
	Outcomes   []RepoTaskResult `json:"outcomes,omitempty"`
}

// EntropyGardenerWorkflow enforces WIP and acceptance-floor governance, deterministically
// selects top flaky test candidates, launches child RepoTaskWorkflows (P3, flake_quarantine,
// AllowAutoMerge=false), awaits all children, and stamps both botLabel and converge::gardener
// on opened change requests.
func EntropyGardenerWorkflow(ctx workflow.Context, in EntropyGardenerInput) (EntropyGardenerResult, error) {
	actRef := &activities.Activities{}
	shortCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 30 * time.Second,
		RetryPolicy: &temporal.RetryPolicy{
			InitialInterval:    time.Second,
			BackoffCoefficient: 2.0,
			MaximumAttempts:    3,
		},
	})
	vcsOpts := workflow.ActivityOptions{
		StartToCloseTimeout: 30 * time.Second,
		RetryPolicy: &temporal.RetryPolicy{
			InitialInterval:    time.Second,
			BackoffCoefficient: 2.0,
			MaximumAttempts:    3,
		},
	}
	if tq := strings.TrimSpace(in.TaskQueues.VCS); tq != "" {
		vcsOpts.TaskQueue = tq
	}
	vcsCtx := workflow.WithActivityOptions(ctx, vcsOpts)

	botLabel := strings.TrimSpace(in.BotLabel)
	if botLabel == "" {
		botLabel = defaultGardenerBotLabel
	}
	maxGardener := in.MaxGardenerMRs
	if maxGardener <= 0 {
		maxGardener = defaultGardenerMaxMRs
	}
	minAcceptPct := in.MinAcceptPct
	if minAcceptPct <= 0 {
		minAcceptPct = defaultGardenerMinAcceptPct
	}
	minSamplesForPause := in.MinSamplesForPause
	if minSamplesForPause <= 0 {
		minSamplesForPause = defaultGardenerMinSamplesForPause
	}
	budgetCents := in.BudgetCentsUSD
	if budgetCents <= 0 {
		budgetCents = defaultGardenerBudgetCents
	}
	lookbackDays := in.LookbackDays
	if lookbackDays <= 0 {
		lookbackDays = defaultGardenerLookbackDays
	}
	minSamples := in.MinSamples
	if minSamples <= 0 {
		minSamples = defaultGardenerMinSamples
	}
	prefix := strings.TrimSpace(in.RunIDPrefix)
	if prefix == "" {
		prefix = fmt.Sprintf("gardener-%s", strings.TrimSpace(in.Team))
	}

	out := EntropyGardenerResult{Team: in.Team}

	var flags activities.ControlFlags
	if err := workflow.ExecuteActivity(shortCtx, actRef.CheckControlFlags).Get(ctx, &flags); err != nil {
		return out, err
	}
	if flags.Paused {
		out.Paused = true
		out.Reason = "factory_paused"
		return out, nil
	}

	var stats activities.GardenerAcceptanceStats
	if err := workflow.ExecuteActivity(shortCtx, actRef.GetGardenerAcceptanceStats, activities.GetGardenerAcceptanceStatsRequest{
		Team:         in.Team,
		LookbackDays: lookbackDays,
	}).Get(ctx, &stats); err != nil {
		return out, err
	}
	totalSamples := stats.Accepted + stats.Rejected
	if totalSamples >= minSamplesForPause && stats.Accepted*100 < minAcceptPct*totalSamples {
		out.Paused = true
		out.Reason = "below_acceptance_floor"
		return out, nil
	}

	var openGardener int
	if err := workflow.ExecuteActivity(shortCtx, actRef.CountOpenGardenerMRs, activities.CountOpenGardenerMRsRequest{
		Team:     in.Team,
		BotLabel: botLabel,
	}).Get(ctx, &openGardener); err != nil {
		return out, err
	}

	wipCap := in.TeamWIPCap
	if wipCap <= 0 {
		var resolved int
		if err := workflow.ExecuteActivity(shortCtx, actRef.ResolveTeamWIPCap, activities.ResolveTeamWIPCapRequest{
			Team: in.Team,
		}).Get(ctx, &resolved); err == nil && resolved > 0 {
			wipCap = resolved
		} else {
			wipCap = defaultGardenerTeamWIPCap
		}
	}

	var openHumanReviews int
	if err := workflow.ExecuteActivity(shortCtx, actRef.CountOpenHumanReviews, activities.CountOpenHumanReviewsRequest{
		Team: in.Team,
	}).Get(ctx, &openHumanReviews); err != nil {
		return out, err
	}

	gardenerSlack := maxGardener - openGardener
	teamSlack := wipCap - openHumanReviews
	slack := min(gardenerSlack, teamSlack)
	if slack <= 0 {
		out.Slack = 0
		out.Reason = "wip_cap_reached"
		return out, nil
	}
	out.Slack = slack

	var candidates []activities.FlakeCandidate
	if err := workflow.ExecuteActivity(shortCtx, actRef.DetectFlakes, activities.DetectFlakesRequest{
		Team:         in.Team,
		DataRegion:   in.DataRegion,
		LookbackDays: lookbackDays,
		MinSamples:   minSamples,
	}).Get(ctx, &candidates); err != nil {
		return out, err
	}
	if len(candidates) == 0 {
		out.Reason = "no_flakes_detected"
		return out, nil
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].FlakeRateBps != candidates[j].FlakeRateBps {
			return candidates[i].FlakeRateBps > candidates[j].FlakeRateBps
		}
		if candidates[i].RepoPath != candidates[j].RepoPath {
			return candidates[i].RepoPath < candidates[j].RepoPath
		}
		return candidates[i].TestID < candidates[j].TestID
	})

	limit := min(slack, len(candidates))
	selected := candidates[:limit]
	type pendingChild struct {
		cand   activities.FlakeCandidate
		future workflow.ChildWorkflowFuture
	}
	pending := make([]pendingChild, 0, len(selected))
	for i, c := range selected {
		runID := fmt.Sprintf("%s-%d", prefix, i+1)
		childOpts := workflow.ChildWorkflowOptions{
			WorkflowID:        runID,
			ParentClosePolicy: 0, // default terminate/wait; awaited explicitly below
		}
		childCtx := workflow.WithChildOptions(ctx, childOpts)
		childIn := RepoTaskInput{
			Order: converge.WorkOrder{
				RunID:             runID,
				Kind:              converge.WorkOrderKindFlakeQuarantine,
				Tier:              converge.AutonomyTier1Scoped,
				Priority:          converge.PriorityP3Backlog,
				Team:              in.Team,
				TargetRepos:       []string{c.RepoPath},
				IntentSummary:     fmt.Sprintf("Repair flaky test %s", c.TestID),
				BudgetCentsUSD:    budgetCents,
				MaxRepairAttempts: 1,
				AllowAutoMerge:    false,
				DataRegion:        in.DataRegion,
				Environment:       in.Environment,
				TenantID:          in.TenantID,
			},
			RepoPath:            c.RepoPath,
			EffectiveTier:       converge.AutonomyTier1Scoped,
			Command:             fmt.Sprintf("Diagnose and fix root-cause non-determinism in flaky test %q (suite %q); never skip or delete tests.", c.TestID, c.TestSuite),
			Model:               in.Model,
			ReviewerIDs:         in.ReviewerIDs,
			TaskQueues:          in.TaskQueues,
			HardBlockedPatterns: in.HardBlockedPatterns,
		}
		pending = append(pending, pendingChild{
			cand:   c,
			future: workflow.ExecuteChildWorkflow(childCtx, RepoTaskWorkflow, childIn),
		})
	}
	out.Dispatched = len(pending)

	labels := []string{botLabel}
	if botLabel != activities.GardenerLabel {
		labels = append(labels, activities.GardenerLabel)
	}
	for _, p := range pending {
		var childRes RepoTaskResult
		if err := p.future.Get(ctx, &childRes); err != nil {
			out.Outcomes = append(out.Outcomes, RepoTaskResult{
				RepoPath: p.cand.RepoPath,
				Outcome:  "FAILED",
				Reason:   err.Error(),
			})
			continue
		}
		if strings.TrimSpace(childRes.ChangeID) != "" {
			_ = workflow.ExecuteActivity(vcsCtx, actRef.AddChangeLabels, activities.AddChangeLabelsRequest{
				RepoPath: p.cand.RepoPath,
				ChangeID: childRes.ChangeID,
				Labels:   labels,
			}).Get(ctx, nil)
		}
		out.Outcomes = append(out.Outcomes, childRes)
	}
	return out, nil
}
