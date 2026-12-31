package workflows

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/index"
	"github.com/divergedev/converge/pkg/intake"
	"github.com/divergedev/converge/pkg/intake/dependabot"
	"github.com/divergedev/converge/pkg/intake/renovate"
)

// ExternalTriageInput configures an ExternalTriageWorkflow sweep across repositories.
type ExternalTriageInput struct {
	RunID              string                `json:"runId,omitempty"`
	Groups             []string              `json:"groups,omitempty"`
	Authors            []string              `json:"authors"`
	Team                       string                `json:"team,omitempty"`
	DataRegion                 string                `json:"dataRegion,omitempty"`
	DefaultTier                converge.AutonomyTier `json:"defaultTier,omitempty"`
	ReevaluateCooldown         time.Duration         `json:"reevaluateCooldown,omitempty"`
	EnableShadowReconciliation bool                  `json:"enableShadowReconciliation,omitempty"`
	TaskQueues                 TaskQueues            `json:"taskQueues,omitempty"`
}

// TriageItemResult records the triage action taken for a single external PR/MR.
type TriageItemResult struct {
	RepoPath   string            `json:"repoPath"`
	ChangeID   string            `json:"changeId"`
	WorkflowID string            `json:"workflowId"`
	Priority   converge.Priority `json:"priority"`
	Action     string            `json:"action"` // STARTED | SIGNALED | SKIPPED_DEDUP | SKIPPED_POLICY | DEFERRED
	Reason     string            `json:"reason,omitempty"`
}

// ExternalTriageResult summarizes a triage sweep across open external changes.
type ExternalTriageResult struct {
	Scanned       int                `json:"scanned"`
	Started       int                `json:"started"`
	Signaled      int                `json:"signaled"`
	SkippedDedup  int                `json:"skippedDedup"`
	SkippedPolicy int                `json:"skippedPolicy,omitempty"`
	Deferred      int                `json:"deferred"`
	Items         []TriageItemResult `json:"items,omitempty"`
}

type classifiedExternalChange struct {
	change   converge.ExternalChange
	proposal intake.Proposal
}

// ExternalTriageWorkflow discovers open external PRs/MRs, classifies them with
// intake parsers, sorts per-repo by priority, deduplicates via RunIndex
// (LastEvaluatedHeadSHA + ReevaluateAfter), defers lower-priority sibling MRs,
// and dispatches AdoptChangeWorkflow runs.
func ExternalTriageWorkflow(ctx workflow.Context, in ExternalTriageInput) (ExternalTriageResult, error) {
	var res ExternalTriageResult
	cooldown := in.ReevaluateCooldown
	if cooldown <= 0 {
		cooldown = defaultDeferredReevaluate
	}
	now := workflow.Now(ctx).UTC()
	shadowNoHOL := workflow.GetVersion(ctx, "triage-shadow-no-hol-block", workflow.DefaultVersion, 1) == 1
	reevalOnUnpauseOrGrad := workflow.GetVersion(ctx, "triage-reeval-unpause-and-graduation", workflow.DefaultVersion, 1) == 1
	recordTriageMetrics := workflow.GetVersion(ctx, "triage-record-metrics", workflow.DefaultVersion, 1) == 1
	triageVerifyOnly := workflow.GetVersion(ctx, "triage-verify-only-v1", workflow.DefaultVersion, 1) == 1
	triageHeadInvalidate := workflow.GetVersion(ctx, "triage-head-invalidate-v1", workflow.DefaultVersion, 1) == 1

	var actRef *activities.Activities
	shortCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 30 * time.Second,
		RetryPolicy:         &temporal.RetryPolicy{MaximumAttempts: 3},
	})
	vcsOpts := workflow.ActivityOptions{
		StartToCloseTimeout: 2 * time.Minute,
		RetryPolicy:         &temporal.RetryPolicy{MaximumAttempts: 3},
	}
	if tq := strings.TrimSpace(in.TaskQueues.VCS); tq != "" {
		vcsOpts.TaskQueue = tq
	}
	vcsCtx := workflow.WithActivityOptions(ctx, vcsOpts)

	var changes []converge.ExternalChange
	if err := workflow.ExecuteActivity(vcsCtx, actRef.ListOpenExternalChanges, activities.ListOpenExternalChangesRequest{
		Groups:  in.Groups,
		Authors: in.Authors,
	}).Get(ctx, &changes); err != nil {
		return res, err
	}
	res.Scanned = len(changes)
	byRepo := make(map[string][]classifiedExternalChange)
	for _, ch := range changes {
		repo := strings.TrimSpace(ch.RepoPath)
		if repo == "" || strings.TrimSpace(ch.ChangeID) == "" {
			continue
		}
		byRepo[repo] = append(byRepo[repo], classifiedExternalChange{
			change:   ch,
			proposal: classifyExternalChange(ch),
		})
	}

	repos := make([]string, 0, len(byRepo))
	for r := range byRepo {
		repos = append(repos, r)
	}
	sort.Strings(repos)

	var (
		checkedFlags    bool
		controlFlags    activities.ControlFlags
		controlFlagsErr error
		openChanges     []activities.OpenChangeRef
	)
	getControlFlags := func() (activities.ControlFlags, error) {
		if !checkedFlags {
			checkedFlags = true
			controlFlagsErr = workflow.ExecuteActivity(shortCtx, actRef.CheckControlFlags).Get(ctx, &controlFlags)
		}
		return controlFlags, controlFlagsErr
	}

	for _, repo := range repos {
		items := byRepo[repo]
		sort.SliceStable(items, func(i, j int) bool {
			pi := items[i].proposal.Priority
			pj := items[j].proposal.Priority
			if pi != pj {
				return pi < pj
			}
			return compareChangeID(items[i].change.ChangeID, items[j].change.ChangeID)
		})

		var policy converge.RepoPolicy
		policyErr := workflow.ExecuteActivity(shortCtx, actRef.ResolveRepoPolicy, activities.ResolveRepoPolicyRequest{
			RepoPath: repo,
		}).Get(ctx, &policy)
		var skipReason string
		allowVerifyOnly := triageVerifyOnly && policy.AllowExternalVerifyOnly
		switch {
		case policyErr != nil:
			skipReason = "policy_resolve_error"
		case policy.HighAssuranceExcluded && !allowVerifyOnly:
			skipReason = "high_assurance_excluded"
		case !policy.AllowExternalAutoMerge && !allowVerifyOnly:
			skipReason = "external_auto_merge_disabled"
		}
		if skipReason != "" {
			res.SkippedPolicy += len(items)
			for _, item := range items {
				res.Items = append(res.Items, TriageItemResult{
					RepoPath:   item.change.RepoPath,
					ChangeID:   item.change.ChangeID,
					WorkflowID: AdoptChangeWorkflowID(item.change.RepoPath, item.change.ChangeID),
					Priority:   item.proposal.Priority,
					Action:     "SKIPPED_POLICY",
					Reason:     skipReason,
				})
			}
			continue
		}

		verifyOnly := triageVerifyOnly && (policy.HighAssuranceExcluded || !policy.AllowExternalAutoMerge)
		for _, item := range items {
			openChanges = append(openChanges, activities.OpenChangeRef{
				RepoPath: item.change.RepoPath,
				ChangeID: item.change.ChangeID,
			})
		}
		serializeRepo := (!shadowNoHOL || !policy.ExternalShadowMode) && !verifyOnly
		effectiveTeam := strings.TrimSpace(in.Team)
		if effectiveTeam == "" {
			effectiveTeam = strings.TrimSpace(policy.Team)
		}
		higherActive := false
		for _, item := range items {
			ch := item.change
			wfID := AdoptChangeWorkflowID(ch.RepoPath, ch.ChangeID)

			var dedup activities.ExternalDedupState
			if err := workflow.ExecuteActivity(shortCtx, actRef.LookupExternalDedupState, activities.LookupExternalDedupStateRequest{
				RepoPath: ch.RepoPath,
				ChangeID: ch.ChangeID,
			}).Get(ctx, &dedup); err != nil {
				return res, err
			}

			if isActiveAdoptionState(dedup.State) {
				if serializeRepo {
					higherActive = true
				}
				if dedup.LastEvaluatedHeadSHA != "" && !strings.EqualFold(dedup.LastEvaluatedHeadSHA, ch.HeadSHA) {
					_ = workflow.SignalExternalWorkflow(ctx, wfID, "", SignalHeadAdvanced, HeadAdvancedSignal{
						NewHeadSHA: ch.HeadSHA,
						NewBaseSHA: ch.BaseSHA,
					}).Get(ctx, nil)
					res.Signaled++
					res.Items = append(res.Items, TriageItemResult{
						RepoPath:   ch.RepoPath,
						ChangeID:   ch.ChangeID,
						WorkflowID: wfID,
						Priority:   item.proposal.Priority,
						Action:     "SIGNALED",
						Reason:     "head_advanced",
					})
					continue
				}
				res.SkippedDedup++
				res.Items = append(res.Items, TriageItemResult{
					RepoPath:   ch.RepoPath,
					ChangeID:   ch.ChangeID,
					WorkflowID: wfID,
					Priority:   item.proposal.Priority,
					Action:     "SKIPPED_DEDUP",
					Reason:     "already_active",
				})
				continue
			}

			// Skip unchanged completed evaluations until ReevaluateAfter expires,
			// unless the repo graduated from shadow->live or an auto_merge_paused /
			// factory_paused escalation can now proceed because control flags are unpaused.
			if dedup.Exists &&
				strings.EqualFold(strings.TrimSpace(dedup.LastEvaluatedHeadSHA), strings.TrimSpace(ch.HeadSHA)) &&
				(dedup.ReevaluateAfter == nil || now.Before(*dedup.ReevaluateAfter)) {
				skip := true
				skipReason := "head_already_evaluated"
				if reevalOnUnpauseOrGrad && !policy.ExternalShadowMode {
					switch {
					case strings.EqualFold(strings.TrimSpace(dedup.State), "SHADOW_EVALUATED"):
						skip = false
					case isPausedEscalationReason(dedup.ReasonCode):
						flags, err := getControlFlags()
						switch {
						case err != nil:
							skipReason = "control_flags_error"
						case flags.Paused || flags.AutoMergePaused:
							skipReason = "still_paused"
						default:
							skip = false
						}
					}
				}
				if skip {
					res.SkippedDedup++
					res.Items = append(res.Items, TriageItemResult{
						RepoPath:   ch.RepoPath,
						ChangeID:   ch.ChangeID,
						WorkflowID: wfID,
						Priority:   item.proposal.Priority,
						Action:     "SKIPPED_DEDUP",
						Reason:     skipReason,
					})
					continue
				}
			}

			// If a previously completed evaluation is superseded by a new head SHA, immediately
			// clear stale human_merge_ready alerts and labels before deferring or starting adoption.
			if triageHeadInvalidate &&
				dedup.Exists &&
				strings.TrimSpace(dedup.LastEvaluatedHeadSHA) != "" &&
				!strings.EqualFold(strings.TrimSpace(dedup.LastEvaluatedHeadSHA), strings.TrimSpace(ch.HeadSHA)) {
				_ = workflow.ExecuteActivity(shortCtx, actRef.ResolveChangeAlerts, activities.ResolveChangeAlertsRequest{
					DataRegion: in.DataRegion,
					RepoPath:   ch.RepoPath,
					ChangeID:   ch.ChangeID,
					Reason:     "head_advanced",
					Now:        now,
				}).Get(shortCtx, nil)
				if prefix := strings.TrimSpace(policy.ExternalEscalationLabelPrefix); prefix != "" && !policy.ExternalShadowMode {
					_ = workflow.ExecuteActivity(vcsCtx, actRef.SyncChangeReasonLabels, activities.SyncChangeReasonLabelsRequest{
						RepoPath:      ch.RepoPath,
						ChangeID:      ch.ChangeID,
						Prefix:        prefix,
						CurrentLabels: ch.Labels,
						ActiveLabel:   "",
					}).Get(vcsCtx, nil)
				}
			}

			// Defer lower-priority sibling MRs when a higher-priority MR is active in the same repo.
			if higherActive {
				reeval := now.Add(cooldown)
				_ = workflow.ExecuteActivity(shortCtx, actRef.UpsertRunSnapshot, index.RunRecord{
					WorkflowID:           wfID,
					RunID:                wfID,
					Kind:                 "adopt_external_change",
					DataRegion:           in.DataRegion,
					Team:                 effectiveTeam,
					RepoPath:             ch.RepoPath,
					Visibility:           "team_scoped",
					Priority:             fmt.Sprintf("%d", item.proposal.Priority),
					State:                "DEFERRED",
					Outcome:              "DEFERRED",
					ReasonCode:           "prerequisite_mr_pending",
					ChangeID:             ch.ChangeID,
					ChangeURL:            ch.WebURL,
					HeadSHA:              ch.HeadSHA,
					Actor:                ch.Author,
					Origin:               string(converge.OriginExternal),
					LastEvaluatedHeadSHA: ch.HeadSHA,
					ReevaluateAfter:      &reeval,
					UpdatedAt:            now,
				}).Get(shortCtx, nil)
				res.Deferred++
				res.Items = append(res.Items, TriageItemResult{
					RepoPath:   ch.RepoPath,
					ChangeID:   ch.ChangeID,
					WorkflowID: wfID,
					Priority:   item.proposal.Priority,
					Action:     "DEFERRED",
					Reason:     "prerequisite_mr_pending",
				})
				continue
			}

			if serializeRepo {
				higherActive = true
			}
			childCtx := workflow.WithChildOptions(ctx, workflow.ChildWorkflowOptions{
				WorkflowID:            wfID,
				ParentClosePolicy:     enumspb.PARENT_CLOSE_POLICY_ABANDON,
				WorkflowIDReusePolicy: enumspb.WORKFLOW_ID_REUSE_POLICY_ALLOW_DUPLICATE,
			})
			childInput := AdoptChangeInput{
				RepoPath:      ch.RepoPath,
				ChangeID:      ch.ChangeID,
				Title:         ch.Title,
				Description:   ch.Description,
				SourceBranch:  ch.SourceBranch,
				TargetBranch:  ch.TargetBranch,
				BaseSHA:       ch.BaseSHA,
				HeadSHA:       ch.HeadSHA,
				Author:        ch.Author,
				CommitAuthors: ch.CommitAuthors,
				Labels:        ch.Labels,
				WebURL:        ch.WebURL,
				EffectiveTier: in.DefaultTier,
				VerifyOnly:    verifyOnly,
				TaskQueues:    in.TaskQueues,
				Order: converge.WorkOrder{
					RunID:          wfID,
					Tier:           in.DefaultTier,
					Priority:       item.proposal.Priority,
					Team:           effectiveTeam,
					TargetRepos:    []string{ch.RepoPath},
					AllowAutoMerge: !verifyOnly,
					DataRegion:     in.DataRegion,
				},
			}
			fut := workflow.ExecuteChildWorkflow(childCtx, AdoptChangeWorkflow, childInput)
			var exec workflow.Execution
			if err := fut.GetChildWorkflowExecution().Get(ctx, &exec); err != nil {
				// If a concurrent triage already started this MR workflow, signal head advance instead.
				_ = workflow.SignalExternalWorkflow(ctx, wfID, "", SignalHeadAdvanced, HeadAdvancedSignal{
					NewHeadSHA: ch.HeadSHA,
					NewBaseSHA: ch.BaseSHA,
				}).Get(ctx, nil)
				res.Signaled++
				res.Items = append(res.Items, TriageItemResult{
					RepoPath:   ch.RepoPath,
					ChangeID:   ch.ChangeID,
					WorkflowID: wfID,
					Priority:   item.proposal.Priority,
					Action:     "SIGNALED",
					Reason:     "already_started",
				})
				continue
			}
			res.Started++
			res.Items = append(res.Items, TriageItemResult{
				RepoPath:   ch.RepoPath,
				ChangeID:   ch.ChangeID,
				WorkflowID: wfID,
				Priority:   item.proposal.Priority,
				Action:     "STARTED",
			})
		}
	}
	if in.EnableShadowReconciliation {
		var cal activities.ReconcileShadowDecisionsResult
		_ = workflow.ExecuteActivity(shortCtx, actRef.ReconcileShadowDecisions, activities.ReconcileShadowDecisionsRequest{}).Get(ctx, &cal)
	}
	if triageVerifyOnly {
		var unseen []activities.OpenChangeRef
		_ = workflow.ExecuteActivity(shortCtx, actRef.ListUnseenExternalAlertChanges, activities.ListUnseenAlertChangesRequest{
			DataRegion:  in.DataRegion,
			Groups:      in.Groups,
			OpenChanges: openChanges,
		}).Get(shortCtx, &unseen)
		if len(unseen) > 0 {
			var closed []activities.ClosedChangeRef
			_ = workflow.ExecuteActivity(vcsCtx, actRef.CheckExternalChangesState, activities.CheckExternalChangesStateRequest{
				Changes: unseen,
			}).Get(vcsCtx, &closed)
			if len(closed) > 0 {
				_ = workflow.ExecuteActivity(shortCtx, actRef.ReconcileClosedExternalAlerts, activities.ReconcileClosedExternalAlertsRequest{
					DataRegion:      in.DataRegion,
					ConfirmedClosed: closed,
					Now:             now,
				}).Get(shortCtx, nil)
			}
		}
	}
	if recordTriageMetrics {
		_ = workflow.ExecuteActivity(shortCtx, actRef.RecordExternalTriageMetrics, activities.RecordExternalTriageMetricsRequest{
			Scanned:  res.Scanned,
			Started:  res.Started,
			Deferred: res.Deferred,
		}).Get(shortCtx, nil)
	}
	return res, nil
}

func classifyExternalChange(ch converge.ExternalChange) intake.Proposal {
	lowerAuthor := strings.ToLower(strings.TrimSpace(ch.Author))
	lowerBranch := strings.ToLower(strings.TrimSpace(ch.SourceBranch))
	if strings.Contains(lowerAuthor, "dependabot") || strings.HasPrefix(lowerBranch, "dependabot/") {
		return dependabot.Parse(ch.Title, ch.SourceBranch, ch.Labels, ch.Description)
	}
	if strings.Contains(lowerAuthor, "renovate") || strings.HasPrefix(lowerBranch, "renovate/") {
		return renovate.Parse(ch.Title, ch.SourceBranch, ch.Labels, ch.Description)
	}
	return intake.Proposal{
		Provider:   "external",
		UpdateType: "unknown",
		Priority:   converge.PriorityP2Product,
	}
}

func compareChangeID(a, b string) bool {
	ai, errA := strconv.Atoi(strings.TrimSpace(a))
	bi, errB := strconv.Atoi(strings.TrimSpace(b))
	if errA == nil && errB == nil {
		return ai < bi
	}
	return a < b
}

func isPausedEscalationReason(reason string) bool {
	switch strings.ToLower(strings.TrimSpace(reason)) {
	case "auto_merge_paused", "factory_paused":
		return true
	default:
		return false
	}
}

func isActiveAdoptionState(state string) bool {
	switch strings.ToUpper(strings.TrimSpace(state)) {
	case "PUBLISHED", "INSPECTING", "WAITING_CI", "JUDGING", "MERGING", "REBASING", "PAUSED":
		return true
	default:
		return false
	}
}
