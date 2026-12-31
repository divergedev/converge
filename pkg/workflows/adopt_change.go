package workflows

import (
	"fmt"
	"strings"
	"time"

	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/index"
)

const (
	defaultAdoptPollInterval     = 2 * time.Minute
	defaultAdoptMaxWait          = 24 * time.Hour
	defaultAdoptMaxWaitV2        = time.Hour
	defaultAdoptMaxRebases       = 3
	defaultAdoptMergeableTimeout = 30 * time.Second
	defaultExternalManagedLabel  = "converge-managed"
	defaultDeferredReevaluate    = 15 * time.Minute
	humanGateReevaluateInterval  = 12 * time.Hour
)

// AdoptChangeInput configures a zero-sandbox AdoptChangeWorkflow execution for an external PR/MR.
type AdoptChangeInput struct {
	RepoPath               string                `json:"repoPath"`
	ChangeID               string                `json:"changeId"`
	Title                  string                `json:"title,omitempty"`
	Description            string                `json:"description,omitempty"`
	SourceBranch           string                `json:"sourceBranch,omitempty"`
	TargetBranch           string                `json:"targetBranch,omitempty"`
	BaseSHA                string                `json:"baseSha"`
	HeadSHA                string                `json:"headSha"`
	Author                 string                `json:"author,omitempty"`
	CommitAuthors          []string              `json:"commitAuthors,omitempty"`
	Labels                 []string              `json:"labels,omitempty"`
	ChangedFiles           []string              `json:"changedFiles,omitempty"`
	WebURL                 string                `json:"webUrl,omitempty"`
	EffectiveTier          converge.AutonomyTier `json:"effectiveTier"`
	Order                  converge.WorkOrder    `json:"order"`
	PollInterval           time.Duration         `json:"pollInterval,omitempty"`
	MaxWait                time.Duration         `json:"maxWait,omitempty"`
	MaxRebases             int                   `json:"maxRebases,omitempty"`
	MergeableTimeout       time.Duration         `json:"mergeableTimeout,omitempty"`
	ExtraProtectedPatterns []string              `json:"extraProtectedPatterns,omitempty"`
	LiveControlEnabled     bool                  `json:"liveControlEnabled,omitempty"`
	VerifyOnly             bool                  `json:"verifyOnly,omitempty"`
	MaxPauseDuration       time.Duration         `json:"maxPauseDuration,omitempty"`
	TaskQueues             TaskQueues            `json:"taskQueues,omitempty"`
	Metadata               map[string]string     `json:"metadata,omitempty"`
}

// AdoptChangeResult summarizes the terminal outcome of an AdoptChangeWorkflow run.
type AdoptChangeResult struct {
	RunID           string               `json:"runId"`
	RepoPath        string               `json:"repoPath"`
	ChangeID        string               `json:"changeId"`
	Outcome         string               `json:"outcome"` // MERGED | SHADOW_EVALUATED | ESCALATED | DEFERRED | CANCELLED
	ShadowDecision  string               `json:"shadowDecision,omitempty"`
	HeadSHA         string               `json:"headSha"`
	Reason          string               `json:"reason"`
	ProofsVerified  bool                 `json:"proofsVerified,omitempty"`
	Rebases         int                  `json:"rebases,omitempty"`
	ReevaluateAfter *time.Time           `json:"reevaluateAfter,omitempty"`
	Proof           converge.ProofBundle `json:"proof"`
}

// AdoptChangeWorkflowID returns the canonical MR-keyed deterministic workflow ID.
// It intentionally excludes headSHA so rebases and pushes converge on one workflow.
func AdoptChangeWorkflowID(repoPath, changeID string) string {
	sanitized := sanitizeWorkflowIDSegment(repoPath)
	return fmt.Sprintf("adopt-%s-mr-%s", sanitized, strings.TrimSpace(changeID))
}

func sanitizeWorkflowIDSegment(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	prevDash := false
	for _, r := range s {
		isAlnum := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		if isAlnum || r == '_' {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "repo"
	}
	return out
}

// AdoptChangeWorkflow adopts an open external PR/MR with zero sandboxes, executes
// composable ProofVerifiers, enforces the TLA+-verified EvaluateAutoMerge fence,
// and supports shadow mode calibration, CAS rebasing, and SHA-pinned atomic merge.
func AdoptChangeWorkflow(ctx workflow.Context, in AdoptChangeInput) (AdoptChangeResult, error) {
	pollInterval := in.PollInterval
	if pollInterval <= 0 {
		pollInterval = defaultAdoptPollInterval
	}
	explicitWaitTimeout := workflow.GetVersion(ctx, "adopt-explicit-wait-timeout", workflow.DefaultVersion, 1) == 1
	verifyOnlyV1 := workflow.GetVersion(ctx, "adopt-verify-only-human-gate-v1", workflow.DefaultVersion, 1) == 1
	maxWait := in.MaxWait
	if maxWait <= 0 {
		if explicitWaitTimeout {
			maxWait = defaultAdoptMaxWaitV2
		} else {
			maxWait = defaultAdoptMaxWait
		}
	}
	maxRebases := in.MaxRebases
	if maxRebases <= 0 {
		maxRebases = defaultAdoptMaxRebases
	}
	mergeableTimeout := in.MergeableTimeout
	if mergeableTimeout <= 0 {
		mergeableTimeout = defaultAdoptMergeableTimeout
	}
	maxPause := in.MaxPauseDuration
	if maxPause <= 0 {
		maxPause = defaultMaxPauseDuration
	}

	var actRef *activities.Activities
	shortCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 30 * time.Second,
		RetryPolicy:         &temporal.RetryPolicy{MaximumAttempts: 3},
	})
	vcsOpts := workflow.ActivityOptions{
		StartToCloseTimeout: 2 * time.Minute,
		RetryPolicy:         &temporal.RetryPolicy{MaximumAttempts: 5},
	}
	verifyOpts := workflow.ActivityOptions{
		StartToCloseTimeout: 5 * time.Minute,
		RetryPolicy:         &temporal.RetryPolicy{MaximumAttempts: 3},
	}
	if tq := strings.TrimSpace(in.TaskQueues.VCS); tq != "" {
		vcsOpts.TaskQueue = tq
		verifyOpts.TaskQueue = tq
	}
	vcsCtx := workflow.WithActivityOptions(ctx, vcsOpts)
	verifyCtx := workflow.WithActivityOptions(ctx, verifyOpts)

	runID := strings.TrimSpace(in.Order.RunID)
	if runID == "" {
		runID = AdoptChangeWorkflowID(in.RepoPath, in.ChangeID)
	}
	wfID := workflow.GetInfo(ctx).WorkflowExecution.ID
	if wfID == "" {
		wfID = runID
	}

	headSHA := strings.TrimSpace(in.HeadSHA)
	baseSHA := strings.TrimSpace(in.BaseSHA)
	commitAuthors := append([]string(nil), in.CommitAuthors...)
	changedFiles := append([]string(nil), in.ChangedFiles...)

	var (
		stateVersion        int64
		ciPassed            bool
		ciFailed            bool
		ciSourceSHA         string
		ciDiagnostic        string
		hasReview           bool
		reviewDecision      converge.ReviewDecision
		lastVerdictSeq      int64
		seenIdempotencyKeys = make(map[string]struct{})
		leaseWaiterSeq      uint64
		rebases             int
	)

	headAdvCh := workflow.GetSignalChannel(ctx, SignalHeadAdvanced)
	ciCh := workflow.GetSignalChannel(ctx, SignalCIResult)
	reviewCh := workflow.GetSignalChannel(ctx, SignalReviewVerdict)
	abortCh := workflow.GetSignalChannel(ctx, SignalAbort)
	pauseCh := workflow.GetSignalChannel(ctx, SignalTaskPause)
	resumeCh := workflow.GetSignalChannel(ctx, SignalTaskResume)

	emitTrace := func(action, state string, epoch uint64) {
		_ = workflow.ExecuteActivity(shortCtx, actRef.RecordTraceEvent, converge.TraceEvent{
			Timestamp: workflow.Now(ctx).UTC(),
			RunID:     runID,
			Repo:      in.RepoPath,
			Action:    action,
			State:     state,
			Epoch:     epoch,
		}).Get(shortCtx, nil)
	}

	upsertIndexWithProofs := func(state, outcome, reason string, reeval *time.Time, proofsVerified bool) {
		stateVersion++
		if err := workflow.ExecuteActivity(shortCtx, actRef.UpsertRunSnapshot, index.RunRecord{
			WorkflowID:           wfID,
			RunID:                runID,
			MissionID:            in.Order.MissionID,
			Kind:                 "adopt_external_change",
			DataRegion:           in.Order.DataRegion,
			Team:                 in.Order.Team,
			Environment:          in.Order.Environment,
			TenantID:             in.Order.TenantID,
			RepoPath:             in.RepoPath,
			Visibility:           "team_scoped",
			Tier:                 fmt.Sprintf("%d", in.EffectiveTier),
			Priority:             fmt.Sprintf("%d", in.Order.Priority),
			State:                state,
			Outcome:              outcome,
			ReasonCode:           reason,
			ChangeID:             in.ChangeID,
			ChangeURL:            in.WebURL,
			HeadSHA:              headSHA,
			CISourceSHA:          ciSourceSHA,
			ProofsVerified:       proofsVerified,
			MergeConfidence:      reviewDecision.MergeConfidence,
			Actor:                in.Author,
			Origin:               string(converge.OriginExternal),
			LastEvaluatedHeadSHA: headSHA,
			ReevaluateAfter:      reeval,
			StateVersion:         stateVersion,
			UpdatedAt:            workflow.Now(ctx).UTC(),
		}).Get(shortCtx, nil); err != nil {
			workflow.GetLogger(ctx).Warn("UpsertRunSnapshot failed",
				"workflow_id", wfID, "state", state, "outcome", outcome, "error", err)
		}
	}
	upsertIndex := func(state, outcome, reason string, reeval *time.Time) {
		upsertIndexWithProofs(state, outcome, reason, reeval, false)
	}

	archiveAudit := func(outcome, reason string, proof converge.ProofBundle) {
		_ = workflow.ExecuteActivity(shortCtx, actRef.RecordAudit, activities.AuditRecord{
			Timestamp:  workflow.Now(ctx).UTC(),
			Order:      in.Order,
			Proof:      proof,
			Outcome:    outcome,
			ChangeID:   in.ChangeID,
			Reason:     reason,
			ReasonCode: reason,
			DataRegion: in.Order.DataRegion,
			Actor:      in.Author,
		}).Get(shortCtx, nil)
	}

	postReceipt := func(outcome, reason string, proofs []converge.CriterionProof) {
		body := activities.FormatExternalReceipt(runID, outcome, headSHA, reason, proofs)
		_ = workflow.ExecuteActivity(vcsCtx, actRef.UpsertStickyReceipt, activities.UpsertStickyReceiptRequest{
			RepoPath: in.RepoPath,
			ChangeID: in.ChangeID,
			Marker:   activities.DefaultReceiptMarker,
			Body:     body,
		}).Get(vcsCtx, nil)
	}

	resolveChangeAlerts := func(reason string) {
		if !verifyOnlyV1 {
			return
		}
		_ = workflow.ExecuteActivity(shortCtx, actRef.ResolveChangeAlerts, activities.ResolveChangeAlertsRequest{
			DataRegion: in.Order.DataRegion,
			RepoPath:   in.RepoPath,
			ChangeID:   in.ChangeID,
			Reason:     reason,
			Now:        workflow.Now(ctx).UTC(),
		}).Get(shortCtx, nil)
	}

	invalidateForNewHead := func(newHead, newBase string) {
		if h := strings.TrimSpace(newHead); h != "" {
			headSHA = h
		}
		if b := strings.TrimSpace(newBase); b != "" {
			baseSHA = b
		}
		ciPassed = false
		ciFailed = false
		ciSourceSHA = ""
		ciDiagnostic = ""
		hasReview = false
		reviewDecision = converge.ReviewDecision{}
		resolveChangeAlerts("head_advanced")
	}

	applyReviewSignal := func(sig ReviewVerdictSignal) (applied bool) {
		next := sig.Decision
		seq := sig.VerdictSeq
		if seq == 0 {
			seq = next.VerdictSeq
		}
		idemKey := strings.TrimSpace(sig.IdempotencyKey)
		if idemKey == "" {
			idemKey = strings.TrimSpace(next.IdempotencyKey)
		}
		if idemKey != "" {
			if _, dup := seenIdempotencyKeys[idemKey]; dup {
				return false
			}
		}
		if !strings.EqualFold(strings.TrimSpace(next.ApprovedSHA), headSHA) || strings.TrimSpace(next.ApprovedSHA) == "" {
			return false
		}
		if seq > 0 && seq <= lastVerdictSeq {
			return false
		}
		if next.MergeConfidence == 0 && sig.PreserveConfidence &&
			reviewDecision.MergeConfidence > 0 &&
			strings.EqualFold(strings.TrimSpace(reviewDecision.ApprovedSHA), strings.TrimSpace(next.ApprovedSHA)) {
			next.MergeConfidence = reviewDecision.MergeConfidence
			next.TruncatedDiff = reviewDecision.TruncatedDiff
		}
		if seq > 0 {
			next.VerdictSeq = seq
			lastVerdictSeq = seq
		}
		if idemKey != "" {
			next.IdempotencyKey = idemKey
			seenIdempotencyKeys[idemKey] = struct{}{}
		}
		reviewDecision = next
		hasReview = true
		return true
	}

	drainControlSignalsBeforeMerge := func() (action string, reason string) {
		if in.LiveControlEnabled {
			var sigAbort AbortSignal
			if abortCh.ReceiveAsync(&sigAbort) {
				r := strings.TrimSpace(sigAbort.Reason)
				if r == "" {
					r = "operator_abort"
				}
				return "abort", r
			}
			var sigPause PauseSignal
			if pauseCh.ReceiveAsync(&sigPause) {
				r := strings.TrimSpace(sigPause.Reason)
				if r == "" {
					r = "operator_pause"
				}
				return "pause", r
			}
		}
		for {
			var sigHead HeadAdvancedSignal
			if !headAdvCh.ReceiveAsync(&sigHead) {
				break
			}
			if newH := strings.TrimSpace(sigHead.NewHeadSHA); newH != "" && !strings.EqualFold(newH, headSHA) {
				invalidateForNewHead(newH, sigHead.NewBaseSHA)
				return "head_advanced", "head_advanced_before_merge"
			}
		}
		anyReviewApplied := false
		for {
			var sigRev ReviewVerdictSignal
			if !reviewCh.ReceiveAsync(&sigRev) {
				break
			}
			if applyReviewSignal(sigRev) {
				anyReviewApplied = true
			}
		}
		if anyReviewApplied && reviewDecision.Verdict != converge.VerdictApproved {
			return "review_rejected", fmt.Sprintf("late_review_verdict:%s", reviewDecision.Verdict)
		}
		return "", ""
	}

	waitWhilePaused := func(fromState, reason string) (aborted bool, abortReason string) {
		emitTrace("PauseRun", "PAUSED", 0)
		upsertIndex("PAUSED", "", reason, nil)
		timerCtx, cancel := workflow.WithCancel(ctx)
		defer cancel()
		pauseTimer := workflow.NewTimer(timerCtx, maxPause)
		resumed := false
		for !resumed && !aborted {
			sel := workflow.NewSelector(ctx)
			sel.AddReceive(resumeCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig ResumeSignal
				c.Receive(ctx, &sig)
				resumed = true
			})
			sel.AddReceive(abortCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig AbortSignal
				c.Receive(ctx, &sig)
				aborted = true
				abortReason = strings.TrimSpace(sig.Reason)
				if abortReason == "" {
					abortReason = "operator_abort"
				}
			})
			sel.AddFuture(pauseTimer, func(f workflow.Future) {
				if f.Get(ctx, nil) == nil {
					aborted = true
					abortReason = "pause_timeout"
				}
			})
			sel.Select(ctx)
		}
		if aborted {
			emitTrace("PauseTimeoutCancel", "CANCELLED", 0)
			return true, abortReason
		}
		emitTrace("ResumeRun", fromState, 0)
		return false, ""
	}

	leaseWFID := LeaseWorkflowID(in.RepoPath)
	releaseLeaseAttempt := func(epoch uint64, acquireID string, waiterSeq uint64) {
		disconnCtx, cancel := workflow.NewDisconnectedContext(ctx)
		defer cancel()
		_ = workflow.SignalExternalWorkflow(disconnCtx, leaseWFID, "", SignalReleaseLease, LeaseReleaseSignal{
			RequesterWorkflowID: wfID,
			Epoch:               epoch,
			AcquireID:           acquireID,
			WaiterSeq:           waiterSeq,
		}).Get(disconnCtx, nil)
	}
	acquireLease := func(purpose string) (uint64, error) {
		if err := workflow.ExecuteActivity(shortCtx, actRef.EnsureRepoLease, activities.EnsureRepoLeaseRequest{
			RepoPath:        in.RepoPath,
			LeaseWorkflowID: leaseWFID,
		}).Get(shortCtx, nil); err != nil {
			return 0, err
		}
		leaseWaiterSeq++
		waiterSeq := leaseWaiterSeq
		acquireID := fmt.Sprintf("%s:%d", runID, waiterSeq)
		if err := workflow.SignalExternalWorkflow(ctx, leaseWFID, "", SignalAcquireLease, LeaseAcquireSignal{
			RequesterWorkflowID: wfID,
			Priority:            in.Order.Priority,
			Purpose:             purpose,
			AcquireID:           acquireID,
			WaiterSeq:           waiterSeq,
		}).Get(ctx, nil); err != nil {
			return 0, err
		}
		grantCh := workflow.GetSignalChannel(ctx, SignalLeaseGranted)
		useLeaseTimeoutV1 := workflow.GetVersion(ctx, "adopt-change-lease-timeout-v1", workflow.DefaultVersion, 1) != workflow.DefaultVersion
		var (
			timerCtx    workflow.Context
			cancelTimer workflow.CancelFunc
			timer       workflow.Future
			grant       LeaseGrant
			gotGrant    bool
			aborted     bool
			timedOut    bool
		)
		if useLeaseTimeoutV1 {
			timerCtx, cancelTimer = workflow.WithCancel(ctx)
			defer cancelTimer()
			timer = workflow.NewTimer(timerCtx, 2*time.Minute)
		}
		for !gotGrant && !aborted && !timedOut {
			sel := workflow.NewSelector(ctx)
			sel.AddReceive(grantCh, func(c workflow.ReceiveChannel, _ bool) {
				var candidate LeaseGrant
				c.Receive(ctx, &candidate)
				if useLeaseTimeoutV1 {
					if (candidate.AcquireID != "" && candidate.AcquireID != acquireID) ||
						(candidate.WaiterSeq != 0 && candidate.WaiterSeq != waiterSeq) {
						return
					}
				}
				grant = candidate
				gotGrant = true
			})
			sel.AddReceive(abortCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig AbortSignal
				c.Receive(ctx, &sig)
				aborted = true
			})
			if useLeaseTimeoutV1 {
				sel.AddFuture(timer, func(f workflow.Future) {
					if f.Get(ctx, nil) == nil {
						timedOut = true
					}
				})
			}
			sel.AddReceive(ctx.Done(), func(c workflow.ReceiveChannel, _ bool) {
				c.Receive(ctx, nil)
				aborted = true
			})
			sel.Select(ctx)
		}
		if aborted {
			if useLeaseTimeoutV1 {
				releaseLeaseAttempt(0, acquireID, waiterSeq)
			}
			return 0, fmt.Errorf("operator_abort")
		}
		if timedOut {
			releaseLeaseAttempt(0, acquireID, waiterSeq)
			return 0, fmt.Errorf("lease_acquire_timeout")
		}
		return grant.Epoch, nil
	}
	releaseLease := func(epoch uint64) {
		releaseLeaseAttempt(epoch, "", 0)
	}

	// 1. Validate residency & resolve policy.
	if err := workflow.ExecuteActivity(shortCtx, actRef.ValidateRepoRegion, activities.ValidateRepoRegionRequest{
		RepoPath:   in.RepoPath,
		DataRegion: in.Order.DataRegion,
	}).Get(ctx, nil); err != nil {
		return AdoptChangeResult{}, err
	}

	var policy converge.RepoPolicy
	if err := workflow.ExecuteActivity(shortCtx, actRef.ResolveRepoPolicy, activities.ResolveRepoPolicyRequest{
		RepoPath: in.RepoPath,
	}).Get(ctx, &policy); err != nil {
		return AdoptChangeResult{}, err
	}
	allowVerifyOnly := verifyOnlyV1 && policy.AllowExternalVerifyOnly
	if policy.HighAssuranceExcluded && !allowVerifyOnly {
		return AdoptChangeResult{
			RunID:    runID,
			RepoPath: in.RepoPath,
			ChangeID: in.ChangeID,
			Outcome:  "CANCELLED",
			HeadSHA:  headSHA,
			Reason:   "high_assurance_excluded",
		}, nil
	}
	if !policy.AllowExternalAutoMerge && !allowVerifyOnly {
		return AdoptChangeResult{
			RunID:    runID,
			RepoPath: in.RepoPath,
			ChangeID: in.ChangeID,
			Outcome:  "CANCELLED",
			HeadSHA:  headSHA,
			Reason:   "external_auto_merge_disabled",
		}, nil
	}
	isVerifyOnly := verifyOnlyV1 && (in.VerifyOnly || policy.HighAssuranceExcluded || !policy.AllowExternalAutoMerge)

	emitTrace("AdoptExternalMR", "PUBLISHED", 0)
	upsertIndex("PUBLISHED", "", "", nil)

	syncReasonLabels := workflow.GetVersion(ctx, "adopt-escalation-reason-labels", workflow.DefaultVersion, 1) == 1
	finalizeExternalOutcomeWithProofs := func(outcome, reason string, proofsVerified bool) {
		if !syncReasonLabels || policy.ExternalShadowMode {
			return
		}
		if prefix := strings.TrimSpace(policy.ExternalEscalationLabelPrefix); prefix != "" {
			activeLabel := ""
			if outcome == "ESCALATED" {
				activeLabel = converge.EscalationReasonLabel(prefix, reason)
			}
			_ = workflow.ExecuteActivity(vcsCtx, actRef.SyncChangeReasonLabels, activities.SyncChangeReasonLabelsRequest{
				RepoPath:      in.RepoPath,
				ChangeID:      in.ChangeID,
				Prefix:        prefix,
				CurrentLabels: in.Labels,
				ActiveLabel:   activeLabel,
			}).Get(vcsCtx, nil)
		}
		_ = workflow.ExecuteActivity(shortCtx, actRef.RecordExternalOutcomeMetric, activities.RecordExternalOutcomeRequest{
			Outcome: outcome,
			Reason:  reason,
		}).Get(shortCtx, nil)
		if outcome == "ESCALATED" && in.Order.Priority == converge.PriorityP0Security {
			team := strings.TrimSpace(in.Order.Team)
			if team == "" {
				team = strings.TrimSpace(policy.Team)
			}
			_ = workflow.ExecuteActivity(shortCtx, actRef.SendImmediateEscalation, activities.ImmediateEscalationRequest{
				WorkflowID:     wfID,
				DataRegion:     in.Order.DataRegion,
				Team:           team,
				RepoPath:       in.RepoPath,
				ChangeID:       in.ChangeID,
				ChangeURL:      in.WebURL,
				HeadSHA:        headSHA,
				Origin:         string(converge.OriginExternal),
				Priority:       fmt.Sprintf("%d", in.Order.Priority),
				ReasonCode:     reason,
				ProofsVerified: proofsVerified,
				Timestamp:      workflow.Now(ctx).UTC(),
			}).Get(shortCtx, nil)
		}
	}
	finalizeExternalOutcome := func(outcome, reason string) {
		finalizeExternalOutcomeWithProofs(outcome, reason, false)
	}

	if !policy.ExternalShadowMode {
		managedLabel := strings.TrimSpace(policy.ExternalManagedLabel)
		if managedLabel == "" {
			managedLabel = defaultExternalManagedLabel
		}
		_ = workflow.ExecuteActivity(vcsCtx, actRef.AddChangeLabels, activities.AddChangeLabelsRequest{
			RepoPath: in.RepoPath,
			ChangeID: in.ChangeID,
			Labels:   []string{managedLabel},
		}).Get(vcsCtx, nil)
	}

adoptLoop:
	for {
		if workflow.GetVersion(ctx, "adopt-hydrate-external-change", workflow.DefaultVersion, 1) == 1 {
			var details converge.ExternalChangeDetails
			if err := workflow.ExecuteActivity(vcsCtx, actRef.HydrateExternalChange, activities.HydrateExternalChangeRequest{
				RepoPath: in.RepoPath,
				ChangeID: in.ChangeID,
			}).Get(ctx, &details); err != nil {
				return AdoptChangeResult{}, err
			}
			if headSHA == "" && strings.TrimSpace(details.HeadSHA) != "" {
				headSHA = strings.TrimSpace(details.HeadSHA)
			}
			if strings.TrimSpace(details.BaseSHA) != "" {
				baseSHA = strings.TrimSpace(details.BaseSHA)
			}
			if len(details.CommitAuthors) > 0 {
				commitAuthors = details.CommitAuthors
			}
			if len(details.ChangedFiles) > 0 {
				changedFiles = details.ChangedFiles
			}
		}

		// 2. Build ProofBundle strictly using the MR's merge base (in.BaseSHA / rebase result).
		proof := converge.ProofBundle{
			RepoPath:      in.RepoPath,
			Origin:        converge.OriginExternal,
			BaseSHA:       baseSHA,
			MainBaseSHA:   baseSHA,
			HeadSHA:       headSHA,
			CISourceSHA:   ciSourceSHA,
			CommitAuthors: commitAuthors,
			DataRegion:    in.Order.DataRegion,
		}

		// 3. Run composable ProofVerifiers (zero diff payloads passed over Temporal).
		var verRes activities.RunExternalVerifiersResult
		runVerifiers := func() (bool, error) {
			if err := workflow.ExecuteActivity(verifyCtx, actRef.RunExternalVerifiers, activities.RunExternalVerifiersRequest{
				VC: converge.VerificationContext{
					RepoPath:      in.RepoPath,
					ChangeID:      in.ChangeID,
					Origin:        converge.OriginExternal,
					BaseSHA:       baseSHA,
					HeadSHA:       headSHA,
					TargetBranch:  in.TargetBranch,
					Author:        in.Author,
					CommitAuthors: commitAuthors,
					ChangedFiles:  changedFiles,
					Labels:        in.Labels,
					Metadata:      in.Metadata,
				},
				ExtraProtectedPatterns: in.ExtraProtectedPatterns,
			}).Get(ctx, &verRes); err != nil {
				return false, err
			}
			proof.TouchedProtectedPaths = verRes.TouchedProtectedPaths
			proof.Results = verRes.Results
			emitTrace("VerifyProofs", "PUBLISHED", 0)
			if verRes.BlockingReason == "prerequisite_mr_pending" {
				reeval := workflow.Now(ctx).UTC().Add(defaultDeferredReevaluate)
				postReceipt("DEFERRED", "prerequisite_mr_pending", proof.Results)
				upsertIndex("DEFERRED", "DEFERRED", "prerequisite_mr_pending", &reeval)
				archiveAudit("DEFERRED", "prerequisite_mr_pending", proof)
				verRes.ReevaluateAfter = &reeval
				return true, nil
			}
			return false, nil
		}

		verifyAfterCI := workflow.GetVersion(ctx, "adopt-verify-after-ci", workflow.DefaultVersion, 1) == 1
		if !verifyAfterCI {
			deferred, err := runVerifiers()
			if err != nil {
				return AdoptChangeResult{}, err
			}
			if deferred {
				return AdoptChangeResult{
					RunID:           runID,
					RepoPath:        in.RepoPath,
					ChangeID:        in.ChangeID,
					Outcome:         "DEFERRED",
					HeadSHA:         headSHA,
					Reason:          "prerequisite_mr_pending",
					Rebases:         rebases,
					ReevaluateAfter: verRes.ReevaluateAfter,
					Proof:           proof,
				}, nil
			}
		}

		// 4. Wait for CI and review verdict bound to current headSHA (or head advance / abort).
		deadline := workflow.Now(ctx).Add(maxWait)
		for (!ciPassed && !ciFailed) || !hasReview {
			// Check immediately via polling activity so already-green/approved MRs don't wait.
			var pollRes activities.ChangeStatusResult
			if err := workflow.ExecuteActivity(vcsCtx, actRef.PollChangeStatus, activities.PollChangeStatusRequest{
				RepoPath: in.RepoPath,
				ChangeID: in.ChangeID,
			}).Get(ctx, &pollRes); err == nil {
				if liveHead := strings.TrimSpace(pollRes.LiveMergeState.ChangeHeadSHA); liveHead != "" && headSHA != "" && !strings.EqualFold(liveHead, headSHA) {
					invalidateForNewHead(liveHead, "")
					continue adoptLoop
				}
				if pollRes.CIFinished && strings.EqualFold(pollRes.LiveMergeState.CISourceSHA, headSHA) {
					if pollRes.CIGreen {
						ciPassed = true
						ciSourceSHA = pollRes.LiveMergeState.CISourceSHA
						proof.CISourceSHA = ciSourceSHA
						emitTrace("RecordExternalCIPass", "PUBLISHED", 0)
					} else {
						ciFailed = true
						ciDiagnostic = pollRes.CIDiagnostic
					}
				}
				if pollRes.HasReviewDecision && strings.EqualFold(pollRes.Review.ApprovedSHA, headSHA) {
					hasReview = true
					reviewDecision = pollRes.Review
					emitTrace("RecordReview", "PUBLISHED", 0)
				}
			}

			if (ciPassed || ciFailed) && hasReview {
				break
			}
			if ciFailed {
				break
			}
			remaining := deadline.Sub(workflow.Now(ctx))
			if remaining <= 0 {
				break
			}
			waitFor := pollInterval
			if waitFor > remaining {
				waitFor = remaining
			}
			timerCtx, cancelTimer := workflow.WithCancel(ctx)
			timer := workflow.NewTimer(timerCtx, waitFor)
			sel := workflow.NewSelector(ctx)
			var (
				headMoved bool
				aborted   bool
				abortWhy  string
				paused    bool
				pauseWhy  string
			)
			sel.AddReceive(headAdvCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig HeadAdvancedSignal
				c.Receive(ctx, &sig)
				invalidateForNewHead(sig.NewHeadSHA, sig.NewBaseSHA)
				headMoved = true
			})
			sel.AddReceive(ciCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig CIResultSignal
				c.Receive(ctx, &sig)
				if strings.EqualFold(strings.TrimSpace(sig.HeadSHA), headSHA) {
					if sig.Passed {
						ciPassed = true
						ciSourceSHA = sig.SourceSHA
						if ciSourceSHA == "" {
							ciSourceSHA = sig.HeadSHA
						}
						proof.CISourceSHA = ciSourceSHA
						emitTrace("RecordExternalCIPass", "PUBLISHED", 0)
					} else {
						ciFailed = true
						ciDiagnostic = sig.Diagnostic
					}
				}
			})
			sel.AddReceive(reviewCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig ReviewVerdictSignal
				c.Receive(ctx, &sig)
				if applyReviewSignal(sig) {
					emitTrace("RecordReview", "PUBLISHED", 0)
				}
			})
			sel.AddReceive(abortCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig AbortSignal
				c.Receive(ctx, &sig)
				aborted = true
				abortWhy = strings.TrimSpace(sig.Reason)
				if abortWhy == "" {
					abortWhy = "operator_abort"
				}
			})
			sel.AddReceive(pauseCh, func(c workflow.ReceiveChannel, _ bool) {
				var sig PauseSignal
				c.Receive(ctx, &sig)
				paused = true
				pauseWhy = strings.TrimSpace(sig.Reason)
			})
			sel.AddFuture(timer, func(f workflow.Future) {
				_ = f.Get(ctx, nil)
			})
			sel.Select(ctx)
			cancelTimer()

			if aborted {
				emitTrace("CancelRun", "CANCELLED", 0)
				upsertIndex("CANCELLED", "CANCELLED", abortWhy, nil)
				return AdoptChangeResult{
					RunID:    runID,
					RepoPath: in.RepoPath,
					ChangeID: in.ChangeID,
					Outcome:  "CANCELLED",
					HeadSHA:  headSHA,
					Reason:   abortWhy,
					Rebases:  rebases,
					Proof:    proof,
				}, nil
			}
			if paused && in.LiveControlEnabled {
				if ab, why := waitWhilePaused("PUBLISHED", pauseWhy); ab {
					upsertIndex("CANCELLED", "CANCELLED", why, nil)
					return AdoptChangeResult{
						RunID:    runID,
						RepoPath: in.RepoPath,
						ChangeID: in.ChangeID,
						Outcome:  "CANCELLED",
						HeadSHA:  headSHA,
						Reason:   why,
						Rebases:  rebases,
						Proof:    proof,
					}, nil
				}
			}
			if headMoved {
				continue adoptLoop
			}
		}

		// Drain any queued head advancement before deciding.
		var queuedHead HeadAdvancedSignal
		if headAdvCh.ReceiveAsync(&queuedHead) && !strings.EqualFold(strings.TrimSpace(queuedHead.NewHeadSHA), headSHA) {
			invalidateForNewHead(queuedHead.NewHeadSHA, queuedHead.NewBaseSHA)
			continue adoptLoop
		}

		if explicitWaitTimeout && ((!ciPassed && !ciFailed) || !hasReview) && !ciFailed {
			reason := "review_timeout"
			if !ciPassed {
				reason = "ci_timeout"
			}
			emitTrace("EscalateDraft", "ESCALATED", 0)
			postReceipt("ESCALATED", reason, proof.Results)
			upsertIndex("ESCALATED", "ESCALATED", reason, verRes.ReevaluateAfter)
			archiveAudit("ESCALATED", reason, proof)
			finalizeExternalOutcome("ESCALATED", reason)
			return AdoptChangeResult{
				RunID:           runID,
				RepoPath:        in.RepoPath,
				ChangeID:        in.ChangeID,
				Outcome:         "ESCALATED",
				HeadSHA:         headSHA,
				Reason:          reason,
				Rebases:         rebases,
				ReevaluateAfter: verRes.ReevaluateAfter,
				Proof:           proof,
			}, nil
		}

		if ciFailed {
			reason := "ci_failed"
			if ciDiagnostic != "" {
				reason = "ci_failed: " + ciDiagnostic
			}
			resolveChangeAlerts("ci_failed")
			emitTrace("EscalateDraft", "ESCALATED", 0)
			postReceipt("ESCALATED", reason, proof.Results)
			upsertIndex("ESCALATED", "ESCALATED", "ci_failed", verRes.ReevaluateAfter)
			archiveAudit("ESCALATED", "ci_failed", proof)
			finalizeExternalOutcome("ESCALATED", "ci_failed")
			return AdoptChangeResult{
				RunID:           runID,
				RepoPath:        in.RepoPath,
				ChangeID:        in.ChangeID,
				Outcome:         "ESCALATED",
				HeadSHA:         headSHA,
				Reason:          reason,
				Rebases:         rebases,
				ReevaluateAfter: verRes.ReevaluateAfter,
				Proof:           proof,
			}, nil
		}

		if verifyAfterCI {
			deferred, err := runVerifiers()
			if err != nil {
				return AdoptChangeResult{}, err
			}
			if deferred {
				return AdoptChangeResult{
					RunID:           runID,
					RepoPath:        in.RepoPath,
					ChangeID:        in.ChangeID,
					Outcome:         "DEFERRED",
					HeadSHA:         headSHA,
					Reason:          "prerequisite_mr_pending",
					Rebases:         rebases,
					ReevaluateAfter: verRes.ReevaluateAfter,
					Proof:           proof,
				}, nil
			}
		}

		var liveState converge.MergeState
		if err := workflow.ExecuteActivity(vcsCtx, actRef.GetLiveMergeState, activities.PollChangeStatusRequest{
			RepoPath: in.RepoPath,
			ChangeID: in.ChangeID,
		}).Get(ctx, &liveState); err != nil {
			return AdoptChangeResult{}, err
		}

		proof.CISourceSHA = ciSourceSHA

		proofsVerified := false
		if verifyOnlyV1 {
			proofsVerified = converge.EvaluateProofsVerified(converge.AutoMergeInput{
				EffectiveTier: in.EffectiveTier,
				Policy:        policy,
				Order:         in.Order,
				Proof:         proof,
				Review:        reviewDecision,
				LiveChange:    liveState,
			})
		}

		// Advisory verify_only / high-assurance mode: never acquire MERGING lease, approve, or merge.
		if isVerifyOnly {
			gateSubReason := "verify_only_policy"
			if policy.HighAssuranceExcluded {
				gateSubReason = "high_assurance_excluded"
			}
			reason := gateSubReason
			receiptReason := gateSubReason
			reevalAfter := verRes.ReevaluateAfter
			if proofsVerified {
				reason = converge.NormalizedReasonHumanMergeReady
				receiptReason = converge.NormalizedReasonHumanMergeReady + ":" + gateSubReason
				if reevalAfter == nil {
					t := workflow.Now(ctx).UTC().Add(humanGateReevaluateInterval)
					reevalAfter = &t
				}
			} else {
				dec := converge.EvaluateAutoMerge(converge.AutoMergeInput{
					EffectiveTier: in.EffectiveTier,
					Policy:        policy,
					Order:         in.Order,
					Proof:         proof,
					Review:        reviewDecision,
					LiveChange:    liveState,
				})
				if dec.Reason != "" {
					reason = dec.Reason
					receiptReason = dec.Reason
				}
			}
			emitTrace("EscalateDraft", "ESCALATED", 0)
			postReceipt("ESCALATED", receiptReason, proof.Results)
			upsertIndexWithProofs("ESCALATED", "ESCALATED", reason, reevalAfter, proofsVerified)
			archiveAudit("ESCALATED", receiptReason, proof)
			finalizeExternalOutcomeWithProofs("ESCALATED", reason, proofsVerified)
			return AdoptChangeResult{
				RunID:           runID,
				RepoPath:        in.RepoPath,
				ChangeID:        in.ChangeID,
				Outcome:         "ESCALATED",
				HeadSHA:         headSHA,
				Reason:          reason,
				ProofsVerified:  proofsVerified,
				Rebases:         rebases,
				ReevaluateAfter: reevalAfter,
				Proof:           proof,
			}, nil
		}

		// 5. Shadow mode: simulate decision without approving, merging, or mutating PR body.
		if policy.ExternalShadowMode {
			simPolicy := policy
			simPolicy.ExternalShadowMode = false
			simDecision := converge.EvaluateAutoMerge(converge.AutoMergeInput{
				EffectiveTier: in.EffectiveTier,
				Policy:        simPolicy,
				Order:         in.Order,
				Proof:         proof,
				Review:        reviewDecision,
				LiveChange:    liveState,
			})
			shadowOutcome := "would_escalate"
			reason := simDecision.Reason
			if simDecision.Allowed {
				shadowOutcome = "would_auto_merge"
				reason = "shadow_would_auto_merge"
			}
			postReceipt("SHADOW_EVALUATED ("+shadowOutcome+")", reason, proof.Results)
			emitTrace("RecordShadowDecision", "SHADOW_EVALUATED", 0)
			upsertIndex("SHADOW_EVALUATED", shadowOutcome, reason, verRes.ReevaluateAfter)
			archiveAudit("SHADOW_EVALUATED", reason, proof)
			_ = workflow.ExecuteActivity(shortCtx, actRef.RecordShadowDecision, activities.RecordShadowDecisionRequest{
				Outcome: shadowOutcome,
			}).Get(shortCtx, nil)
			return AdoptChangeResult{
				RunID:           runID,
				RepoPath:        in.RepoPath,
				ChangeID:        in.ChangeID,
				Outcome:         "SHADOW_EVALUATED",
				ShadowDecision:  shadowOutcome,
				HeadSHA:         headSHA,
				Reason:          reason,
				Rebases:         rebases,
				ReevaluateAfter: verRes.ReevaluateAfter,
				Proof:           proof,
			}, nil
		}

		// 6. Live mode: check control flags & drain control signals before evaluation.
		var flags activities.ControlFlags
		if err := workflow.ExecuteActivity(shortCtx, actRef.CheckControlFlags).Get(ctx, &flags); err != nil {
			return AdoptChangeResult{}, err
		}
		if flags.Paused || flags.AutoMergePaused {
			reason := "auto_merge_paused"
			if flags.Paused {
				reason = "factory_paused"
			}
			emitTrace("EscalateDraft", "ESCALATED", 0)
			postReceipt("ESCALATED", reason, proof.Results)
			upsertIndex("ESCALATED", "ESCALATED", reason, verRes.ReevaluateAfter)
			archiveAudit("ESCALATED", reason, proof)
			finalizeExternalOutcome("ESCALATED", reason)
			return AdoptChangeResult{
				RunID:           runID,
				RepoPath:        in.RepoPath,
				ChangeID:        in.ChangeID,
				Outcome:         "ESCALATED",
				HeadSHA:         headSHA,
				Reason:          reason,
				Rebases:         rebases,
				ReevaluateAfter: verRes.ReevaluateAfter,
				Proof:           proof,
			}, nil
		}
		if act, why := drainControlSignalsBeforeMerge(); act != "" {
			if act == "abort" {
				emitTrace("CancelRun", "CANCELLED", 0)
				upsertIndex("CANCELLED", "CANCELLED", why, nil)
				return AdoptChangeResult{
					RunID:    runID,
					RepoPath: in.RepoPath,
					ChangeID: in.ChangeID,
					Outcome:  "CANCELLED",
					HeadSHA:  headSHA,
					Reason:   why,
					Rebases:  rebases,
					Proof:    proof,
				}, nil
			}
			if act == "pause" {
				if ab, abWhy := waitWhilePaused("PUBLISHED", why); ab {
					upsertIndex("CANCELLED", "CANCELLED", abWhy, nil)
					return AdoptChangeResult{
						RunID:    runID,
						RepoPath: in.RepoPath,
						ChangeID: in.ChangeID,
						Outcome:  "CANCELLED",
						HeadSHA:  headSHA,
						Reason:   abWhy,
						Rebases:  rebases,
						Proof:    proof,
					}, nil
				}
				continue adoptLoop
			}
			if act == "head_advanced" {
				continue adoptLoop
			}
			if act == "review_rejected" {
				emitTrace("EscalateDraft", "ESCALATED", 0)
				postReceipt("ESCALATED", why, proof.Results)
				upsertIndex("ESCALATED", "ESCALATED", why, verRes.ReevaluateAfter)
				archiveAudit("ESCALATED", why, proof)
				finalizeExternalOutcome("ESCALATED", why)
				return AdoptChangeResult{
					RunID:           runID,
					RepoPath:        in.RepoPath,
					ChangeID:        in.ChangeID,
					Outcome:         "ESCALATED",
					HeadSHA:         headSHA,
					Reason:          why,
					Rebases:         rebases,
					ReevaluateAfter: verRes.ReevaluateAfter,
					Proof:           proof,
				}, nil
			}
		}

		// Recompute after signal drain so a late review verdict cannot leave ProofsVerified stale.
		if verifyOnlyV1 {
			proofsVerified = converge.EvaluateProofsVerified(converge.AutoMergeInput{
				EffectiveTier: in.EffectiveTier,
				Policy:        policy,
				Order:         in.Order,
				Proof:         proof,
				Review:        reviewDecision,
				LiveChange:    liveState,
			})
		}

		decision := converge.EvaluateAutoMerge(converge.AutoMergeInput{
			EffectiveTier: in.EffectiveTier,
			Policy:        policy,
			Order:         in.Order,
			Proof:         proof,
			Review:        reviewDecision,
			LiveChange:    liveState,
		})

		if !decision.Allowed {
			if decision.Reason == "main_branch_drifted" && rebases < maxRebases {
				epoch, err := acquireLease("PUBLISHING")
				if err != nil {
					emitTrace("CancelRun", "CANCELLED", 0)
					upsertIndex("CANCELLED", "CANCELLED", err.Error(), nil)
					return AdoptChangeResult{
						RunID:    runID,
						RepoPath: in.RepoPath,
						ChangeID: in.ChangeID,
						Outcome:  "CANCELLED",
						HeadSHA:  headSHA,
						Reason:   err.Error(),
						Rebases:  rebases,
						Proof:    proof,
					}, nil
				}
				emitTrace("BeginCleanRebase", "PUBLISHING", epoch)
				var reb converge.RebaseResult
				err = workflow.ExecuteActivity(vcsCtx, actRef.RebaseExternalChange, activities.RebaseExternalChangeRequest{
					RepoPath:        in.RepoPath,
					ChangeID:        in.ChangeID,
					ExpectedHeadSHA: headSHA,
				}).Get(ctx, &reb)
				releaseLease(epoch)
				if err == nil && reb.Rebased {
					rebases++
					emitTrace("CommitCleanRebase", "PUBLISHED", epoch)
					invalidateForNewHead(reb.NewHeadSHA, reb.NewMainSHA)
					continue adoptLoop
				}
				reason := "rebase_failed"
				if reb.HasConflict {
					reason = "rebase_conflict"
				} else if reb.Reason != "" {
					reason = reb.Reason
				} else if err != nil {
					reason = fmt.Sprintf("rebase_error:%v", err)
				}
				emitTrace("EscalateDraft", "ESCALATED", epoch)
				postReceipt("ESCALATED", reason, proof.Results)
				upsertIndex("ESCALATED", "ESCALATED", reason, verRes.ReevaluateAfter)
				archiveAudit("ESCALATED", reason, proof)
				finalizeExternalOutcome("ESCALATED", reason)
				return AdoptChangeResult{
					RunID:           runID,
					RepoPath:        in.RepoPath,
					ChangeID:        in.ChangeID,
					Outcome:         "ESCALATED",
					HeadSHA:         headSHA,
					Reason:          reason,
					Rebases:         rebases,
					ReevaluateAfter: verRes.ReevaluateAfter,
					Proof:           proof,
				}, nil
			}
			emitTrace("EscalateDraft", "ESCALATED", 0)
			escReason := decision.Reason
			receiptReason := decision.Reason
			reevalAfter := verRes.ReevaluateAfter
			if verifyOnlyV1 && proofsVerified && converge.IsHumanGateReason(decision.Reason, true) {
				escReason = converge.NormalizedReasonHumanMergeReady
				receiptReason = converge.NormalizedReasonHumanMergeReady + ":" + decision.Reason
				if reevalAfter == nil {
					t := workflow.Now(ctx).UTC().Add(humanGateReevaluateInterval)
					reevalAfter = &t
				}
			}
			postReceipt("ESCALATED", receiptReason, proof.Results)
			upsertIndexWithProofs("ESCALATED", "ESCALATED", escReason, reevalAfter, proofsVerified)
			archiveAudit("ESCALATED", receiptReason, proof)
			finalizeExternalOutcomeWithProofs("ESCALATED", escReason, proofsVerified)
			return AdoptChangeResult{
				RunID:           runID,
				RepoPath:        in.RepoPath,
				ChangeID:        in.ChangeID,
				Outcome:         "ESCALATED",
				HeadSHA:         headSHA,
				Reason:          escReason,
				ProofsVerified:  proofsVerified,
				Rebases:         rebases,
				ReevaluateAfter: reevalAfter,
				Proof:           proof,
			}, nil
		}

		// 7. Pre-lease SHA-pinned approval + mergeability wait.
		if err := workflow.ExecuteActivity(vcsCtx, actRef.ApproveExternalChange, activities.ApproveExternalChangeRequest{
			RepoPath: in.RepoPath,
			ChangeID: in.ChangeID,
			HeadSHA:  liveState.ChangeHeadSHA,
		}).Get(ctx, nil); err != nil {
			reason := fmt.Sprintf("approve_failed:%v", err)
			emitTrace("EscalateDraft", "ESCALATED", 0)
			postReceipt("ESCALATED", reason, proof.Results)
			upsertIndex("ESCALATED", "ESCALATED", "approve_failed", nil)
			archiveAudit("ESCALATED", reason, proof)
			finalizeExternalOutcome("ESCALATED", "approve_failed")
			return AdoptChangeResult{
				RunID:    runID,
				RepoPath: in.RepoPath,
				ChangeID: in.ChangeID,
				Outcome:  "ESCALATED",
				HeadSHA:  headSHA,
				Reason:   reason,
				Rebases:  rebases,
				Proof:    proof,
			}, nil
		}

		var mergeable activities.WaitChangeMergeableResult
		if err := workflow.ExecuteActivity(vcsCtx, actRef.WaitChangeMergeable, activities.WaitChangeMergeableRequest{
			RepoPath:        in.RepoPath,
			ChangeID:        in.ChangeID,
			ExpectedHeadSHA: liveState.ChangeHeadSHA,
			Timeout:         mergeableTimeout,
		}).Get(ctx, &mergeable); err != nil || !mergeable.Ready {
			reason := "not_mergeable"
			if mergeable.Status != "" {
				reason = "not_mergeable:" + mergeable.Status
			} else if err != nil {
				reason = fmt.Sprintf("not_mergeable:%v", err)
			}
			emitTrace("EscalateDraft", "ESCALATED", 0)
			postReceipt("ESCALATED", reason, proof.Results)
			upsertIndex("ESCALATED", "ESCALATED", reason, nil)
			archiveAudit("ESCALATED", reason, proof)
			finalizeExternalOutcome("ESCALATED", reason)
			return AdoptChangeResult{
				RunID:    runID,
				RepoPath: in.RepoPath,
				ChangeID: in.ChangeID,
				Outcome:  "ESCALATED",
				HeadSHA:  headSHA,
				Reason:   reason,
				Rebases:  rebases,
				Proof:    proof,
			}, nil
		}

		// 8. Acquire exclusive MERGING lease, re-check flags/signals/live state/EvaluateAutoMerge, AtomicMerge.
		epoch, err := acquireLease("MERGING")
		if err != nil {
			emitTrace("CancelRun", "CANCELLED", 0)
			upsertIndex("CANCELLED", "CANCELLED", err.Error(), nil)
			return AdoptChangeResult{
				RunID:    runID,
				RepoPath: in.RepoPath,
				ChangeID: in.ChangeID,
				Outcome:  "CANCELLED",
				HeadSHA:  headSHA,
				Reason:   err.Error(),
				Rebases:  rebases,
				Proof:    proof,
			}, nil
		}
		emitTrace("BeginAutoMerge", "MERGING", epoch)

		if err := workflow.ExecuteActivity(shortCtx, actRef.CheckControlFlags).Get(ctx, &flags); err != nil {
			releaseLease(epoch)
			return AdoptChangeResult{}, err
		}
		if flags.Paused || flags.AutoMergePaused {
			releaseLease(epoch)
			reason := "auto_merge_paused"
			if flags.Paused {
				reason = "factory_paused"
			}
			emitTrace("AbortStaleMerge", "ESCALATED", epoch)
			postReceipt("ESCALATED", reason, proof.Results)
			upsertIndex("ESCALATED", "ESCALATED", reason, nil)
			archiveAudit("ESCALATED", reason, proof)
			finalizeExternalOutcome("ESCALATED", reason)
			return AdoptChangeResult{
				RunID:    runID,
				RepoPath: in.RepoPath,
				ChangeID: in.ChangeID,
				Outcome:  "ESCALATED",
				HeadSHA:  headSHA,
				Reason:   reason,
				Rebases:  rebases,
				Proof:    proof,
			}, nil
		}
		if act, why := drainControlSignalsBeforeMerge(); act != "" {
			releaseLease(epoch)
			if act == "abort" {
				emitTrace("CancelRun", "CANCELLED", epoch)
				upsertIndex("CANCELLED", "CANCELLED", why, nil)
				return AdoptChangeResult{
					RunID:    runID,
					RepoPath: in.RepoPath,
					ChangeID: in.ChangeID,
					Outcome:  "CANCELLED",
					HeadSHA:  headSHA,
					Reason:   why,
					Rebases:  rebases,
					Proof:    proof,
				}, nil
			}
			if act == "head_advanced" {
				emitTrace("RestartMergeOnHeadAdvance", "PUBLISHED", epoch)
				continue adoptLoop
			}
			if act == "review_rejected" {
				emitTrace("LateReviewRejectionBeforeMerge", "MERGING", epoch)
			}
			emitTrace("AbortStaleMerge", "ESCALATED", epoch)
			postReceipt("ESCALATED", why, proof.Results)
			upsertIndex("ESCALATED", "ESCALATED", why, nil)
			archiveAudit("ESCALATED", why, proof)
			finalizeExternalOutcome("ESCALATED", why)
			return AdoptChangeResult{
				RunID:    runID,
				RepoPath: in.RepoPath,
				ChangeID: in.ChangeID,
				Outcome:  "ESCALATED",
				HeadSHA:  headSHA,
				Reason:   why,
				Rebases:  rebases,
				Proof:    proof,
			}, nil
		}

		var liveAfter converge.MergeState
		if err := workflow.ExecuteActivity(vcsCtx, actRef.GetLiveMergeState, activities.PollChangeStatusRequest{
			RepoPath: in.RepoPath,
			ChangeID: in.ChangeID,
		}).Get(ctx, &liveAfter); err != nil {
			releaseLease(epoch)
			return AdoptChangeResult{}, err
		}

		finalDecision := converge.EvaluateAutoMerge(converge.AutoMergeInput{
			EffectiveTier: in.EffectiveTier,
			Policy:        policy,
			Order:         in.Order,
			Proof:         proof,
			Review:        reviewDecision,
			LiveChange:    liveAfter,
		})
		if !finalDecision.Allowed {
			releaseLease(epoch)
			emitTrace("AbortStaleMerge", "ESCALATED", epoch)
			postReceipt("ESCALATED", finalDecision.Reason, proof.Results)
			upsertIndex("ESCALATED", "ESCALATED", finalDecision.Reason, verRes.ReevaluateAfter)
			archiveAudit("ESCALATED", finalDecision.Reason, proof)
			finalizeExternalOutcome("ESCALATED", finalDecision.Reason)
			return AdoptChangeResult{
				RunID:           runID,
				RepoPath:        in.RepoPath,
				ChangeID:        in.ChangeID,
				Outcome:         "ESCALATED",
				HeadSHA:         headSHA,
				Reason:          finalDecision.Reason,
				Rebases:         rebases,
				ReevaluateAfter: verRes.ReevaluateAfter,
				Proof:           proof,
			}, nil
		}

		err = workflow.ExecuteActivity(vcsCtx, actRef.AtomicMerge, activities.AtomicMergeRequest{
			RepoPath:        in.RepoPath,
			ChangeID:        in.ChangeID,
			ExpectedHeadSHA: liveAfter.ChangeHeadSHA,
		}).Get(ctx, nil)
		releaseLease(epoch)
		if err != nil {
			reason := fmt.Sprintf("atomic_merge_failed:%v", err)
			emitTrace("AbortStaleMerge", "ESCALATED", epoch)
			postReceipt("ESCALATED", reason, proof.Results)
			upsertIndex("ESCALATED", "ESCALATED", reason, nil)
			archiveAudit("ESCALATED", reason, proof)
			finalizeExternalOutcome("ESCALATED", reason)
			return AdoptChangeResult{
				RunID:    runID,
				RepoPath: in.RepoPath,
				ChangeID: in.ChangeID,
				Outcome:  "ESCALATED",
				HeadSHA:  headSHA,
				Reason:   reason,
				Rebases:  rebases,
				Proof:    proof,
			}, nil
		}

		emitTrace("CommitAutoMerge", "MERGED", epoch)
		postReceipt("MERGED", "allowed", proof.Results)
		upsertIndex("MERGED", "MERGED", "allowed", nil)
		archiveAudit("MERGED", "allowed", proof)
		finalizeExternalOutcome("MERGED", "allowed")
		return AdoptChangeResult{
			RunID:    runID,
			RepoPath: in.RepoPath,
			ChangeID: in.ChangeID,
			Outcome:  "MERGED",
			HeadSHA:  headSHA,
			Reason:   "allowed",
			Rebases:  rebases,
			Proof:    proof,
		}, nil
	}
}
