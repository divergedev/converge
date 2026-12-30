package workflows

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"go.temporal.io/sdk/testsuite"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
)

func baseAdoptInput() AdoptChangeInput {
	return AdoptChangeInput{
		RepoPath:      "org/svc",
		ChangeID:      "42",
		Title:         "chore(deps): update foo to v1.2.4",
		SourceBranch:  "renovate/foo",
		TargetBranch:  "main",
		BaseSHA:       "main-1",
		HeadSHA:       "head-1",
		Author:        "dep-bot",
		CommitAuthors: []string{"dep-bot"},
		EffectiveTier: converge.AutonomyTier0Automated,
		Order: converge.WorkOrder{
			RunID:          "adopt-org-svc-mr-42",
			Tier:           converge.AutonomyTier0Automated,
			Priority:       converge.PriorityP1Fleet,
			Team:           "platform",
			AllowAutoMerge: true,
			DataRegion:     "us",
		},
		PollInterval:       5 * time.Second,
		MaxWait:            time.Minute,
		LiveControlEnabled: true,
	}
}

func baseAdoptPolicy(shadow bool) converge.RepoPolicy {
	return converge.RepoPolicy{
		RepoPath:                 "org/svc",
		AllowAutoMerge:           true,
		AllowExternalAutoMerge:   true,
		ExternalShadowMode:       shadow,
		MinConfidence:            5,
		AllowedExternalAuthors:   []converge.ExternalAuthorRule{{Username: "dep-bot", DeterministicBot: true}},
		RequiredCriteria:         []string{"ci_monotonic"},
		ExternalRequiredCriteria: []string{"supply_chain_cooldown"},
		ExternalManagedLabel:     "converge-managed",
	}
}

func provenExternalVerifiers() activities.RunExternalVerifiersResult {
	return activities.RunExternalVerifiersResult{
		Results: []converge.CriterionProof{
			{CriterionID: "ci_monotonic", ProofKind: "ci_monotonic", Status: converge.ProofProven},
			{CriterionID: "supply_chain_cooldown", ProofKind: "depsdev", Status: converge.ProofProven},
		},
	}
}

func registerAdoptNoOpSideEffects(env *testsuite.TestWorkflowEnvironment, actRef *activities.Activities) {
	env.OnActivity(actRef.ValidateRepoRegion, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.RecordTraceEvent, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.UpsertRunSnapshot, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.RecordAudit, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.AddChangeLabels, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.UpsertStickyReceipt, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.RecordShadowDecision, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.HydrateExternalChange, mock.Anything, mock.Anything).Return(converge.ExternalChangeDetails{}, nil)
}

func TestAdoptChangeWorkflowID(t *testing.T) {
	got := AdoptChangeWorkflowID("Org/SubGroup/Svc-A", "99")
	if got != "adopt-org-subgroup-svc-a-mr-99" {
		t.Fatalf("unexpected workflow ID: %q", got)
	}
}

func TestAdoptChangeWorkflow_ShadowMode(t *testing.T) {
	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	var actRef *activities.Activities
	env.OnActivity(actRef.ValidateRepoRegion, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.RecordTraceEvent, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.UpsertRunSnapshot, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.RecordAudit, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.UpsertStickyReceipt, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.RecordShadowDecision, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.HydrateExternalChange, mock.Anything, mock.Anything).Return(converge.ExternalChangeDetails{}, nil)

	env.OnActivity(actRef.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(baseAdoptPolicy(true), nil)
	env.OnActivity(actRef.RunExternalVerifiers, mock.Anything, mock.Anything).Return(provenExternalVerifiers(), nil)
	env.OnActivity(actRef.PollChangeStatus, mock.Anything, mock.Anything).Return(activities.ChangeStatusResult{
		CIFinished:        true,
		CIGreen:           true,
		HasReviewDecision: true,
		LiveMergeState:    converge.MergeState{ChangeHeadSHA: "head-1", CISourceSHA: "head-1", LiveMainHeadSHA: "main-1"},
		Review: converge.ReviewDecision{
			Verdict:         converge.VerdictApproved,
			ApprovedSHA:     "head-1",
			AuthorActor:     "dep-bot",
			ApproverActor:   "reviewer-bot",
			MergeConfidence: 5,
		},
	}, nil)
	env.OnActivity(actRef.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
		ChangeHeadSHA: "head-1", CISourceSHA: "head-1", LiveMainHeadSHA: "main-1",
	}, nil)

	var approved, merged, bodyUpdated, sandboxed, labeled atomic.Int32
	env.OnActivity(actRef.AddChangeLabels, mock.Anything, mock.Anything).Run(func(_ mock.Arguments) { labeled.Add(1) }).Return(nil).Maybe()
	env.OnActivity(actRef.ApproveExternalChange, mock.Anything, mock.Anything).Run(func(_ mock.Arguments) { approved.Add(1) }).Return(nil).Maybe()
	env.OnActivity(actRef.AtomicMerge, mock.Anything, mock.Anything).Run(func(_ mock.Arguments) { merged.Add(1) }).Return(nil).Maybe()
	env.OnActivity(actRef.UpdateChangeBody, mock.Anything, mock.Anything).Run(func(_ mock.Arguments) { bodyUpdated.Add(1) }).Return(nil).Maybe()
	env.OnActivity(actRef.ExecuteSandbox, mock.Anything, mock.Anything).Run(func(_ mock.Arguments) { sandboxed.Add(1) }).Return(converge.SandboxResult{}, nil).Maybe()

	env.ExecuteWorkflow(AdoptChangeWorkflow, baseAdoptInput())
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("workflow failed: completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
	var res AdoptChangeResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Outcome != "SHADOW_EVALUATED" || res.ShadowDecision != "would_auto_merge" {
		t.Fatalf("unexpected shadow result: %+v", res)
	}
	if approved.Load() != 0 || merged.Load() != 0 || bodyUpdated.Load() != 0 || sandboxed.Load() != 0 || labeled.Load() != 0 {
		t.Fatalf("shadow mode must never approve/merge/overwrite/sandbox/label: approved=%d merged=%d body=%d sandbox=%d labeled=%d",
			approved.Load(), merged.Load(), bodyUpdated.Load(), sandboxed.Load(), labeled.Load())
	}
}

func wireAdoptLeaseGrantCallbacks(env *testsuite.TestWorkflowEnvironment) {
	var epoch atomic.Uint64
	env.OnSignalExternalWorkflow(
		mock.Anything, mock.Anything, mock.Anything, SignalAcquireLease, mock.Anything,
	).Return(func(_, _, _, _ string, arg interface{}) error {
		sig := arg.(LeaseAcquireSignal)
		e := epoch.Add(1)
		env.RegisterDelayedCallback(func() {
			env.SignalWorkflow(SignalLeaseGranted, LeaseGrant{
				RepoPath: "org/svc",
				Epoch:    e,
				Purpose:  sig.Purpose,
			})
		}, 10*time.Millisecond)
		return nil
	})
	env.OnSignalExternalWorkflow(
		mock.Anything, mock.Anything, mock.Anything, SignalReleaseLease, mock.Anything,
	).Return(nil)
}

func TestAdoptChangeWorkflow_LiveAutoMergeHappyPath(t *testing.T) {
	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	env.RegisterWorkflow(RepoWriteLeaseWorkflow)
	var actRef *activities.Activities
	env.OnActivity(actRef.ValidateRepoRegion, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.RecordTraceEvent, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.UpsertRunSnapshot, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.RecordAudit, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.UpsertStickyReceipt, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.RecordShadowDecision, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.HydrateExternalChange, mock.Anything, mock.Anything).Return(converge.ExternalChangeDetails{}, nil)
	env.OnActivity(actRef.AddChangeLabels, mock.Anything, activities.AddChangeLabelsRequest{
		RepoPath: "org/svc",
		ChangeID: "42",
		Labels:   []string{"converge-managed"},
	}).Return(nil).Once()

	env.OnActivity(actRef.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(baseAdoptPolicy(false), nil)
	env.OnActivity(actRef.RunExternalVerifiers, mock.Anything, mock.Anything).Return(provenExternalVerifiers(), nil)
	env.OnActivity(actRef.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
	env.OnActivity(actRef.PollChangeStatus, mock.Anything, mock.Anything).Return(activities.ChangeStatusResult{
		CIFinished:        true,
		CIGreen:           true,
		HasReviewDecision: true,
		LiveMergeState:    converge.MergeState{ChangeHeadSHA: "head-1", CISourceSHA: "head-1", LiveMainHeadSHA: "main-1"},
		Review: converge.ReviewDecision{
			Verdict:         converge.VerdictApproved,
			ApprovedSHA:     "head-1",
			AuthorActor:     "dep-bot",
			ApproverActor:   "reviewer-bot",
			MergeConfidence: 5,
		},
	}, nil)
	env.OnActivity(actRef.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
		ChangeHeadSHA: "head-1", CISourceSHA: "head-1", LiveMainHeadSHA: "main-1",
	}, nil)
	env.OnActivity(actRef.ApproveExternalChange, mock.Anything, mock.Anything).Return(nil).Once()
	env.OnActivity(actRef.WaitChangeMergeable, mock.Anything, mock.Anything).Return(activities.WaitChangeMergeableResult{Ready: true, Status: "mergeable"}, nil).Once()
	env.OnActivity(actRef.EnsureRepoLease, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.AtomicMerge, mock.Anything, mock.Anything).Return(nil).Once()

	wireAdoptLeaseGrantCallbacks(env)

	env.ExecuteWorkflow(AdoptChangeWorkflow, baseAdoptInput())
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("workflow failed: completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
	var res AdoptChangeResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Outcome != "MERGED" || res.Reason != "allowed" {
		t.Fatalf("unexpected live merge result: %+v", res)
	}
}

func TestAdoptChangeWorkflow_HeadAdvancedInvalidationAndRebase(t *testing.T) {
	t.Run("SignalHeadAdvanced resets verification and merges new head", func(t *testing.T) {
		var suite testsuite.WorkflowTestSuite
		env := suite.NewTestWorkflowEnvironment()
		var actRef *activities.Activities
		registerAdoptNoOpSideEffects(env, actRef)

		env.OnActivity(actRef.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(baseAdoptPolicy(false), nil)
		var verifyCalls atomic.Int32
		env.OnActivity(actRef.RunExternalVerifiers, mock.Anything, mock.Anything).Run(func(_ mock.Arguments) {
			verifyCalls.Add(1)
		}).Return(provenExternalVerifiers(), nil)
		env.OnActivity(actRef.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
		env.OnActivity(actRef.PollChangeStatus, mock.Anything, mock.Anything).Return(activities.ChangeStatusResult{}, nil)
		env.OnActivity(actRef.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
			ChangeHeadSHA: "head-2", CISourceSHA: "head-2", LiveMainHeadSHA: "main-1",
		}, nil)
		env.OnActivity(actRef.ApproveExternalChange, mock.Anything, mock.Anything).Return(nil).Once()
		env.OnActivity(actRef.WaitChangeMergeable, mock.Anything, mock.Anything).Return(activities.WaitChangeMergeableResult{Ready: true, Status: "mergeable"}, nil).Once()
		env.OnActivity(actRef.EnsureRepoLease, mock.Anything, mock.Anything).Return(nil)
		env.OnActivity(actRef.AtomicMerge, mock.Anything, mock.Anything).Return(nil).Once()

		wireAdoptLeaseGrantCallbacks(env)

		env.RegisterDelayedCallback(func() {
			env.SignalWorkflow(SignalCIResult, CIResultSignal{HeadSHA: "head-1", SourceSHA: "head-1", Passed: true})
			env.SignalWorkflow(SignalHeadAdvanced, HeadAdvancedSignal{NewHeadSHA: "head-2"})
		}, time.Second)
		env.RegisterDelayedCallback(func() {
			env.SignalWorkflow(SignalCIResult, CIResultSignal{HeadSHA: "head-2", SourceSHA: "head-2", Passed: true})
			env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{Decision: converge.ReviewDecision{
				Verdict: converge.VerdictApproved, ApprovedSHA: "head-2", AuthorActor: "dep-bot", ApproverActor: "reviewer-bot", MergeConfidence: 5,
			}})
		}, 2*time.Second)

		env.ExecuteWorkflow(AdoptChangeWorkflow, baseAdoptInput())
		var res AdoptChangeResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if res.Outcome != "MERGED" || res.HeadSHA != "head-2" || verifyCalls.Load() != 1 {
			t.Fatalf("expected verify once after CI finishes on head-2 and merge, got %+v verifyCalls=%d", res, verifyCalls.Load())
		}
	})

	t.Run("main_branch_drifted triggers CAS rebase and re-verifies", func(t *testing.T) {
		var suite testsuite.WorkflowTestSuite
		env := suite.NewTestWorkflowEnvironment()
		var actRef *activities.Activities
		registerAdoptNoOpSideEffects(env, actRef)

		env.OnActivity(actRef.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(baseAdoptPolicy(false), nil)
		env.OnActivity(actRef.RunExternalVerifiers, mock.Anything, mock.Anything).Return(provenExternalVerifiers(), nil)
		env.OnActivity(actRef.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)

		var pollCalls atomic.Int32
		env.OnActivity(actRef.PollChangeStatus, mock.Anything, mock.Anything).Return(
			func(_ context.Context, _ activities.PollChangeStatusRequest) (activities.ChangeStatusResult, error) {
				if pollCalls.Add(1) == 1 {
					return activities.ChangeStatusResult{
						CIFinished: true, CIGreen: true, HasReviewDecision: true,
						LiveMergeState: converge.MergeState{ChangeHeadSHA: "head-1", CISourceSHA: "head-1", LiveMainHeadSHA: "main-2"},
						Review:         converge.ReviewDecision{Verdict: converge.VerdictApproved, ApprovedSHA: "head-1", AuthorActor: "dep-bot", ApproverActor: "reviewer-bot", MergeConfidence: 5},
					}, nil
				}
				return activities.ChangeStatusResult{
					CIFinished: true, CIGreen: true, HasReviewDecision: true,
					LiveMergeState: converge.MergeState{ChangeHeadSHA: "head-2", CISourceSHA: "head-2", LiveMainHeadSHA: "main-2"},
					Review:         converge.ReviewDecision{Verdict: converge.VerdictApproved, ApprovedSHA: "head-2", AuthorActor: "dep-bot", ApproverActor: "reviewer-bot", MergeConfidence: 5},
				}, nil
			})
		var liveCalls atomic.Int32
		env.OnActivity(actRef.GetLiveMergeState, mock.Anything, mock.Anything).Return(
			func(_ context.Context, _ activities.PollChangeStatusRequest) (converge.MergeState, error) {
				if liveCalls.Add(1) == 1 {
					return converge.MergeState{ChangeHeadSHA: "head-1", CISourceSHA: "head-1", LiveMainHeadSHA: "main-2"}, nil
				}
				return converge.MergeState{ChangeHeadSHA: "head-2", CISourceSHA: "head-2", LiveMainHeadSHA: "main-2"}, nil
			})
		env.OnActivity(actRef.RebaseExternalChange, mock.Anything, mock.Anything).Return(converge.RebaseResult{
			Rebased: true, NewHeadSHA: "head-2", NewMainSHA: "main-2",
		}, nil).Once()
		env.OnActivity(actRef.ApproveExternalChange, mock.Anything, mock.Anything).Return(nil).Once()
		env.OnActivity(actRef.WaitChangeMergeable, mock.Anything, mock.Anything).Return(activities.WaitChangeMergeableResult{Ready: true, Status: "mergeable"}, nil).Once()
		env.OnActivity(actRef.EnsureRepoLease, mock.Anything, mock.Anything).Return(nil)
		env.OnActivity(actRef.AtomicMerge, mock.Anything, mock.Anything).Return(nil).Once()

		wireAdoptLeaseGrantCallbacks(env)

		env.ExecuteWorkflow(AdoptChangeWorkflow, baseAdoptInput())
		var res AdoptChangeResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if res.Outcome != "MERGED" || res.Rebases != 1 || res.HeadSHA != "head-2" {
			t.Fatalf("expected 1 rebase and merge on head-2, got %+v", res)
		}
	})
}

func TestAdoptChangeWorkflow_EscalationAndControlFlagDrain(t *testing.T) {
	for _, tc := range []struct {
		name       string
		mutatePol  func(*converge.RepoPolicy)
		wantReason string
	}{
		{
			name:       "AllowExternalAutoMerge false cancels before labels or receipts",
			mutatePol:  func(p *converge.RepoPolicy) { p.AllowExternalAutoMerge = false },
			wantReason: "external_auto_merge_disabled",
		},
		{
			name:       "HighAssuranceExcluded cancels before labels or receipts",
			mutatePol:  func(p *converge.RepoPolicy) { p.HighAssuranceExcluded = true },
			wantReason: "high_assurance_excluded",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var suite testsuite.WorkflowTestSuite
			env := suite.NewTestWorkflowEnvironment()
			var actRef *activities.Activities
			env.OnActivity(actRef.ValidateRepoRegion, mock.Anything, mock.Anything).Return(nil)

			pol := baseAdoptPolicy(false)
			tc.mutatePol(&pol)
			env.OnActivity(actRef.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(pol, nil)

			var labeled, receipted, verified atomic.Int32
			env.OnActivity(actRef.AddChangeLabels, mock.Anything, mock.Anything).Run(func(_ mock.Arguments) { labeled.Add(1) }).Return(nil).Maybe()
			env.OnActivity(actRef.UpsertStickyReceipt, mock.Anything, mock.Anything).Run(func(_ mock.Arguments) { receipted.Add(1) }).Return(nil).Maybe()
			env.OnActivity(actRef.RunExternalVerifiers, mock.Anything, mock.Anything).Run(func(_ mock.Arguments) { verified.Add(1) }).Return(provenExternalVerifiers(), nil).Maybe()

			env.ExecuteWorkflow(AdoptChangeWorkflow, baseAdoptInput())
			var res AdoptChangeResult
			if err := env.GetWorkflowResult(&res); err != nil {
				t.Fatal(err)
			}
			if res.Outcome != "CANCELLED" || res.Reason != tc.wantReason {
				t.Fatalf("expected CANCELLED/%s, got %+v", tc.wantReason, res)
			}
			if labeled.Load() != 0 || receipted.Load() != 0 || verified.Load() != 0 {
				t.Fatalf("must not label/receipt/verify on early cancel: labeled=%d receipted=%d verified=%d",
					labeled.Load(), receipted.Load(), verified.Load())
			}
		})
	}

	t.Run("policy denial escalates without approving or merging", func(t *testing.T) {
		var suite testsuite.WorkflowTestSuite
		env := suite.NewTestWorkflowEnvironment()
		var actRef *activities.Activities
		registerAdoptNoOpSideEffects(env, actRef)

		pol := baseAdoptPolicy(false)
		pol.AllowedExternalAuthors = nil
		env.OnActivity(actRef.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(pol, nil)
		env.OnActivity(actRef.RunExternalVerifiers, mock.Anything, mock.Anything).Return(provenExternalVerifiers(), nil)
		env.OnActivity(actRef.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
		env.OnActivity(actRef.PollChangeStatus, mock.Anything, mock.Anything).Return(activities.ChangeStatusResult{
			CIFinished: true, CIGreen: true, HasReviewDecision: true,
			LiveMergeState: converge.MergeState{ChangeHeadSHA: "head-1", CISourceSHA: "head-1", LiveMainHeadSHA: "main-1"},
			Review:         converge.ReviewDecision{Verdict: converge.VerdictApproved, ApprovedSHA: "head-1", AuthorActor: "dep-bot", ApproverActor: "reviewer-bot", MergeConfidence: 5},
		}, nil)
		env.OnActivity(actRef.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
			ChangeHeadSHA: "head-1", CISourceSHA: "head-1", LiveMainHeadSHA: "main-1",
		}, nil)

		env.ExecuteWorkflow(AdoptChangeWorkflow, baseAdoptInput())
		var res AdoptChangeResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if res.Outcome != "ESCALATED" || res.Reason != "disallowed_external_author" {
			t.Fatalf("expected escalation disallowed_external_author, got %+v", res)
		}
	})

	t.Run("AutoMergePaused escalates cleanly before merge", func(t *testing.T) {
		var suite testsuite.WorkflowTestSuite
		env := suite.NewTestWorkflowEnvironment()
		var actRef *activities.Activities
		registerAdoptNoOpSideEffects(env, actRef)

		env.OnActivity(actRef.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(baseAdoptPolicy(false), nil)
		env.OnActivity(actRef.RunExternalVerifiers, mock.Anything, mock.Anything).Return(provenExternalVerifiers(), nil)
		env.OnActivity(actRef.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{AutoMergePaused: true}, nil)
		env.OnActivity(actRef.PollChangeStatus, mock.Anything, mock.Anything).Return(activities.ChangeStatusResult{
			CIFinished: true, CIGreen: true, HasReviewDecision: true,
			LiveMergeState: converge.MergeState{ChangeHeadSHA: "head-1", CISourceSHA: "head-1", LiveMainHeadSHA: "main-1"},
			Review:         converge.ReviewDecision{Verdict: converge.VerdictApproved, ApprovedSHA: "head-1", AuthorActor: "dep-bot", ApproverActor: "reviewer-bot", MergeConfidence: 5},
		}, nil)
		env.OnActivity(actRef.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
			ChangeHeadSHA: "head-1", CISourceSHA: "head-1", LiveMainHeadSHA: "main-1",
		}, nil)

		env.ExecuteWorkflow(AdoptChangeWorkflow, baseAdoptInput())
		var res AdoptChangeResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if res.Outcome != "ESCALATED" || res.Reason != "auto_merge_paused" {
			t.Fatalf("expected auto_merge_paused escalation, got %+v", res)
		}
	})
}

func TestAdoptChangeWorkflow_HydratesMetadataAndChangedFiles(t *testing.T) {
	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	var actRef *activities.Activities
	env.OnActivity(actRef.ValidateRepoRegion, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.RecordTraceEvent, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.UpsertRunSnapshot, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.RecordAudit, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.AddChangeLabels, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.UpsertStickyReceipt, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.RecordShadowDecision, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.EnsureRepoLease, mock.Anything, mock.Anything).Return(nil)
	wireAdoptLeaseGrantCallbacks(env)

	pol := baseAdoptPolicy(false)
	pol.AllowedExternalAuthors = []converge.ExternalAuthorRule{
		{Username: "group_123_bot", CommitEmails: []string{"dep-bot@example.com"}, DeterministicBot: true},
	}
	env.OnActivity(actRef.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(pol, nil)
	env.OnActivity(actRef.HydrateExternalChange, mock.Anything, mock.Anything).Return(converge.ExternalChangeDetails{
		HeadSHA:       "head-1",
		BaseSHA:       "hydrated-main-1",
		CommitAuthors: []string{"dep-bot@example.com"},
		ChangedFiles:  []string{"go.mod", "go.sum"},
	}, nil)

	var seenVC converge.VerificationContext
	env.OnActivity(actRef.RunExternalVerifiers, mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
		seenVC = args.Get(1).(activities.RunExternalVerifiersRequest).VC
	}).Return(provenExternalVerifiers(), nil)
	env.OnActivity(actRef.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
	env.OnActivity(actRef.PollChangeStatus, mock.Anything, mock.Anything).Return(activities.ChangeStatusResult{
		CIFinished: true, CIGreen: true, HasReviewDecision: true,
		LiveMergeState: converge.MergeState{ChangeHeadSHA: "head-1", CISourceSHA: "head-1", LiveMainHeadSHA: "hydrated-main-1"},
		Review:         converge.ReviewDecision{Verdict: converge.VerdictApproved, ApprovedSHA: "head-1", AuthorActor: "group_123_bot", ApproverActor: "reviewer-bot", MergeConfidence: 5},
	}, nil)
	env.OnActivity(actRef.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
		ChangeHeadSHA: "head-1", CISourceSHA: "head-1", LiveMainHeadSHA: "hydrated-main-1",
	}, nil)
	env.OnActivity(actRef.ApproveExternalChange, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.WaitChangeMergeable, mock.Anything, mock.Anything).Return(activities.WaitChangeMergeableResult{Ready: true, Status: "mergeable"}, nil)
	env.OnActivity(actRef.AtomicMerge, mock.Anything, mock.Anything).Return(nil)

	in := baseAdoptInput()
	in.BaseSHA = ""
	in.CommitAuthors = nil
	in.ChangedFiles = nil
	env.ExecuteWorkflow(AdoptChangeWorkflow, in)

	var res AdoptChangeResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Outcome != "MERGED" {
		t.Fatalf("expected MERGED after hydration + commit_emails match, got %+v", res)
	}
	if seenVC.BaseSHA != "hydrated-main-1" || len(seenVC.ChangedFiles) != 2 || len(seenVC.CommitAuthors) != 1 || seenVC.CommitAuthors[0] != "dep-bot@example.com" {
		t.Fatalf("unexpected VerificationContext passed to verifiers: %+v", seenVC)
	}
}

func TestAdoptChangeWorkflow_RunsVerifiersAfterCIPasses(t *testing.T) {
	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	var actRef *activities.Activities
	registerAdoptNoOpSideEffects(env, actRef)

	env.OnActivity(actRef.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(baseAdoptPolicy(true), nil)

	var polls, ciFinished atomic.Int32
	env.OnActivity(actRef.PollChangeStatus, mock.Anything, mock.Anything).Return(
		func(_ context.Context, _ activities.PollChangeStatusRequest) (activities.ChangeStatusResult, error) {
			if polls.Add(1) == 1 {
				return activities.ChangeStatusResult{
					CIFinished:     false,
					LiveMergeState: converge.MergeState{ChangeHeadSHA: "head-1", LiveMainHeadSHA: "main-1"},
				}, nil
			}
			ciFinished.Store(1)
			return activities.ChangeStatusResult{
				CIFinished:        true,
				CIGreen:           true,
				HasReviewDecision: true,
				LiveMergeState:    converge.MergeState{ChangeHeadSHA: "head-1", CISourceSHA: "head-1", LiveMainHeadSHA: "main-1"},
				Review: converge.ReviewDecision{
					Verdict:         converge.VerdictApproved,
					ApprovedSHA:     "head-1",
					AuthorActor:     "dep-bot",
					ApproverActor:   "reviewer-bot",
					MergeConfidence: 5,
				},
			}, nil
		})

	var sawCIFinishedWhenVerified atomic.Bool
	env.OnActivity(actRef.RunExternalVerifiers, mock.Anything, mock.Anything).Run(func(_ mock.Arguments) {
		sawCIFinishedWhenVerified.Store(ciFinished.Load() == 1)
	}).Return(provenExternalVerifiers(), nil).Once()
	env.OnActivity(actRef.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
		ChangeHeadSHA: "head-1", CISourceSHA: "head-1", LiveMainHeadSHA: "main-1",
	}, nil)

	env.ExecuteWorkflow(AdoptChangeWorkflow, baseAdoptInput())
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("workflow failed: completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
	var res AdoptChangeResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if !sawCIFinishedWhenVerified.Load() {
		t.Fatalf("expected RunExternalVerifiers to run strictly after CI finished")
	}
	if res.Outcome != "SHADOW_EVALUATED" || res.ShadowDecision != "would_auto_merge" {
		t.Fatalf("unexpected shadow result: %+v", res)
	}
}

func TestAdoptChangeWorkflow_ExplicitWaitTimeoutEscalates(t *testing.T) {
	cases := []struct {
		name       string
		poll       activities.ChangeStatusResult
		wantReason string
	}{
		{
			name: "ci_timeout when CI never finishes",
			poll: activities.ChangeStatusResult{
				CIFinished:     false,
				LiveMergeState: converge.MergeState{ChangeHeadSHA: "head-1", LiveMainHeadSHA: "main-1"},
			},
			wantReason: "ci_timeout",
		},
		{
			name: "review_timeout when CI passes but review never arrives",
			poll: activities.ChangeStatusResult{
				CIFinished:        true,
				CIGreen:           true,
				HasReviewDecision: false,
				LiveMergeState:    converge.MergeState{ChangeHeadSHA: "head-1", CISourceSHA: "head-1", LiveMainHeadSHA: "main-1"},
			},
			wantReason: "review_timeout",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var suite testsuite.WorkflowTestSuite
			env := suite.NewTestWorkflowEnvironment()
			var actRef *activities.Activities
			registerAdoptNoOpSideEffects(env, actRef)

			env.OnActivity(actRef.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(baseAdoptPolicy(true), nil)
			env.OnActivity(actRef.PollChangeStatus, mock.Anything, mock.Anything).Return(tc.poll, nil)

			in := baseAdoptInput()
			in.PollInterval = 5 * time.Second
			in.MaxWait = 10 * time.Second
			env.ExecuteWorkflow(AdoptChangeWorkflow, in)

			if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
				t.Fatalf("workflow failed: completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
			}
			var res AdoptChangeResult
			if err := env.GetWorkflowResult(&res); err != nil {
				t.Fatal(err)
			}
			if res.Outcome != "ESCALATED" || res.Reason != tc.wantReason {
				t.Fatalf("expected ESCALATED/%s, got %+v", tc.wantReason, res)
			}
		})
	}
}

func TestAdoptChangeWorkflow_HumanWebhookDoesNotClobberMergeConfidence(t *testing.T) {
	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	var actRef *activities.Activities
	registerAdoptNoOpSideEffects(env, actRef)

	env.OnActivity(actRef.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(baseAdoptPolicy(false), nil)
	env.OnActivity(actRef.RunExternalVerifiers, mock.Anything, mock.Anything).Return(provenExternalVerifiers(), nil)
	env.OnActivity(actRef.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
	env.OnActivity(actRef.PollChangeStatus, mock.Anything, mock.Anything).Return(activities.ChangeStatusResult{}, nil)
	env.OnActivity(actRef.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
		ChangeHeadSHA: "head-1", CISourceSHA: "head-1", LiveMainHeadSHA: "main-1",
	}, nil)
	env.OnActivity(actRef.ApproveExternalChange, mock.Anything, mock.Anything).Return(nil).Once()
	env.OnActivity(actRef.WaitChangeMergeable, mock.Anything, mock.Anything).Return(activities.WaitChangeMergeableResult{Ready: true, Status: "mergeable"}, nil).Once()
	env.OnActivity(actRef.EnsureRepoLease, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.AtomicMerge, mock.Anything, mock.Anything).Return(nil).Once()

	wireAdoptLeaseGrantCallbacks(env)

	// 1. AI review arrives with MergeConfidence: 5.
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{
			Decision: converge.ReviewDecision{
				Verdict:         converge.VerdictApproved,
				ApprovedSHA:     "head-1",
				AuthorActor:     "dep-bot",
				ApproverActor:   "ai-reviewer",
				MergeConfidence: 5,
			},
		})
	}, 1*time.Second)

	// 2. Human webhook approval arrives with MergeConfidence: 0 and PreserveConfidence: true.
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{
			Decision: converge.ReviewDecision{
				Verdict:         converge.VerdictApproved,
				ApprovedSHA:     "head-1",
				AuthorActor:     "dep-bot",
				ApproverActor:   "human-reviewer",
				MergeConfidence: 0,
			},
			PreserveConfidence: true,
		})
	}, 2*time.Second)

	// 3. CI finishes green after both review signals, so EvaluateAutoMerge sees preserved MergeConfidence: 5.
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalCIResult, CIResultSignal{
			HeadSHA:   "head-1",
			SourceSHA: "head-1",
			Passed:    true,
		})
	}, 3*time.Second)

	env.ExecuteWorkflow(AdoptChangeWorkflow, baseAdoptInput())
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("workflow failed: completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
	var res AdoptChangeResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Outcome != "MERGED" || res.Reason != "allowed" {
		t.Fatalf("expected MERGED/allowed (MergeConfidence preserved at 5), got outcome=%q reason=%q", res.Outcome, res.Reason)
	}
}

func TestAdoptChangeWorkflow_MergeFenceRejectsLateReviewAndIgnoresStaleSeq(t *testing.T) {
	var s testsuite.WorkflowTestSuite
	env := s.NewTestWorkflowEnvironment()
	var actRef *activities.Activities

	env.RegisterWorkflow(RepoWriteLeaseWorkflow)
	var mergeCalled bool
	env.OnActivity(actRef.ValidateRepoRegion, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(baseAdoptPolicy(false), nil)
	env.OnActivity(actRef.RecordTraceEvent, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.UpsertRunSnapshot, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.AddChangeLabels, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.HydrateExternalChange, mock.Anything, mock.Anything).Return(converge.ExternalChangeDetails{
		HeadSHA:       "head-1",
		BaseSHA:       "main-1",
		CommitAuthors: []string{"dep-bot"},
	}, nil)
	env.OnActivity(actRef.RunExternalVerifiers, mock.Anything, mock.Anything).Return(provenExternalVerifiers(), nil)
	env.OnActivity(actRef.PollChangeStatus, mock.Anything, mock.Anything).Return(activities.ChangeStatusResult{
		CIFinished: true,
		CIGreen:    true,
		LiveMergeState: converge.MergeState{
			ChangeHeadSHA:   "head-1",
			CISourceSHA:     "head-1",
			LiveMainHeadSHA: "main-1",
		},
	}, nil)
	env.OnActivity(actRef.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
	env.OnActivity(actRef.ApproveExternalChange, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.WaitChangeMergeable, mock.Anything, mock.Anything).Return(activities.WaitChangeMergeableResult{Ready: true, Status: "mergeable"}, nil).Once()
	env.OnActivity(actRef.EnsureRepoLease, mock.Anything, mock.Anything).Return(nil)
	env.OnSignalExternalWorkflow(mock.Anything, mock.Anything, mock.Anything, SignalAcquireLease, mock.Anything).
		Run(func(args mock.Arguments) {
			// Inject a stale seq=1 approval (must be ignored) followed by a newer seq=3 rejection before MERGING fence.
			env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{
				VerdictSeq: 1,
				Decision: converge.ReviewDecision{
					Verdict:         converge.VerdictApproved,
					ApprovedSHA:     "head-1",
					MergeConfidence: 5,
				},
			})
			env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{
				VerdictSeq: 3,
				Decision: converge.ReviewDecision{
					Verdict:         converge.VerdictChangesRequested,
					ApprovedSHA:     "head-1",
					MergeConfidence: 2,
				},
			})
			env.SignalWorkflow(SignalLeaseGranted, LeaseGrant{RepoPath: "org/repo", Epoch: 7, Purpose: "MERGING"})
		}).Return(nil)
	env.OnSignalExternalWorkflow(mock.Anything, mock.Anything, mock.Anything, SignalReleaseLease, mock.Anything).Return(nil)
	env.OnActivity(actRef.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
		ChangeHeadSHA:   "head-1",
		CISourceSHA:     "head-1",
		LiveMainHeadSHA: "main-1",
	}, nil)
	env.OnActivity(actRef.AtomicMerge, mock.Anything, mock.Anything).Run(func(mock.Arguments) {
		mergeCalled = true
	}).Return(nil).Maybe()
	env.OnActivity(actRef.UpsertStickyReceipt, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.RecordAudit, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.SyncChangeReasonLabels, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(actRef.RecordExternalOutcomeMetric, mock.Anything, mock.Anything).Return(nil).Maybe()

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{
			VerdictSeq:     2,
			IdempotencyKey: "k-2",
			Decision: converge.ReviewDecision{
				Verdict:         converge.VerdictApproved,
				ApprovedSHA:     "head-1",
				MergeConfidence: 5,
			},
		})
	}, 1*time.Second)

	in := baseAdoptInput()
	in.LiveControlEnabled = false // Must STILL drain reviewCh at merge fence!
	env.ExecuteWorkflow(AdoptChangeWorkflow, in)

	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("workflow failed: completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
	if mergeCalled {
		t.Fatal("expected AtomicMerge NOT called after late CHANGES_REQUESTED at merge fence")
	}
	var res AdoptChangeResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.Outcome != "ESCALATED" || !strings.Contains(res.Reason, "CHANGES_REQUESTED") {
		t.Fatalf("expected ESCALATED with CHANGES_REQUESTED reason, got %+v", res)
	}
}

func TestAdoptChangeWorkflow_LateApprovalSupersedesEarlierRejectionAndTraceValidates(t *testing.T) {
	if err := converge.ValidateControlPlaneTrace([]converge.TraceEvent{
		{Action: "AdoptExternalMR", State: "PUBLISHED"},
		{Action: "VerifyProofs", State: "PUBLISHED"},
		{Action: "RecordReview", State: "PUBLISHED"},
		{Action: "BeginAutoMerge", State: "MERGING", Epoch: 1},
		{Action: "RestartMergeOnHeadAdvance", State: "PUBLISHED", Epoch: 1},
	}); err != nil {
		t.Fatalf("expected RestartMergeOnHeadAdvance trace valid, got %v", err)
	}

	var s testsuite.WorkflowTestSuite
	env := s.NewTestWorkflowEnvironment()
	var actRef *activities.Activities
	var mergeCalled bool

	env.OnActivity(actRef.ValidateRepoRegion, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(baseAdoptPolicy(false), nil)
	env.OnActivity(actRef.RecordTraceEvent, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.UpsertRunSnapshot, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.AddChangeLabels, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.HydrateExternalChange, mock.Anything, mock.Anything).Return(converge.ExternalChangeDetails{
		HeadSHA: "head-1", BaseSHA: "main-1", CommitAuthors: []string{"dep-bot"},
	}, nil)
	env.OnActivity(actRef.RunExternalVerifiers, mock.Anything, mock.Anything).Return(provenExternalVerifiers(), nil)
	env.OnActivity(actRef.PollChangeStatus, mock.Anything, mock.Anything).Return(activities.ChangeStatusResult{
		CIFinished: true, CIGreen: true,
		LiveMergeState: converge.MergeState{ChangeHeadSHA: "head-1", CISourceSHA: "head-1", LiveMainHeadSHA: "main-1"},
	}, nil)
	env.OnActivity(actRef.CheckControlFlags, mock.Anything).Return(activities.ControlFlags{}, nil)
	env.OnActivity(actRef.ApproveExternalChange, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.WaitChangeMergeable, mock.Anything, mock.Anything).Return(activities.WaitChangeMergeableResult{Ready: true, Status: "mergeable"}, nil).Once()
	env.OnActivity(actRef.EnsureRepoLease, mock.Anything, mock.Anything).Return(nil)
	env.OnSignalExternalWorkflow(mock.Anything, mock.Anything, mock.Anything, SignalAcquireLease, mock.Anything).
		Run(func(args mock.Arguments) {
			// Inject stale grant (wrong AcquireID) first — must be discarded!
			env.SignalWorkflow(SignalLeaseGranted, LeaseGrant{
				RepoPath: "org/repo", Epoch: 99, Purpose: "MERGING", AcquireID: "stale-acq", WaiterSeq: 99,
			})
			env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{
				VerdictSeq: 2,
				Decision:   converge.ReviewDecision{Verdict: converge.VerdictChangesRequested, ApprovedSHA: "head-1", MergeConfidence: 2},
			})
			env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{
				VerdictSeq: 3,
				Decision:   converge.ReviewDecision{Verdict: converge.VerdictApproved, ApprovedSHA: "head-1", MergeConfidence: 5},
			})
			sig := args.Get(4).(LeaseAcquireSignal)
			env.SignalWorkflow(SignalLeaseGranted, LeaseGrant{
				RepoPath: "org/repo", Epoch: 7, Purpose: "MERGING", AcquireID: sig.AcquireID, WaiterSeq: sig.WaiterSeq,
			})
		}).Return(nil)
	env.OnSignalExternalWorkflow(mock.Anything, mock.Anything, mock.Anything, SignalReleaseLease, mock.Anything).Return(nil)
	env.OnActivity(actRef.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
		ChangeHeadSHA: "head-1", CISourceSHA: "head-1", LiveMainHeadSHA: "main-1",
	}, nil)
	env.OnActivity(actRef.AtomicMerge, mock.Anything, mock.Anything).Run(func(mock.Arguments) {
		mergeCalled = true
	}).Return(nil).Once()
	env.OnActivity(actRef.UpsertStickyReceipt, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.RecordAudit, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.SyncChangeReasonLabels, mock.Anything, mock.Anything).Return(nil).Maybe()
	env.OnActivity(actRef.RecordExternalOutcomeMetric, mock.Anything, mock.Anything).Return(nil).Maybe()

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalReviewVerdict, ReviewVerdictSignal{
			VerdictSeq: 1, IdempotencyKey: "k-1",
			Decision: converge.ReviewDecision{Verdict: converge.VerdictApproved, ApprovedSHA: "head-1", MergeConfidence: 5},
		})
	}, 1*time.Second)

	env.ExecuteWorkflow(AdoptChangeWorkflow, baseAdoptInput())
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("workflow failed: completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
	var res AdoptChangeResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if !mergeCalled || res.Outcome != "MERGED" {
		t.Fatalf("expected MERGED when newer APPROVED supersedes CHANGES_REQUESTED, got merged=%v res=%+v", mergeCalled, res)
	}
}

func TestAdoptChangeWorkflow_VerifyOnlyHighAssuranceHumanMergeReady(t *testing.T) {
	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	var actRef *activities.Activities
	var (
		approveCalled atomic.Bool
		mergeCalled   atomic.Bool
		receiptBody   string
		syncedLabel   string
	)
	env.OnActivity(actRef.UpsertStickyReceipt, mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
		receiptBody = args.Get(1).(activities.UpsertStickyReceiptRequest).Body
	}).Return(nil)
	registerAdoptNoOpSideEffects(env, actRef)

	pol := baseAdoptPolicy(false)
	pol.HighAssuranceExcluded = true
	pol.AllowExternalAutoMerge = false
	pol.AllowExternalVerifyOnly = true
	pol.ExternalEscalationLabelPrefix = "converge::"

	env.OnActivity(actRef.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(pol, nil)
	env.OnActivity(actRef.RunExternalVerifiers, mock.Anything, mock.Anything).Return(provenExternalVerifiers(), nil)
	env.OnActivity(actRef.PollChangeStatus, mock.Anything, mock.Anything).Return(activities.ChangeStatusResult{
		CIFinished:        true,
		CIGreen:           true,
		HasReviewDecision: true,
		LiveMergeState:    converge.MergeState{ChangeHeadSHA: "head-1", CISourceSHA: "head-1", LiveMainHeadSHA: "main-1"},
		Review: converge.ReviewDecision{
			Verdict: converge.VerdictApproved, ApprovedSHA: "head-1",
			AuthorActor: "dep-bot", ApproverActor: "review-bot", MergeConfidence: 5,
		},
	}, nil)
	env.OnActivity(actRef.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
		ChangeHeadSHA: "head-1", CISourceSHA: "head-1", LiveMainHeadSHA: "main-1",
	}, nil)
	env.OnActivity(actRef.SyncChangeReasonLabels, mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
		syncedLabel = args.Get(1).(activities.SyncChangeReasonLabelsRequest).ActiveLabel
	}).Return(nil)
	env.OnActivity(actRef.RecordExternalOutcomeMetric, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(actRef.ApproveExternalChange, mock.Anything, mock.Anything).Run(func(mock.Arguments) {
		approveCalled.Store(true)
	}).Return(nil).Maybe()
	env.OnActivity(actRef.AtomicMerge, mock.Anything, mock.Anything).Run(func(mock.Arguments) {
		mergeCalled.Store(true)
	}).Return(nil).Maybe()

	in := baseAdoptInput()
	in.VerifyOnly = true
	in.Order.AllowAutoMerge = false

	env.ExecuteWorkflow(AdoptChangeWorkflow, in)
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("workflow failed: completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
	}
	var res AdoptChangeResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if approveCalled.Load() || mergeCalled.Load() {
		t.Fatalf("verify_only MUST never call ApproveExternalChange or AtomicMerge (approve=%v merge=%v)", approveCalled.Load(), mergeCalled.Load())
	}
	if res.Outcome != "ESCALATED" || res.Reason != converge.NormalizedReasonHumanMergeReady || !res.ProofsVerified {
		t.Fatalf("unexpected verify_only result: %+v", res)
	}
	if !strings.Contains(receiptBody, "Pre-flight verified") {
		t.Fatalf("expected Pre-flight verified wording in receipt, got: %s", receiptBody)
	}
	if syncedLabel != "converge::human-merge-ready" {
		t.Fatalf("expected label converge::human-merge-ready, got %q", syncedLabel)
	}
}

func TestAdoptChangeWorkflow_VerifyOnlyCIFailureAndHeadAdvanceResolveAlerts(t *testing.T) {
	t.Run("ci_failed resolves alerts with proofsVerified=false", func(t *testing.T) {
		var suite testsuite.WorkflowTestSuite
		env := suite.NewTestWorkflowEnvironment()
		var actRef *activities.Activities
		registerAdoptNoOpSideEffects(env, actRef)

		pol := baseAdoptPolicy(false)
		pol.HighAssuranceExcluded = true
		pol.AllowExternalAutoMerge = false
		pol.AllowExternalVerifyOnly = true

		var resolved []string
		env.OnActivity(actRef.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(pol, nil)
		env.OnActivity(actRef.RunExternalVerifiers, mock.Anything, mock.Anything).Return(provenExternalVerifiers(), nil)
		env.OnActivity(actRef.PollChangeStatus, mock.Anything, mock.Anything).Return(activities.ChangeStatusResult{
			CIFinished:     true,
			CIGreen:        false,
			CIDiagnostic:   "unit test failed",
			LiveMergeState: converge.MergeState{ChangeHeadSHA: "head-1", CISourceSHA: "head-1", LiveMainHeadSHA: "main-1"},
		}, nil)
		env.OnActivity(actRef.ResolveChangeAlerts, mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
			resolved = append(resolved, args.Get(1).(activities.ResolveChangeAlertsRequest).Reason)
		}).Return(nil)
		env.OnActivity(actRef.SyncChangeReasonLabels, mock.Anything, mock.Anything).Return(nil).Maybe()
		env.OnActivity(actRef.RecordExternalOutcomeMetric, mock.Anything, mock.Anything).Return(nil).Maybe()

		in := baseAdoptInput()
		in.VerifyOnly = true
		in.Order.AllowAutoMerge = false
		env.ExecuteWorkflow(AdoptChangeWorkflow, in)
		if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
			t.Fatalf("workflow failed: completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
		}
		var res AdoptChangeResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if res.ProofsVerified || !strings.HasPrefix(res.Reason, "ci_failed") {
			t.Fatalf("expected ProofsVerified=false and ci_failed, got %+v", res)
		}
		if len(resolved) != 1 || resolved[0] != "ci_failed" {
			t.Fatalf("expected ResolveChangeAlerts(ci_failed), got %+v", resolved)
		}
	})

	t.Run("head_advanced resolves stale alert", func(t *testing.T) {
		var suite testsuite.WorkflowTestSuite
		env := suite.NewTestWorkflowEnvironment()
		var actRef *activities.Activities
		registerAdoptNoOpSideEffects(env, actRef)

		pol := baseAdoptPolicy(false)
		pol.HighAssuranceExcluded = true
		pol.AllowExternalAutoMerge = false
		pol.AllowExternalVerifyOnly = true

		var resolved []string
		polls := 0
		env.OnActivity(actRef.ResolveRepoPolicy, mock.Anything, mock.Anything).Return(pol, nil)
		env.OnActivity(actRef.RunExternalVerifiers, mock.Anything, mock.Anything).Return(provenExternalVerifiers(), nil)
		env.OnActivity(actRef.PollChangeStatus, mock.Anything, mock.Anything).Return(func(_ context.Context, _ activities.PollChangeStatusRequest) (activities.ChangeStatusResult, error) {
			polls++
			if polls == 1 {
				return activities.ChangeStatusResult{
					CIFinished:     false,
					LiveMergeState: converge.MergeState{ChangeHeadSHA: "head-1", CISourceSHA: "head-1", LiveMainHeadSHA: "main-1"},
				}, nil
			}
			return activities.ChangeStatusResult{
				CIFinished:        true,
				CIGreen:           true,
				HasReviewDecision: true,
				LiveMergeState:    converge.MergeState{ChangeHeadSHA: "head-2", CISourceSHA: "head-2", LiveMainHeadSHA: "main-1"},
				Review: converge.ReviewDecision{
					Verdict: converge.VerdictApproved, ApprovedSHA: "head-2",
					AuthorActor: "dep-bot", ApproverActor: "review-bot", MergeConfidence: 5,
				},
			}, nil
		})
		env.OnActivity(actRef.GetLiveMergeState, mock.Anything, mock.Anything).Return(converge.MergeState{
			ChangeHeadSHA: "head-2", CISourceSHA: "head-2", LiveMainHeadSHA: "main-1",
		}, nil)
		env.OnActivity(actRef.ResolveChangeAlerts, mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
			resolved = append(resolved, args.Get(1).(activities.ResolveChangeAlertsRequest).Reason)
		}).Return(nil)
		env.OnActivity(actRef.SyncChangeReasonLabels, mock.Anything, mock.Anything).Return(nil).Maybe()
		env.OnActivity(actRef.RecordExternalOutcomeMetric, mock.Anything, mock.Anything).Return(nil).Maybe()

		env.RegisterDelayedCallback(func() {
			env.SignalWorkflow(SignalHeadAdvanced, HeadAdvancedSignal{NewHeadSHA: "head-2", NewBaseSHA: "main-1"})
		}, 1*time.Second)

		in := baseAdoptInput()
		in.VerifyOnly = true
		in.Order.AllowAutoMerge = false
		env.ExecuteWorkflow(AdoptChangeWorkflow, in)
		if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
			t.Fatalf("workflow failed: completed=%v err=%v", env.IsWorkflowCompleted(), env.GetWorkflowError())
		}
		var res AdoptChangeResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatal(err)
		}
		if res.HeadSHA != "head-2" || !res.ProofsVerified || res.Reason != converge.NormalizedReasonHumanMergeReady {
			t.Fatalf("expected re-verified head-2 human_merge_ready, got %+v", res)
		}
		if len(resolved) == 0 || resolved[0] != "head_advanced" {
			t.Fatalf("expected ResolveChangeAlerts(head_advanced), got %+v", resolved)
		}
	})
}
