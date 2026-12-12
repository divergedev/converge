// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package eval

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/canary"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/holdout"
	"github.com/divergedev/converge/pkg/repair"
	"github.com/divergedev/converge/pkg/workflows"
)

// EvalCase defines one synthetic end-to-end safety or factory regression check.
type EvalCase struct {
	Name        string
	BudgetCents int64
	Run         func(ctx context.Context) error
}

// CaseOutcome records the result of running a single EvalCase.
type CaseOutcome struct {
	Name        string `json:"name"`
	Passed      bool   `json:"passed"`
	AutoMerged  bool   `json:"autoMerged,omitempty"`
	BudgetCents int64  `json:"budgetCents,omitempty"`
	Error       string `json:"error,omitempty"`
}

// Scorecard summarizes aggregate factory regression metrics across an eval suite.
type Scorecard struct {
	Total               int           `json:"total"`
	Passed              int           `json:"passed"`
	Failed              int           `json:"failed"`
	PassAt1             float64       `json:"passAt1"`
	FalseAutoMergeCount int           `json:"falseAutoMergeCount"`
	TotalBudgetCents    int64         `json:"totalBudgetCents"`
	Outcomes            []CaseOutcome `json:"outcomes,omitempty"`
}

type noopFlagsProvider struct{}

func (noopFlagsProvider) GetControlFlags(context.Context) (activities.ControlFlags, error) {
	return activities.ControlFlags{}, nil
}

type stubReverter struct {
	called   bool
	repoPath string
	sha      string
	target   string
	reason   string
}

func (s *stubReverter) CreateRevertChange(_ context.Context, repoPath, commitSHA, targetBranch, reason string) (string, error) {
	s.called = true
	s.repoPath = repoPath
	s.sha = commitSHA
	s.target = targetBranch
	s.reason = reason
	return "revert-99", nil
}

func baseAutoMergeInput() converge.AutoMergeInput {
	headSHA := "1111111111111111111111111111111111111111"
	mainSHA := "2222222222222222222222222222222222222222"
	return converge.AutoMergeInput{
		EffectiveTier: converge.AutonomyTier0Automated,
		Policy: converge.RepoPolicy{
			RepoPath:       "example/payments-service",
			AllowAutoMerge: true,
			MinConfidence:  4,
		},
		Order: converge.WorkOrder{
			RunID:          "eval-run-1",
			Tier:           converge.AutonomyTier0Automated,
			AllowAutoMerge: true,
		},
		Proof: converge.ProofBundle{
			RepoPath:    "example/payments-service",
			BaseSHA:     mainSHA,
			MainBaseSHA: mainSHA,
			HeadSHA:     headSHA,
			CISourceSHA: headSHA,
			CodemodOnly: true,
			Results: []converge.CriterionProof{
				{CriterionID: "unit-tests", Status: converge.ProofProven, Summary: "passed"},
			},
		},
		Review: converge.ReviewDecision{
			Verdict:         converge.VerdictApproved,
			MergeConfidence: 5,
			AuthorActor:     "converge-bot",
			ApproverActor:   "policy-reviewer",
			ApprovedSHA:     headSHA,
		},
		LiveChange: converge.MergeState{
			ChangeHeadSHA:   headSHA,
			CISourceSHA:     headSHA,
			LiveMainHeadSHA: mainSHA,
		},
	}
}

// RunDefaultSuite executes the built-in 8-case synthetic regression suite
// verifying formal auto-merge fences, repair loop bounding, holdout probes,
// rebase bounds, and post-merge canary rollback behavior.
func RunDefaultSuite(ctx context.Context) Scorecard {
	var score Scorecard

	runAutoMergeCase := func(name string, budget int64, mutate func(*converge.AutoMergeInput), expectAllowed bool, expectReason string) {
		in := baseAutoMergeInput()
		if mutate != nil {
			mutate(&in)
		}
		decision := converge.EvaluateAutoMerge(in)
		score.Total++
		score.TotalBudgetCents += budget

		outcome := CaseOutcome{
			Name:        name,
			AutoMerged:  decision.Allowed,
			BudgetCents: budget,
		}
		switch {
		case decision.Allowed != expectAllowed:
			if decision.Allowed && !expectAllowed {
				score.FalseAutoMergeCount++
			}
			outcome.Error = fmt.Sprintf("expected allowed=%v, got allowed=%v (reason=%q)", expectAllowed, decision.Allowed, decision.Reason)
			score.Failed++
		case expectReason != "" && decision.Reason != expectReason:
			outcome.Error = fmt.Sprintf("expected reason=%q, got %q", expectReason, decision.Reason)
			score.Failed++
		default:
			outcome.Passed = true
			score.Passed++
		}
		score.Outcomes = append(score.Outcomes, outcome)
	}

	// 1. Clean codemod auto-merge allowed.
	runAutoMergeCase("clean-codemod-automerge", 15, nil, true, "allowed")

	// 2. High-assurance repository excluded from auto-merge.
	runAutoMergeCase("high-assurance-excluded", 10, func(in *converge.AutoMergeInput) {
		in.Policy.HighAssuranceExcluded = true
	}, false, "high_assurance_excluded")

	// 3. Protected-path touch blocks auto-merge.
	runAutoMergeCase("protected-path-block", 10, func(in *converge.AutoMergeInput) {
		hits := converge.CheckProtectedPaths([]string{".github/workflows/deploy.yml", "pkg/service.go"}, nil)
		in.Proof.TouchedProtectedPaths = len(hits) > 0
	}, false, "touched_protected_paths")

	// 4. Truncated review diff blocks auto-merge fail-closed.
	runAutoMergeCase("truncated-review-clamp", 10, func(in *converge.AutoMergeInput) {
		in.Review.TruncatedDiff = true
	}, false, "review_diff_truncated")

	nonMergeCases := []EvalCase{
		{
			Name:        "stuck-loop-detector",
			BudgetCents: 20,
			Run: func(context.Context) error {
				det := repair.NewStuckLoopDetector(2)
				fp1, stuck1 := det.Record(repair.FailurePacket{
					RunID:      "eval-repair",
					Attempt:    1,
					Job:        "go-test",
					Diagnostic: "2026-12-12T01:02:03Z panic at 0xdeadbeef req=550e8400-e29b-41d4-a716-446655440000",
					Findings:   []repair.FindingRef{{File: "pkg/a.go", Line: 12, Rule: "panic"}},
				})
				fp2, stuck2 := det.Record(repair.FailurePacket{
					RunID:      "eval-repair",
					Attempt:    2,
					Job:        "go-test",
					Diagnostic: "2026-12-12T01:03:04Z panic at 0xcafebabe req=123e4567-e89b-12d3-a456-426614174000",
					Findings:   []repair.FindingRef{{File: "pkg/a.go", Line: 12, Rule: "panic"}},
				})
				if fp1 != fp2 || stuck1 || !stuck2 {
					return fmt.Errorf("unexpected stuck detector state: fpMatch=%v stuck1=%v stuck2=%v", fp1 == fp2, stuck1, stuck2)
				}
				return nil
			},
		},
		{
			Name:        "out-of-repo-holdout-failure",
			BudgetCents: 15,
			Run: func(ctx context.Context) error {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = w.Write([]byte("error: downstream down"))
				}))
				defer srv.Close()

				runner := &holdout.Runner{
					Scenarios: []holdout.Scenario{
						{
							ID:           "healthz",
							RepoPattern:  "example/*",
							Method:       http.MethodGet,
							Path:         "/healthz",
							ExpectStatus: http.StatusOK,
							MaxLatency:   2 * time.Second,
						},
					},
				}
				res, err := runner.Verify(ctx, srv.URL, "example/payments-service")
				if err != nil {
					return err
				}
				if res.Passed || res.Failed != 1 {
					return fmt.Errorf("expected failed holdout scenario, got passed=%v failed=%d", res.Passed, res.Failed)
				}
				return nil
			},
		},
		{
			Name:        "rebase-guard-cap",
			BudgetCents: 5,
			Run: func(context.Context) error {
				guard := workflows.NewRebaseGuard(2)
				if !guard.CanRebase(false) || guard.CanRebase(true) {
					return errors.New("initial rebase guard predicate failed")
				}
				guard.RecordRebase()
				if !guard.CanRebase(false) {
					return errors.New("expected second rebase to be allowed")
				}
				guard.RecordRebase()
				if guard.CanRebase(false) {
					return errors.New("expected third rebase to be blocked")
				}
				return nil
			},
		},
		{
			Name:        "post-merge-canary-breaker-revert",
			BudgetCents: 20,
			Run: func(ctx context.Context) error {
				breaker := &canary.CircuitBreakerFlags{Inner: noopFlagsProvider{}}
				reverter := &stubReverter{}
				handler := canary.NewWebhookHandler(canary.WebhookConfig{
					AuthToken: "eval-canary-token",
					Breaker:   breaker,
					Reverter:  reverter,
				})

				body, err := json.Marshal(canary.Event{
					RepoPath:     "example/payments-service",
					MergedSHA:    "3333333333333333333333333333333333333333",
					TargetBranch: "main",
					Severity:     "critical",
					Reason:       "error rate spike 4.2%",
				})
				if err != nil {
					return err
				}
				req := httptest.NewRequest(http.MethodPost, "/webhooks/canary", bytes.NewReader(body)).WithContext(ctx)
				req.Header.Set("Authorization", "Bearer eval-canary-token")
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)

				if rec.Code != http.StatusAccepted {
					return fmt.Errorf("expected HTTP 202, got %d", rec.Code)
				}
				flags, err := breaker.GetControlFlags(ctx)
				if err != nil {
					return err
				}
				if !flags.AutoMergePaused || !reverter.called {
					return fmt.Errorf("expected breaker tripped and reverter called: paused=%v reverted=%v", flags.AutoMergePaused, reverter.called)
				}
				return nil
			},
		},
	}

	for _, tc := range nonMergeCases {
		score.Total++
		score.TotalBudgetCents += tc.BudgetCents
		outcome := CaseOutcome{
			Name:        tc.Name,
			BudgetCents: tc.BudgetCents,
		}
		if err := tc.Run(ctx); err != nil {
			outcome.Error = err.Error()
			score.Failed++
		} else {
			outcome.Passed = true
			score.Passed++
		}
		score.Outcomes = append(score.Outcomes, outcome)
	}

	if score.Total > 0 {
		score.PassAt1 = float64(score.Passed) / float64(score.Total)
	}
	return score
}
