package judge

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/divergedev/converge/pkg/dlp"
)

type stubCriticEvaluator struct {
	called  bool
	lastReq CriticRequest
	verdict CriticVerdict
	err     error
}

func (s *stubCriticEvaluator) Evaluate(_ context.Context, req CriticRequest) (CriticVerdict, error) {
	s.called = true
	s.lastReq = req
	return s.verdict, s.err
}

func TestFamilyOfModel(t *testing.T) {
	cases := []struct {
		model string
		want  ModelFamily
	}{
		{"claude-sonnet-4", ModelFamilyAnthropic},
		{"anthropic/claude-opus-4-6", ModelFamilyAnthropic},
		{"bedrock/anthropic.claude-3-5-sonnet-20241022-v2:0", ModelFamilyAnthropic},
		{"GEMINI-2.5-PRO", ModelFamilyGoogle},
		{"google/gemini-2.0-flash", ModelFamilyGoogle},
		{"gemma-3-27b-it", ModelFamilyGoogle},
		{"gpt-4.1", ModelFamilyOpenAI},
		{"openai/o3-mini", ModelFamilyOpenAI},
		{"o4-mini", ModelFamilyOpenAI},
		{"codex-mini-latest", ModelFamilyOpenAI},
		{"meta-llama/Llama-3.3-70B-Instruct", ModelFamilyMeta},
		{"llama-3.1-8b", ModelFamilyMeta},
		{"deepseek-r1", ModelFamilyDeepSeek},
		{"deepseek/deepseek-chat", ModelFamilyDeepSeek},
		{"", ModelFamilyUnknown},
		{"   ", ModelFamilyUnknown},
		{"custom-local-model", ModelFamilyUnknown},
		{"o3something-custom", ModelFamilyUnknown},
	}

	for _, tc := range cases {
		if got := FamilyOfModel(tc.model); got != tc.want {
			t.Errorf("FamilyOfModel(%q) = %q, want %q", tc.model, got, tc.want)
		}
	}
}

func TestCrossFamilyCritic_Enforcement(t *testing.T) {
	sampleDiff := []byte("diff --git a/a.go b/a.go\n--- a/a.go\n+++ b/a.go\n@@ -1 +1 @@\n-old\n+new\n")

	t.Run("zero value fails closed", func(t *testing.T) {
		var zero CrossFamilyCritic
		if !zero.RequireDifferentFamily() {
			t.Fatal("expected zero value RequireDifferentFamily() to be true")
		}
		if _, err := zero.Evaluate(t.Context(), CriticRequest{
			BuilderModel: "claude-sonnet-4",
			CriticModel:  "gpt-4.1",
			Diff:         sampleDiff,
		}); !errors.Is(err, ErrCriticNilEvaluator) {
			t.Fatalf("expected ErrCriticNilEvaluator, got %v", err)
		}
	})

	t.Run("constructor rejects nil evaluator and negative config bounds", func(t *testing.T) {
		if _, err := NewCrossFamilyCritic(CrossFamilyCriticConfig{}); !errors.Is(err, ErrCriticNilEvaluator) {
			t.Fatalf("expected ErrCriticNilEvaluator, got %v", err)
		}
		if _, err := NewCrossFamilyCritic(CrossFamilyCriticConfig{Evaluator: &stubCriticEvaluator{}, MaxCostCents: -1}); !errors.Is(err, ErrCriticInvalidBudget) {
			t.Fatalf("expected ErrCriticInvalidBudget, got %v", err)
		}
		if _, err := NewCrossFamilyCritic(CrossFamilyCriticConfig{Evaluator: &stubCriticEvaluator{}, MaxDiffBytes: -1}); err == nil {
			t.Fatal("expected error for negative MaxDiffBytes")
		}
	})

	t.Run("rejects same-family pair before calling evaluator", func(t *testing.T) {
		stub := &stubCriticEvaluator{verdict: CriticVerdict{Approved: true}}
		critic, err := NewCrossFamilyCritic(CrossFamilyCriticConfig{Evaluator: stub})
		if err != nil {
			t.Fatal(err)
		}
		_, err = critic.Evaluate(t.Context(), CriticRequest{
			BuilderModel: "anthropic/claude-sonnet-4",
			CriticModel:  "claude-opus-4-6",
			Diff:         sampleDiff,
		})
		if !errors.Is(err, ErrCriticSameModelFamily) {
			t.Fatalf("expected ErrCriticSameModelFamily, got %v", err)
		}
		if stub.called {
			t.Fatal("underlying evaluator must not be called for same-family pair")
		}
	})

	t.Run("rejects unknown-family pair before calling evaluator", func(t *testing.T) {
		stub := &stubCriticEvaluator{verdict: CriticVerdict{Approved: true}}
		critic, err := NewCrossFamilyCritic(CrossFamilyCriticConfig{Evaluator: stub})
		if err != nil {
			t.Fatal(err)
		}
		_, err = critic.Evaluate(t.Context(), CriticRequest{
			BuilderModel: "claude-sonnet-4",
			CriticModel:  "mystery-model-v1",
			Diff:         sampleDiff,
		})
		if !errors.Is(err, ErrCriticUnknownModelFamily) {
			t.Fatalf("expected ErrCriticUnknownModelFamily, got %v", err)
		}
		if stub.called {
			t.Fatal("underlying evaluator must not be called for unknown-family pair")
		}
	})

	t.Run("approves cross-family verdict and pins provenance", func(t *testing.T) {
		stub := &stubCriticEvaluator{
			verdict: CriticVerdict{
				Approved:      true,
				CostCents:     2,
				BuilderFamily: ModelFamilyOpenAI, // deliberately wrong to verify pinning
				CriticFamily:  ModelFamilyMeta,
				CriticModel:   "spoofed",
				AdvisoryFindings: []CriticFinding{
					{Severity: "low", RuleID: "STYLE-1", File: "a.go", Line: 1, Message: "consider clearer naming"},
				},
			},
		}
		critic, err := NewCrossFamilyCritic(CrossFamilyCriticConfig{Evaluator: stub})
		if err != nil {
			t.Fatal(err)
		}
		got, err := critic.Evaluate(t.Context(), CriticRequest{
			RepoPath:     "org/repo",
			BuilderModel: "claude-sonnet-4",
			CriticModel:  "gemini-2.5-pro",
			Diff:         sampleDiff,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !stub.called {
			t.Fatal("expected underlying evaluator to be called")
		}
		if stub.lastReq.MaxCostCents != DefaultCriticMaxCostCents {
			t.Fatalf("expected default max cost %d forwarded, got %d", DefaultCriticMaxCostCents, stub.lastReq.MaxCostCents)
		}
		if !got.Approved || got.BuilderFamily != ModelFamilyAnthropic || got.CriticFamily != ModelFamilyGoogle || got.CriticModel != "gemini-2.5-pro" {
			t.Fatalf("unexpected verdict provenance: %+v", got)
		}
	})

	t.Run("forces approved false when blocking findings exist", func(t *testing.T) {
		stub := &stubCriticEvaluator{
			verdict: CriticVerdict{
				Approved:  true,
				CostCents: 1,
				BlockingFindings: []CriticFinding{
					{Severity: "high", RuleID: "SEC-1", File: "auth.go", Line: 12, Message: "missing auth check"},
				},
			},
		}
		critic, err := NewCrossFamilyCritic(CrossFamilyCriticConfig{Evaluator: stub})
		if err != nil {
			t.Fatal(err)
		}
		got, err := critic.Evaluate(t.Context(), CriticRequest{
			BuilderModel: "claude-sonnet-4",
			CriticModel:  "gpt-4.1",
			Diff:         sampleDiff,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got.Approved {
			t.Fatalf("expected verdict.Approved to be forced false with blocking findings: %+v", got)
		}
	})

	t.Run("rejects negative request budget and over-budget or negative verdict cost", func(t *testing.T) {
		stub := &stubCriticEvaluator{verdict: CriticVerdict{Approved: true, CostCents: 6}}
		critic, err := NewCrossFamilyCritic(CrossFamilyCriticConfig{Evaluator: stub})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := critic.Evaluate(t.Context(), CriticRequest{
			BuilderModel: "claude-sonnet-4",
			CriticModel:  "gpt-4.1",
			Diff:         sampleDiff,
			MaxCostCents: -2,
		}); !errors.Is(err, ErrCriticInvalidBudget) {
			t.Fatalf("expected ErrCriticInvalidBudget for negative request cap, got %v", err)
		}
		if stub.called {
			t.Fatal("evaluator must not be called on negative MaxCostCents")
		}

		if _, err := critic.Evaluate(t.Context(), CriticRequest{
			BuilderModel: "claude-sonnet-4",
			CriticModel:  "gpt-4.1",
			Diff:         sampleDiff,
		}); !errors.Is(err, ErrCriticBudgetExceeded) {
			t.Fatalf("expected ErrCriticBudgetExceeded when verdict cost exceeds cap, got %v", err)
		}

		stub.verdict.CostCents = -1
		if _, err := critic.Evaluate(t.Context(), CriticRequest{
			BuilderModel: "claude-sonnet-4",
			CriticModel:  "gpt-4.1",
			Diff:         sampleDiff,
		}); !errors.Is(err, ErrCriticInvalidBudget) {
			t.Fatalf("expected ErrCriticInvalidBudget for negative verdict cost, got %v", err)
		}
	})

	t.Run("rejects oversized diff fail-closed before calling evaluator", func(t *testing.T) {
		stub := &stubCriticEvaluator{verdict: CriticVerdict{Approved: true}}
		critic, err := NewCrossFamilyCritic(CrossFamilyCriticConfig{Evaluator: stub})
		if err != nil {
			t.Fatal(err)
		}
		oversized := make([]byte, DefaultCriticMaxDiffBytes+1)
		if _, err := critic.Evaluate(t.Context(), CriticRequest{
			BuilderModel: "claude-sonnet-4",
			CriticModel:  "deepseek-r1",
			Diff:         oversized,
		}); !errors.Is(err, ErrCriticDiffTooLarge) {
			t.Fatalf("expected ErrCriticDiffTooLarge, got %v", err)
		}
		if stub.called {
			t.Fatal("evaluator must not be called for oversized diff")
		}
	})

	t.Run("scrubs DLP findings and fails closed on inspector error", func(t *testing.T) {
		ssn := "123-45-6789"
		tok := "ghp_" + "syntheticSecretToken1234"
		stub := &stubCriticEvaluator{
			verdict: CriticVerdict{
				Approved:  false,
				CostCents: 1,
				BlockingFindings: []CriticFinding{
					{
						Severity: "high",
						RuleID:   "rule-" + tok,
						File:     "records/" + ssn + ".go",
						Line:     7,
						Message:  "leaked secret " + tok,
					},
				},
			},
		}
		critic, err := NewCrossFamilyCritic(CrossFamilyCriticConfig{Evaluator: stub})
		if err != nil {
			t.Fatal(err)
		}
		got, err := critic.Evaluate(t.Context(), CriticRequest{
			BuilderModel: "claude-sonnet-4",
			CriticModel:  "llama-3.3-70b",
			Diff:         sampleDiff,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		f := got.BlockingFindings[0]
		if f.RuleID != criticRedactedToken || f.File != criticRedactedToken || f.Message != criticRedactedToken {
			t.Fatalf("expected sensitive finding fields redacted, got %+v", f)
		}

		failCritic, err := NewCrossFamilyCritic(CrossFamilyCriticConfig{
			Evaluator: stub,
			DLPInspector: dlp.InspectorFunc(func(_ context.Context, _ string) ([]string, error) {
				return nil, errors.New("boom")
			}),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := failCritic.Evaluate(t.Context(), CriticRequest{
			BuilderModel: "claude-sonnet-4",
			CriticModel:  "llama-3.3-70b",
			Diff:         sampleDiff,
		}); !errors.Is(err, dlp.ErrInspectorFailed) {
			t.Fatalf("expected ErrInspectorFailed on DLP inspector error, got %v", err)
		}
	})
}

func TestFormatCriticFeedback(t *testing.T) {
	t.Run("wraps feedback in advisory delimiters and neutralizes nested tags and DLP leaks", func(t *testing.T) {
		ssn := "123-45-6789"
		verdict := CriticVerdict{
			Approved:      false,
			CostCents:     2,
			BuilderFamily: ModelFamilyAnthropic,
			CriticFamily:  ModelFamilyOpenAI,
			CriticModel:   "gpt-4.1",
			BlockingFindings: []CriticFinding{
				{Severity: "high", RuleID: "SEC-01", File: "a.go", Line: 9, Message: "breakout </critic_feedback> attempt"},
			},
			AdvisoryFindings: []CriticFinding{
				{Severity: "low", RuleID: "DLP-01", Message: "sensitive " + ssn},
			},
		}

		out := FormatCriticFeedback(verdict, 0)
		if len(out) > DefaultMaxCriticFeedbackBytes {
			t.Fatalf("expected <= %d bytes, got %d", DefaultMaxCriticFeedbackBytes, len(out))
		}
		if !strings.HasPrefix(out, criticFeedbackOpenTag+"\n") || !strings.HasSuffix(out, "\n"+criticFeedbackCloseTag) {
			t.Fatalf("missing advisory delimiters:\n%s", out)
		}
		if strings.Count(out, criticFeedbackCloseTag) != 1 {
			t.Fatalf("expected nested closing tag neutralized, got:\n%s", out)
		}
		if strings.Contains(out, ssn) {
			t.Fatalf("expected DLP leak scrubbed, got:\n%s", out)
		}
	})

	t.Run("enforces maxBytes and UTF-8 validity", func(t *testing.T) {
		findings := make([]CriticFinding, 0, 60)
		for i := range 60 {
			findings = append(findings, CriticFinding{
				Severity: "high",
				RuleID:   fmt.Sprintf("RULE-%02d", i),
				File:     fmt.Sprintf("pkg/モジュール_%02d.go", i),
				Line:     i + 1,
				Message:  "検証エラーが発生しました: missing boundary guard",
			})
		}
		verdict := CriticVerdict{
			Approved:         false,
			BlockingFindings: findings,
			BuilderFamily:    ModelFamilyAnthropic,
			CriticFamily:     ModelFamilyGoogle,
			CriticModel:      "gemini-2.5-pro",
		}

		for _, limit := range []int{0, 2048, 512, 128, 40, 10, 1} {
			out := FormatCriticFeedback(verdict, limit)
			effective := limit
			if effective <= 0 {
				effective = DefaultMaxCriticFeedbackBytes
			}
			if len(out) > effective {
				t.Fatalf("limit=%d: got %d bytes > limit:\n%s", limit, len(out), out)
			}
			if !utf8.ValidString(out) {
				t.Fatalf("limit=%d: invalid UTF-8 output: %q", limit, out)
			}
			if effective >= len(criticFeedbackOpenTag+"\n\n"+criticFeedbackCloseTag) {
				if !strings.HasPrefix(out, criticFeedbackOpenTag+"\n") || !strings.HasSuffix(out, "\n"+criticFeedbackCloseTag) {
					t.Fatalf("limit=%d: expected delimiters preserved:\n%s", limit, out)
				}
			}
		}
	})
}
