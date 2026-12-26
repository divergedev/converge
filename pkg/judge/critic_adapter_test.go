package judge

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/divergedev/converge/pkg/activities"
)

type stubPatchReader struct {
	data    []byte
	err     error
	lastMax int64
}

func (s *stubPatchReader) FetchPatch(_ context.Context, _ string, maxBytes int64) ([]byte, error) {
	s.lastMax = maxBytes
	return s.data, s.err
}

func TestActivitiesCriticAdapter(t *testing.T) {
	t.Run("skips when unconfigured", func(t *testing.T) {
		var zero ActivitiesCriticAdapter
		res, err := zero.EvaluateDiff(t.Context(), activities.EvaluateDiffCriticRequest{
			PatchURI:     "gs://bucket/patch.diff",
			BuilderModel: "gemini-2.5-flash",
		})
		if err != nil || !res.Skipped || !res.Approved {
			t.Fatalf("expected skipped & approved, got res=%+v err=%v", res, err)
		}

		noModel := &ActivitiesCriticAdapter{Evaluator: &stubCriticEvaluator{}}
		res, err = noModel.EvaluateDiff(t.Context(), activities.EvaluateDiffCriticRequest{
			PatchURI:     "gs://bucket/patch.diff",
			BuilderModel: "gemini-2.5-flash",
		})
		if err != nil || !res.Skipped || !res.Approved {
			t.Fatalf("expected skipped & approved when model empty, got res=%+v err=%v", res, err)
		}
	})

	t.Run("requires patch reader", func(t *testing.T) {
		ad := &ActivitiesCriticAdapter{
			Evaluator:    &stubCriticEvaluator{},
			DefaultModel: "claude-3-7-sonnet",
		}
		_, err := ad.EvaluateDiff(t.Context(), activities.EvaluateDiffCriticRequest{
			PatchURI:     "gs://bucket/patch.diff",
			BuilderModel: "gemini-2.5-flash",
		})
		if !errors.Is(err, ErrCriticNilPatchReader) {
			t.Fatalf("expected ErrCriticNilPatchReader, got %v", err)
		}
	})

	t.Run("evaluates cross-family verdict with skill rules and feedback", func(t *testing.T) {
		ev := &stubCriticEvaluator{
			verdict: CriticVerdict{
				Approved:  false,
				CostCents: 4,
				BlockingFindings: []CriticFinding{
					{Severity: "blocking", RuleID: "USE-SLOG", File: "main.go", Line: 10, Message: "Use structured logging."},
				},
				AdvisoryFindings: []CriticFinding{
					{Severity: "advisory", Message: "Extract helper."},
				},
			},
		}
		critic, err := NewCrossFamilyCritic(CrossFamilyCriticConfig{Evaluator: ev})
		if err != nil {
			t.Fatal(err)
		}
		reader := &stubPatchReader{data: []byte("diff --git a/main.go b/main.go\n")}
		ad := &ActivitiesCriticAdapter{
			Evaluator:    critic,
			PatchReader:  reader,
			DefaultModel: "claude-3-7-sonnet",
		}
		res, err := ad.EvaluateDiff(t.Context(), activities.EvaluateDiffCriticRequest{
			RunID:            "r1",
			RepoPath:         "org/svc",
			PatchURI:         "gs://bucket/patch.diff",
			BuilderModel:     "gemini-2.5-flash",
			WorkOrderSummary: "Add logging",
			SkillRules:       []string{"Use slog"},
		})
		if err != nil {
			t.Fatalf("EvaluateDiff: %v", err)
		}
		if reader.lastMax != DefaultCriticMaxDiffBytes {
			t.Fatalf("lastMax = %d, want %d", reader.lastMax, DefaultCriticMaxDiffBytes)
		}
		if res.Skipped || res.Approved || res.CostCents != 4 || res.BlockingCount != 1 || res.AdvisoryCount != 1 {
			t.Fatalf("unexpected result: %+v", res)
		}
		if res.CriticFamily != string(ModelFamilyAnthropic) || res.CriticModel != "claude-3-7-sonnet" {
			t.Fatalf("unexpected model/family: %+v", res)
		}
		if !strings.Contains(res.Feedback, "<critic_feedback>") || !strings.Contains(res.Feedback, "USE-SLOG") {
			t.Fatalf("unexpected feedback: %q", res.Feedback)
		}
		if len(ev.lastReq.SkillRules) != 1 || ev.lastReq.SkillRules[0] != "Use slog" {
			t.Fatalf("unexpected forwarded SkillRules: %+v", ev.lastReq.SkillRules)
		}

		// Same-family request fails closed via CrossFamilyCritic.
		if _, err := ad.EvaluateDiff(t.Context(), activities.EvaluateDiffCriticRequest{
			PatchURI:     "gs://bucket/patch.diff",
			BuilderModel: "claude-3-5-sonnet",
			CriticModel:  "claude-3-7-sonnet",
		}); !errors.Is(err, ErrCriticSameModelFamily) {
			t.Fatalf("expected ErrCriticSameModelFamily, got %v", err)
		}
	})
}
