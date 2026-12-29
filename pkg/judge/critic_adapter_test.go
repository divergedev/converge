package judge

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/dlp"
	"github.com/divergedev/converge/pkg/inspector"
)

type stubPatchReader struct {
	data    []byte
	byURI   map[string][]byte
	err     error
	lastMax int64
}

func (s *stubPatchReader) FetchPatch(_ context.Context, uri string, maxBytes int64) ([]byte, error) {
	s.lastMax = maxBytes
	if s.byURI != nil {
		if b, ok := s.byURI[uri]; ok {
			return b, s.err
		}
	}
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

	t.Run("composes parent and delta patches", func(t *testing.T) {
		ev := &stubCriticEvaluator{verdict: CriticVerdict{Approved: true}}
		ad := &ActivitiesCriticAdapter{
			Evaluator: ev,
			PatchReader: &stubPatchReader{
				byURI: map[string][]byte{
					"gs://bucket/parent.diff": []byte("diff --git a/p.go b/p.go\n+parent\n"),
					"gs://bucket/delta.diff":  []byte("diff --git a/d.go b/d.go\n+delta\n"),
				},
			},
			DefaultModel: "claude-3-7-sonnet",
		}
		res, err := ad.EvaluateDiff(t.Context(), activities.EvaluateDiffCriticRequest{
			ParentPatchURI: "gs://bucket/parent.diff",
			PatchURI:       "gs://bucket/delta.diff",
			BuilderModel:   "gemini-2.5-flash",
		})
		if err != nil || !res.Approved {
			t.Fatalf("expected approved composed evaluation, got res=%+v err=%v", res, err)
		}
		gotDiff := string(ev.lastReq.Diff)
		if !strings.Contains(gotDiff, "+parent") || !strings.Contains(gotDiff, "+delta") {
			t.Fatalf("expected both parent and delta patches in critic diff, got %q", gotDiff)
		}
	})

	t.Run("blocks DLP-flagged diff before calling evaluator", func(t *testing.T) {
		ev := &stubCriticEvaluator{verdict: CriticVerdict{Approved: true}}
		ad := &ActivitiesCriticAdapter{
			Evaluator:    ev,
			PatchReader:  &stubPatchReader{data: []byte("diff --git a/a.go b/a.go\n+ssn := \"123-45-6789\"\n")},
			DefaultModel: "claude-3-7-sonnet",
		}
		_, err := ad.EvaluateDiff(t.Context(), activities.EvaluateDiffCriticRequest{
			PatchURI:     "gs://bucket/patch.diff",
			BuilderModel: "gemini-2.5-flash",
		})
		if !errors.Is(err, ErrCriticDiffBlockedByDLP) {
			t.Fatalf("expected ErrCriticDiffBlockedByDLP, got %v", err)
		}
		if len(ev.lastReq.Diff) != 0 {
			t.Fatal("evaluator must not be called for DLP-blocked diff")
		}

		// Custom DLPInspector hit and error both fail closed.
		ad.PatchReader = &stubPatchReader{data: []byte("diff --git a/a.go b/a.go\n+clean\n")}
		ad.DLPInspector = dlp.InspectorFunc(func(_ context.Context, _ string) ([]string, error) {
			return []string{"CUSTOM_PHI"}, nil
		})
		if _, err := ad.EvaluateDiff(t.Context(), activities.EvaluateDiffCriticRequest{
			PatchURI:     "gs://bucket/patch.diff",
			BuilderModel: "gemini-2.5-flash",
		}); !errors.Is(err, ErrCriticDiffBlockedByDLP) {
			t.Fatalf("expected ErrCriticDiffBlockedByDLP on custom hit, got %v", err)
		}
		ad.DLPInspector = dlp.InspectorFunc(func(_ context.Context, _ string) ([]string, error) {
			return nil, errors.New("dlp offline")
		})
		if _, err := ad.EvaluateDiff(t.Context(), activities.EvaluateDiffCriticRequest{
			PatchURI:     "gs://bucket/patch.diff",
			BuilderModel: "gemini-2.5-flash",
		}); !errors.Is(err, ErrCriticDiffBlockedByDLP) {
			t.Fatalf("expected ErrCriticDiffBlockedByDLP on inspector error, got %v", err)
		}
	})

	t.Run("skips cleanly on ErrPatchTooLarge and ErrCriticDiffTooLarge", func(t *testing.T) {
		ev := &stubCriticEvaluator{verdict: CriticVerdict{Approved: false}}
		ad := &ActivitiesCriticAdapter{
			Evaluator:    ev,
			PatchReader:  &stubPatchReader{err: inspector.ErrPatchTooLarge},
			DefaultModel: "claude-3-7-sonnet",
		}
		res, err := ad.EvaluateDiff(t.Context(), activities.EvaluateDiffCriticRequest{
			RunID:        "r-big",
			RepoPath:     "org/svc",
			PatchURI:     "gs://bucket/huge.diff",
			BuilderModel: "gemini-2.5-flash",
		})
		if err != nil || !res.Skipped || !res.Approved || res.SkipReason != "diff_too_large" {
			t.Fatalf("expected skipped/approved diff_too_large on ErrPatchTooLarge, got res=%+v err=%v", res, err)
		}

		// Parent patch ErrPatchTooLarge.
		res, err = ad.EvaluateDiff(t.Context(), activities.EvaluateDiffCriticRequest{
			ParentPatchURI: "gs://bucket/huge-parent.diff",
			PatchURI:       "gs://bucket/delta.diff",
			BuilderModel:   "gemini-2.5-flash",
		})
		if err != nil || !res.Skipped || !res.Approved || res.SkipReason != "diff_too_large" {
			t.Fatalf("expected skipped/approved diff_too_large on parent ErrPatchTooLarge, got res=%+v err=%v", res, err)
		}

		// Composed parent + delta exceeds maxDiff.
		ad.PatchReader = &stubPatchReader{
			byURI: map[string][]byte{
				"gs://bucket/p.diff": []byte(strings.Repeat("a", 40)),
				"gs://bucket/d.diff": []byte(strings.Repeat("b", 40)),
			},
		}
		res, err = ad.EvaluateDiff(t.Context(), activities.EvaluateDiffCriticRequest{
			ParentPatchURI: "gs://bucket/p.diff",
			PatchURI:       "gs://bucket/d.diff",
			BuilderModel:   "gemini-2.5-flash",
			MaxDiffBytes:   60,
		})
		if err != nil || !res.Skipped || !res.Approved || res.SkipReason != "diff_too_large" {
			t.Fatalf("expected skipped/approved diff_too_large on composed overflow, got res=%+v err=%v", res, err)
		}

		// Evaluator returning ErrCriticDiffTooLarge (via CrossFamilyCritic).
		critic, err := NewCrossFamilyCritic(CrossFamilyCriticConfig{Evaluator: ev, MaxDiffBytes: 10})
		if err != nil {
			t.Fatal(err)
		}
		ad.Evaluator = critic
		ad.PatchReader = &stubPatchReader{data: []byte("diff --git a/a.go b/a.go\n+too long for critic limit\n")}
		res, err = ad.EvaluateDiff(t.Context(), activities.EvaluateDiffCriticRequest{
			PatchURI:     "gs://bucket/medium.diff",
			BuilderModel: "gemini-2.5-flash",
		})
		if err != nil || !res.Skipped || !res.Approved || res.SkipReason != "diff_too_large" {
			t.Fatalf("expected skipped/approved diff_too_large on ErrCriticDiffTooLarge, got res=%+v err=%v", res, err)
		}
		if ev.called {
			t.Fatal("underlying evaluator must not be called when diff exceeds maxDiff")
		}
	})
}
