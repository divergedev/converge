package activities

import (
	"context"
	"errors"
	"testing"
)

type stubSkillRulesProvider struct {
	rules []string
	err   error
}

func (s stubSkillRulesProvider) ResolveSkillRules(_ context.Context, _ string) ([]string, error) {
	return s.rules, s.err
}

type stubDiffCritic struct {
	lastReq EvaluateDiffCriticRequest
	res     EvaluateDiffCriticResult
	err     error
}

func (s *stubDiffCritic) EvaluateDiff(_ context.Context, req EvaluateDiffCriticRequest) (EvaluateDiffCriticResult, error) {
	s.lastReq = req
	return s.res, s.err
}

func TestEvaluateDiffCritic_SkipsWhenUnconfigured(t *testing.T) {
	acts := &Activities{}
	res, err := acts.EvaluateDiffCritic(t.Context(), EvaluateDiffCriticRequest{
		RunID:        "r1",
		RepoPath:     "org/svc",
		PatchURI:     "gs://bucket/patch.diff",
		BuilderModel: "gemini-2.5-flash",
	})
	if err != nil {
		t.Fatalf("EvaluateDiffCritic: %v", err)
	}
	if !res.Skipped || !res.Approved {
		t.Fatalf("expected skipped & approved, got %+v", res)
	}

	acts.DiffCritic = &stubDiffCritic{}
	res, err = acts.EvaluateDiffCritic(t.Context(), EvaluateDiffCriticRequest{
		RunID:    "r2",
		RepoPath: "org/svc",
	})
	if err != nil {
		t.Fatalf("EvaluateDiffCritic empty PatchURI: %v", err)
	}
	if !res.Skipped || !res.Approved {
		t.Fatalf("expected skipped & approved for empty PatchURI, got %+v", res)
	}
}

func TestEvaluateDiffCritic_MergesSkillRulesDLPFiltersAndFailsOpen(t *testing.T) {
	dc := &stubDiffCritic{
		res: EvaluateDiffCriticResult{
			Approved:      false,
			Feedback:      "<critic_feedback>\nverdict: REJECTED\n</critic_feedback>",
			CostCents:     3,
			BlockingCount: 1,
		},
	}
	acts := &Activities{
		DiffCritic: dc,
		SkillRules: stubSkillRulesProvider{
			rules: []string{
				"Prefer slog over fmt.Println",
				"Duplicate rule",
				"Secret SSN 123-45-6789",
			},
		},
	}
	res, err := acts.EvaluateDiffCritic(t.Context(), EvaluateDiffCriticRequest{
		RunID:            "r1",
		RepoPath:         "org/svc",
		PatchURI:         "gs://bucket/patch.diff",
		BuilderModel:     "gemini-2.5-flash",
		WorkOrderSummary: "Add logging",
		SkillRules:       []string{"Duplicate rule", "Keep diffs minimal", "Leak SSN 123-45-6789"},
	})
	if err != nil {
		t.Fatalf("EvaluateDiffCritic: %v", err)
	}
	if res.Skipped || res.Approved || res.CostCents != 3 || res.BlockingCount != 1 {
		t.Fatalf("unexpected verdict result: %+v", res)
	}
	wantRules := []string{"Duplicate rule", "Keep diffs minimal", "Prefer slog over fmt.Println"}
	if len(dc.lastReq.SkillRules) != len(wantRules) {
		t.Fatalf("SkillRules = %+v, want %+v", dc.lastReq.SkillRules, wantRules)
	}
	for i := range wantRules {
		if dc.lastReq.SkillRules[i] != wantRules[i] {
			t.Fatalf("SkillRules[%d] = %q, want %q", i, dc.lastReq.SkillRules[i], wantRules[i])
		}
	}

	// Provider error fails open so critic still runs.
	acts.SkillRules = stubSkillRulesProvider{err: errors.New("rules unavailable")}
	if _, err := acts.EvaluateDiffCritic(t.Context(), EvaluateDiffCriticRequest{
		RunID:        "r2",
		RepoPath:     "org/svc",
		PatchURI:     "gs://bucket/patch.diff",
		BuilderModel: "gemini-2.5-flash",
	}); err != nil {
		t.Fatalf("expected fail-open on SkillRulesProvider error, got %v", err)
	}
}
