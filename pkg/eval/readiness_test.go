// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package eval

import (
	"math"
	"reflect"
	"slices"
	"testing"
)

func healthySignals(stage AutonomyStage) RepoReadinessSignals {
	return RepoReadinessSignals{
		RepoPath:             "example/service-a",
		CurrentStage:         stage,
		ConsecutiveDays:      30,
		CodeownersCompliant:  true,
		PassRate:             0.96,
		FlakeRate:            0.01,
		RevertRate:           0.00,
		SampleCount:          25,
		PolicyViolationCount: 0,
	}
}

func TestAutonomyStageHelpers(t *testing.T) {
	if !StageShadow.IsValid() || !StageTier0A.IsValid() || !StageTier0B.IsValid() || !StageTier1.IsValid() {
		t.Fatal("expected all defined stages to be valid")
	}
	if AutonomyStage("unknown").IsValid() {
		t.Fatal("expected unknown stage to be invalid")
	}

	if got, ok := ParseAutonomyStage("  Tier0A "); !ok || got != StageTier0A {
		t.Fatalf("expected ParseAutonomyStage to normalize tier0a, got %q ok=%v", got, ok)
	}
	if _, ok := ParseAutonomyStage("tier99"); ok {
		t.Fatal("expected unknown stage parse to fail")
	}

	if prev, ok := StageShadow.Previous(); ok || prev != StageShadow {
		t.Fatalf("expected shadow previous floor, got %q ok=%v", prev, ok)
	}
	if prev, ok := StageTier1.Previous(); !ok || prev != StageTier0B {
		t.Fatalf("expected tier1 previous tier0b, got %q ok=%v", prev, ok)
	}
	if next, ok := StageTier1.Next(); ok || next != StageTier1 {
		t.Fatalf("expected tier1 next ceiling, got %q ok=%v", next, ok)
	}
}

func TestEvaluateRepoReadiness_StagePromotions(t *testing.T) {
	thresholds := DefaultReadinessThresholds()
	cases := []struct {
		from AutonomyStage
		to   AutonomyStage
	}{
		{StageShadow, StageTier0A},
		{StageTier0A, StageTier0B},
		{StageTier0B, StageTier1},
	}

	for _, tc := range cases {
		t.Run(string(tc.from)+"_to_"+string(tc.to), func(t *testing.T) {
			rep := EvaluateRepoReadiness(healthySignals(tc.from), thresholds)
			if rep.Action != ActionPromote || rep.RecommendedStage != tc.to {
				t.Fatalf("expected promote %s->%s, got action=%s recommended=%s reasons=%+v",
					tc.from, tc.to, rep.Action, rep.RecommendedStage, rep.Reasons)
			}
			if len(rep.FailingGates) != 0 {
				t.Fatalf("expected no failing gates, got %v", rep.FailingGates)
			}
			if rep.Score < 80 || rep.Score > 100 {
				t.Fatalf("expected high valid score in [80,100], got %d", rep.Score)
			}
		})
	}
}

func TestEvaluateRepoReadiness_Holds(t *testing.T) {
	thresholds := DefaultReadinessThresholds()

	t.Run("insufficient consecutive days", func(t *testing.T) {
		sig := healthySignals(StageShadow)
		sig.ConsecutiveDays = 29
		rep := EvaluateRepoReadiness(sig, thresholds)
		if rep.Action != ActionHold || rep.RecommendedStage != StageShadow {
			t.Fatalf("expected hold at shadow, got %+v", rep)
		}
		if !slices.Contains(rep.FailingGates, "consecutive_days") {
			t.Fatalf("expected consecutive_days failing gate, got %v", rep.FailingGates)
		}
	})

	t.Run("missing sample count", func(t *testing.T) {
		sig := healthySignals(StageTier0A)
		sig.SampleCount = 19
		rep := EvaluateRepoReadiness(sig, thresholds)
		if rep.Action != ActionHold || rep.RecommendedStage != StageTier0A {
			t.Fatalf("expected hold at tier0a, got %+v", rep)
		}
		if !slices.Contains(rep.FailingGates, "sample_count") {
			t.Fatalf("expected sample_count failing gate, got %v", rep.FailingGates)
		}
	})

	t.Run("low pass rate holds", func(t *testing.T) {
		sig := healthySignals(StageTier0B)
		sig.PassRate = 0.85
		rep := EvaluateRepoReadiness(sig, thresholds)
		if rep.Action != ActionHold || rep.RecommendedStage != StageTier0B {
			t.Fatalf("expected hold at tier0b, got %+v", rep)
		}
		if !slices.Contains(rep.FailingGates, "pass_rate") {
			t.Fatalf("expected pass_rate failing gate, got %v", rep.FailingGates)
		}
	})

	t.Run("elevated flake rate between max and demote holds", func(t *testing.T) {
		sig := healthySignals(StageTier0A)
		sig.FlakeRate = 0.03
		rep := EvaluateRepoReadiness(sig, thresholds)
		if rep.Action != ActionHold || rep.RecommendedStage != StageTier0A {
			t.Fatalf("expected hold at tier0a, got %+v", rep)
		}
		if !slices.Contains(rep.FailingGates, "flake_rate") {
			t.Fatalf("expected flake_rate failing gate, got %v", rep.FailingGates)
		}
	})

	t.Run("policy violations hold", func(t *testing.T) {
		sig := healthySignals(StageTier0A)
		sig.PolicyViolationCount = 1
		rep := EvaluateRepoReadiness(sig, thresholds)
		if rep.Action != ActionHold || rep.RecommendedStage != StageTier0A {
			t.Fatalf("expected hold at tier0a, got %+v", rep)
		}
		if !slices.Contains(rep.FailingGates, "policy_violations") {
			t.Fatalf("expected policy_violations failing gate, got %v", rep.FailingGates)
		}
	})

	t.Run("tier1 ceiling holds when healthy", func(t *testing.T) {
		rep := EvaluateRepoReadiness(healthySignals(StageTier1), thresholds)
		if rep.Action != ActionHold || rep.RecommendedStage != StageTier1 {
			t.Fatalf("expected hold at tier1 ceiling, got %+v", rep)
		}
		if len(rep.Reasons) == 0 || rep.Reasons[0].Code != "stage_ceiling" {
			t.Fatalf("expected stage_ceiling reason, got %+v", rep.Reasons)
		}
	})

	t.Run("shadow holds when codeowners non-compliant", func(t *testing.T) {
		sig := healthySignals(StageShadow)
		sig.CodeownersCompliant = false
		rep := EvaluateRepoReadiness(sig, thresholds)
		if rep.Action != ActionHold || rep.RecommendedStage != StageShadow {
			t.Fatalf("expected hold at shadow when non-compliant, got %+v", rep)
		}
		if !slices.Contains(rep.FailingGates, "codeowners_compliant") {
			t.Fatalf("expected codeowners_compliant failing gate, got %v", rep.FailingGates)
		}
	})
}

func TestEvaluateRepoReadiness_ImmediateFailClosedDemote(t *testing.T) {
	thresholds := DefaultReadinessThresholds()

	for _, stage := range []AutonomyStage{StageTier0A, StageTier0B, StageTier1} {
		t.Run("flake_spike_"+string(stage), func(t *testing.T) {
			sig := healthySignals(stage)
			sig.FlakeRate = 0.06
			rep := EvaluateRepoReadiness(sig, thresholds)
			if rep.Action != ActionDemote || rep.RecommendedStage != StageShadow {
				t.Fatalf("expected immediate demote to shadow, got %+v", rep)
			}
			if !slices.Contains(rep.FailingGates, "flake_rate") || rep.Reasons[0].Code != "flake_spike" {
				t.Fatalf("expected flake_spike reason, got gates=%v reasons=%+v", rep.FailingGates, rep.Reasons)
			}
		})

		t.Run("revert_spike_"+string(stage), func(t *testing.T) {
			sig := healthySignals(stage)
			sig.RevertRate = 0.04
			rep := EvaluateRepoReadiness(sig, thresholds)
			if rep.Action != ActionDemote || rep.RecommendedStage != StageShadow {
				t.Fatalf("expected immediate demote to shadow, got %+v", rep)
			}
			if !slices.Contains(rep.FailingGates, "revert_rate") || rep.Reasons[0].Code != "revert_spike" {
				t.Fatalf("expected revert_spike reason, got gates=%v reasons=%+v", rep.FailingGates, rep.Reasons)
			}
		})

		t.Run("codeowners_lost_"+string(stage), func(t *testing.T) {
			sig := healthySignals(stage)
			sig.CodeownersCompliant = false
			rep := EvaluateRepoReadiness(sig, thresholds)
			if rep.Action != ActionDemote || rep.RecommendedStage != StageShadow {
				t.Fatalf("expected immediate demote to shadow, got %+v", rep)
			}
			if !slices.Contains(rep.FailingGates, "codeowners_compliant") || rep.Reasons[0].Code != "codeowners_non_compliant" {
				t.Fatalf("expected codeowners_non_compliant reason, got gates=%v reasons=%+v", rep.FailingGates, rep.Reasons)
			}
		})
	}
}

func TestEvaluateRepoReadiness_ScoreDeterminismAndBounds(t *testing.T) {
	thresholds := DefaultReadinessThresholds()

	perfect := RepoReadinessSignals{
		CurrentStage:        StageShadow,
		ConsecutiveDays:     60,
		CodeownersCompliant: true,
		PassRate:            1.0,
		FlakeRate:           0,
		RevertRate:          0,
		SampleCount:         100,
	}
	r1 := EvaluateRepoReadiness(perfect, thresholds)
	r2 := EvaluateRepoReadiness(perfect, thresholds)
	if !reflect.DeepEqual(r1, r2) {
		t.Fatalf("expected deterministic identical reports, got %+v vs %+v", r1, r2)
	}
	if r1.Score != 100 {
		t.Fatalf("expected perfect score clamped to 100, got %d", r1.Score)
	}

	worst := RepoReadinessSignals{
		CurrentStage:         StageTier1,
		ConsecutiveDays:      0,
		CodeownersCompliant:  false,
		PassRate:             0,
		FlakeRate:            1.0,
		RevertRate:           1.0,
		SampleCount:          0,
		PolicyViolationCount: 50,
	}
	rw := EvaluateRepoReadiness(worst, thresholds)
	if rw.Score != 0 {
		t.Fatalf("expected worst score clamped to 0, got %d", rw.Score)
	}
	if rw.Action != ActionDemote || rw.RecommendedStage != StageShadow {
		t.Fatalf("expected demote to shadow for worst signals, got %+v", rw)
	}
}

func TestEvaluateRepoReadiness_InvalidAndEdgeInputs(t *testing.T) {
	thresholds := DefaultReadinessThresholds()

	cases := []struct {
		name         string
		mutate       func(*RepoReadinessSignals)
		mutateThresh func(*ReadinessThresholds)
		expectAction ReadinessAction
		expectGate   string
	}{
		{
			name:         "invalid stage",
			mutate:       func(s *RepoReadinessSignals) { s.CurrentStage = "bogus" },
			expectAction: ActionHold,
			expectGate:   "current_stage",
		},
		{
			name:         "NaN pass rate above shadow demotes",
			mutate:       func(s *RepoReadinessSignals) { s.PassRate = math.NaN() },
			expectAction: ActionDemote,
			expectGate:   "pass_rate",
		},
		{
			name:         "Inf flake rate above shadow demotes",
			mutate:       func(s *RepoReadinessSignals) { s.FlakeRate = math.Inf(1) },
			expectAction: ActionDemote,
			expectGate:   "flake_rate",
		},
		{
			name:         "negative revert rate above shadow demotes",
			mutate:       func(s *RepoReadinessSignals) { s.RevertRate = -0.01 },
			expectAction: ActionDemote,
			expectGate:   "revert_rate",
		},
		{
			name:         "pass rate above 1.0 above shadow demotes",
			mutate:       func(s *RepoReadinessSignals) { s.PassRate = 1.2 },
			expectAction: ActionDemote,
			expectGate:   "pass_rate",
		},
		{
			name:         "negative consecutive days",
			mutate:       func(s *RepoReadinessSignals) { s.ConsecutiveDays = -5 },
			expectAction: ActionDemote,
			expectGate:   "consecutive_days",
		},
		{
			name:         "negative sample count",
			mutate:       func(s *RepoReadinessSignals) { s.SampleCount = -1 },
			expectAction: ActionDemote,
			expectGate:   "sample_count",
		},
		{
			name:         "negative policy violations",
			mutate:       func(s *RepoReadinessSignals) { s.PolicyViolationCount = -2 },
			expectAction: ActionDemote,
			expectGate:   "policy_violations",
		},
		{
			name:         "NaN threshold fails closed",
			mutateThresh: func(th *ReadinessThresholds) { th.MinPassRate = math.NaN() },
			expectAction: ActionDemote,
			expectGate:   "min_pass_rate",
		},
		{
			name:         "negative threshold fails closed",
			mutateThresh: func(th *ReadinessThresholds) { th.MinConsecutiveDays = -1 },
			expectAction: ActionDemote,
			expectGate:   "min_consecutive_days",
		},
		{
			name: "invalid signal at shadow holds with score 0",
			mutate: func(s *RepoReadinessSignals) {
				s.CurrentStage = StageShadow
				s.FlakeRate = math.NaN()
			},
			expectAction: ActionHold,
			expectGate:   "flake_rate",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sig := healthySignals(StageTier0A)
			th := thresholds
			if tc.mutate != nil {
				tc.mutate(&sig)
			}
			if tc.mutateThresh != nil {
				tc.mutateThresh(&th)
			}
			rep := EvaluateRepoReadiness(sig, th)
			if rep.Action != tc.expectAction || rep.RecommendedStage != StageShadow {
				t.Fatalf("expected action=%s recommended=shadow, got %+v", tc.expectAction, rep)
			}
			if rep.Score != 0 {
				t.Fatalf("expected score 0 on invalid input, got %d", rep.Score)
			}
			if !slices.Contains(rep.FailingGates, tc.expectGate) {
				t.Fatalf("expected failing gate %q, got %v", tc.expectGate, rep.FailingGates)
			}
		})
	}
}
