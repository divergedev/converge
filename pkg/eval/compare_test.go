// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package eval

import (
	"strings"
	"testing"
)

func TestCompareScorecards_PromotionPass(t *testing.T) {
	base := ShadowScorecard{
		Total:                20,
		Passed:               16,
		PassRate:             0.80,
		FirstAttemptPassRate: 0.60,
		CostPerGreenCentsUSD: 25.0,
		WallClockP50Ms:       4000,
		WallClockP90Ms:       9000,
		MedianDiffRatio:      1.2,
	}
	cand := ShadowScorecard{
		Total:                20,
		Passed:               17,
		PassRate:             0.85,
		FirstAttemptPassRate: 0.65,
		CostPerGreenCentsUSD: 27.5, // +10% <= 15%
		WallClockP50Ms:       3800,
		WallClockP90Ms:       8500,
		MedianDiffRatio:      1.4,
	}

	report := CompareScorecards(base, cand, DefaultPromotionThresholds())
	if !report.Promotable {
		t.Fatalf("expected promotable=true, blocking=%v", report.BlockingReasons)
	}
	if report.DiffBloatFlagged || report.CostOffsetApplied {
		t.Fatalf("expected no flags/offset, got bloat=%v offset=%v", report.DiffBloatFlagged, report.CostOffsetApplied)
	}

	md := FormatComparisonMarkdown(report)
	if !strings.Contains(md, "PROMOTABLE") || !strings.Contains(md, "First-attempt pass rate") || !strings.Contains(md, "Median diff ratio") {
		t.Fatalf("unexpected markdown output:\n%s", md)
	}
}

func TestCompareScorecards_BlocksPassRateRegression(t *testing.T) {
	base := ShadowScorecard{PassRate: 0.80, FirstAttemptPassRate: 0.60, CostPerGreenCentsUSD: 20}
	cand := ShadowScorecard{PassRate: 0.75, FirstAttemptPassRate: 0.60, CostPerGreenCentsUSD: 20}

	report := CompareScorecards(base, cand, DefaultPromotionThresholds())
	if report.Promotable {
		t.Fatal("expected pass_rate regression to block promotion")
	}
	if len(report.BlockingReasons) == 0 || !strings.Contains(report.BlockingReasons[0], "pass_rate") {
		t.Fatalf("expected pass_rate blocking reason, got %v", report.BlockingReasons)
	}
}

func TestCompareScorecards_BlocksFirstAttemptPassRateRegression(t *testing.T) {
	base := ShadowScorecard{PassRate: 0.80, FirstAttemptPassRate: 0.65, CostPerGreenCentsUSD: 20}
	cand := ShadowScorecard{PassRate: 0.85, FirstAttemptPassRate: 0.60, CostPerGreenCentsUSD: 20}

	report := CompareScorecards(base, cand, DefaultPromotionThresholds())
	if report.Promotable {
		t.Fatal("expected first_attempt_pass_rate regression to block promotion")
	}
	if len(report.BlockingReasons) == 0 || !strings.Contains(report.BlockingReasons[0], "first_attempt_pass_rate") {
		t.Fatalf("expected first_attempt_pass_rate blocking reason, got %v", report.BlockingReasons)
	}
}

func TestCompareScorecards_BlocksCostIncreaseAndAppliesPassRateLiftExemption(t *testing.T) {
	base := ShadowScorecard{PassRate: 0.70, FirstAttemptPassRate: 0.50, CostPerGreenCentsUSD: 20}

	// +25% cost with only +5pp pass rate lift -> BLOCKED.
	blockedCand := ShadowScorecard{PassRate: 0.75, FirstAttemptPassRate: 0.55, CostPerGreenCentsUSD: 25}
	blocked := CompareScorecards(base, blockedCand, DefaultPromotionThresholds())
	if blocked.Promotable {
		t.Fatal("expected >15% cost increase without >=10pp pass_rate lift to block promotion")
	}
	if len(blocked.BlockingReasons) == 0 || !strings.Contains(blocked.BlockingReasons[0], "cost_per_green") {
		t.Fatalf("expected cost_per_green blocking reason, got %v", blocked.BlockingReasons)
	}

	// +25% cost with +10pp pass rate lift -> EXEMPTED (promotable with warning).
	exemptCand := ShadowScorecard{PassRate: 0.80, FirstAttemptPassRate: 0.55, CostPerGreenCentsUSD: 25}
	exempt := CompareScorecards(base, exemptCand, DefaultPromotionThresholds())
	if !exempt.Promotable {
		t.Fatalf("expected >=+10pp pass_rate lift to exempt cost increase, blocking=%v", exempt.BlockingReasons)
	}
	if !exempt.CostOffsetApplied || len(exempt.Warnings) == 0 {
		t.Fatalf("expected CostOffsetApplied and warning, got offset=%v warnings=%v", exempt.CostOffsetApplied, exempt.Warnings)
	}
}

func TestCompareScorecards_FlagsDiffBloat(t *testing.T) {
	base := ShadowScorecard{PassRate: 0.80, FirstAttemptPassRate: 0.60, CostPerGreenCentsUSD: 20, MedianDiffRatio: 1.1}
	cand := ShadowScorecard{PassRate: 0.80, FirstAttemptPassRate: 0.60, CostPerGreenCentsUSD: 20, MedianDiffRatio: 3.0}

	report := CompareScorecards(base, cand, DefaultPromotionThresholds())
	if !report.DiffBloatFlagged {
		t.Fatal("expected DiffBloatFlagged=true when MedianDiffRatio > 2.5")
	}
	if !report.Promotable {
		t.Fatalf("expected diff bloat to flag warning rather than block, blocking=%v", report.BlockingReasons)
	}
	md := FormatComparisonMarkdown(report)
	if !strings.Contains(md, "FLAG") || !strings.Contains(md, "bloat") {
		t.Fatalf("expected diff bloat flag in markdown:\n%s", md)
	}
}
