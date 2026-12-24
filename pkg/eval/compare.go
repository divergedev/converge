// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package eval

import (
	"fmt"
	"strings"
)

const compareEpsilon = 1e-9

// PromotionThresholds defines the regression gates for promoting a candidate scorecard.
type PromotionThresholds struct {
	// MaxFirstAttemptPassRateDrop is the maximum allowed decrease in FirstAttemptPassRate.
	// Default is 0 (non-regressing).
	MaxFirstAttemptPassRateDrop float64 `json:"maxFirstAttemptPassRateDrop"`
	// MaxPassRateDrop is the maximum allowed decrease in overall PassRate.
	// Default is 0 (non-regressing).
	MaxPassRateDrop float64 `json:"maxPassRateDrop"`
	// MaxCostIncreaseRatio is the maximum allowed fractional increase in CostPerGreenCentsUSD
	// before blocking promotion (e.g., 0.15 = +15%), unless exempted by MinPassRateLiftForCostOffset.
	MaxCostIncreaseRatio float64 `json:"maxCostIncreaseRatio"`
	// MinPassRateLiftForCostOffset exempts a cost-per-green regression when PassRate improves
	// by at least this absolute delta (e.g., 0.10 = +10 percentage points).
	MinPassRateLiftForCostOffset float64 `json:"minPassRateLiftForCostOffset"`
	// MaxDiffBloatRatio flags candidate MedianDiffRatio values exceeding this threshold.
	MaxDiffBloatRatio float64 `json:"maxDiffBloatRatio"`
}

// DefaultPromotionThresholds returns the standard 5-metric promotion gates.
func DefaultPromotionThresholds() PromotionThresholds {
	return PromotionThresholds{
		MaxFirstAttemptPassRateDrop:  0,
		MaxPassRateDrop:              0,
		MaxCostIncreaseRatio:         0.15,
		MinPassRateLiftForCostOffset: 0.10,
		MaxDiffBloatRatio:            2.5,
	}
}

// ComparisonReport captures the delta and promotion verdict between baseline and candidate scorecards.
type ComparisonReport struct {
	Baseline                  ShadowScorecard     `json:"baseline"`
	Candidate                 ShadowScorecard     `json:"candidate"`
	Thresholds                PromotionThresholds `json:"thresholds"`
	Promotable                bool                `json:"promotable"`
	FirstAttemptPassRateDelta float64             `json:"firstAttemptPassRateDelta"`
	PassRateDelta             float64             `json:"passRateDelta"`
	CostPerGreenDeltaRatio    float64             `json:"costPerGreenDeltaRatio"`
	WallClockP50DeltaMs       int64               `json:"wallClockP50DeltaMs"`
	WallClockP90DeltaMs       int64               `json:"wallClockP90DeltaMs"`
	MedianDiffRatioDelta      float64             `json:"medianDiffRatioDelta"`
	CostOffsetApplied         bool                `json:"costOffsetApplied,omitempty"`
	DiffBloatFlagged          bool                `json:"diffBloatFlagged,omitempty"`
	BlockingReasons           []string            `json:"blockingReasons,omitempty"`
	Warnings                  []string            `json:"warnings,omitempty"`
}

// CompareScorecards evaluates candidate against baseline using the 5 promotion metrics:
// first-attempt pass rate, overall pass rate, cost per green ticket, wall-clock P50/P90,
// and median diff ratio.
func CompareScorecards(baseline, candidate ShadowScorecard, thresholds PromotionThresholds) ComparisonReport {
	baseCost := effectiveCostPerGreen(baseline)
	candCost := effectiveCostPerGreen(candidate)

	baseline.CostPerGreenCentsUSD = baseCost
	candidate.CostPerGreenCentsUSD = candCost

	report := ComparisonReport{
		Baseline:                  baseline,
		Candidate:                 candidate,
		Thresholds:                thresholds,
		Promotable:                true,
		FirstAttemptPassRateDelta: candidate.FirstAttemptPassRate - baseline.FirstAttemptPassRate,
		PassRateDelta:             candidate.PassRate - baseline.PassRate,
		WallClockP50DeltaMs:       candidate.WallClockP50Ms - baseline.WallClockP50Ms,
		WallClockP90DeltaMs:       candidate.WallClockP90Ms - baseline.WallClockP90Ms,
		MedianDiffRatioDelta:      candidate.MedianDiffRatio - baseline.MedianDiffRatio,
	}

	if report.PassRateDelta < -thresholds.MaxPassRateDrop-compareEpsilon {
		report.Promotable = false
		report.BlockingReasons = append(report.BlockingReasons, fmt.Sprintf(
			"pass_rate regressed by %.2fpp (baseline %.2f%% -> candidate %.2f%%, max drop %.2fpp)",
			-report.PassRateDelta*100,
			baseline.PassRate*100,
			candidate.PassRate*100,
			thresholds.MaxPassRateDrop*100,
		))
	}

	if report.FirstAttemptPassRateDelta < -thresholds.MaxFirstAttemptPassRateDrop-compareEpsilon {
		report.Promotable = false
		report.BlockingReasons = append(report.BlockingReasons, fmt.Sprintf(
			"first_attempt_pass_rate regressed by %.2fpp (baseline %.2f%% -> candidate %.2f%%, max drop %.2fpp)",
			-report.FirstAttemptPassRateDelta*100,
			baseline.FirstAttemptPassRate*100,
			candidate.FirstAttemptPassRate*100,
			thresholds.MaxFirstAttemptPassRateDrop*100,
		))
	}

	if baseCost > 0 && candCost > 0 {
		report.CostPerGreenDeltaRatio = (candCost - baseCost) / baseCost
		if report.CostPerGreenDeltaRatio > thresholds.MaxCostIncreaseRatio+compareEpsilon {
			if thresholds.MinPassRateLiftForCostOffset > 0 && report.PassRateDelta >= thresholds.MinPassRateLiftForCostOffset-compareEpsilon {
				report.CostOffsetApplied = true
				report.Warnings = append(report.Warnings, fmt.Sprintf(
					"cost_per_green increased by %.1f%% (%.2f -> %.2f cents), exempted by +%.2fpp pass_rate lift",
					report.CostPerGreenDeltaRatio*100,
					baseCost,
					candCost,
					report.PassRateDelta*100,
				))
			} else {
				report.Promotable = false
				report.BlockingReasons = append(report.BlockingReasons, fmt.Sprintf(
					"cost_per_green increased by %.1f%% (baseline %.2f -> candidate %.2f cents, max increase %.1f%%)",
					report.CostPerGreenDeltaRatio*100,
					baseCost,
					candCost,
					thresholds.MaxCostIncreaseRatio*100,
				))
			}
		}
	}

	if thresholds.MaxDiffBloatRatio > 0 && candidate.MedianDiffRatio > thresholds.MaxDiffBloatRatio+compareEpsilon {
		report.DiffBloatFlagged = true
		report.Warnings = append(report.Warnings, fmt.Sprintf(
			"median_diff_ratio %.2fx exceeds bloat threshold %.2fx",
			candidate.MedianDiffRatio,
			thresholds.MaxDiffBloatRatio,
		))
	}

	return report
}

func effectiveCostPerGreen(card ShadowScorecard) float64 {
	if card.CostPerGreenCentsUSD > 0 {
		return card.CostPerGreenCentsUSD
	}
	if card.Passed > 0 && card.TotalSpendCentsUSD > 0 {
		return float64(card.TotalSpendCentsUSD) / float64(card.Passed)
	}
	return 0
}

// FormatComparisonMarkdown renders a ComparisonReport as a concise markdown summary table.
func FormatComparisonMarkdown(report ComparisonReport) string {
	var b strings.Builder

	status := "PROMOTABLE"
	if !report.Promotable {
		status = "BLOCKED"
	}
	fmt.Fprintf(&b, "## Eval Comparison: %s\n\n", status)
	b.WriteString("| Metric | Baseline | Candidate | Delta | Status |\n")
	b.WriteString("| --- | ---: | ---: | ---: | --- |\n")

	firstStatus := "PASS"
	if report.FirstAttemptPassRateDelta < -report.Thresholds.MaxFirstAttemptPassRateDrop-compareEpsilon {
		firstStatus = "BLOCK"
	}
	fmt.Fprintf(&b, "| First-attempt pass rate | %.2f%% | %.2f%% | %+.2fpp | %s |\n",
		report.Baseline.FirstAttemptPassRate*100,
		report.Candidate.FirstAttemptPassRate*100,
		report.FirstAttemptPassRateDelta*100,
		firstStatus,
	)

	passStatus := "PASS"
	if report.PassRateDelta < -report.Thresholds.MaxPassRateDrop-compareEpsilon {
		passStatus = "BLOCK"
	}
	fmt.Fprintf(&b, "| Overall pass rate | %.2f%% | %.2f%% | %+.2fpp | %s |\n",
		report.Baseline.PassRate*100,
		report.Candidate.PassRate*100,
		report.PassRateDelta*100,
		passStatus,
	)

	costStatus := "PASS"
	if report.CostOffsetApplied {
		costStatus = "OFFSET"
	} else if report.Baseline.CostPerGreenCentsUSD > 0 && report.Candidate.CostPerGreenCentsUSD > 0 &&
		report.CostPerGreenDeltaRatio > report.Thresholds.MaxCostIncreaseRatio+compareEpsilon {
		costStatus = "BLOCK"
	}
	fmt.Fprintf(&b, "| Cost per green (cents) | %.2f | %.2f | %+.1f%% | %s |\n",
		report.Baseline.CostPerGreenCentsUSD,
		report.Candidate.CostPerGreenCentsUSD,
		report.CostPerGreenDeltaRatio*100,
		costStatus,
	)

	fmt.Fprintf(&b, "| Wall-clock P50 / P90 (ms) | %d / %d | %d / %d | %+d / %+d | INFO |\n",
		report.Baseline.WallClockP50Ms,
		report.Baseline.WallClockP90Ms,
		report.Candidate.WallClockP50Ms,
		report.Candidate.WallClockP90Ms,
		report.WallClockP50DeltaMs,
		report.WallClockP90DeltaMs,
	)

	diffStatus := "PASS"
	if report.DiffBloatFlagged {
		diffStatus = "FLAG"
	}
	fmt.Fprintf(&b, "| Median diff ratio | %.2fx | %.2fx | %+.2fx | %s |\n",
		report.Baseline.MedianDiffRatio,
		report.Candidate.MedianDiffRatio,
		report.MedianDiffRatioDelta,
		diffStatus,
	)

	if len(report.BlockingReasons) > 0 {
		b.WriteString("\n### Blocking Reasons\n")
		for _, r := range report.BlockingReasons {
			fmt.Fprintf(&b, "- %s\n", r)
		}
	}
	if len(report.Warnings) > 0 {
		b.WriteString("\n### Warnings\n")
		for _, w := range report.Warnings {
			fmt.Fprintf(&b, "- %s\n", w)
		}
	}

	return b.String()
}
