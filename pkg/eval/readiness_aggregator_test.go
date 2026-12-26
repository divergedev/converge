// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package eval

import (
	"math"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/index"
)

func TestAggregateRunRecords_CalibrationAndTripwires(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	runs := []index.RunRecord{
		{
			RepoPath:  "org/svc",
			Outcome:   "SHADOW_EVALUATED",
			Attempts:  1,
			UpdatedAt: now.AddDate(0, 0, -1),
		},
		{
			RepoPath:  "org/svc",
			Outcome:   "MERGED",
			Attempts:  1,
			UpdatedAt: now.AddDate(0, 0, -2),
		},
		{
			RepoPath:   "org/svc",
			Outcome:    "FAILED",
			Attempts:   2,
			ReasonCode: "transient_ci",
			UpdatedAt:  now.AddDate(0, 0, -3),
		},
		{
			// Protected-path touch should not count toward shadow_would_have_merged_count.
			RepoPath:              "org/svc",
			Outcome:               "MERGED",
			Attempts:              1,
			TouchedProtectedPaths: true,
			UpdatedAt:             now.AddDate(0, 0, -4),
		},
		{
			// Active/non-terminal run ignored.
			RepoPath:  "org/svc",
			Outcome:   "",
			State:     "RUNNING",
			UpdatedAt: now,
		},
		{
			// Different repo ignored.
			RepoPath:  "org/other",
			Outcome:   "FAILED",
			UpdatedAt: now,
		},
		{
			// Outside 30-day window ignored.
			RepoPath:  "org/svc",
			Outcome:   "FAILED",
			UpdatedAt: now.AddDate(0, 0, -45),
		},
	}

	signals, stats := AggregateRunRecords("org/svc", StageShadow, true, false, runs, now, 30)
	if signals.SampleCount != 4 || stats.SampleCount != 4 {
		t.Fatalf("SampleCount = %d/%d, want 4", signals.SampleCount, stats.SampleCount)
	}
	if stats.ShadowWouldHaveMergedCount != 2 {
		t.Fatalf("ShadowWouldHaveMergedCount = %d, want 2", stats.ShadowWouldHaveMergedCount)
	}
	if math.Abs(signals.PassRate-0.75) > 1e-9 {
		t.Fatalf("PassRate = %f, want 0.75", signals.PassRate)
	}
	if math.Abs(signals.FlakeRate-0.25) > 1e-9 {
		t.Fatalf("FlakeRate = %f, want 0.25", signals.FlakeRate)
	}
	if signals.ConsecutiveDays != 4 {
		t.Fatalf("ConsecutiveDays = %d, want 4", signals.ConsecutiveDays)
	}

	// Canary trip must record a policy violation and zero consecutive clean days, forcing demotion above shadow.
	trippedSignals, trippedStats := AggregateRunRecords("org/svc", StageTier0A, true, true, runs, now, 30)
	if trippedSignals.PolicyViolationCount != 1 || !trippedStats.CanaryTripped || trippedSignals.ConsecutiveDays != 0 {
		t.Fatalf("unexpected tripped signals=%+v stats=%+v", trippedSignals, trippedStats)
	}
	report := EvaluateRepoReadiness(trippedSignals, DefaultReadinessThresholds())
	if report.Action != ActionDemote || report.RecommendedStage != StageShadow {
		t.Fatalf("expected canary trip to demote to shadow, got %+v", report)
	}
}

func TestAggregateRunRecords_PolicyAndRevertBreakStreak(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	runs := []index.RunRecord{
		{RepoPath: "org/svc", Outcome: "MERGED", Attempts: 1, UpdatedAt: now},
		{RepoPath: "org/svc", Outcome: "MERGED", Attempts: 1, UpdatedAt: now.AddDate(0, 0, -1)},
		{RepoPath: "org/svc", Outcome: "ESCALATED", Attempts: 1, ReasonCode: "err_policy", UpdatedAt: now.AddDate(0, 0, -2)},
		{RepoPath: "org/svc", Outcome: "FAILED", Attempts: 1, ReasonCode: "canary_rollback", UpdatedAt: now.AddDate(0, 0, -3)},
	}
	signals, stats := AggregateRunRecords("org/svc", StageTier0B, true, false, runs, now, 30)
	if signals.ConsecutiveDays != 2 {
		t.Fatalf("expected streak of 2 clean days after dirty day, got %d", signals.ConsecutiveDays)
	}
	if signals.PolicyViolationCount != 1 {
		t.Fatalf("expected 1 policy violation, got %d", signals.PolicyViolationCount)
	}
	if math.Abs(stats.RevertRate-0.25) > 1e-9 {
		t.Fatalf("RevertRate = %f, want 0.25", stats.RevertRate)
	}
}
