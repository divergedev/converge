// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package eval

import (
	"sort"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/index"
)

const (
	// DefaultReadinessWindowDays is the default rolling evaluation window.
	DefaultReadinessWindowDays = 30
	// MaxReadinessWindowDays bounds caller-supplied evaluation windows.
	MaxReadinessWindowDays = 90
)

// ShadowCalibrationStats captures deterministic shadow-mode calibration metrics
// computed alongside RepoReadinessSignals over a rolling time window.
type ShadowCalibrationStats struct {
	WindowDays                 int     `json:"windowDays"`
	ConsecutiveDays            int     `json:"consecutiveDays"`
	SampleCount                int     `json:"sampleCount"`
	PassRate                   float64 `json:"passRate"`
	FlakeRate                  float64 `json:"flakeRate"`
	RevertRate                 float64 `json:"revertRate"`
	PolicyViolationCount       int     `json:"policyViolationCount"`
	ShadowWouldHaveMergedCount int     `json:"shadowWouldHaveMergedCount"`
	CodeownersCompliant        bool    `json:"codeownersCompliant"`
	CanaryTripped              bool    `json:"canaryTripped"`
}

// AggregateRunRecords deterministically derives RepoReadinessSignals and
// ShadowCalibrationStats from historical RunRecord entries for a single repository.
// It is pure (no clock reads, no randomness, no map-order dependence).
func AggregateRunRecords(
	repoPath string,
	currentStage AutonomyStage,
	codeownersCompliant bool,
	canaryTripped bool,
	runs []index.RunRecord,
	now time.Time,
	windowDays int,
) (RepoReadinessSignals, ShadowCalibrationStats) {
	if windowDays <= 0 {
		windowDays = DefaultReadinessWindowDays
	}
	if windowDays > MaxReadinessWindowDays {
		windowDays = MaxReadinessWindowDays
	}
	nowUTC := now.UTC()
	cutoff := nowUTC.Add(-time.Duration(windowDays) * 24 * time.Hour)
	targetRepo := strings.TrimSpace(repoPath)

	var (
		total              int
		passed             int
		flaked             int
		reverted           int
		policyViolations   int
		shadowWouldMerge   int
		cleanDaySet        = make(map[string]struct{})
		dirtyDaySet        = make(map[string]struct{})
	)

	for _, rec := range runs {
		if targetRepo != "" && !strings.EqualFold(strings.TrimSpace(rec.RepoPath), targetRepo) {
			continue
		}
		ts := rec.UpdatedAt.UTC()
		if ts.IsZero() {
			ts = rec.CreatedAt.UTC()
		}
		if ts.IsZero() || ts.Before(cutoff) || ts.After(nowUTC) {
			continue
		}
		outcome := strings.ToUpper(strings.TrimSpace(rec.Outcome))
		if !isTerminalReadinessOutcome(outcome) {
			continue
		}

		total++
		reason := strings.ToLower(strings.TrimSpace(rec.ReasonCode))
		isRevert := isRevertReason(reason)
		isPolicyViolation := isPolicyViolationReason(reason)
		isFlake := rec.Attempts > 1 || strings.Contains(reason, "transient_ci") || strings.Contains(reason, "flake")

		switch outcome {
		case "MERGED", "AUTO_MERGED", "SHADOW_EVALUATED":
			passed++
			if !rec.TouchedProtectedPaths && !isRevert && !isPolicyViolation {
				shadowWouldMerge++
			}
		}
		if isFlake {
			flaked++
		}
		if isRevert {
			reverted++
		}
		if isPolicyViolation {
			policyViolations++
		}

		dayKey := ts.Format("2006-01-02")
		if isRevert || isPolicyViolation {
			dirtyDaySet[dayKey] = struct{}{}
		} else {
			cleanDaySet[dayKey] = struct{}{}
		}
	}

	if canaryTripped {
		policyViolations++
	}

	consecutiveDays := computeConsecutiveCleanDays(cleanDaySet, dirtyDaySet, nowUTC, windowDays, canaryTripped)

	var passRate, flakeRate, revertRate float64
	if total > 0 {
		passRate = float64(passed) / float64(total)
		flakeRate = float64(flaked) / float64(total)
		revertRate = float64(reverted) / float64(total)
	}

	signals := RepoReadinessSignals{
		RepoPath:             targetRepo,
		CurrentStage:         currentStage,
		ConsecutiveDays:      consecutiveDays,
		CodeownersCompliant:  codeownersCompliant,
		PassRate:             passRate,
		FlakeRate:            flakeRate,
		RevertRate:           revertRate,
		SampleCount:          total,
		PolicyViolationCount: policyViolations,
	}
	stats := ShadowCalibrationStats{
		WindowDays:                 windowDays,
		ConsecutiveDays:            consecutiveDays,
		SampleCount:                total,
		PassRate:                   passRate,
		FlakeRate:                  flakeRate,
		RevertRate:                 revertRate,
		PolicyViolationCount:       policyViolations,
		ShadowWouldHaveMergedCount: shadowWouldMerge,
		CodeownersCompliant:        codeownersCompliant,
		CanaryTripped:              canaryTripped,
	}
	return signals, stats
}

func isTerminalReadinessOutcome(outcome string) bool {
	switch outcome {
	case "MERGED", "AUTO_MERGED", "SHADOW_EVALUATED", "FAILED", "ESCALATED", "HUMAN_ESCALATED":
		return true
	default:
		return false
	}
}

func isRevertReason(reason string) bool {
	if reason == "" {
		return false
	}
	return strings.Contains(reason, "revert") || strings.Contains(reason, "rollback") || strings.Contains(reason, "canary_trip")
}

func isPolicyViolationReason(reason string) bool {
	if reason == "" {
		return false
	}
	return strings.Contains(reason, "err_policy") ||
		strings.Contains(reason, "err_integrity") ||
		strings.Contains(reason, "dlp") ||
		strings.Contains(reason, "policy_violation") ||
		strings.Contains(reason, "protected_path")
}

func computeConsecutiveCleanDays(cleanDays, dirtyDays map[string]struct{}, now time.Time, windowDays int, canaryTripped bool) int {
	if canaryTripped || len(cleanDays) == 0 {
		return 0
	}
	// If any dirty day exists, count clean days strictly after the latest dirty day.
	var latestDirty string
	if len(dirtyDays) > 0 {
		keys := make([]string, 0, len(dirtyDays))
		for k := range dirtyDays {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		latestDirty = keys[len(keys)-1]
	}

	count := 0
	for dayOffset := 0; dayOffset < windowDays; dayOffset++ {
		day := now.AddDate(0, 0, -dayOffset).Format("2006-01-02")
		if latestDirty != "" && day <= latestDirty {
			break
		}
		if _, ok := cleanDays[day]; ok {
			count++
		}
	}
	return count
}
