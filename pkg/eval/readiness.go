// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package eval

import (
	"fmt"
	"math"
	"strings"
)

const readinessEpsilon = 1e-9

// AutonomyStage identifies a repository's position on the autonomy readiness ladder.
type AutonomyStage string

const (
	// StageShadow runs evaluation in shadow mode with no autonomous merges.
	StageShadow AutonomyStage = "shadow"
	// StageTier0A permits narrow codemod-only autonomous merges.
	StageTier0A AutonomyStage = "tier0a"
	// StageTier0B permits broader verified Tier 0 autonomous merges.
	StageTier0B AutonomyStage = "tier0b"
	// StageTier1 permits scoped autonomous changes with continuous safety monitoring.
	StageTier1 AutonomyStage = "tier1"
)

// IsValid reports whether s is a recognized AutonomyStage.
func (s AutonomyStage) IsValid() bool {
	switch s {
	case StageShadow, StageTier0A, StageTier0B, StageTier1:
		return true
	default:
		return false
	}
}

// Next returns the next stage up the ladder and true, or (StageTier1, false) at the ceiling.
// For invalid stages it returns (StageShadow, false).
func (s AutonomyStage) Next() (AutonomyStage, bool) {
	switch s {
	case StageShadow:
		return StageTier0A, true
	case StageTier0A:
		return StageTier0B, true
	case StageTier0B:
		return StageTier1, true
	case StageTier1:
		return StageTier1, false
	default:
		return StageShadow, false
	}
}

// Previous returns the previous stage down the ladder and true, or (StageShadow, false) at the floor.
// For invalid stages it returns (StageShadow, false).
func (s AutonomyStage) Previous() (AutonomyStage, bool) {
	switch s {
	case StageTier1:
		return StageTier0B, true
	case StageTier0B:
		return StageTier0A, true
	case StageTier0A:
		return StageShadow, true
	case StageShadow:
		return StageShadow, false
	default:
		return StageShadow, false
	}
}

// ParseAutonomyStage normalizes and validates a stage string (case-insensitive, trimmed).
func ParseAutonomyStage(raw string) (AutonomyStage, bool) {
	stage := AutonomyStage(strings.ToLower(strings.TrimSpace(raw)))
	if !stage.IsValid() {
		return "", false
	}
	return stage, true
}

// ReadinessAction specifies the recommended stage transition for a repository.
type ReadinessAction string

const (
	// ActionHold keeps the repository at its current autonomy stage.
	ActionHold ReadinessAction = "hold"
	// ActionPromote advances the repository to the next autonomy stage.
	ActionPromote ReadinessAction = "promote"
	// ActionDemote immediately returns the repository to shadow mode fail-closed.
	ActionDemote ReadinessAction = "demote"
)

// RepoReadinessSignals captures the operational and compliance metrics evaluated
// for a single repository's autonomy readiness decision.
type RepoReadinessSignals struct {
	RepoPath             string        `json:"repoPath,omitempty"`
	CurrentStage         AutonomyStage `json:"currentStage"`
	ConsecutiveDays      int           `json:"consecutiveDays"`
	CodeownersCompliant  bool          `json:"codeownersCompliant"`
	PassRate             float64       `json:"passRate"`
	FlakeRate            float64       `json:"flakeRate"`
	RevertRate           float64       `json:"revertRate"`
	SampleCount          int           `json:"sampleCount"`
	PolicyViolationCount int           `json:"policyViolationCount"`
}

// ReadinessThresholds configures promotion gates and fail-closed demotion tripwires.
type ReadinessThresholds struct {
	MinConsecutiveDays  int     `json:"minConsecutiveDays"`
	MinSampleCount      int     `json:"minSampleCount"`
	MinPassRate         float64 `json:"minPassRate"`
	MaxFlakeRate        float64 `json:"maxFlakeRate"`
	MaxRevertRate       float64 `json:"maxRevertRate"`
	DemoteFlakeRate     float64 `json:"demoteFlakeRate"`
	DemoteRevertRate    float64 `json:"demoteRevertRate"`
	MaxPolicyViolations int     `json:"maxPolicyViolations"`
}

// DefaultReadinessThresholds returns the conservative default autonomy readiness gates.
func DefaultReadinessThresholds() ReadinessThresholds {
	return ReadinessThresholds{
		MinConsecutiveDays:  30,
		MinSampleCount:      20,
		MinPassRate:         0.90,
		MaxFlakeRate:        0.02,
		MaxRevertRate:       0.01,
		DemoteFlakeRate:     0.05,
		DemoteRevertRate:    0.03,
		MaxPolicyViolations: 0,
	}
}

// ReadinessReason captures a single structured gate outcome, tripwire, or validation failure.
type ReadinessReason struct {
	Code    string `json:"code"`
	Gate    string `json:"gate"`
	Message string `json:"message"`
}

// RepoReadinessReport is the deterministic evaluation output for a repository.
type RepoReadinessReport struct {
	RepoPath         string            `json:"repoPath,omitempty"`
	CurrentStage     AutonomyStage     `json:"currentStage"`
	RecommendedStage AutonomyStage     `json:"recommendedStage"`
	Action           ReadinessAction   `json:"action"`
	Score            int               `json:"score"`
	Reasons          []ReadinessReason `json:"reasons,omitempty"`
	FailingGates     []string          `json:"failingGates,omitempty"`
}

// EvaluateRepoReadiness deterministically evaluates whether a repository should be
// promoted, held, or immediately demoted to StageShadow fail-closed.
//
// The evaluator is pure (no clock reads, no randomness, no map iteration order dependence).
// Any invalid stage, invalid threshold, or non-finite/out-of-range signal fails closed
// with Score 0 (demoting repositories above StageShadow back to StageShadow).
// Loss of CodeownersCompliant, flake spikes above DemoteFlakeRate, or revert spikes above
// DemoteRevertRate immediately demote repositories above StageShadow back to StageShadow.
func EvaluateRepoReadiness(signals RepoReadinessSignals, thresholds ReadinessThresholds) RepoReadinessReport {
	report := RepoReadinessReport{
		RepoPath:         signals.RepoPath,
		CurrentStage:     signals.CurrentStage,
		RecommendedStage: signals.CurrentStage,
		Action:           ActionHold,
	}

	addFailure := func(gate, code, msg string) {
		report.FailingGates = append(report.FailingGates, gate)
		report.Reasons = append(report.Reasons, ReadinessReason{
			Code:    code,
			Gate:    gate,
			Message: msg,
		})
	}

	stageValid := signals.CurrentStage.IsValid()
	if !stageValid {
		report.RecommendedStage = StageShadow
		addFailure("current_stage", "invalid_stage", fmt.Sprintf("unrecognized autonomy stage %q", signals.CurrentStage))
	}

	invalid := !stageValid
	if !validateThresholdInt("min_consecutive_days", thresholds.MinConsecutiveDays, addFailure) {
		invalid = true
	}
	if !validateThresholdInt("min_sample_count", thresholds.MinSampleCount, addFailure) {
		invalid = true
	}
	if !validateThresholdInt("max_policy_violations", thresholds.MaxPolicyViolations, addFailure) {
		invalid = true
	}
	if !validateRateThreshold("min_pass_rate", thresholds.MinPassRate, addFailure) {
		invalid = true
	}
	if !validateRateThreshold("max_flake_rate", thresholds.MaxFlakeRate, addFailure) {
		invalid = true
	}
	if !validateRateThreshold("max_revert_rate", thresholds.MaxRevertRate, addFailure) {
		invalid = true
	}
	if !validateRateThreshold("demote_flake_rate", thresholds.DemoteFlakeRate, addFailure) {
		invalid = true
	}
	if !validateRateThreshold("demote_revert_rate", thresholds.DemoteRevertRate, addFailure) {
		invalid = true
	}

	if signals.ConsecutiveDays < 0 {
		invalid = true
		addFailure("consecutive_days", "invalid_consecutive_days", fmt.Sprintf("consecutive days must be >= 0, got %d", signals.ConsecutiveDays))
	}
	if signals.SampleCount < 0 {
		invalid = true
		addFailure("sample_count", "invalid_sample_count", fmt.Sprintf("sample count must be >= 0, got %d", signals.SampleCount))
	}
	if signals.PolicyViolationCount < 0 {
		invalid = true
		addFailure("policy_violations", "invalid_policy_violations", fmt.Sprintf("policy violation count must be >= 0, got %d", signals.PolicyViolationCount))
	}
	if !validateRateSignal("pass_rate", signals.PassRate, addFailure) {
		invalid = true
	}
	if !validateRateSignal("flake_rate", signals.FlakeRate, addFailure) {
		invalid = true
	}
	if !validateRateSignal("revert_rate", signals.RevertRate, addFailure) {
		invalid = true
	}

	if invalid {
		report.Score = 0
		if stageValid && signals.CurrentStage != StageShadow {
			report.Action = ActionDemote
			report.RecommendedStage = StageShadow
		} else {
			report.Action = ActionHold
			if !stageValid {
				report.RecommendedStage = StageShadow
			}
		}
		return report
	}

	report.Score = computeReadinessScore(signals, thresholds)

	// Fail-closed demotion tripwires (evaluated even at StageTier1 ceiling).
	var demoteReasons []ReadinessReason
	var demoteGates []string
	addDemote := func(gate, code, msg string) {
		demoteGates = append(demoteGates, gate)
		demoteReasons = append(demoteReasons, ReadinessReason{
			Code:    code,
			Gate:    gate,
			Message: msg,
		})
	}

	if !signals.CodeownersCompliant {
		addDemote("codeowners_compliant", "codeowners_non_compliant", "repository is not CODEOWNERS compliant")
	}
	if signals.FlakeRate > thresholds.DemoteFlakeRate+readinessEpsilon {
		addDemote("flake_rate", "flake_spike", fmt.Sprintf(
			"flake rate %.4f exceeds demotion threshold %.4f",
			signals.FlakeRate,
			thresholds.DemoteFlakeRate,
		))
	}
	if signals.RevertRate > thresholds.DemoteRevertRate+readinessEpsilon {
		addDemote("revert_rate", "revert_spike", fmt.Sprintf(
			"revert rate %.4f exceeds demotion threshold %.4f",
			signals.RevertRate,
			thresholds.DemoteRevertRate,
		))
	}

	if len(demoteGates) > 0 {
		report.FailingGates = append(report.FailingGates, demoteGates...)
		report.Reasons = append(report.Reasons, demoteReasons...)
		if signals.CurrentStage != StageShadow {
			report.Action = ActionDemote
			report.RecommendedStage = StageShadow
		} else {
			report.Action = ActionHold
			report.RecommendedStage = StageShadow
		}
		return report
	}

	// Stage ceiling check (already healthy, no demotion tripwires active).
	nextStage, canPromote := signals.CurrentStage.Next()
	if !canPromote {
		report.Action = ActionHold
		report.RecommendedStage = signals.CurrentStage
		report.Reasons = append(report.Reasons, ReadinessReason{
			Code:    "stage_ceiling",
			Gate:    "stage",
			Message: fmt.Sprintf("repository is already at maximum autonomy stage %q", signals.CurrentStage),
		})
		return report
	}

	// Promotion gates (evaluated in fixed deterministic order).
	if signals.ConsecutiveDays < thresholds.MinConsecutiveDays {
		addFailure("consecutive_days", "insufficient_days", fmt.Sprintf(
			"consecutive qualifying days %d below required %d",
			signals.ConsecutiveDays,
			thresholds.MinConsecutiveDays,
		))
	}
	if signals.SampleCount < thresholds.MinSampleCount {
		addFailure("sample_count", "insufficient_samples", fmt.Sprintf(
			"sample count %d below required %d",
			signals.SampleCount,
			thresholds.MinSampleCount,
		))
	}
	if signals.PassRate < thresholds.MinPassRate-readinessEpsilon {
		addFailure("pass_rate", "low_pass_rate", fmt.Sprintf(
			"pass rate %.4f below required %.4f",
			signals.PassRate,
			thresholds.MinPassRate,
		))
	}
	if signals.FlakeRate > thresholds.MaxFlakeRate+readinessEpsilon {
		addFailure("flake_rate", "elevated_flake_rate", fmt.Sprintf(
			"flake rate %.4f exceeds promotion threshold %.4f",
			signals.FlakeRate,
			thresholds.MaxFlakeRate,
		))
	}
	if signals.RevertRate > thresholds.MaxRevertRate+readinessEpsilon {
		addFailure("revert_rate", "elevated_revert_rate", fmt.Sprintf(
			"revert rate %.4f exceeds promotion threshold %.4f",
			signals.RevertRate,
			thresholds.MaxRevertRate,
		))
	}
	if signals.PolicyViolationCount > thresholds.MaxPolicyViolations {
		addFailure("policy_violations", "policy_violations_present", fmt.Sprintf(
			"policy violation count %d exceeds allowed %d",
			signals.PolicyViolationCount,
			thresholds.MaxPolicyViolations,
		))
	}

	if len(report.FailingGates) > 0 {
		report.Action = ActionHold
		report.RecommendedStage = signals.CurrentStage
		return report
	}

	report.Action = ActionPromote
	report.RecommendedStage = nextStage
	report.Reasons = append(report.Reasons, ReadinessReason{
		Code:    "all_gates_passed",
		Gate:    "readiness",
		Message: fmt.Sprintf("all readiness gates satisfied for promotion from %q to %q", signals.CurrentStage, nextStage),
	})
	return report
}

func validateThresholdInt(gate string, value int, fail func(gate, code, msg string)) bool {
	if value < 0 {
		fail(gate, "invalid_threshold", fmt.Sprintf("%s threshold must be >= 0, got %d", gate, value))
		return false
	}
	return true
}

func validateRateThreshold(gate string, value float64, fail func(gate, code, msg string)) bool {
	if math.IsNaN(value) || math.IsInf(value, 0) || value < 0 || value > 1 {
		fail(gate, "invalid_threshold", fmt.Sprintf("%s threshold must be finite in [0, 1], got %v", gate, value))
		return false
	}
	return true
}

func validateRateSignal(gate string, value float64, fail func(gate, code, msg string)) bool {
	if math.IsNaN(value) || math.IsInf(value, 0) || value < 0 || value > 1 {
		fail(gate, "invalid_"+gate, fmt.Sprintf("%s must be finite in [0, 1], got %v", gate, value))
		return false
	}
	return true
}

func computeReadinessScore(signals RepoReadinessSignals, thresholds ReadinessThresholds) int {
	var score float64

	// 1. CODEOWNERS compliance (20 pts).
	if signals.CodeownersCompliant {
		score += 20
	}

	// 2. Consecutive qualifying days (20 pts).
	if thresholds.MinConsecutiveDays == 0 {
		score += 20
	} else {
		ratio := float64(signals.ConsecutiveDays) / float64(thresholds.MinConsecutiveDays)
		score += clampFloat(ratio, 0, 1) * 20
	}

	// 3. Evaluation sample count (15 pts).
	if thresholds.MinSampleCount == 0 {
		score += 15
	} else {
		ratio := float64(signals.SampleCount) / float64(thresholds.MinSampleCount)
		score += clampFloat(ratio, 0, 1) * 15
	}

	// 4. Pass rate (20 pts).
	score += clampFloat(signals.PassRate, 0, 1) * 20

	// 5. Flake rate (15 pts, linearly decaying to 0 at DemoteFlakeRate).
	score += decayScore(signals.FlakeRate, thresholds.DemoteFlakeRate, 15)

	// 6. Revert rate (10 pts, linearly decaying to 0 at DemoteRevertRate).
	score += decayScore(signals.RevertRate, thresholds.DemoteRevertRate, 10)

	// Penalty for policy violations above allowance (-10 pts each).
	excess := signals.PolicyViolationCount - thresholds.MaxPolicyViolations
	if excess > 0 {
		score -= float64(excess * 10)
	}

	rounded := int(math.Round(score))
	if rounded < 0 {
		return 0
	}
	if rounded > 100 {
		return 100
	}
	return rounded
}

func decayScore(rate, ceiling, maxPoints float64) float64 {
	if ceiling <= readinessEpsilon {
		if rate <= readinessEpsilon {
			return maxPoints
		}
		return 0
	}
	return clampFloat(1-(rate/ceiling), 0, 1) * maxPoints
}

func clampFloat(v, low, high float64) float64 {
	if v < low {
		return low
	}
	if v > high {
		return high
	}
	return v
}
