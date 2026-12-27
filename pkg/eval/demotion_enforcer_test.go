// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package eval

import (
	"errors"
	"testing"
	"time"
)

func TestEnforceReadinessDemotion_RatchetsFailClosed(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	store := NewMemoryAutonomyStateStore()

	demoteReport := EvaluateRepoReadiness(RepoReadinessSignals{
		RepoPath:            "org/svc",
		CurrentStage:        StageTier0B,
		CodeownersCompliant: false,
		ConsecutiveDays:     40,
		SampleCount:         30,
		PassRate:            0.99,
	}, DefaultReadinessThresholds())

	st, changed, err := EnforceReadinessDemotion(ctx, store, demoteReport, now)
	if err != nil || !changed {
		t.Fatalf("expected demotion ratchet change, got changed=%v err=%v", changed, err)
	}
	if !st.DemotionActive || st.EffectiveStage != StageShadow {
		t.Fatalf("expected demoted shadow state, got %+v", st)
	}

	// Re-running with identical demotion report is idempotent (changed=false).
	_, changed, err = EnforceReadinessDemotion(ctx, store, demoteReport, now.Add(time.Minute))
	if err != nil || changed {
		t.Fatalf("expected idempotent demotion check, got changed=%v err=%v", changed, err)
	}

	// Promotion disabled by default blocks promote/requalify while permitting demote.
	promoteReport := RepoReadinessReport{
		RepoPath:         "org/svc",
		CurrentStage:     StageShadow,
		RecommendedStage: StageTier0A,
		Action:           ActionPromote,
		Score:            100,
	}
	if _, err := ApplyAutonomyAction(ctx, store, promoteReport, "requalify", "", "lead@example.com", false, now); !errors.Is(err, ErrAutonomyPromotionDisabled) {
		t.Fatalf("expected ErrAutonomyPromotionDisabled for requalify, got %v", err)
	}
	if _, err := ApplyAutonomyAction(ctx, store, promoteReport, "promote", StageTier0A, "lead@example.com", false, now); !errors.Is(err, ErrAutonomyPromotionDisabled) {
		t.Fatalf("expected ErrAutonomyPromotionDisabled for promote, got %v", err)
	}

	// Even when enabled, active demotion blocks promote until explicit requalify.
	if _, err := ApplyAutonomyAction(ctx, store, promoteReport, "promote", StageTier0A, "lead@example.com", true, now); !errors.Is(err, ErrAutonomyActionDenied) {
		t.Fatalf("expected active demotion to block promote, got %v", err)
	}

	// Requalify with failing gates fails closed.
	blockedReport := promoteReport
	blockedReport.FailingGates = []string{"min_pass_rate"}
	if _, err := ApplyAutonomyAction(ctx, store, blockedReport, "requalify", "", "lead@example.com", true, now); !errors.Is(err, ErrAutonomyActionDenied) {
		t.Fatalf("expected failing gates to block requalify, got %v", err)
	}

	// Requalify clears demotion back to shadow; then promote advances to recommended stage.
	st, err = ApplyAutonomyAction(ctx, store, promoteReport, "requalify", "", "lead@example.com", true, now)
	if err != nil || st.DemotionActive || st.EffectiveStage != StageShadow {
		t.Fatalf("expected cleared demotion at shadow, got %+v err=%v", st, err)
	}
	st, err = ApplyAutonomyAction(ctx, store, promoteReport, "promote", StageTier0A, "lead@example.com", true, now)
	if err != nil || st.EffectiveStage != StageTier0A {
		t.Fatalf("expected promotion to tier0a, got %+v err=%v", st, err)
	}

	// Manual demote always works even when enablePromotion is false.
	st, err = ApplyAutonomyAction(ctx, store, promoteReport, "demote", "", "lead@example.com", false, now)
	if err != nil || !st.DemotionActive || st.EffectiveStage != StageShadow {
		t.Fatalf("expected manual demote to shadow, got %+v err=%v", st, err)
	}
}
