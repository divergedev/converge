// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package eval

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	// ErrAutonomyPromotionDisabled is returned when promote or requalify is invoked
	// while the promotion API feature flag is disabled.
	ErrAutonomyPromotionDisabled = errors.New("eval: autonomy promotion API is disabled")
	// ErrAutonomyActionDenied is returned when a requested promotion/requalification
	// violates readiness gates or an active fail-closed demotion.
	ErrAutonomyActionDenied = errors.New("eval: autonomy action denied by readiness gate")
)

// AutonomyStageState records the persisted effective autonomy stage and demotion ratchet
// state for a single repository.
type AutonomyStageState struct {
	RepoPath            string        `json:"repoPath"`
	ConfiguredStage     AutonomyStage `json:"configuredStage"`
	EffectiveStage      AutonomyStage `json:"effectiveStage"`
	DemotionActive      bool          `json:"demotionActive"`
	DemotedAt           time.Time     `json:"demotedAt,omitempty"`
	DemotionReasonCodes []string      `json:"demotionReasonCodes,omitempty"`
	RequalifiedAt       time.Time     `json:"requalifiedAt,omitempty"`
	RequalifiedBy       string        `json:"requalifiedBy,omitempty"`
	UpdatedAt           time.Time     `json:"updatedAt"`
	UpdatedBy           string        `json:"updatedBy,omitempty"`
}

// AutonomyStateStore persists repository autonomy ratchet states fail-closed.
type AutonomyStateStore interface {
	GetAutonomyState(ctx context.Context, repoPath string) (AutonomyStageState, bool, error)
	SaveAutonomyState(ctx context.Context, state AutonomyStageState) error
	ListAutonomyStates(ctx context.Context) ([]AutonomyStageState, error)
}

// MemoryAutonomyStateStore is a thread-safe in-memory AutonomyStateStore.
type MemoryAutonomyStateStore struct {
	mu     sync.RWMutex
	states map[string]AutonomyStageState
}

// NewMemoryAutonomyStateStore returns an empty MemoryAutonomyStateStore.
func NewMemoryAutonomyStateStore() *MemoryAutonomyStateStore {
	return &MemoryAutonomyStateStore{states: make(map[string]AutonomyStageState)}
}

// GetAutonomyState returns the persisted state for repoPath if present.
func (m *MemoryAutonomyStateStore) GetAutonomyState(_ context.Context, repoPath string) (AutonomyStageState, bool, error) {
	if m == nil {
		return AutonomyStageState{}, false, nil
	}
	key := normalizeRepoKey(repoPath)
	m.mu.RLock()
	defer m.mu.RUnlock()
	st, ok := m.states[key]
	if !ok {
		return AutonomyStageState{}, false, nil
	}
	st.DemotionReasonCodes = append([]string(nil), st.DemotionReasonCodes...)
	return st, true, nil
}

// SaveAutonomyState stores a defensive copy of state keyed by normalized RepoPath.
func (m *MemoryAutonomyStateStore) SaveAutonomyState(_ context.Context, state AutonomyStageState) error {
	if m == nil {
		return errors.New("eval: autonomy state store is nil")
	}
	key := normalizeRepoKey(state.RepoPath)
	if key == "" {
		return errors.New("eval: repoPath is required")
	}
	state.RepoPath = strings.TrimSpace(state.RepoPath)
	state.DemotionReasonCodes = append([]string(nil), state.DemotionReasonCodes...)
	m.mu.Lock()
	m.states[key] = state
	m.mu.Unlock()
	return nil
}

// ListAutonomyStates returns all persisted states sorted by RepoPath.
func (m *MemoryAutonomyStateStore) ListAutonomyStates(_ context.Context) ([]AutonomyStageState, error) {
	if m == nil {
		return nil, nil
	}
	m.mu.RLock()
	out := make([]AutonomyStageState, 0, len(m.states))
	for _, st := range m.states {
		cp := st
		cp.DemotionReasonCodes = append([]string(nil), st.DemotionReasonCodes...)
		out = append(out, cp)
	}
	m.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].RepoPath) < strings.ToLower(out[j].RepoPath)
	})
	return out, nil
}

// EnforceReadinessDemotion immediately ratchets a repository to StageShadow whenever
// EvaluateRepoReadiness returns ActionDemote. It returns (state, changed, err).
func EnforceReadinessDemotion(
	ctx context.Context,
	store AutonomyStateStore,
	report RepoReadinessReport,
	now time.Time,
) (AutonomyStageState, bool, error) {
	if store == nil {
		return AutonomyStageState{}, false, nil
	}
	repoPath := strings.TrimSpace(report.RepoPath)
	if repoPath == "" {
		return AutonomyStageState{}, false, errors.New("eval: repoPath is required")
	}
	existing, found, err := store.GetAutonomyState(ctx, repoPath)
	if err != nil {
		return AutonomyStageState{}, false, err
	}
	if !found {
		stage := report.CurrentStage
		if !stage.IsValid() {
			stage = StageShadow
		}
		existing = AutonomyStageState{
			RepoPath:        repoPath,
			ConfiguredStage: stage,
			EffectiveStage:  stage,
		}
	}
	if report.Action != ActionDemote {
		return existing, false, nil
	}

	codes := extractSortedReasonCodes(report.Reasons)
	if existing.DemotionActive && existing.EffectiveStage == StageShadow && equalStringSlices(existing.DemotionReasonCodes, codes) {
		return existing, false, nil
	}
	nowUTC := now.UTC()
	existing.EffectiveStage = StageShadow
	existing.DemotionActive = true
	existing.DemotedAt = nowUTC
	existing.DemotionReasonCodes = codes
	existing.UpdatedAt = nowUTC
	existing.UpdatedBy = "system:readiness-ratchet"
	if err := store.SaveAutonomyState(ctx, existing); err != nil {
		return AutonomyStageState{}, false, err
	}
	return existing, true, nil
}

// ApplyAutonomyAction validates and applies a governed demote, requalify, or promote
// action against a repository's current readiness report.
func ApplyAutonomyAction(
	ctx context.Context,
	store AutonomyStateStore,
	report RepoReadinessReport,
	action string,
	targetStage AutonomyStage,
	actor string,
	enablePromotion bool,
	now time.Time,
) (AutonomyStageState, error) {
	if store == nil {
		return AutonomyStageState{}, errors.New("eval: autonomy state store is required")
	}
	repoPath := strings.TrimSpace(report.RepoPath)
	if repoPath == "" {
		return AutonomyStageState{}, errors.New("eval: repoPath is required")
	}
	nowUTC := now.UTC()
	actor = strings.TrimSpace(actor)
	if actor == "" {
		return AutonomyStageState{}, errors.New("eval: actor is required")
	}

	state, found, err := store.GetAutonomyState(ctx, repoPath)
	if err != nil {
		return AutonomyStageState{}, err
	}
	if !found {
		base := report.CurrentStage
		if !base.IsValid() {
			base = StageShadow
		}
		state = AutonomyStageState{
			RepoPath:        repoPath,
			ConfiguredStage: base,
			EffectiveStage:  base,
		}
	}

	switch strings.ToLower(strings.TrimSpace(action)) {
	case "demote":
		state.EffectiveStage = StageShadow
		state.DemotionActive = true
		state.DemotedAt = nowUTC
		codes := extractSortedReasonCodes(report.Reasons)
		if len(codes) == 0 {
			codes = []string{"manual_demote"}
		}
		state.DemotionReasonCodes = codes
		state.UpdatedAt = nowUTC
		state.UpdatedBy = actor
	case "requalify":
		if !enablePromotion {
			return AutonomyStageState{}, ErrAutonomyPromotionDisabled
		}
		if report.Action == ActionDemote || len(report.FailingGates) > 0 {
			return AutonomyStageState{}, fmt.Errorf("%w: failing gates prevent requalification", ErrAutonomyActionDenied)
		}
		state.DemotionActive = false
		state.DemotionReasonCodes = nil
		state.EffectiveStage = StageShadow
		state.RequalifiedAt = nowUTC
		state.RequalifiedBy = actor
		state.UpdatedAt = nowUTC
		state.UpdatedBy = actor
	case "promote":
		if !enablePromotion {
			return AutonomyStageState{}, ErrAutonomyPromotionDisabled
		}
		if state.DemotionActive {
			return AutonomyStageState{}, fmt.Errorf("%w: active demotion requires explicit requalify before promote", ErrAutonomyActionDenied)
		}
		if report.Action != ActionPromote {
			return AutonomyStageState{}, fmt.Errorf("%w: repository does not meet promotion gates", ErrAutonomyActionDenied)
		}
		if targetStage != "" && targetStage != report.RecommendedStage {
			return AutonomyStageState{}, fmt.Errorf("%w: target stage %q != recommended stage %q", ErrAutonomyActionDenied, targetStage, report.RecommendedStage)
		}
		state.EffectiveStage = report.RecommendedStage
		state.UpdatedAt = nowUTC
		state.UpdatedBy = actor
	default:
		return AutonomyStageState{}, fmt.Errorf("eval: unsupported autonomy action %q", action)
	}

	if err := store.SaveAutonomyState(ctx, state); err != nil {
		return AutonomyStageState{}, err
	}
	return state, nil
}

func normalizeRepoKey(repoPath string) string {
	return strings.ToLower(strings.TrimSpace(repoPath))
}

func extractSortedReasonCodes(reasons []ReadinessReason) []string {
	seen := make(map[string]struct{}, len(reasons))
	out := make([]string, 0, len(reasons))
	for _, r := range reasons {
		code := strings.TrimSpace(r.Code)
		if code == "" {
			continue
		}
		if _, ok := seen[code]; ok {
			continue
		}
		seen[code] = struct{}{}
		out = append(out, code)
	}
	sort.Strings(out)
	return out
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
