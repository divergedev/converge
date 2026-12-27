package index

import (
	"context"
	"slices"
	"sort"
	"strings"
	"time"
)

var _ FailureMemoryStore = (*MemoryStore)(nil)

// UpsertFailureMemory validates, DLP-scrubs, and stores a residency-scoped failure memory.
func (s *MemoryStore) UpsertFailureMemory(_ context.Context, mem FailureMemory) (FailureMemory, error) {
	norm, err := prepareFailureMemoryForStore(mem, s.now())
	if err != nil {
		return FailureMemory{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failureMemories == nil {
		s.failureMemories = make(map[string]FailureMemory)
	}
	uk := failureMemoryUniqueKey(norm.DataRegion, norm.RepoScope, norm.ToolName, norm.NormalizedErrHash, norm.LockfileMajorHash)
	for id, existing := range s.failureMemories {
		ek := failureMemoryUniqueKey(existing.DataRegion, existing.RepoScope, existing.ToolName, existing.NormalizedErrHash, existing.LockfileMajorHash)
		if ek != uk {
			continue
		}
		existing.ErrorSignature = norm.ErrorSignature
		existing.VerifiedFixHint = norm.VerifiedFixHint
		existing.ProvenanceRunIDs = mergeProvenanceRunIDs(existing.ProvenanceRunIDs, norm.ProvenanceRunIDs)
		if norm.LastMatchedAt.After(existing.LastMatchedAt) {
			existing.LastMatchedAt = norm.LastMatchedAt
		}
		existing.ExpiresAt = norm.ExpiresAt
		s.failureMemories[id] = existing
		out := existing
		out.ProvenanceRunIDs = slices.Clone(existing.ProvenanceRunIDs)
		return out, nil
	}
	norm.ProvenanceRunIDs = slices.Clone(norm.ProvenanceRunIDs)
	s.failureMemories[norm.MemoryID] = norm
	out := norm
	out.ProvenanceRunIDs = slices.Clone(norm.ProvenanceRunIDs)
	return out, nil
}

// LookupFailureMemories returns unexpired failure memories strictly scoped by data region, tool,
// normalized error hash, and lockfile major hash, preferring exact repo_scope before archetype fallback.
func (s *MemoryStore) LookupFailureMemories(_ context.Context, q FailureMemoryQuery) ([]FailureMemory, error) {
	nq, ok := normalizeFailureMemoryQuery(q, s.now())
	if !ok {
		return nil, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []FailureMemory
	for _, rec := range s.failureMemories {
		if rec.DataRegion != nq.DataRegion ||
			rec.ToolName != nq.ToolName ||
			rec.NormalizedErrHash != nq.NormalizedErrHash ||
			rec.LockfileMajorHash != nq.LockfileMajorHash {
			continue
		}
		if !rec.ExpiresAt.After(nq.Now) {
			continue
		}
		exactMatch := nq.RepoScope != "" && rec.RepoScope == nq.RepoScope
		archetypeMatch := false
		if nq.ArchetypeScope != "" {
			archetypeMatch = rec.RepoScope == nq.ArchetypeScope
		} else {
			archetypeMatch = strings.HasPrefix(rec.RepoScope, archetypePrefix)
		}
		if !exactMatch && !archetypeMatch {
			continue
		}
		cp := rec
		cp.ProvenanceRunIDs = slices.Clone(rec.ProvenanceRunIDs)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		iExact := nq.RepoScope != "" && out[i].RepoScope == nq.RepoScope
		jExact := nq.RepoScope != "" && out[j].RepoScope == nq.RepoScope
		if iExact != jExact {
			return iExact
		}
		if out[i].PreventedRetries != out[j].PreventedRetries {
			return out[i].PreventedRetries > out[j].PreventedRetries
		}
		if !out[i].LastMatchedAt.Equal(out[j].LastMatchedAt) {
			return out[i].LastMatchedAt.After(out[j].LastMatchedAt)
		}
		return out[i].MemoryID < out[j].MemoryID
	})
	if len(out) > nq.Limit {
		out = out[:nq.Limit]
	}
	return out, nil
}

// RecordMemoryOutcome increments retrieval and optional prevented-retry counters for a region-scoped memory.
func (s *MemoryStore) RecordMemoryOutcome(_ context.Context, dataRegion, memoryID string, preventedRetry bool) error {
	dataRegion = strings.ToLower(strings.TrimSpace(dataRegion))
	memoryID = strings.TrimSpace(memoryID)
	if dataRegion == "" || memoryID == "" {
		return ErrNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.failureMemories[memoryID]
	if !ok || rec.DataRegion != dataRegion {
		return ErrNotFound
	}
	rec.TimesRetrieved++
	if preventedRetry {
		rec.PreventedRetries++
	}
	rec.LastMatchedAt = s.now()
	s.failureMemories[memoryID] = rec
	return nil
}

// ListGraduationCandidates returns unexpired, non-graduated memories in dataRegion meeting minPreventedRetries.
func (s *MemoryStore) ListGraduationCandidates(_ context.Context, dataRegion string, minPreventedRetries int) ([]FailureMemory, error) {
	dataRegion = strings.ToLower(strings.TrimSpace(dataRegion))
	if dataRegion == "" {
		return nil, nil
	}
	if minPreventedRetries <= 0 {
		minPreventedRetries = DefaultGraduationThreshold
	}
	now := s.now()
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []FailureMemory
	for _, rec := range s.failureMemories {
		if rec.DataRegion != dataRegion || rec.GraduatedToSkill || rec.PreventedRetries < minPreventedRetries {
			continue
		}
		if !rec.ExpiresAt.After(now) {
			continue
		}
		cp := rec
		cp.ProvenanceRunIDs = slices.Clone(rec.ProvenanceRunIDs)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].PreventedRetries != out[j].PreventedRetries {
			return out[i].PreventedRetries > out[j].PreventedRetries
		}
		if !out[i].LastMatchedAt.Equal(out[j].LastMatchedAt) {
			return out[i].LastMatchedAt.After(out[j].LastMatchedAt)
		}
		return out[i].MemoryID < out[j].MemoryID
	})
	return out, nil
}

// MarkMemoryGraduated marks a region-scoped failure memory as graduated to a skill.
func (s *MemoryStore) MarkMemoryGraduated(_ context.Context, dataRegion, memoryID string) error {
	dataRegion = strings.ToLower(strings.TrimSpace(dataRegion))
	memoryID = strings.TrimSpace(memoryID)
	if dataRegion == "" || memoryID == "" {
		return ErrNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.failureMemories[memoryID]
	if !ok || rec.DataRegion != dataRegion {
		return ErrNotFound
	}
	rec.GraduatedToSkill = true
	s.failureMemories[memoryID] = rec
	return nil
}

// PruneExpiredFailureMemories deletes all failure memories whose expires_at is at or before now.
func (s *MemoryStore) PruneExpiredFailureMemories(_ context.Context, now time.Time) (int64, error) {
	if now.IsZero() {
		now = s.now()
	}
	now = now.UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	var deleted int64
	for id, rec := range s.failureMemories {
		if !rec.ExpiresAt.After(now) {
			delete(s.failureMemories, id)
			deleted++
		}
	}
	return deleted, nil
}

// ListFailureMemories returns unexpired failure memories in dataRegion optionally filtered by repoScope.
func (s *MemoryStore) ListFailureMemories(_ context.Context, dataRegion, repoScope string, limit int) ([]FailureMemory, error) {
	dataRegion = strings.ToLower(strings.TrimSpace(dataRegion))
	if dataRegion == "" {
		return nil, nil
	}
	repoScope = strings.TrimSpace(repoScope)
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	now := s.now()
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []FailureMemory
	for _, rec := range s.failureMemories {
		if rec.DataRegion != dataRegion || !rec.ExpiresAt.After(now) {
			continue
		}
		if repoScope != "" && !strings.EqualFold(rec.RepoScope, repoScope) {
			continue
		}
		cp := rec
		cp.ProvenanceRunIDs = slices.Clone(rec.ProvenanceRunIDs)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].PreventedRetries != out[j].PreventedRetries {
			return out[i].PreventedRetries > out[j].PreventedRetries
		}
		if !out[i].LastMatchedAt.Equal(out[j].LastMatchedAt) {
			return out[i].LastMatchedAt.After(out[j].LastMatchedAt)
		}
		return out[i].MemoryID < out[j].MemoryID
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}
