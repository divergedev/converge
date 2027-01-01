package index

import (
	"context"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/divergedev/converge/pkg/auth"
)

// MemoryStore is an in-memory, concurrency-safe RunIndex & MissionIndex implementation for tests and local runs.
type MemoryStore struct {
	mu             sync.RWMutex
	runs           map[string]RunRecord
	events         map[string][]RunEvent
	authzEvents    []AuthzAuditEvent
	missions       map[string]MissionRecord
	missionSources map[string]map[string]MissionSourceRecord
	missionSpecs   map[string]map[int32]MissionSpecVersionRecord
	missionMsgs    map[string][]MissionMessageRecord
	reviewThreads  map[string]map[string]ReviewThreadRecord
	templates      map[string]MissionTemplateRecord
	tokenBlobs     map[string]auth.TokenBlobRecord
	pushDevices      map[string]PushDeviceRecord
	failureMemories  map[string]FailureMemory
	digestDeliveries map[string]DigestDeliveryRecord
	now              func() time.Time
}

// NewMemoryStore constructs an initialized MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		runs:           make(map[string]RunRecord),
		events:         make(map[string][]RunEvent),
		missions:       make(map[string]MissionRecord),
		missionSources: make(map[string]map[string]MissionSourceRecord),
		missionSpecs:   make(map[string]map[int32]MissionSpecVersionRecord),
		missionMsgs:    make(map[string][]MissionMessageRecord),
		reviewThreads:  make(map[string]map[string]ReviewThreadRecord),
		templates:      make(map[string]MissionTemplateRecord),
		tokenBlobs:     make(map[string]auth.TokenBlobRecord),
		pushDevices:      make(map[string]PushDeviceRecord),
		failureMemories:  make(map[string]FailureMemory),
		digestDeliveries: make(map[string]DigestDeliveryRecord),
		now:              func() time.Time { return time.Now().UTC() },
	}
}

// Close implements RunIndex.
func (s *MemoryStore) Close() error { return nil }

// UpsertRun inserts or monotonically updates a workflow projection.
func (s *MemoryStore) UpsertRun(_ context.Context, rec RunRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec = normalizeRunRecord(rec, s.now())
	if existing, ok := s.runs[rec.WorkflowID]; ok {
		if !shouldAdvanceState(existing, rec) {
			return nil
		}
		if rec.CreatedAt.IsZero() || (!existing.CreatedAt.IsZero() && existing.CreatedAt.Before(rec.CreatedAt)) {
			rec.CreatedAt = existing.CreatedAt
		}
		if rec.WorkOrderKind == "" {
			rec.WorkOrderKind = existing.WorkOrderKind
		}
		if existing.ContentRedacted {
			rec.ContentRedacted = true
			rec.WaitingOn = ""
			rec.SnapshotJSON = []byte("{}")
		}
	}
	rec.SnapshotJSON = slices.Clone(rec.SnapshotJSON)
	s.runs[rec.WorkflowID] = rec
	return nil
}

// GetRun returns a single run if present and visible under scope; otherwise ErrNotFound.
func (s *MemoryStore) GetRun(_ context.Context, scope auth.ReadScope, workflowID string) (RunRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.runs[strings.TrimSpace(workflowID)]
	if !ok || !ScopeAllows(scope, rec) {
		return RunRecord{}, ErrNotFound
	}
	rec.SnapshotJSON = slices.Clone(rec.SnapshotJSON)
	return rec, nil
}

// ListRuns returns runs matching filter and caller's ReadScope ordered by UpdatedAt DESC.
func (s *MemoryStore) ListRuns(_ context.Context, scope auth.ReadScope, filter ListRunsFilter) (ListRunsPage, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var matched []RunRecord
	for _, rec := range s.runs {
		if !ScopeAllows(scope, rec) || !matchesFilter(rec, filter) {
			continue
		}
		rec.SnapshotJSON = slices.Clone(rec.SnapshotJSON)
		matched = append(matched, rec)
	}
	sort.Slice(matched, func(i, j int) bool {
		if !matched[i].UpdatedAt.Equal(matched[j].UpdatedAt) {
			return matched[i].UpdatedAt.After(matched[j].UpdatedAt)
		}
		return matched[i].WorkflowID > matched[j].WorkflowID
	})
	total := len(matched)
	offset := parsePageOffset(filter.PageToken)
	limit := effectivePageSize(filter.PageSize)
	if offset >= total {
		return ListRunsPage{Runs: nil, TotalCount: total}, nil
	}
	end := min(offset+limit, total)
	var nextToken string
	if end < total {
		nextToken = strconv.Itoa(end)
	}
	return ListRunsPage{
		Runs:          matched[offset:end],
		NextPageToken: nextToken,
		TotalCount:    total,
	}, nil
}

func matchesFilter(rec RunRecord, f ListRunsFilter) bool {
	if len(f.States) > 0 && !slices.Contains(f.States, rec.State) {
		return false
	}
	if f.RepoPath != "" && rec.RepoPath != f.RepoPath {
		return false
	}
	if f.Team != "" && rec.Team != f.Team {
		return false
	}
	if f.TenantID != "" && rec.TenantID != f.TenantID {
		return false
	}
	if f.Environment != "" && rec.Environment != f.Environment {
		return false
	}
	if f.DataRegion != "" && !strings.EqualFold(rec.DataRegion, f.DataRegion) {
		return false
	}
	if f.MissionID != "" && rec.MissionID != f.MissionID {
		return false
	}
	if f.Origin != "" && rec.Origin != strings.TrimSpace(f.Origin) {
		return false
	}
	if f.ChangeID != "" && rec.ChangeID != strings.TrimSpace(f.ChangeID) {
		return false
	}
	return true
}

// ListActionInbox returns scoped runs currently awaiting human action.
func (s *MemoryStore) ListActionInbox(_ context.Context, scope auth.ReadScope, limit int) ([]ActionInboxItem, error) {
	page, err := s.listActionInboxPage(scope, ActionInboxFilter{Limit: limit}, false)
	if err != nil {
		return nil, err
	}
	return page.Items, nil
}

// ListActionInboxPage returns a filtered, paginated Action Inbox page plus full scoped summary counts.
func (s *MemoryStore) ListActionInboxPage(_ context.Context, scope auth.ReadScope, filter ActionInboxFilter) (ActionInboxPage, error) {
	return s.listActionInboxPage(scope, filter, true)
}

func (s *MemoryStore) listActionInboxPage(scope auth.ReadScope, filter ActionInboxFilter, capPageSize bool) (ActionInboxPage, error) {
	normFilter, err := NormalizeActionInboxFilter(filter.Filter)
	if err != nil {
		return ActionInboxPage{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	var summary ActionInboxSummary
	var items []ActionInboxItem
	for _, rec := range s.runs {
		if !ScopeAllows(scope, rec) || !isActionInboxState(rec) {
			continue
		}
		AccumulateActionInboxSummary(&summary, rec)
		if !ActionInboxMatchesFilter(rec, normFilter) {
			continue
		}
		rec.SnapshotJSON = slices.Clone(rec.SnapshotJSON)
		items = append(items, deriveActionInboxItem(rec))
	}
	sort.Slice(items, func(i, j int) bool {
		if !items[i].Since.Equal(items[j].Since) {
			return items[i].Since.After(items[j].Since)
		}
		return items[i].Run.WorkflowID > items[j].Run.WorkflowID
	})

	total := actionInboxFilterTotal(summary, normFilter)
	var limit int
	if capPageSize {
		limit = effectivePageSize(filter.Limit)
	} else {
		limit = filter.Limit
		if limit <= 0 {
			limit = 50
		}
	}
	offset := parsePageOffset(filter.PageToken)
	if offset >= len(items) {
		return ActionInboxPage{TotalCount: total, Summary: summary}, nil
	}
	end := min(offset+limit, len(items))
	var nextToken string
	if end < len(items) {
		nextToken = strconv.Itoa(end)
	}
	return ActionInboxPage{
		Items:         items[offset:end],
		NextPageToken: nextToken,
		TotalCount:    total,
		Summary:       summary,
	}, nil
}

// GetFactorySummary aggregates scoped run counts and spend over window.
func (s *MemoryStore) GetFactorySummary(_ context.Context, scope auth.ReadScope, window time.Duration) (FactorySummary, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := s.now()
	if window <= 0 {
		window = 24 * time.Hour
	}
	start := now.Add(-window)
	summary := FactorySummary{WindowStart: start, WindowEnd: now}
	var totalAttempts int
	for _, rec := range s.runs {
		if !ScopeAllows(scope, rec) || rec.UpdatedAt.Before(start) {
			continue
		}
		accumulateSummary(&summary, rec, &totalAttempts)
	}
	if summary.TotalRuns > 0 {
		summary.AvgAttempts = float64(totalAttempts) / float64(summary.TotalRuns)
	}
	return summary, nil
}

// AppendRunEvent appends a monotonically sequenced event to workflowID.
func (s *MemoryStore) AppendRunEvent(_ context.Context, workflowID, eventType string, payload []byte) (RunEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	workflowID = strings.TrimSpace(workflowID)
	if rec, ok := s.runs[workflowID]; ok && rec.ContentRedacted {
		return RunEvent{}, ErrContentRedacted
	}
	seq := int64(len(s.events[workflowID]) + 1)
	if len(payload) == 0 {
		payload = []byte("{}")
	}
	ev := RunEvent{
		Seq:         seq,
		WorkflowID:  workflowID,
		EventType:   eventType,
		PayloadJSON: slices.Clone(payload),
		CreatedAt:   s.now(),
	}
	s.events[workflowID] = append(s.events[workflowID], ev)
	return ev, nil
}

// ListRunEvents lists events after afterSeq for a scoped run.
func (s *MemoryStore) ListRunEvents(_ context.Context, scope auth.ReadScope, workflowID string, afterSeq int64, limit int) ([]RunEvent, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	workflowID = strings.TrimSpace(workflowID)
	rec, ok := s.runs[workflowID]
	if !ok || !ScopeAllows(scope, rec) {
		return nil, ErrNotFound
	}
	if limit <= 0 {
		limit = 200
	}
	var out []RunEvent
	for _, ev := range s.events[workflowID] {
		if ev.Seq <= afterSeq {
			continue
		}
		ev.PayloadJSON = slices.Clone(ev.PayloadJSON)
		out = append(out, ev)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

// AppendAuthzAudit records a Class B authorization audit event.
func (s *MemoryStore) AppendAuthzAudit(_ context.Context, ev AuthzAuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = s.now()
	}
	s.authzEvents = append(s.authzEvents, ev)
	return nil
}

// RedactMissionContent scrubs Class A free-text content for a scoped workflow or mission ID.
func (s *MemoryStore) RedactMissionContent(_ context.Context, scope auth.ReadScope, targetID, actor, reason string) (RedactResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	targetID = strings.TrimSpace(targetID)
	now := s.now()
	var matchedIDs []string
	var matchedMissions []string
	var rows int64
	for wfID, rec := range s.runs {
		if (rec.WorkflowID == targetID || rec.MissionID == targetID) && ScopeAllows(scope, rec) {
			matchedIDs = append(matchedIDs, wfID)
		}
	}
	for mID, m := range s.missions {
		if (m.MissionID == targetID || m.WorkflowID == targetID) && ScopeAllowsMission(scope, m) {
			matchedMissions = append(matchedMissions, mID)
		}
	}
	if len(matchedIDs) == 0 && len(matchedMissions) == 0 {
		return RedactResult{}, ErrNotFound
	}
	for _, wfID := range matchedIDs {
		rec := s.runs[wfID]
		rec.WaitingOn = ""
		rec.ReasonCode = ""
		rec.SnapshotJSON = []byte("{}")
		rec.ContentRedacted = true
		rec.UpdatedAt = now
		s.runs[wfID] = rec
		rows++
		evs := s.events[wfID]
		for i := range evs {
			evs[i].PayloadJSON = []byte("{}")
			rows++
		}
		s.events[wfID] = evs
	}
	for _, mID := range matchedMissions {
		rows += s.redactOneMissionLocked(mID, now)
	}
	return RedactResult{
		TargetID:     targetID,
		Redacted:     true,
		RowsAffected: rows,
		RedactedAt:   now,
	}, nil
}

// PurgeExpiredContent scrubs expired Class A operational content while preserving Class B metadata.
func (s *MemoryStore) PurgeExpiredContent(_ context.Context, now time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if now.IsZero() {
		now = s.now()
	}
	var rows int64
	for wfID, rec := range s.runs {
		if rec.ContentRedacted || rec.ContentExpiresAt == nil || rec.ContentExpiresAt.After(now) {
			continue
		}
		rec.WaitingOn = ""
		rec.ReasonCode = ""
		rec.SnapshotJSON = []byte("{}")
		rec.ContentRedacted = true
		rec.UpdatedAt = now
		s.runs[wfID] = rec
		rows++
		evs := s.events[wfID]
		for i := range evs {
			evs[i].PayloadJSON = []byte("{}")
			rows++
		}
		s.events[wfID] = evs
	}
	for mID, m := range s.missions {
		if m.ContentRedacted || m.ContentExpiresAt == nil || m.ContentExpiresAt.After(now) {
			continue
		}
		rows += s.redactOneMissionLocked(mID, now)
	}
	return rows, nil
}
