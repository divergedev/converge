package metrics

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// MaxEconomicsQueryDays bounds the maximum UTC day span allowed for a single economics rollup query.
const MaxEconomicsQueryDays = 90

const defaultEconomicsQueryDays = 7

// EconomicsQuery defines date and scope filters for listing RunEconomicsRecord entries.
type EconomicsQuery struct {
	StartDate     time.Time
	EndDate       time.Time
	RepoPath      string
	Origin        string
	WorkOrderKind string
	Team          string
	DataRegion    string
}

// EconomicsReader lists validated, DLP-clean RunEconomicsRecord entries for executive FinOps rollups.
type EconomicsReader interface {
	ListRunEconomics(ctx context.Context, q EconomicsQuery) (records []RunEconomicsRecord, skipped int, err error)
}

// EconomicsObjectBackend abstracts object storage operations used by ObjectEconomicsStore.
type EconomicsObjectBackend interface {
	PutObject(ctx context.Context, key string, data []byte, contentType string) error
	ListPrefix(ctx context.Context, prefix string) ([]string, error)
	GetObject(ctx context.Context, key string) ([]byte, error)
}

// ObjectEconomicsStore persists and queries date-partitioned RunEconomicsRecord JSON blobs.
type ObjectEconomicsStore struct {
	backend EconomicsObjectBackend
	prefix  string
	now     func() time.Time
}

var _ EconomicsReader = (*ObjectEconomicsStore)(nil)

// NewObjectEconomicsStore constructs an ObjectEconomicsStore backed by backend and optional key prefix.
func NewObjectEconomicsStore(backend EconomicsObjectBackend, prefix string) (*ObjectEconomicsStore, error) {
	if backend == nil {
		return nil, errors.New("economics: object backend is required")
	}
	trimmed := strings.Trim(strings.TrimSpace(prefix), "/")
	if trimmed != "" {
		trimmed += "/"
	}
	return &ObjectEconomicsStore{
		backend: backend,
		prefix:  trimmed,
		now:     func() time.Time { return time.Now().UTC() },
	}, nil
}

// WriteRunEconomics strictly validates rec and writes it to <prefix>economics/YYYY-MM-DD/<runID>.json.
func (s *ObjectEconomicsStore) WriteRunEconomics(ctx context.Context, rec RunEconomicsRecord) error {
	if s == nil || s.backend == nil {
		return errors.New("economics: object store not initialized")
	}
	payload, err := EncodeRunEconomicsJSON(rec)
	if err != nil {
		return err
	}
	key, err := RunEconomicsObjectKey(rec.CompletedAt, rec.RunID)
	if err != nil {
		return err
	}
	return s.backend.PutObject(ctx, s.prefix+key, payload, "application/json")
}

// ListRunEconomics scans UTC day partitions in [StartDate, EndDate] and fails closed on
// invalid or DLP-flagged objects by incrementing skipped and omitting them from records.
func (s *ObjectEconomicsStore) ListRunEconomics(ctx context.Context, q EconomicsQuery) ([]RunEconomicsRecord, int, error) {
	if s == nil || s.backend == nil {
		return nil, 0, errors.New("economics: object store not initialized")
	}
	start, end, err := NormalizeEconomicsDateRange(q.StartDate, q.EndDate, s.now())
	if err != nil {
		return nil, 0, err
	}

	var (
		out     []RunEconomicsRecord
		skipped int
	)
	for day := start; !day.After(end); day = day.AddDate(0, 0, 1) {
		dayPrefix := fmt.Sprintf("%seconomics/%s/", s.prefix, day.Format("2006-01-02"))
		keys, listErr := s.backend.ListPrefix(ctx, dayPrefix)
		if listErr != nil {
			return nil, skipped, fmt.Errorf("economics: list prefix %s: %w", day.Format("2006-01-02"), listErr)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if !strings.HasSuffix(strings.ToLower(strings.TrimSpace(key)), ".json") {
				continue
			}
			raw, getErr := s.backend.GetObject(ctx, key)
			if getErr != nil {
				return nil, skipped, fmt.Errorf("economics: get object: %w", getErr)
			}
			var rec RunEconomicsRecord
			if unmarshalErr := json.Unmarshal(raw, &rec); unmarshalErr != nil {
				skipped++
				continue
			}
			if valErr := ValidateRunEconomicsRecord(rec); valErr != nil {
				skipped++
				continue
			}
			rec.CompletedAt = rec.CompletedAt.UTC()
			if !matchesEconomicsQuery(rec, q) {
				continue
			}
			out = append(out, rec)
		}
	}
	return out, skipped, nil
}

// MemoryEconomicsStore is an in-memory EconomicsReader for unit tests and local development.
type MemoryEconomicsStore struct {
	mu      sync.RWMutex
	records map[string]RunEconomicsRecord
	now     func() time.Time
}

var _ EconomicsReader = (*MemoryEconomicsStore)(nil)

// NewMemoryEconomicsStore constructs an empty in-memory economics store.
func NewMemoryEconomicsStore() *MemoryEconomicsStore {
	return &MemoryEconomicsStore{
		records: make(map[string]RunEconomicsRecord),
		now:     func() time.Time { return time.Now().UTC() },
	}
}

// WriteRunEconomics validates rec strictly and stores it keyed by run_id.
func (s *MemoryEconomicsStore) WriteRunEconomics(_ context.Context, rec RunEconomicsRecord) error {
	if err := ValidateRunEconomicsRecord(rec); err != nil {
		return err
	}
	rec.CompletedAt = rec.CompletedAt.UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.records == nil {
		s.records = make(map[string]RunEconomicsRecord)
	}
	s.records[rec.RunID] = rec
	return nil
}

// ListRunEconomics returns validated records falling inside the normalized UTC date range and filters.
func (s *MemoryEconomicsStore) ListRunEconomics(_ context.Context, q EconomicsQuery) ([]RunEconomicsRecord, int, error) {
	start, end, err := NormalizeEconomicsDateRange(q.StartDate, q.EndDate, s.now())
	if err != nil {
		return nil, 0, err
	}
	endExclusive := end.AddDate(0, 0, 1)

	s.mu.RLock()
	defer s.mu.RUnlock()
	var (
		out     []RunEconomicsRecord
		skipped int
	)
	for _, rec := range s.records {
		ts := rec.CompletedAt.UTC()
		if ts.Before(start) || !ts.Before(endExclusive) {
			continue
		}
		if valErr := ValidateRunEconomicsRecord(rec); valErr != nil {
			skipped++
			continue
		}
		if !matchesEconomicsQuery(rec, q) {
			continue
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CompletedAt.Equal(out[j].CompletedAt) {
			return out[i].CompletedAt.Before(out[j].CompletedAt)
		}
		return out[i].RunID < out[j].RunID
	})
	return out, skipped, nil
}

// NormalizeEconomicsDateRange normalizes start/end to UTC midnight boundaries,
// defaulting to the last 7 UTC days when both are zero, and rejects inverted ranges
// or spans exceeding MaxEconomicsQueryDays.
func NormalizeEconomicsDateRange(start, end, now time.Time) (time.Time, time.Time, error) {
	today := truncateUTCDay(now)
	if start.IsZero() && end.IsZero() {
		return today.AddDate(0, 0, -(defaultEconomicsQueryDays - 1)), today, nil
	}
	if start.IsZero() {
		endDay := truncateUTCDay(end)
		return endDay.AddDate(0, 0, -(defaultEconomicsQueryDays - 1)), endDay, nil
	}
	if end.IsZero() {
		startDay := truncateUTCDay(start)
		endDay := today
		if endDay.Before(startDay) {
			endDay = startDay
		}
		if spanDays(startDay, endDay) > MaxEconomicsQueryDays {
			return time.Time{}, time.Time{}, fmt.Errorf("economics: date range exceeds max %d days", MaxEconomicsQueryDays)
		}
		return startDay, endDay, nil
	}
	startDay := truncateUTCDay(start)
	endDay := truncateUTCDay(end)
	if endDay.Before(startDay) {
		return time.Time{}, time.Time{}, errors.New("economics: end_date must not precede start_date")
	}
	if spanDays(startDay, endDay) > MaxEconomicsQueryDays {
		return time.Time{}, time.Time{}, fmt.Errorf("economics: date range exceeds max %d days", MaxEconomicsQueryDays)
	}
	return startDay, endDay, nil
}

func truncateUTCDay(t time.Time) time.Time {
	u := t.UTC()
	return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
}

func spanDays(start, end time.Time) int {
	return int(end.Sub(start)/(24*time.Hour)) + 1
}

func matchesEconomicsQuery(rec RunEconomicsRecord, q EconomicsQuery) bool {
	if repo := strings.TrimSpace(q.RepoPath); repo != "" && !strings.EqualFold(rec.Repo, repo) {
		return false
	}
	if origin := strings.TrimSpace(q.Origin); origin != "" && !strings.EqualFold(rec.Origin, origin) {
		return false
	}
	if kind := strings.TrimSpace(q.WorkOrderKind); kind != "" && !strings.EqualFold(rec.WorkOrderKind, kind) {
		return false
	}
	if team := strings.TrimSpace(q.Team); team != "" && !strings.EqualFold(rec.Team, team) {
		return false
	}
	return true
}
