package index

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"
)

var _ DigestDeliveryStore = (*MemoryStore)(nil)

func digestDeliveryKey(dataRegion, sinkKey, repoPath, changeID string) string {
	return dataRegion + "\x00" + sinkKey + "\x00" + repoPath + "\x00" + changeID
}

func normalizeDigestDelivery(rec DigestDeliveryRecord, now time.Time) (DigestDeliveryRecord, error) {
	rec.DataRegion = strings.ToLower(strings.TrimSpace(rec.DataRegion))
	rec.SinkKey = strings.TrimSpace(rec.SinkKey)
	rec.RepoPath = strings.TrimSpace(rec.RepoPath)
	rec.ChangeID = strings.TrimSpace(rec.ChangeID)
	rec.LastHeadSHA = strings.TrimSpace(rec.LastHeadSHA)
	rec.LastReasonCode = strings.TrimSpace(rec.LastReasonCode)
	if rec.DataRegion == "" || rec.SinkKey == "" || rec.RepoPath == "" || rec.ChangeID == "" {
		return DigestDeliveryRecord{}, errors.New("index: digest delivery requires dataRegion, sinkKey, repoPath, and changeId")
	}
	if rec.FirstNotifiedAt.IsZero() {
		rec.FirstNotifiedAt = now.UTC()
	} else {
		rec.FirstNotifiedAt = rec.FirstNotifiedAt.UTC()
	}
	if rec.LastNotifiedAt.IsZero() {
		rec.LastNotifiedAt = now.UTC()
	} else {
		rec.LastNotifiedAt = rec.LastNotifiedAt.UTC()
	}
	return rec, nil
}

// ListDigestDeliveries returns all checkpoints stored for dataRegion.
func (s *MemoryStore) ListDigestDeliveries(_ context.Context, dataRegion string) ([]DigestDeliveryRecord, error) {
	region := strings.ToLower(strings.TrimSpace(dataRegion))
	if region == "" {
		return nil, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []DigestDeliveryRecord
	for _, rec := range s.digestDeliveries {
		if rec.DataRegion == region {
			out = append(out, rec)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].SinkKey != out[j].SinkKey {
			return out[i].SinkKey < out[j].SinkKey
		}
		if out[i].RepoPath != out[j].RepoPath {
			return out[i].RepoPath < out[j].RepoPath
		}
		return out[i].ChangeID < out[j].ChangeID
	})
	return out, nil
}

// UpsertDigestDeliveries inserts or updates checkpoints, preserving FirstNotifiedAt on conflict.
func (s *MemoryStore) UpsertDigestDeliveries(_ context.Context, records []DigestDeliveryRecord) error {
	if len(records) == 0 {
		return nil
	}
	now := s.now()
	normed := make([]DigestDeliveryRecord, 0, len(records))
	for _, raw := range records {
		norm, err := normalizeDigestDelivery(raw, now)
		if err != nil {
			return err
		}
		normed = append(normed, norm)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.digestDeliveries == nil {
		s.digestDeliveries = make(map[string]DigestDeliveryRecord)
	}
	for _, rec := range normed {
		key := digestDeliveryKey(rec.DataRegion, rec.SinkKey, rec.RepoPath, rec.ChangeID)
		if existing, ok := s.digestDeliveries[key]; ok && !existing.FirstNotifiedAt.IsZero() {
			rec.FirstNotifiedAt = existing.FirstNotifiedAt
		}
		s.digestDeliveries[key] = rec
	}
	return nil
}

// DeleteDigestDeliveriesBefore removes checkpoints in dataRegion whose LastNotifiedAt is strictly before cutoff.
func (s *MemoryStore) DeleteDigestDeliveriesBefore(_ context.Context, dataRegion string, cutoff time.Time) (int64, error) {
	region := strings.ToLower(strings.TrimSpace(dataRegion))
	if region == "" {
		return 0, nil
	}
	cut := cutoff.UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	var deleted int64
	for k, rec := range s.digestDeliveries {
		if rec.DataRegion == region && rec.LastNotifiedAt.Before(cut) {
			delete(s.digestDeliveries, k)
			deleted++
		}
	}
	return deleted, nil
}
