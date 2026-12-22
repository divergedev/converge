package index

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"
)

var _ PushDeviceStore = (*MemoryStore)(nil)

func pushDeviceKey(principalID, dataRegion, deviceID string) string {
	return principalID + "\x00" + dataRegion + "\x00" + deviceID
}

func normalizePushDevice(rec PushDeviceRecord, now time.Time) (PushDeviceRecord, error) {
	rec.PrincipalID = strings.TrimSpace(rec.PrincipalID)
	rec.DataRegion = strings.ToLower(strings.TrimSpace(rec.DataRegion))
	rec.DeviceID = strings.TrimSpace(rec.DeviceID)
	rec.Platform = strings.ToLower(strings.TrimSpace(rec.Platform))
	rec.PushToken = strings.TrimSpace(rec.PushToken)
	rec.AppVersion = strings.TrimSpace(rec.AppVersion)
	if rec.PrincipalID == "" || rec.DataRegion == "" || rec.DeviceID == "" || rec.PushToken == "" {
		return PushDeviceRecord{}, errors.New("index: push device requires principalId, dataRegion, deviceId, and pushToken")
	}
	if rec.Platform != "ios" && rec.Platform != "android" {
		return PushDeviceRecord{}, errors.New("index: push device platform must be ios or android")
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	}
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = now
	}
	return rec, nil
}

// UpsertPushDevice registers or updates a device token scoped by (PrincipalID, DataRegion, DeviceID).
// Any prior registration holding the same (DataRegion, PushToken) under a different principal or device is evicted.
func (s *MemoryStore) UpsertPushDevice(_ context.Context, rec PushDeviceRecord) error {
	now := s.now()
	norm, err := normalizePushDevice(rec, now)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pushDevices == nil {
		s.pushDevices = make(map[string]PushDeviceRecord)
	}
	key := pushDeviceKey(norm.PrincipalID, norm.DataRegion, norm.DeviceID)
	for k, existing := range s.pushDevices {
		if k != key && existing.DataRegion == norm.DataRegion && existing.PushToken == norm.PushToken {
			delete(s.pushDevices, k)
		}
	}
	if existing, ok := s.pushDevices[key]; ok && !existing.CreatedAt.IsZero() {
		norm.CreatedAt = existing.CreatedAt
	}
	s.pushDevices[key] = norm
	return nil
}

// DeletePushDevice removes a device registration owned strictly by (principalID, dataRegion, deviceID).
func (s *MemoryStore) DeletePushDevice(_ context.Context, principalID, dataRegion, deviceID string) (bool, error) {
	principalID = strings.TrimSpace(principalID)
	dataRegion = strings.ToLower(strings.TrimSpace(dataRegion))
	deviceID = strings.TrimSpace(deviceID)
	if principalID == "" || dataRegion == "" || deviceID == "" {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := pushDeviceKey(principalID, dataRegion, deviceID)
	if _, ok := s.pushDevices[key]; !ok {
		return false, nil
	}
	delete(s.pushDevices, key)
	return true, nil
}

// DeletePushDeviceByToken removes all registrations for (principalID, dataRegion) matching pushToken.
func (s *MemoryStore) DeletePushDeviceByToken(_ context.Context, principalID, dataRegion, pushToken string) (bool, error) {
	principalID = strings.TrimSpace(principalID)
	dataRegion = strings.ToLower(strings.TrimSpace(dataRegion))
	pushToken = strings.TrimSpace(pushToken)
	if principalID == "" || dataRegion == "" || pushToken == "" {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	deleted := false
	for k, existing := range s.pushDevices {
		if existing.PrincipalID == principalID && existing.DataRegion == dataRegion && existing.PushToken == pushToken {
			delete(s.pushDevices, k)
			deleted = true
		}
	}
	return deleted, nil
}

// ListPushDevices returns devices registered for (principalID, dataRegion) ordered by UpdatedAt DESC.
func (s *MemoryStore) ListPushDevices(_ context.Context, principalID, dataRegion string) ([]PushDeviceRecord, error) {
	principalID = strings.TrimSpace(principalID)
	dataRegion = strings.ToLower(strings.TrimSpace(dataRegion))
	if principalID == "" || dataRegion == "" {
		return nil, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []PushDeviceRecord
	for _, rec := range s.pushDevices {
		if rec.PrincipalID == principalID && rec.DataRegion == dataRegion {
			out = append(out, rec)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].UpdatedAt.Equal(out[j].UpdatedAt) {
			return out[i].UpdatedAt.After(out[j].UpdatedAt)
		}
		return out[i].DeviceID < out[j].DeviceID
	})
	return out, nil
}

// AuthzAuditEvents returns a copy of recorded authorization audit events (for tests).
func (s *MemoryStore) AuthzAuditEvents() []AuthzAuditEvent {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]AuthzAuditEvent, len(s.authzEvents))
	copy(out, s.authzEvents)
	return out
}
