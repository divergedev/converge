package index

import (
	"context"
	"fmt"
	"strings"
)

var _ PushDeviceStore = (*SQLiteStore)(nil)

// UpsertPushDevice registers or updates a device token scoped by (PrincipalID, DataRegion, DeviceID).
func (s *SQLiteStore) UpsertPushDevice(ctx context.Context, rec PushDeviceRecord) error {
	now := s.now()
	norm, err := normalizePushDevice(rec, now)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("index/sqlite: begin upsert push device: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
DELETE FROM push_devices
WHERE data_region = ? AND push_token = ? AND (principal_id != ? OR device_id != ?)`,
		norm.DataRegion, norm.PushToken, norm.PrincipalID, norm.DeviceID,
	); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("index/sqlite: evict duplicate push token: %w", err)
	}
	createdAt := formatSQLiteTime(norm.CreatedAt)
	updatedAt := formatSQLiteTime(norm.UpdatedAt)
	if _, err := tx.ExecContext(ctx, `
INSERT INTO push_devices (
  principal_id, data_region, device_id, platform, push_token, app_version, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(principal_id, data_region, device_id) DO UPDATE SET
  platform = excluded.platform,
  push_token = excluded.push_token,
  app_version = excluded.app_version,
  updated_at = excluded.updated_at`,
		norm.PrincipalID, norm.DataRegion, norm.DeviceID, norm.Platform,
		norm.PushToken, norm.AppVersion, createdAt, updatedAt,
	); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("index/sqlite: upsert push device: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("index/sqlite: commit upsert push device: %w", err)
	}
	return nil
}

// DeletePushDevice removes a device registration owned strictly by (principalID, dataRegion, deviceID).
func (s *SQLiteStore) DeletePushDevice(ctx context.Context, principalID, dataRegion, deviceID string) (bool, error) {
	principalID = strings.TrimSpace(principalID)
	dataRegion = strings.ToLower(strings.TrimSpace(dataRegion))
	deviceID = strings.TrimSpace(deviceID)
	if principalID == "" || dataRegion == "" || deviceID == "" {
		return false, nil
	}
	res, err := s.db.ExecContext(ctx, `
DELETE FROM push_devices
WHERE principal_id = ? AND data_region = ? AND device_id = ?`,
		principalID, dataRegion, deviceID,
	)
	if err != nil {
		return false, fmt.Errorf("index/sqlite: delete push device: %w", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return rows > 0, nil
}

// DeletePushDeviceByToken removes all registrations for (principalID, dataRegion) matching pushToken.
func (s *SQLiteStore) DeletePushDeviceByToken(ctx context.Context, principalID, dataRegion, pushToken string) (bool, error) {
	principalID = strings.TrimSpace(principalID)
	dataRegion = strings.ToLower(strings.TrimSpace(dataRegion))
	pushToken = strings.TrimSpace(pushToken)
	if principalID == "" || dataRegion == "" || pushToken == "" {
		return false, nil
	}
	res, err := s.db.ExecContext(ctx, `
DELETE FROM push_devices
WHERE principal_id = ? AND data_region = ? AND push_token = ?`,
		principalID, dataRegion, pushToken,
	)
	if err != nil {
		return false, fmt.Errorf("index/sqlite: delete push device by token: %w", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return rows > 0, nil
}

// ListPushDevices returns devices registered for (principalID, dataRegion) ordered by UpdatedAt DESC.
func (s *SQLiteStore) ListPushDevices(ctx context.Context, principalID, dataRegion string) ([]PushDeviceRecord, error) {
	principalID = strings.TrimSpace(principalID)
	dataRegion = strings.ToLower(strings.TrimSpace(dataRegion))
	if principalID == "" || dataRegion == "" {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT principal_id, data_region, device_id, platform, push_token, app_version, created_at, updated_at
FROM push_devices
WHERE principal_id = ? AND data_region = ?
ORDER BY updated_at DESC, device_id ASC`,
		principalID, dataRegion,
	)
	if err != nil {
		return nil, fmt.Errorf("index/sqlite: list push devices: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []PushDeviceRecord
	for rows.Next() {
		var rec PushDeviceRecord
		var createdRaw, updatedRaw string
		if err := rows.Scan(
			&rec.PrincipalID, &rec.DataRegion, &rec.DeviceID, &rec.Platform,
			&rec.PushToken, &rec.AppVersion, &createdRaw, &updatedRaw,
		); err != nil {
			return nil, fmt.Errorf("index/sqlite: scan push device: %w", err)
		}
		rec.CreatedAt = parseSQLiteTime(createdRaw)
		rec.UpdatedAt = parseSQLiteTime(updatedRaw)
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("index/sqlite: iterate push devices: %w", err)
	}
	return out, nil
}
