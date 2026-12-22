package index

import (
	"context"
	"fmt"
	"strings"
)

var _ PushDeviceStore = (*PostgresStore)(nil)

// UpsertPushDevice registers or updates a device token scoped by (PrincipalID, DataRegion, DeviceID).
func (s *PostgresStore) UpsertPushDevice(ctx context.Context, rec PushDeviceRecord) error {
	now := s.now()
	norm, err := normalizePushDevice(rec, now)
	if err != nil {
		return err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("index/postgres: begin upsert push device: %w", err)
	}
	// Serialize concurrent claims for the same (data_region, push_token) through commit.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, norm.DataRegion+"\x00"+norm.PushToken); err != nil {
		_ = tx.Rollback(ctx)
		return fmt.Errorf("index/postgres: lock push token claim: %w", err)
	}
	if _, err := tx.Exec(ctx, `
DELETE FROM push_devices
WHERE data_region = $1 AND push_token = $2 AND (principal_id != $3 OR device_id != $4)`,
		norm.DataRegion, norm.PushToken, norm.PrincipalID, norm.DeviceID,
	); err != nil {
		_ = tx.Rollback(ctx)
		return fmt.Errorf("index/postgres: evict duplicate push token: %w", err)
	}
	if _, err := tx.Exec(ctx, `
INSERT INTO push_devices (
  principal_id, data_region, device_id, platform, push_token, app_version, created_at, updated_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
ON CONFLICT(principal_id, data_region, device_id) DO UPDATE SET
  platform = EXCLUDED.platform,
  push_token = EXCLUDED.push_token,
  app_version = EXCLUDED.app_version,
  updated_at = EXCLUDED.updated_at`,
		norm.PrincipalID, norm.DataRegion, norm.DeviceID, norm.Platform,
		norm.PushToken, norm.AppVersion, norm.CreatedAt, norm.UpdatedAt,
	); err != nil {
		_ = tx.Rollback(ctx)
		return fmt.Errorf("index/postgres: upsert push device: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("index/postgres: commit upsert push device: %w", err)
	}
	return nil
}

// DeletePushDevice removes a device registration owned strictly by (principalID, dataRegion, deviceID).
func (s *PostgresStore) DeletePushDevice(ctx context.Context, principalID, dataRegion, deviceID string) (bool, error) {
	principalID = strings.TrimSpace(principalID)
	dataRegion = strings.ToLower(strings.TrimSpace(dataRegion))
	deviceID = strings.TrimSpace(deviceID)
	if principalID == "" || dataRegion == "" || deviceID == "" {
		return false, nil
	}
	tag, err := s.pool.Exec(ctx, `
DELETE FROM push_devices
WHERE principal_id = $1 AND data_region = $2 AND device_id = $3`,
		principalID, dataRegion, deviceID,
	)
	if err != nil {
		return false, fmt.Errorf("index/postgres: delete push device: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// DeletePushDeviceByToken removes all registrations for (principalID, dataRegion) matching pushToken.
func (s *PostgresStore) DeletePushDeviceByToken(ctx context.Context, principalID, dataRegion, pushToken string) (bool, error) {
	principalID = strings.TrimSpace(principalID)
	dataRegion = strings.ToLower(strings.TrimSpace(dataRegion))
	pushToken = strings.TrimSpace(pushToken)
	if principalID == "" || dataRegion == "" || pushToken == "" {
		return false, nil
	}
	tag, err := s.pool.Exec(ctx, `
DELETE FROM push_devices
WHERE principal_id = $1 AND data_region = $2 AND push_token = $3`,
		principalID, dataRegion, pushToken,
	)
	if err != nil {
		return false, fmt.Errorf("index/postgres: delete push device by token: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// ListPushDevices returns devices registered for (principalID, dataRegion) ordered by UpdatedAt DESC.
func (s *PostgresStore) ListPushDevices(ctx context.Context, principalID, dataRegion string) ([]PushDeviceRecord, error) {
	principalID = strings.TrimSpace(principalID)
	dataRegion = strings.ToLower(strings.TrimSpace(dataRegion))
	if principalID == "" || dataRegion == "" {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, `
SELECT principal_id, data_region, device_id, platform, push_token, app_version, created_at, updated_at
FROM push_devices
WHERE principal_id = $1 AND data_region = $2
ORDER BY updated_at DESC, device_id ASC`,
		principalID, dataRegion,
	)
	if err != nil {
		return nil, fmt.Errorf("index/postgres: list push devices: %w", err)
	}
	defer rows.Close()

	var out []PushDeviceRecord
	for rows.Next() {
		var rec PushDeviceRecord
		if err := rows.Scan(
			&rec.PrincipalID, &rec.DataRegion, &rec.DeviceID, &rec.Platform,
			&rec.PushToken, &rec.AppVersion, &rec.CreatedAt, &rec.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("index/postgres: scan push device: %w", err)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("index/postgres: iterate push devices: %w", err)
	}
	return out, nil
}
