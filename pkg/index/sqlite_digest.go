package index

import (
	"context"
	"fmt"
	"strings"
	"time"
)

var _ DigestDeliveryStore = (*SQLiteStore)(nil)

// ListDigestDeliveries returns all checkpoints stored for dataRegion.
func (s *SQLiteStore) ListDigestDeliveries(ctx context.Context, dataRegion string) ([]DigestDeliveryRecord, error) {
	region := strings.ToLower(strings.TrimSpace(dataRegion))
	if region == "" {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT data_region, sink_key, repo_path, change_id, last_head_sha, last_reason_code, first_notified_at, last_notified_at
FROM digest_deliveries
WHERE data_region = ?
ORDER BY sink_key ASC, repo_path ASC, change_id ASC`,
		region,
	)
	if err != nil {
		return nil, fmt.Errorf("index/sqlite: list digest deliveries: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []DigestDeliveryRecord
	for rows.Next() {
		var rec DigestDeliveryRecord
		var firstRaw, lastRaw string
		if err := rows.Scan(
			&rec.DataRegion, &rec.SinkKey, &rec.RepoPath, &rec.ChangeID,
			&rec.LastHeadSHA, &rec.LastReasonCode, &firstRaw, &lastRaw,
		); err != nil {
			return nil, fmt.Errorf("index/sqlite: scan digest delivery: %w", err)
		}
		rec.FirstNotifiedAt = parseSQLiteTime(firstRaw)
		rec.LastNotifiedAt = parseSQLiteTime(lastRaw)
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("index/sqlite: iterate digest deliveries: %w", err)
	}
	return out, nil
}

// UpsertDigestDeliveries inserts or updates checkpoints, preserving first_notified_at on conflict.
func (s *SQLiteStore) UpsertDigestDeliveries(ctx context.Context, records []DigestDeliveryRecord) error {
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
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("index/sqlite: begin upsert digest deliveries: %w", err)
	}
	stmt, err := tx.PrepareContext(ctx, `
INSERT INTO digest_deliveries (
  data_region, sink_key, repo_path, change_id, last_head_sha, last_reason_code, first_notified_at, last_notified_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(data_region, sink_key, repo_path, change_id) DO UPDATE SET
  last_head_sha = excluded.last_head_sha,
  last_reason_code = excluded.last_reason_code,
  last_notified_at = excluded.last_notified_at`)
	if err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("index/sqlite: prepare upsert digest deliveries: %w", err)
	}
	defer func() { _ = stmt.Close() }()

	for _, rec := range normed {
		if _, err := stmt.ExecContext(ctx,
			rec.DataRegion, rec.SinkKey, rec.RepoPath, rec.ChangeID,
			rec.LastHeadSHA, rec.LastReasonCode,
			formatSQLiteTime(rec.FirstNotifiedAt),
			formatSQLiteTime(rec.LastNotifiedAt),
		); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("index/sqlite: upsert digest delivery: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("index/sqlite: commit upsert digest deliveries: %w", err)
	}
	return nil
}

// DeleteDigestDeliveriesBefore removes checkpoints in dataRegion whose last_notified_at is strictly before cutoff.
func (s *SQLiteStore) DeleteDigestDeliveriesBefore(ctx context.Context, dataRegion string, cutoff time.Time) (int64, error) {
	region := strings.ToLower(strings.TrimSpace(dataRegion))
	if region == "" {
		return 0, nil
	}
	res, err := s.db.ExecContext(ctx, `
DELETE FROM digest_deliveries
WHERE data_region = ? AND last_notified_at < ?`,
		region, formatSQLiteTime(cutoff.UTC()),
	)
	if err != nil {
		return 0, fmt.Errorf("index/sqlite: delete digest deliveries: %w", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	return rows, nil
}
