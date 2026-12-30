package index

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

var _ DigestDeliveryStore = (*SQLiteStore)(nil)

// ListDigestDeliveries returns all checkpoints stored for dataRegion.
func (s *SQLiteStore) ListDigestDeliveries(ctx context.Context, dataRegion string) ([]DigestDeliveryRecord, error) {
	return s.listDigestDeliveriesWhere(ctx, dataRegion, false)
}

// ListActiveDigestDeliveries returns unresolved checkpoints (resolved_at IS NULL) for dataRegion.
func (s *SQLiteStore) ListActiveDigestDeliveries(ctx context.Context, dataRegion string) ([]DigestDeliveryRecord, error) {
	return s.listDigestDeliveriesWhere(ctx, dataRegion, true)
}

func (s *SQLiteStore) listDigestDeliveriesWhere(ctx context.Context, dataRegion string, activeOnly bool) ([]DigestDeliveryRecord, error) {
	region := strings.ToLower(strings.TrimSpace(dataRegion))
	if region == "" {
		return nil, nil
	}
	query := `
SELECT data_region, sink_key, repo_path, change_id, last_head_sha, last_reason_code, alert_dedup_key, first_notified_at, last_notified_at, resolved_at
FROM digest_deliveries
WHERE data_region = ?`
	if activeOnly {
		query += " AND resolved_at IS NULL"
	}
	query += "\nORDER BY sink_key ASC, repo_path ASC, change_id ASC"
	rows, err := s.db.QueryContext(ctx, query, region)
	if err != nil {
		return nil, fmt.Errorf("index/sqlite: list digest deliveries: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []DigestDeliveryRecord
	for rows.Next() {
		var rec DigestDeliveryRecord
		var firstRaw, lastRaw string
		var resolvedRaw sql.NullString
		if err := rows.Scan(
			&rec.DataRegion, &rec.SinkKey, &rec.RepoPath, &rec.ChangeID,
			&rec.LastHeadSHA, &rec.LastReasonCode, &rec.AlertDedupKey,
			&firstRaw, &lastRaw, &resolvedRaw,
		); err != nil {
			return nil, fmt.Errorf("index/sqlite: scan digest delivery: %w", err)
		}
		rec.FirstNotifiedAt = parseSQLiteTime(firstRaw)
		rec.LastNotifiedAt = parseSQLiteTime(lastRaw)
		if resolvedRaw.Valid && strings.TrimSpace(resolvedRaw.String) != "" {
			t := parseSQLiteTime(resolvedRaw.String)
			if !t.IsZero() {
				rec.ResolvedAt = &t
			}
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("index/sqlite: iterate digest deliveries: %w", err)
	}
	return out, nil
}

// UpsertDigestDeliveries inserts or updates checkpoints, preserving first_notified_at while active
// and resetting first_notified_at + clearing resolved_at if a previously resolved record re-fires.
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
  data_region, sink_key, repo_path, change_id, last_head_sha, last_reason_code, alert_dedup_key, first_notified_at, last_notified_at, resolved_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
ON CONFLICT(data_region, sink_key, repo_path, change_id) DO UPDATE SET
  last_head_sha = excluded.last_head_sha,
  last_reason_code = excluded.last_reason_code,
  alert_dedup_key = CASE WHEN excluded.alert_dedup_key != '' THEN excluded.alert_dedup_key ELSE digest_deliveries.alert_dedup_key END,
  first_notified_at = CASE WHEN digest_deliveries.resolved_at IS NOT NULL THEN excluded.first_notified_at ELSE digest_deliveries.first_notified_at END,
  last_notified_at = excluded.last_notified_at,
  resolved_at = NULL`)
	if err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("index/sqlite: prepare upsert digest deliveries: %w", err)
	}
	defer func() { _ = stmt.Close() }()

	for _, rec := range normed {
		if _, err := stmt.ExecContext(ctx,
			rec.DataRegion, rec.SinkKey, rec.RepoPath, rec.ChangeID,
			rec.LastHeadSHA, rec.LastReasonCode, rec.AlertDedupKey,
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

// MarkDigestDeliveriesResolved marks active checkpoints matching keys as resolved at resolvedAt.
func (s *SQLiteStore) MarkDigestDeliveriesResolved(ctx context.Context, dataRegion string, keys []DigestDeliveryKey, resolvedAt time.Time) error {
	region := strings.ToLower(strings.TrimSpace(dataRegion))
	if region == "" || len(keys) == 0 {
		return nil
	}
	if resolvedAt.IsZero() {
		resolvedAt = s.now()
	}
	resolvedStr := formatSQLiteTime(resolvedAt.UTC())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("index/sqlite: begin resolve digest deliveries: %w", err)
	}
	stmt, err := tx.PrepareContext(ctx, `
UPDATE digest_deliveries
SET resolved_at = ?
WHERE data_region = ? AND sink_key = ? AND repo_path = ? AND change_id = ? AND resolved_at IS NULL`)
	if err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("index/sqlite: prepare resolve digest deliveries: %w", err)
	}
	defer func() { _ = stmt.Close() }()

	for _, k := range keys {
		kRegion := strings.ToLower(strings.TrimSpace(k.DataRegion))
		if kRegion == "" {
			kRegion = region
		}
		if kRegion != region {
			continue
		}
		if _, err := stmt.ExecContext(ctx,
			resolvedStr, kRegion, strings.TrimSpace(k.SinkKey), strings.TrimSpace(k.RepoPath), strings.TrimSpace(k.ChangeID),
		); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("index/sqlite: mark digest delivery resolved: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("index/sqlite: commit resolve digest deliveries: %w", err)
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
