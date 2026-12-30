package index

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

var _ DigestDeliveryStore = (*PostgresStore)(nil)

// ListDigestDeliveries returns all checkpoints stored for dataRegion.
func (s *PostgresStore) ListDigestDeliveries(ctx context.Context, dataRegion string) ([]DigestDeliveryRecord, error) {
	return s.listDigestDeliveriesWhere(ctx, dataRegion, false)
}

// ListActiveDigestDeliveries returns unresolved checkpoints (resolved_at IS NULL) for dataRegion.
func (s *PostgresStore) ListActiveDigestDeliveries(ctx context.Context, dataRegion string) ([]DigestDeliveryRecord, error) {
	return s.listDigestDeliveriesWhere(ctx, dataRegion, true)
}

func (s *PostgresStore) listDigestDeliveriesWhere(ctx context.Context, dataRegion string, activeOnly bool) ([]DigestDeliveryRecord, error) {
	region := strings.ToLower(strings.TrimSpace(dataRegion))
	if region == "" {
		return nil, nil
	}
	query := `
SELECT data_region, sink_key, repo_path, change_id, last_head_sha, last_reason_code, alert_dedup_key, first_notified_at, last_notified_at, resolved_at
FROM digest_deliveries
WHERE data_region = $1`
	if activeOnly {
		query += " AND resolved_at IS NULL"
	}
	query += "\nORDER BY sink_key ASC, repo_path ASC, change_id ASC"
	rows, err := s.pool.Query(ctx, query, region)
	if err != nil {
		return nil, fmt.Errorf("index/postgres: list digest deliveries: %w", err)
	}
	defer rows.Close()

	var out []DigestDeliveryRecord
	for rows.Next() {
		var rec DigestDeliveryRecord
		var resolvedAt sql.NullTime
		if err := rows.Scan(
			&rec.DataRegion, &rec.SinkKey, &rec.RepoPath, &rec.ChangeID,
			&rec.LastHeadSHA, &rec.LastReasonCode, &rec.AlertDedupKey,
			&rec.FirstNotifiedAt, &rec.LastNotifiedAt, &resolvedAt,
		); err != nil {
			return nil, fmt.Errorf("index/postgres: scan digest delivery: %w", err)
		}
		if resolvedAt.Valid {
			t := resolvedAt.Time.UTC()
			rec.ResolvedAt = &t
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("index/postgres: iterate digest deliveries: %w", err)
	}
	return out, nil
}

// UpsertDigestDeliveries inserts or updates checkpoints, preserving first_notified_at while active
// and resetting first_notified_at + clearing resolved_at if a previously resolved record re-fires.
func (s *PostgresStore) UpsertDigestDeliveries(ctx context.Context, records []DigestDeliveryRecord) error {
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
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("index/postgres: begin upsert digest deliveries: %w", err)
	}
	for _, rec := range normed {
		if _, err := tx.Exec(ctx, `
INSERT INTO digest_deliveries (
  data_region, sink_key, repo_path, change_id, last_head_sha, last_reason_code, alert_dedup_key, first_notified_at, last_notified_at, resolved_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NULL)
ON CONFLICT(data_region, sink_key, repo_path, change_id) DO UPDATE SET
  last_head_sha = EXCLUDED.last_head_sha,
  last_reason_code = EXCLUDED.last_reason_code,
  alert_dedup_key = CASE WHEN EXCLUDED.alert_dedup_key <> '' THEN EXCLUDED.alert_dedup_key ELSE digest_deliveries.alert_dedup_key END,
  first_notified_at = CASE WHEN digest_deliveries.resolved_at IS NOT NULL THEN EXCLUDED.first_notified_at ELSE digest_deliveries.first_notified_at END,
  last_notified_at = EXCLUDED.last_notified_at,
  resolved_at = NULL`,
			rec.DataRegion, rec.SinkKey, rec.RepoPath, rec.ChangeID,
			rec.LastHeadSHA, rec.LastReasonCode, rec.AlertDedupKey,
			rec.FirstNotifiedAt, rec.LastNotifiedAt,
		); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("index/postgres: upsert digest delivery: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("index/postgres: commit upsert digest deliveries: %w", err)
	}
	return nil
}

// MarkDigestDeliveriesResolved marks active checkpoints matching keys as resolved at resolvedAt.
func (s *PostgresStore) MarkDigestDeliveriesResolved(ctx context.Context, dataRegion string, keys []DigestDeliveryKey, resolvedAt time.Time) error {
	region := strings.ToLower(strings.TrimSpace(dataRegion))
	if region == "" || len(keys) == 0 {
		return nil
	}
	if resolvedAt.IsZero() {
		resolvedAt = s.now()
	}
	resolvedAt = resolvedAt.UTC()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("index/postgres: begin resolve digest deliveries: %w", err)
	}
	for _, k := range keys {
		kRegion := strings.ToLower(strings.TrimSpace(k.DataRegion))
		if kRegion == "" {
			kRegion = region
		}
		if kRegion != region {
			continue
		}
		if _, err := tx.Exec(ctx, `
UPDATE digest_deliveries
SET resolved_at = $1
WHERE data_region = $2 AND sink_key = $3 AND repo_path = $4 AND change_id = $5 AND resolved_at IS NULL`,
			resolvedAt, kRegion, strings.TrimSpace(k.SinkKey), strings.TrimSpace(k.RepoPath), strings.TrimSpace(k.ChangeID),
		); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("index/postgres: mark digest delivery resolved: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("index/postgres: commit resolve digest deliveries: %w", err)
	}
	return nil
}

// DeleteDigestDeliveriesBefore removes checkpoints in dataRegion whose last_notified_at is strictly before cutoff.
func (s *PostgresStore) DeleteDigestDeliveriesBefore(ctx context.Context, dataRegion string, cutoff time.Time) (int64, error) {
	region := strings.ToLower(strings.TrimSpace(dataRegion))
	if region == "" {
		return 0, nil
	}
	tag, err := s.pool.Exec(ctx, `
DELETE FROM digest_deliveries
WHERE data_region = $1 AND last_notified_at < $2`,
		region, cutoff.UTC(),
	)
	if err != nil {
		return 0, fmt.Errorf("index/postgres: delete digest deliveries: %w", err)
	}
	return tag.RowsAffected(), nil
}
