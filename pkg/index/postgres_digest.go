package index

import (
	"context"
	"fmt"
	"strings"
	"time"
)

var _ DigestDeliveryStore = (*PostgresStore)(nil)

// ListDigestDeliveries returns all checkpoints stored for dataRegion.
func (s *PostgresStore) ListDigestDeliveries(ctx context.Context, dataRegion string) ([]DigestDeliveryRecord, error) {
	region := strings.ToLower(strings.TrimSpace(dataRegion))
	if region == "" {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, `
SELECT data_region, sink_key, repo_path, change_id, last_head_sha, last_reason_code, first_notified_at, last_notified_at
FROM digest_deliveries
WHERE data_region = $1
ORDER BY sink_key ASC, repo_path ASC, change_id ASC`,
		region,
	)
	if err != nil {
		return nil, fmt.Errorf("index/postgres: list digest deliveries: %w", err)
	}
	defer rows.Close()

	var out []DigestDeliveryRecord
	for rows.Next() {
		var rec DigestDeliveryRecord
		if err := rows.Scan(
			&rec.DataRegion, &rec.SinkKey, &rec.RepoPath, &rec.ChangeID,
			&rec.LastHeadSHA, &rec.LastReasonCode, &rec.FirstNotifiedAt, &rec.LastNotifiedAt,
		); err != nil {
			return nil, fmt.Errorf("index/postgres: scan digest delivery: %w", err)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("index/postgres: iterate digest deliveries: %w", err)
	}
	return out, nil
}

// UpsertDigestDeliveries inserts or updates checkpoints, preserving first_notified_at on conflict.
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
  data_region, sink_key, repo_path, change_id, last_head_sha, last_reason_code, first_notified_at, last_notified_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
ON CONFLICT(data_region, sink_key, repo_path, change_id) DO UPDATE SET
  last_head_sha = EXCLUDED.last_head_sha,
  last_reason_code = EXCLUDED.last_reason_code,
  last_notified_at = EXCLUDED.last_notified_at`,
			rec.DataRegion, rec.SinkKey, rec.RepoPath, rec.ChangeID,
			rec.LastHeadSHA, rec.LastReasonCode, rec.FirstNotifiedAt, rec.LastNotifiedAt,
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
