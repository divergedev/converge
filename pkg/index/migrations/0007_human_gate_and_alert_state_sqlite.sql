-- Human-gate proof verification flag & stateful alert resolution tracking (SQLite)

ALTER TABLE runs
  ADD COLUMN proofs_verified INTEGER NOT NULL DEFAULT 0;

ALTER TABLE digest_deliveries
  ADD COLUMN alert_dedup_key TEXT NOT NULL DEFAULT '';

ALTER TABLE digest_deliveries
  ADD COLUMN resolved_at TEXT;

CREATE INDEX IF NOT EXISTS idx_digest_deliveries_active_lookup
  ON digest_deliveries (data_region, repo_path, change_id)
  WHERE resolved_at IS NULL;
