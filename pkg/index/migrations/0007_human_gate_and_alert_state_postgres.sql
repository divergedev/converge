-- Human-gate proof verification flag & stateful alert resolution tracking (PostgreSQL)

ALTER TABLE runs
  ADD COLUMN IF NOT EXISTS proofs_verified BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE digest_deliveries
  ADD COLUMN IF NOT EXISTS alert_dedup_key TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS resolved_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_digest_deliveries_active_lookup
  ON digest_deliveries (data_region, repo_path, change_id)
  WHERE resolved_at IS NULL;
