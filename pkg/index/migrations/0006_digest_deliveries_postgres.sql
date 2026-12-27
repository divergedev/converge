-- Escalation Digest Delivery Checkpoints (PostgreSQL)

CREATE TABLE IF NOT EXISTS digest_deliveries (
  data_region       TEXT NOT NULL CHECK (length(trim(data_region)) > 0),
  sink_key          TEXT NOT NULL CHECK (length(trim(sink_key)) > 0),
  repo_path         TEXT NOT NULL CHECK (length(trim(repo_path)) > 0),
  change_id         TEXT NOT NULL CHECK (length(trim(change_id)) > 0),
  last_head_sha     TEXT NOT NULL DEFAULT '',
  last_reason_code  TEXT NOT NULL DEFAULT '',
  first_notified_at TIMESTAMPTZ NOT NULL,
  last_notified_at  TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (data_region, sink_key, repo_path, change_id)
);

CREATE INDEX IF NOT EXISTS idx_digest_deliveries_region_last
  ON digest_deliveries (data_region, last_notified_at);
