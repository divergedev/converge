-- Stage 2 Zero-PII Push Device Registry (PostgreSQL)

CREATE TABLE IF NOT EXISTS push_devices (
  principal_id TEXT NOT NULL,
  data_region  TEXT NOT NULL,
  device_id    TEXT NOT NULL,
  platform     TEXT NOT NULL,
  push_token   TEXT NOT NULL,
  app_version  TEXT NOT NULL DEFAULT '',
  created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (principal_id, data_region, device_id)
);

CREATE INDEX IF NOT EXISTS idx_push_devices_region_principal
  ON push_devices (data_region, principal_id, updated_at DESC);

CREATE UNIQUE INDEX IF NOT EXISTS idx_push_devices_region_token
  ON push_devices (data_region, push_token);
