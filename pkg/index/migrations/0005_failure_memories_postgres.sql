-- L2 Sovereign Failure-Signature Memory Store (PostgreSQL)

CREATE TABLE IF NOT EXISTS failure_memories (
  memory_id             TEXT PRIMARY KEY,
  data_region           TEXT NOT NULL CHECK (length(trim(data_region)) > 0),
  repo_scope            TEXT NOT NULL,
  tool_name             TEXT NOT NULL,
  normalized_err_hash   TEXT NOT NULL,
  lockfile_major_hash   TEXT NOT NULL,
  error_signature       TEXT NOT NULL CHECK (length(error_signature) <= 240),
  verified_fix_hint     TEXT NOT NULL CHECK (length(verified_fix_hint) <= 400),
  provenance_run_ids    TEXT[] NOT NULL DEFAULT '{}',
  times_retrieved       INTEGER NOT NULL DEFAULT 0,
  prevented_retries     INTEGER NOT NULL DEFAULT 0,
  graduated_to_skill    BOOLEAN NOT NULL DEFAULT FALSE,
  last_matched_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at            TIMESTAMPTZ NOT NULL,
  UNIQUE (data_region, repo_scope, tool_name, normalized_err_hash, lockfile_major_hash)
);

CREATE INDEX IF NOT EXISTS idx_failure_memories_lookup
  ON failure_memories (data_region, tool_name, normalized_err_hash, expires_at);
