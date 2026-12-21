-- External Change Adoption Schema Extensions (SQLite)

ALTER TABLE runs ADD COLUMN origin TEXT NOT NULL DEFAULT 'factory';
ALTER TABLE runs ADD COLUMN last_evaluated_head_sha TEXT NOT NULL DEFAULT '';
ALTER TABLE runs ADD COLUMN reevaluate_after TEXT;

CREATE INDEX IF NOT EXISTS idx_runs_repo_change ON runs (repo_path, change_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_runs_origin_state ON runs (origin, state, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_runs_reevaluate ON runs (reevaluate_after) WHERE reevaluate_after IS NOT NULL;
