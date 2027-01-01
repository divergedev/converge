-- Persist original WorkOrderKind on runs for GetRunAutoMergeExplanation parity (PostgreSQL)

ALTER TABLE runs
  ADD COLUMN IF NOT EXISTS work_order_kind TEXT NOT NULL DEFAULT '';
