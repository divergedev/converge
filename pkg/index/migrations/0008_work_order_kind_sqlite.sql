-- Persist original WorkOrderKind on runs for GetRunAutoMergeExplanation parity (SQLite)

ALTER TABLE runs
  ADD COLUMN work_order_kind TEXT NOT NULL DEFAULT '';
