package index

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/auth"
	_ "modernc.org/sqlite"
)

const sqliteTimeLayout = "2006-01-02T15:04:05.000000000Z"

// SQLiteStore implements RunIndex backed by pure-Go modernc.org/sqlite in WAL mode.
type SQLiteStore struct {
	db  *sql.DB
	now func() time.Time
}

// NewSQLiteStore opens a SQLite database at dsn (e.g. "file:converge.db" or ":memory:") and applies migrations.
func NewSQLiteStore(ctx context.Context, dsn string) (*SQLiteStore, error) {
	dsn = strings.TrimSpace(dsn)
	if dsn == "" {
		dsn = ":memory:"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("index/sqlite: open: %w", err)
	}
	db.SetMaxOpenConns(1)
	for _, pragma := range []string{
		"PRAGMA foreign_keys = ON;",
		"PRAGMA busy_timeout = 5000;",
		"PRAGMA journal_mode = WAL;",
	} {
		if _, err := db.ExecContext(ctx, pragma); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("index/sqlite: pragma %q: %w", pragma, err)
		}
	}
	if err := applySQLiteMigrations(ctx, db, time.Now().UTC()); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &SQLiteStore{
		db:  db,
		now: func() time.Time { return time.Now().UTC() },
	}, nil
}

var sqliteMigrationFiles = []string{
	"migrations/0001_init_sqlite.sql",
	"migrations/0002_mission_templates_sqlite.sql",
	"migrations/0003_external_adoption_sqlite.sql",
	"migrations/0004_push_devices_sqlite.sql",
	"migrations/0005_failure_memories_sqlite.sql",
	"migrations/0006_digest_deliveries_sqlite.sql",
	"migrations/0007_human_gate_and_alert_state_sqlite.sql",
	"migrations/0008_work_order_kind_sqlite.sql",
}

func applySQLiteMigrations(ctx context.Context, db *sql.DB, now time.Time) error {
	if _, err := db.ExecContext(ctx, `
CREATE TABLE IF NOT EXISTS schema_migrations (
  version TEXT PRIMARY KEY,
  applied_at TEXT NOT NULL
);`); err != nil {
		return fmt.Errorf("index/sqlite: ensure schema_migrations: %w", err)
	}
	appliedAt := formatSQLiteTime(now)
	for _, mig := range sqliteMigrationFiles {
		var exists int
		err := db.QueryRowContext(ctx, "SELECT 1 FROM schema_migrations WHERE version = ?", mig).Scan(&exists)
		if err == nil {
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("index/sqlite: check migration %s: %w", mig, err)
		}
		if mig == "migrations/0003_external_adoption_sqlite.sql" {
			if err := applySQLiteMigration0003(ctx, db, mig, appliedAt); err != nil {
				return err
			}
			continue
		}
		if mig == "migrations/0007_human_gate_and_alert_state_sqlite.sql" {
			if err := applySQLiteMigration0007(ctx, db, mig, appliedAt); err != nil {
				return err
			}
			continue
		}
		if mig == "migrations/0008_work_order_kind_sqlite.sql" {
			if err := applySQLiteMigration0008(ctx, db, mig, appliedAt); err != nil {
				return err
			}
			continue
		}
		ddl, err := migrationsFS.ReadFile(mig)
		if err != nil {
			return fmt.Errorf("index/sqlite: read migration %s: %w", mig, err)
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("index/sqlite: begin migration %s: %w", mig, err)
		}
		if _, err := tx.ExecContext(ctx, string(ddl)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("index/sqlite: apply migration %s: %w", mig, err)
		}
		if _, err := tx.ExecContext(ctx,
			"INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)",
			mig, appliedAt,
		); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("index/sqlite: record migration %s: %w", mig, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("index/sqlite: commit migration %s: %w", mig, err)
		}
	}
	return nil
}

func applySQLiteMigration0003(ctx context.Context, db *sql.DB, version, appliedAt string) error {
	existingCols, err := sqliteTableColumns(ctx, db, "runs")
	if err != nil {
		return fmt.Errorf("index/sqlite: inspect runs columns for %s: %w", version, err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("index/sqlite: begin migration %s: %w", version, err)
	}
	for _, col := range []struct {
		name string
		ddl  string
	}{
		{"origin", "ALTER TABLE runs ADD COLUMN origin TEXT NOT NULL DEFAULT 'factory';"},
		{"last_evaluated_head_sha", "ALTER TABLE runs ADD COLUMN last_evaluated_head_sha TEXT NOT NULL DEFAULT '';"},
		{"reevaluate_after", "ALTER TABLE runs ADD COLUMN reevaluate_after TEXT;"},
	} {
		if existingCols[col.name] {
			continue
		}
		if _, err := tx.ExecContext(ctx, col.ddl); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("index/sqlite: apply migration %s column %s: %w", version, col.name, err)
		}
	}
	for _, idxDDL := range []string{
		"CREATE INDEX IF NOT EXISTS idx_runs_repo_change ON runs (repo_path, change_id, updated_at DESC);",
		"CREATE INDEX IF NOT EXISTS idx_runs_origin_state ON runs (origin, state, updated_at DESC);",
		"CREATE INDEX IF NOT EXISTS idx_runs_reevaluate ON runs (reevaluate_after) WHERE reevaluate_after IS NOT NULL;",
	} {
		if _, err := tx.ExecContext(ctx, idxDDL); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("index/sqlite: apply migration %s index: %w", version, err)
		}
	}
	if _, err := tx.ExecContext(ctx,
		"INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)",
		version, appliedAt,
	); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("index/sqlite: record migration %s: %w", version, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("index/sqlite: commit migration %s: %w", version, err)
	}
	return nil
}

func applySQLiteMigration0007(ctx context.Context, db *sql.DB, version, appliedAt string) error {
	runsCols, err := sqliteTableColumns(ctx, db, "runs")
	if err != nil {
		return fmt.Errorf("index/sqlite: inspect runs columns for %s: %w", version, err)
	}
	digestCols, err := sqliteTableColumns(ctx, db, "digest_deliveries")
	if err != nil {
		return fmt.Errorf("index/sqlite: inspect digest_deliveries columns for %s: %w", version, err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("index/sqlite: begin migration %s: %w", version, err)
	}
	if !runsCols["proofs_verified"] {
		if _, err := tx.ExecContext(ctx, "ALTER TABLE runs ADD COLUMN proofs_verified INTEGER NOT NULL DEFAULT 0;"); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("index/sqlite: apply migration %s column proofs_verified: %w", version, err)
		}
	}
	for _, col := range []struct {
		name string
		ddl  string
	}{
		{"alert_dedup_key", "ALTER TABLE digest_deliveries ADD COLUMN alert_dedup_key TEXT NOT NULL DEFAULT '';"},
		{"resolved_at", "ALTER TABLE digest_deliveries ADD COLUMN resolved_at TEXT;"},
	} {
		if digestCols[col.name] {
			continue
		}
		if _, err := tx.ExecContext(ctx, col.ddl); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("index/sqlite: apply migration %s column %s: %w", version, col.name, err)
		}
	}
	if _, err := tx.ExecContext(ctx,
		"CREATE INDEX IF NOT EXISTS idx_digest_deliveries_active_lookup ON digest_deliveries (data_region, repo_path, change_id) WHERE resolved_at IS NULL;",
	); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("index/sqlite: apply migration %s index: %w", version, err)
	}
	if _, err := tx.ExecContext(ctx,
		"INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)",
		version, appliedAt,
	); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("index/sqlite: record migration %s: %w", version, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("index/sqlite: commit migration %s: %w", version, err)
	}
	return nil
}

func applySQLiteMigration0008(ctx context.Context, db *sql.DB, version, appliedAt string) error {
	runsCols, err := sqliteTableColumns(ctx, db, "runs")
	if err != nil {
		return fmt.Errorf("index/sqlite: inspect runs columns for %s: %w", version, err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("index/sqlite: begin migration %s: %w", version, err)
	}
	if !runsCols["work_order_kind"] {
		if _, err := tx.ExecContext(ctx, "ALTER TABLE runs ADD COLUMN work_order_kind TEXT NOT NULL DEFAULT '';"); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("index/sqlite: apply migration %s column work_order_kind: %w", version, err)
		}
	}
	if _, err := tx.ExecContext(ctx,
		"INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)",
		version, appliedAt,
	); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("index/sqlite: record migration %s: %w", version, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("index/sqlite: commit migration %s: %w", version, err)
	}
	return nil
}

func sqliteTableColumns(ctx context.Context, db *sql.DB, table string) (map[string]bool, error) {
	rows, err := db.QueryContext(ctx, "PRAGMA table_info("+table+")")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	cols := make(map[string]bool)
	for rows.Next() {
		var (
			cid        int
			name       string
			colType    string
			notNull    int
			defaultVal sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &defaultVal, &pk); err != nil {
			return nil, err
		}
		cols[strings.ToLower(strings.TrimSpace(name))] = true
	}
	return cols, rows.Err()
}

// Close closes the underlying SQLite connection.
func (s *SQLiteStore) Close() error {
	if s.db == nil {
		return nil
	}
	return s.db.Close()
}

func formatSQLiteTime(t time.Time) string {
	return t.UTC().Format(sqliteTimeLayout)
}

func parseSQLiteTime(raw string) time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}
	}
	if t, err := time.Parse(sqliteTimeLayout, raw); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC()
	}
	return time.Time{}
}

func formatSQLiteNullTime(t *time.Time) sql.NullString {
	if t == nil || t.IsZero() {
		return sql.NullString{}
	}
	return sql.NullString{String: formatSQLiteTime(*t), Valid: true}
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// UpsertRun inserts or monotonically updates a workflow projection in SQLite.
func (s *SQLiteStore) UpsertRun(ctx context.Context, rec RunRecord) error {
	rec = normalizeRunRecord(rec, s.now())
	_, err := s.db.ExecContext(ctx, `
INSERT INTO runs (
  workflow_id, mission_id, run_id, kind, work_order_kind, data_region, team, environment, tenant_id,
  repo_path, visibility, tier, priority, state, outcome, active_step, reason_code,
  attempts, max_attempts, change_id, change_url, preview_url, head_sha, ci_source_sha,
  codemod_only, touched_protected_paths, proofs_verified, merge_confidence, spend_cents_usd, budget_limit_cents_usd,
  waiting_on, actor, intent_summary_sha256, snapshot_json, content_redacted, state_version,
  origin, last_evaluated_head_sha, reevaluate_after,
  content_expires_at, created_at, updated_at
) VALUES (
  ?, ?, ?, ?, ?, ?, ?, ?, ?,
  ?, ?, ?, ?, ?, ?, ?, ?,
  ?, ?, ?, ?, ?, ?, ?,
  ?, ?, ?, ?, ?, ?,
  ?, ?, ?, ?, ?, ?,
  ?, ?, ?,
  ?, ?, ?
)
ON CONFLICT(workflow_id) DO UPDATE SET
  mission_id = excluded.mission_id,
  run_id = excluded.run_id,
  kind = excluded.kind,
  work_order_kind = CASE WHEN excluded.work_order_kind != '' THEN excluded.work_order_kind ELSE runs.work_order_kind END,
  data_region = excluded.data_region,
  team = excluded.team,
  environment = excluded.environment,
  tenant_id = excluded.tenant_id,
  repo_path = excluded.repo_path,
  visibility = excluded.visibility,
  tier = excluded.tier,
  priority = excluded.priority,
  state = excluded.state,
  outcome = excluded.outcome,
  active_step = excluded.active_step,
  reason_code = excluded.reason_code,
  attempts = excluded.attempts,
  max_attempts = excluded.max_attempts,
  change_id = excluded.change_id,
  change_url = excluded.change_url,
  preview_url = excluded.preview_url,
  head_sha = excluded.head_sha,
  ci_source_sha = excluded.ci_source_sha,
  codemod_only = excluded.codemod_only,
  touched_protected_paths = excluded.touched_protected_paths,
  proofs_verified = excluded.proofs_verified,
  merge_confidence = excluded.merge_confidence,
  spend_cents_usd = excluded.spend_cents_usd,
  budget_limit_cents_usd = excluded.budget_limit_cents_usd,
  waiting_on = CASE WHEN runs.content_redacted = 1 THEN '' ELSE excluded.waiting_on END,
  actor = excluded.actor,
  intent_summary_sha256 = CASE WHEN excluded.intent_summary_sha256 != '' THEN excluded.intent_summary_sha256 ELSE runs.intent_summary_sha256 END,
  snapshot_json = CASE WHEN runs.content_redacted = 1 THEN '{}' ELSE excluded.snapshot_json END,
  state_version = excluded.state_version,
  origin = excluded.origin,
  last_evaluated_head_sha = excluded.last_evaluated_head_sha,
  reevaluate_after = excluded.reevaluate_after,
  content_expires_at = COALESCE(excluded.content_expires_at, runs.content_expires_at),
  updated_at = excluded.updated_at
WHERE (excluded.state_version > 0 AND runs.state_version > 0 AND excluded.state_version >= runs.state_version)
   OR ((excluded.state_version = 0 OR runs.state_version = 0) AND excluded.updated_at >= runs.updated_at)
`,
		rec.WorkflowID, rec.MissionID, rec.RunID, rec.Kind, rec.WorkOrderKind, rec.DataRegion, rec.Team, rec.Environment, rec.TenantID,
		rec.RepoPath, rec.Visibility, rec.Tier, rec.Priority, rec.State, rec.Outcome, rec.ActiveStep, rec.ReasonCode,
		rec.Attempts, rec.MaxAttempts, rec.ChangeID, rec.ChangeURL, rec.PreviewURL, rec.HeadSHA, rec.CISourceSHA,
		boolToInt(rec.CodemodOnly), boolToInt(rec.TouchedProtectedPaths), boolToInt(rec.ProofsVerified), rec.MergeConfidence, rec.SpendCentsUSD, rec.BudgetLimitCentsUSD,
		rec.WaitingOn, rec.Actor, rec.IntentSummarySHA256, string(rec.SnapshotJSON), boolToInt(rec.ContentRedacted), rec.StateVersion,
		rec.Origin, rec.LastEvaluatedHeadSHA, formatSQLiteNullTime(rec.ReevaluateAfter),
		formatSQLiteNullTime(rec.ContentExpiresAt), formatSQLiteTime(rec.CreatedAt), formatSQLiteTime(rec.UpdatedAt),
	)
	if err != nil {
		return fmt.Errorf("index/sqlite: upsert run: %w", err)
	}
	return nil
}

const runSelectColumns = `
  workflow_id, mission_id, run_id, kind, work_order_kind, data_region, team, environment, tenant_id,
  repo_path, visibility, tier, priority, state, outcome, active_step, reason_code,
  attempts, max_attempts, change_id, change_url, preview_url, head_sha, ci_source_sha,
  codemod_only, touched_protected_paths, proofs_verified, merge_confidence, spend_cents_usd, budget_limit_cents_usd,
  waiting_on, actor, intent_summary_sha256, snapshot_json, content_redacted, state_version,
  origin, last_evaluated_head_sha, reevaluate_after,
  content_expires_at, created_at, updated_at
`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanSQLiteRun(s rowScanner) (RunRecord, error) {
	var rec RunRecord
	var codemodInt, protectedInt, proofsVerifiedInt, redactedInt int
	var snapStr string
	var reevalAt sql.NullString
	var expiresAt sql.NullString
	var createdStr, updatedStr string
	err := s.Scan(
		&rec.WorkflowID, &rec.MissionID, &rec.RunID, &rec.Kind, &rec.WorkOrderKind, &rec.DataRegion, &rec.Team, &rec.Environment, &rec.TenantID,
		&rec.RepoPath, &rec.Visibility, &rec.Tier, &rec.Priority, &rec.State, &rec.Outcome, &rec.ActiveStep, &rec.ReasonCode,
		&rec.Attempts, &rec.MaxAttempts, &rec.ChangeID, &rec.ChangeURL, &rec.PreviewURL, &rec.HeadSHA, &rec.CISourceSHA,
		&codemodInt, &protectedInt, &proofsVerifiedInt, &rec.MergeConfidence, &rec.SpendCentsUSD, &rec.BudgetLimitCentsUSD,
		&rec.WaitingOn, &rec.Actor, &rec.IntentSummarySHA256, &snapStr, &redactedInt, &rec.StateVersion,
		&rec.Origin, &rec.LastEvaluatedHeadSHA, &reevalAt,
		&expiresAt, &createdStr, &updatedStr,
	)
	if err != nil {
		return RunRecord{}, err
	}
	rec.CodemodOnly = codemodInt != 0
	rec.TouchedProtectedPaths = protectedInt != 0
	rec.ProofsVerified = proofsVerifiedInt != 0
	rec.ContentRedacted = redactedInt != 0
	rec.SnapshotJSON = []byte(snapStr)
	if reevalAt.Valid && reevalAt.String != "" {
		t := parseSQLiteTime(reevalAt.String)
		if !t.IsZero() {
			rec.ReevaluateAfter = &t
		}
	}
	if expiresAt.Valid && expiresAt.String != "" {
		t := parseSQLiteTime(expiresAt.String)
		if !t.IsZero() {
			rec.ContentExpiresAt = &t
		}
	}
	rec.CreatedAt = parseSQLiteTime(createdStr)
	rec.UpdatedAt = parseSQLiteTime(updatedStr)
	return rec, nil
}

// GetRun returns a single run if present and visible under scope; otherwise ErrNotFound.
func (s *SQLiteStore) GetRun(ctx context.Context, scope auth.ReadScope, workflowID string) (RunRecord, error) {
	scopeWhere, args, _ := BuildRunScopeWhere(DialectSQLite, scope, 1)
	args = append(args, strings.TrimSpace(workflowID))
	row := s.db.QueryRowContext(ctx, "SELECT "+runSelectColumns+" FROM runs WHERE "+scopeWhere+" AND workflow_id = ?", args...)
	rec, err := scanSQLiteRun(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return RunRecord{}, ErrNotFound
		}
		return RunRecord{}, fmt.Errorf("index/sqlite: get run: %w", err)
	}
	return rec, nil
}

// ListRuns returns scoped runs matching filter ordered by updated_at DESC.
func (s *SQLiteStore) ListRuns(ctx context.Context, scope auth.ReadScope, filter ListRunsFilter) (ListRunsPage, error) {
	where, args, _ := BuildListRunsWhere(DialectSQLite, scope, filter, 1)
	var total int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM runs WHERE "+where, args...).Scan(&total); err != nil {
		return ListRunsPage{}, fmt.Errorf("index/sqlite: count runs: %w", err)
	}
	limit := effectivePageSize(filter.PageSize)
	offset := parsePageOffset(filter.PageToken)
	pageArgs := append(slices.Clone(args), limit, offset)
	rows, err := s.db.QueryContext(ctx, "SELECT "+runSelectColumns+" FROM runs WHERE "+where+" ORDER BY updated_at DESC, workflow_id DESC LIMIT ? OFFSET ?", pageArgs...)
	if err != nil {
		return ListRunsPage{}, fmt.Errorf("index/sqlite: list runs: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []RunRecord
	for rows.Next() {
		rec, err := scanSQLiteRun(rows)
		if err != nil {
			return ListRunsPage{}, fmt.Errorf("index/sqlite: scan run: %w", err)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return ListRunsPage{}, err
	}
	var nextToken string
	if offset+len(out) < total {
		nextToken = strconv.Itoa(offset + len(out))
	}
	return ListRunsPage{Runs: out, NextPageToken: nextToken, TotalCount: total}, nil
}

// ListActionInbox returns scoped runs awaiting human action.
func (s *SQLiteStore) ListActionInbox(ctx context.Context, scope auth.ReadScope, limit int) ([]ActionInboxItem, error) {
	page, err := s.listActionInboxPage(ctx, scope, ActionInboxFilter{Limit: limit}, false)
	if err != nil {
		return nil, err
	}
	return page.Items, nil
}

// ListActionInboxPage returns a filtered, paginated Action Inbox page plus full scoped summary counts.
func (s *SQLiteStore) ListActionInboxPage(ctx context.Context, scope auth.ReadScope, filter ActionInboxFilter) (ActionInboxPage, error) {
	return s.listActionInboxPage(ctx, scope, filter, true)
}

func (s *SQLiteStore) listActionInboxPage(ctx context.Context, scope auth.ReadScope, filter ActionInboxFilter, capPageSize bool) (ActionInboxPage, error) {
	normFilter, err := NormalizeActionInboxFilter(filter.Filter)
	if err != nil {
		return ActionInboxPage{}, err
	}
	baseWhere, filteredWhere, args, _ := BuildActionInboxWhere(DialectSQLite, scope, normFilter, 1)

	var summary ActionInboxSummary
	var oldestRaw sql.NullString
	summarySQL := BuildActionInboxSummarySelect(baseWhere)
	if err := s.db.QueryRowContext(ctx, summarySQL, args...).Scan(
		&summary.TotalCount,
		&summary.EscalatedCount,
		&summary.ApprovalsCount,
		&summary.PausedCount,
		&summary.ExternalCount,
		&oldestRaw,
	); err != nil {
		return ActionInboxPage{}, fmt.Errorf("index/sqlite: action inbox summary: %w", err)
	}
	if oldestRaw.Valid {
		summary.OldestSince = parseSQLiteTime(oldestRaw.String)
	}

	filteredTotal := actionInboxFilterTotal(summary, normFilter)
	var limit int
	if capPageSize {
		limit = effectivePageSize(filter.Limit)
	} else {
		limit = filter.Limit
		if limit <= 0 {
			limit = 50
		}
	}
	offset := parsePageOffset(filter.PageToken)
	pageArgs := append(slices.Clone(args), limit, offset)
	query := "SELECT " + runSelectColumns + " FROM runs WHERE " + filteredWhere +
		" ORDER BY updated_at DESC, workflow_id DESC LIMIT ? OFFSET ?"
	rows, err := s.db.QueryContext(ctx, query, pageArgs...)
	if err != nil {
		return ActionInboxPage{}, fmt.Errorf("index/sqlite: action inbox: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []ActionInboxItem
	for rows.Next() {
		rec, err := scanSQLiteRun(rows)
		if err != nil {
			return ActionInboxPage{}, fmt.Errorf("index/sqlite: scan action inbox: %w", err)
		}
		out = append(out, deriveActionInboxItem(rec))
	}
	if err := rows.Err(); err != nil {
		return ActionInboxPage{}, err
	}
	var nextToken string
	if offset+len(out) < filteredTotal {
		nextToken = strconv.Itoa(offset + len(out))
	}
	return ActionInboxPage{
		Items:         out,
		NextPageToken: nextToken,
		TotalCount:    filteredTotal,
		Summary:       summary,
	}, nil
}

// GetFactorySummary aggregates scoped fleet metrics over window.
func (s *SQLiteStore) GetFactorySummary(ctx context.Context, scope auth.ReadScope, window time.Duration) (FactorySummary, error) {
	now := s.now()
	if window <= 0 {
		window = 24 * time.Hour
	}
	start := now.Add(-window)
	scopeWhere, args, _ := BuildRunScopeWhere(DialectSQLite, scope, 1)
	args = append(args, formatSQLiteTime(start))
	rows, err := s.db.QueryContext(ctx, "SELECT "+runSelectColumns+" FROM runs WHERE "+scopeWhere+" AND updated_at >= ?", args...)
	if err != nil {
		return FactorySummary{}, fmt.Errorf("index/sqlite: factory summary: %w", err)
	}
	defer func() { _ = rows.Close() }()

	summary := FactorySummary{WindowStart: start, WindowEnd: now}
	var totalAttempts int
	for rows.Next() {
		rec, err := scanSQLiteRun(rows)
		if err != nil {
			return FactorySummary{}, err
		}
		accumulateSummary(&summary, rec, &totalAttempts)
	}
	if err := rows.Err(); err != nil {
		return FactorySummary{}, err
	}
	if summary.TotalRuns > 0 {
		summary.AvgAttempts = float64(totalAttempts) / float64(summary.TotalRuns)
	}
	return summary, nil
}

// AppendRunEvent appends a monotonically sequenced event to run_events.
func (s *SQLiteStore) AppendRunEvent(ctx context.Context, workflowID, eventType string, payload []byte) (RunEvent, error) {
	workflowID = strings.TrimSpace(workflowID)
	if len(payload) == 0 {
		payload = []byte("{}")
	}
	now := s.now()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return RunEvent{}, fmt.Errorf("index/sqlite: begin event tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var redacted int
	if err := tx.QueryRowContext(ctx, "SELECT content_redacted FROM runs WHERE workflow_id = ?", workflowID).Scan(&redacted); err == nil {
		if redacted != 0 {
			return RunEvent{}, ErrContentRedacted
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return RunEvent{}, fmt.Errorf("index/sqlite: check run redaction: %w", err)
	}

	var nextSeq int64
	if err := tx.QueryRowContext(ctx, "SELECT COALESCE(MAX(seq), 0) + 1 FROM run_events WHERE workflow_id = ?", workflowID).Scan(&nextSeq); err != nil {
		return RunEvent{}, fmt.Errorf("index/sqlite: next seq: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		"INSERT INTO run_events (workflow_id, seq, event_type, payload_json, created_at) VALUES (?, ?, ?, ?, ?)",
		workflowID, nextSeq, eventType, string(payload), formatSQLiteTime(now),
	); err != nil {
		return RunEvent{}, fmt.Errorf("index/sqlite: insert event: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return RunEvent{}, fmt.Errorf("index/sqlite: commit event: %w", err)
	}
	return RunEvent{
		Seq:         nextSeq,
		WorkflowID:  workflowID,
		EventType:   eventType,
		PayloadJSON: slices.Clone(payload),
		CreatedAt:   now,
	}, nil
}

// ListRunEvents lists events after afterSeq for a scoped run.
func (s *SQLiteStore) ListRunEvents(ctx context.Context, scope auth.ReadScope, workflowID string, afterSeq int64, limit int) ([]RunEvent, error) {
	if _, err := s.GetRun(ctx, scope, workflowID); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx,
		"SELECT seq, workflow_id, event_type, payload_json, created_at FROM run_events WHERE workflow_id = ? AND seq > ? ORDER BY seq ASC LIMIT ?",
		strings.TrimSpace(workflowID), afterSeq, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("index/sqlite: list events: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []RunEvent
	for rows.Next() {
		var ev RunEvent
		var payloadStr, createdStr string
		if err := rows.Scan(&ev.Seq, &ev.WorkflowID, &ev.EventType, &payloadStr, &createdStr); err != nil {
			return nil, err
		}
		ev.PayloadJSON = []byte(payloadStr)
		ev.CreatedAt = parseSQLiteTime(createdStr)
		out = append(out, ev)
	}
	return out, rows.Err()
}

// AppendAuthzAudit records a Class B authorization audit event.
func (s *SQLiteStore) AppendAuthzAudit(ctx context.Context, ev AuthzAuditEvent) error {
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = s.now()
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO authz_audit_events (
  id, data_region, principal_id, principal_kind, caller_channel, delegated_by_agent,
  action, resource_ref, allowed, rule_matched, reason, created_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`,
		ev.ID, ev.DataRegion, ev.PrincipalID, ev.PrincipalKind, ev.CallerChannel, ev.DelegatedByAgent,
		ev.Action, ev.ResourceRef, boolToInt(ev.Allowed), ev.RuleMatched, ev.Reason, formatSQLiteTime(ev.CreatedAt),
	)
	return err
}

// RedactMissionContent scrubs Class A operational content across matching scoped runs and missions.
func (s *SQLiteStore) RedactMissionContent(ctx context.Context, scope auth.ReadScope, targetID, actor, reason string) (RedactResult, error) {
	targetID = strings.TrimSpace(targetID)
	now := s.now()
	nowStr := formatSQLiteTime(now)
	scopeWhere, scopeArgs, _ := BuildRunScopeWhere(DialectSQLite, scope, 1)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return RedactResult{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var wfIDs []string
	runRows, err := tx.QueryContext(ctx, "SELECT workflow_id FROM runs WHERE "+scopeWhere+" AND (workflow_id = ? OR mission_id = ?)", append(slices.Clone(scopeArgs), targetID, targetID)...)
	if err != nil {
		return RedactResult{}, err
	}
	for runRows.Next() {
		var id string
		if err := runRows.Scan(&id); err != nil {
			_ = runRows.Close()
			return RedactResult{}, err
		}
		wfIDs = append(wfIDs, id)
	}
	_ = runRows.Close()

	var missionIDs []string
	mRows, err := tx.QueryContext(ctx, "SELECT mission_id FROM missions WHERE "+scopeWhere+" AND (mission_id = ? OR workflow_id = ?)", append(slices.Clone(scopeArgs), targetID, targetID)...)
	if err != nil {
		return RedactResult{}, err
	}
	for mRows.Next() {
		var id string
		if err := mRows.Scan(&id); err != nil {
			_ = mRows.Close()
			return RedactResult{}, err
		}
		missionIDs = append(missionIDs, id)
	}
	_ = mRows.Close()

	if len(wfIDs) == 0 && len(missionIDs) == 0 {
		return RedactResult{}, ErrNotFound
	}

	var totalRows int64
	for _, wfID := range wfIDs {
		res, err := tx.ExecContext(ctx, "UPDATE runs SET waiting_on = '', reason_code = '', snapshot_json = '{}', content_redacted = 1, updated_at = ? WHERE workflow_id = ?", nowStr, wfID)
		if err != nil {
			return RedactResult{}, err
		}
		n, _ := res.RowsAffected()
		totalRows += n
		res, err = tx.ExecContext(ctx, "UPDATE run_events SET payload_json = '{}' WHERE workflow_id = ?", wfID)
		if err != nil {
			return RedactResult{}, err
		}
		n, _ = res.RowsAffected()
		totalRows += n
	}
	for _, mID := range missionIDs {
		for _, stmt := range []struct {
			sql  string
			args []any
		}{
			{"UPDATE missions SET title = '[redacted]', waiting_on = '', content_redacted = 1, updated_at = ? WHERE mission_id = ?", []any{nowStr, mID}},
			{"UPDATE mission_sources SET canonical_uri = '[redacted]', title = '[redacted]', sanitized_summary = '[redacted]' WHERE mission_id = ?", []any{mID}},
			{"UPDATE mission_spec_versions SET spec_json = '{}' WHERE mission_id = ?", []any{mID}},
			{"UPDATE mission_messages SET body_markdown = '[redacted]', structured_card_json = NULL WHERE mission_id = ?", []any{mID}},
			{"UPDATE review_threads SET anchor_ref = '[redacted]', body = '[redacted]' WHERE mission_id = ?", []any{mID}},
		} {
			res, err := tx.ExecContext(ctx, stmt.sql, stmt.args...)
			if err != nil {
				return RedactResult{}, err
			}
			n, _ := res.RowsAffected()
			totalRows += n
		}
	}

	if err := tx.Commit(); err != nil {
		return RedactResult{}, err
	}
	return RedactResult{
		TargetID:     targetID,
		Redacted:     true,
		RowsAffected: totalRows,
		RedactedAt:   now,
	}, nil
}

// PurgeExpiredContent scrubs expired Class A operational content while preserving Class B metadata.
func (s *SQLiteStore) PurgeExpiredContent(ctx context.Context, now time.Time) (int64, error) {
	if now.IsZero() {
		now = s.now()
	}
	nowStr := formatSQLiteTime(now)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	var totalRows int64
	res, err := tx.ExecContext(ctx, `
UPDATE run_events SET payload_json = '{}'
WHERE workflow_id IN (
  SELECT workflow_id FROM runs
  WHERE content_redacted = 0 AND content_expires_at IS NOT NULL AND content_expires_at <= ?
)`, nowStr)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	totalRows += n

	res, err = tx.ExecContext(ctx, `
UPDATE runs SET waiting_on = '', reason_code = '', snapshot_json = '{}', content_redacted = 1, updated_at = ?
WHERE content_redacted = 0 AND content_expires_at IS NOT NULL AND content_expires_at <= ?`, nowStr, nowStr)
	if err != nil {
		return 0, err
	}
	n, _ = res.RowsAffected()
	totalRows += n

	for _, q := range []string{
		`UPDATE mission_sources SET canonical_uri = '[redacted]', title = '[redacted]', sanitized_summary = '[redacted]' WHERE mission_id IN (SELECT mission_id FROM missions WHERE content_redacted = 0 AND content_expires_at IS NOT NULL AND content_expires_at <= ?)`,
		`UPDATE mission_spec_versions SET spec_json = '{}' WHERE mission_id IN (SELECT mission_id FROM missions WHERE content_redacted = 0 AND content_expires_at IS NOT NULL AND content_expires_at <= ?)`,
		`UPDATE mission_messages SET body_markdown = '[redacted]', structured_card_json = NULL WHERE mission_id IN (SELECT mission_id FROM missions WHERE content_redacted = 0 AND content_expires_at IS NOT NULL AND content_expires_at <= ?)`,
		`UPDATE review_threads SET anchor_ref = '[redacted]', body = '[redacted]' WHERE mission_id IN (SELECT mission_id FROM missions WHERE content_redacted = 0 AND content_expires_at IS NOT NULL AND content_expires_at <= ?)`,
	} {
		res, err := tx.ExecContext(ctx, q, nowStr)
		if err != nil {
			return 0, err
		}
		n, _ := res.RowsAffected()
		totalRows += n
	}
	res, err = tx.ExecContext(ctx, `
UPDATE missions SET title = '[redacted]', waiting_on = '', content_redacted = 1, updated_at = ?
WHERE content_redacted = 0 AND content_expires_at IS NOT NULL AND content_expires_at <= ?`, nowStr, nowStr)
	if err != nil {
		return 0, err
	}
	n, _ = res.RowsAffected()
	totalRows += n

	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return totalRows, nil
}
