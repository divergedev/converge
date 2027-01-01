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
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PostgresStore implements RunIndex backed by pgxpool.Pool with parameterized ReadScope SQL pushdown.
type PostgresStore struct {
	pool *pgxpool.Pool
	now  func() time.Time
}

const postgresMigrationsAdvisoryLockID int64 = 0x434f4e5645524745

var postgresMigrationFiles = []string{
	"migrations/0001_init_postgres.sql",
	"migrations/0002_mission_templates_postgres.sql",
	"migrations/0003_external_adoption_postgres.sql",
	"migrations/0004_push_devices_postgres.sql",
	"migrations/0005_failure_memories_postgres.sql",
	"migrations/0006_digest_deliveries_postgres.sql",
	"migrations/0007_human_gate_and_alert_state_postgres.sql",
	"migrations/0008_work_order_kind_postgres.sql",
}

// NewPostgresStore connects a pgxpool.Pool to dsn and applies the embedded Postgres schema migrations
// serialized under a PostgreSQL advisory lock and recorded in schema_migrations.
func NewPostgresStore(ctx context.Context, dsn string) (*PostgresStore, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("index/postgres: connect: %w", err)
	}
	if err := applyPostgresMigrations(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	return &PostgresStore{
		pool: pool,
		now:  func() time.Time { return time.Now().UTC() },
	}, nil
}

func applyPostgresMigrations(ctx context.Context, pool *pgxpool.Pool) error {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("index/postgres: acquire migration conn: %w", err)
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", postgresMigrationsAdvisoryLockID); err != nil {
		return fmt.Errorf("index/postgres: acquire advisory lock: %w", err)
	}
	defer func() {
		_, _ = conn.Exec(context.Background(), "SELECT pg_advisory_unlock($1)", postgresMigrationsAdvisoryLockID)
	}()

	if _, err := conn.Exec(ctx, `
CREATE TABLE IF NOT EXISTS schema_migrations (
  version TEXT PRIMARY KEY,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
)`); err != nil {
		return fmt.Errorf("index/postgres: ensure schema_migrations: %w", err)
	}

	for _, mig := range postgresMigrationFiles {
		var exists int
		err := conn.QueryRow(ctx, "SELECT 1 FROM schema_migrations WHERE version = $1", mig).Scan(&exists)
		if err == nil {
			continue
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("index/postgres: check migration %s: %w", mig, err)
		}
		ddl, err := migrationsFS.ReadFile(mig)
		if err != nil {
			return fmt.Errorf("index/postgres: read migration %s: %w", mig, err)
		}
		tx, err := conn.Begin(ctx)
		if err != nil {
			return fmt.Errorf("index/postgres: begin migration %s: %w", mig, err)
		}
		if _, err := tx.Exec(ctx, string(ddl)); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("index/postgres: apply migration %s: %w", mig, err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO schema_migrations (version) VALUES ($1) ON CONFLICT (version) DO NOTHING", mig); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("index/postgres: record migration %s: %w", mig, err)
		}
		if err := tx.Commit(ctx); err != nil {
			return fmt.Errorf("index/postgres: commit migration %s: %w", mig, err)
		}
	}
	return nil
}

// NewPostgresStoreFromPool wraps an existing pgxpool.Pool without running migrations.
func NewPostgresStoreFromPool(pool *pgxpool.Pool) *PostgresStore {
	return &PostgresStore{
		pool: pool,
		now:  func() time.Time { return time.Now().UTC() },
	}
}

// Pool returns the underlying pgxpool.Pool.
func (s *PostgresStore) Pool() *pgxpool.Pool { return s.pool }

// Close closes the underlying pgx connection pool.
func (s *PostgresStore) Close() error {
	if s.pool != nil {
		s.pool.Close()
	}
	return nil
}

// UpsertRun inserts or monotonically updates a workflow projection in Postgres.
func (s *PostgresStore) UpsertRun(ctx context.Context, rec RunRecord) error {
	rec = normalizeRunRecord(rec, s.now())
	var reeval sql.NullTime
	if rec.ReevaluateAfter != nil && !rec.ReevaluateAfter.IsZero() {
		reeval = sql.NullTime{Time: rec.ReevaluateAfter.UTC(), Valid: true}
	}
	var expires sql.NullTime
	if rec.ContentExpiresAt != nil && !rec.ContentExpiresAt.IsZero() {
		expires = sql.NullTime{Time: rec.ContentExpiresAt.UTC(), Valid: true}
	}
	_, err := s.pool.Exec(ctx, `
INSERT INTO runs (
  workflow_id, mission_id, run_id, kind, work_order_kind, data_region, team, environment, tenant_id,
  repo_path, visibility, tier, priority, state, outcome, active_step, reason_code,
  attempts, max_attempts, change_id, change_url, preview_url, head_sha, ci_source_sha,
  codemod_only, touched_protected_paths, proofs_verified, merge_confidence, spend_cents_usd, budget_limit_cents_usd,
  waiting_on, actor, intent_summary_sha256, snapshot_json, content_redacted, state_version,
  origin, last_evaluated_head_sha, reevaluate_after,
  content_expires_at, created_at, updated_at
) VALUES (
  $1, $2, $3, $4, $5, $6, $7, $8, $9,
  $10, $11, $12, $13, $14, $15, $16, $17,
  $18, $19, $20, $21, $22, $23, $24,
  $25, $26, $27, $28, $29, $30,
  $31, $32, $33, $34::jsonb, $35, $36,
  $37, $38, $39,
  $40, $41, $42
)
ON CONFLICT (workflow_id) DO UPDATE SET
  mission_id = EXCLUDED.mission_id,
  run_id = EXCLUDED.run_id,
  kind = EXCLUDED.kind,
  work_order_kind = CASE WHEN EXCLUDED.work_order_kind <> '' THEN EXCLUDED.work_order_kind ELSE runs.work_order_kind END,
  data_region = EXCLUDED.data_region,
  team = EXCLUDED.team,
  environment = EXCLUDED.environment,
  tenant_id = EXCLUDED.tenant_id,
  repo_path = EXCLUDED.repo_path,
  visibility = EXCLUDED.visibility,
  tier = EXCLUDED.tier,
  priority = EXCLUDED.priority,
  state = EXCLUDED.state,
  outcome = EXCLUDED.outcome,
  active_step = EXCLUDED.active_step,
  reason_code = EXCLUDED.reason_code,
  attempts = EXCLUDED.attempts,
  max_attempts = EXCLUDED.max_attempts,
  change_id = EXCLUDED.change_id,
  change_url = EXCLUDED.change_url,
  preview_url = EXCLUDED.preview_url,
  head_sha = EXCLUDED.head_sha,
  ci_source_sha = EXCLUDED.ci_source_sha,
  codemod_only = EXCLUDED.codemod_only,
  touched_protected_paths = EXCLUDED.touched_protected_paths,
  proofs_verified = EXCLUDED.proofs_verified,
  merge_confidence = EXCLUDED.merge_confidence,
  spend_cents_usd = EXCLUDED.spend_cents_usd,
  budget_limit_cents_usd = EXCLUDED.budget_limit_cents_usd,
  waiting_on = CASE WHEN runs.content_redacted THEN '' ELSE EXCLUDED.waiting_on END,
  actor = EXCLUDED.actor,
  intent_summary_sha256 = CASE WHEN EXCLUDED.intent_summary_sha256 <> '' THEN EXCLUDED.intent_summary_sha256 ELSE runs.intent_summary_sha256 END,
  snapshot_json = CASE WHEN runs.content_redacted THEN '{}'::jsonb ELSE EXCLUDED.snapshot_json END,
  state_version = EXCLUDED.state_version,
  origin = EXCLUDED.origin,
  last_evaluated_head_sha = EXCLUDED.last_evaluated_head_sha,
  reevaluate_after = EXCLUDED.reevaluate_after,
  content_expires_at = COALESCE(EXCLUDED.content_expires_at, runs.content_expires_at),
  updated_at = EXCLUDED.updated_at
WHERE (EXCLUDED.state_version > 0 AND runs.state_version > 0 AND EXCLUDED.state_version >= runs.state_version)
   OR ((EXCLUDED.state_version = 0 OR runs.state_version = 0) AND EXCLUDED.updated_at >= runs.updated_at)
`,
		rec.WorkflowID, rec.MissionID, rec.RunID, rec.Kind, rec.WorkOrderKind, rec.DataRegion, rec.Team, rec.Environment, rec.TenantID,
		rec.RepoPath, rec.Visibility, rec.Tier, rec.Priority, rec.State, rec.Outcome, rec.ActiveStep, rec.ReasonCode,
		rec.Attempts, rec.MaxAttempts, rec.ChangeID, rec.ChangeURL, rec.PreviewURL, rec.HeadSHA, rec.CISourceSHA,
		rec.CodemodOnly, rec.TouchedProtectedPaths, rec.ProofsVerified, rec.MergeConfidence, rec.SpendCentsUSD, rec.BudgetLimitCentsUSD,
		rec.WaitingOn, rec.Actor, rec.IntentSummarySHA256, string(rec.SnapshotJSON), rec.ContentRedacted, rec.StateVersion,
		rec.Origin, rec.LastEvaluatedHeadSHA, reeval,
		expires, rec.CreatedAt, rec.UpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("index/postgres: upsert run: %w", err)
	}
	return nil
}

func scanPostgresRun(s rowScanner) (RunRecord, error) {
	var rec RunRecord
	var snapBytes []byte
	var reeval sql.NullTime
	var expires sql.NullTime
	err := s.Scan(
		&rec.WorkflowID, &rec.MissionID, &rec.RunID, &rec.Kind, &rec.WorkOrderKind, &rec.DataRegion, &rec.Team, &rec.Environment, &rec.TenantID,
		&rec.RepoPath, &rec.Visibility, &rec.Tier, &rec.Priority, &rec.State, &rec.Outcome, &rec.ActiveStep, &rec.ReasonCode,
		&rec.Attempts, &rec.MaxAttempts, &rec.ChangeID, &rec.ChangeURL, &rec.PreviewURL, &rec.HeadSHA, &rec.CISourceSHA,
		&rec.CodemodOnly, &rec.TouchedProtectedPaths, &rec.ProofsVerified, &rec.MergeConfidence, &rec.SpendCentsUSD, &rec.BudgetLimitCentsUSD,
		&rec.WaitingOn, &rec.Actor, &rec.IntentSummarySHA256, &snapBytes, &rec.ContentRedacted, &rec.StateVersion,
		&rec.Origin, &rec.LastEvaluatedHeadSHA, &reeval,
		&expires, &rec.CreatedAt, &rec.UpdatedAt,
	)
	if err != nil {
		return RunRecord{}, err
	}
	rec.SnapshotJSON = slices.Clone(snapBytes)
	if reeval.Valid {
		t := reeval.Time.UTC()
		rec.ReevaluateAfter = &t
	}
	if expires.Valid {
		t := expires.Time.UTC()
		rec.ContentExpiresAt = &t
	}
	rec.CreatedAt = rec.CreatedAt.UTC()
	rec.UpdatedAt = rec.UpdatedAt.UTC()
	return rec, nil
}

// BuildPostgresGetRunQuery builds the parameterized SQL query for GetRun (testable offline).
func BuildPostgresGetRunQuery(scope auth.ReadScope, workflowID string) (string, []any) {
	scopeWhere, args, next := BuildRunScopeWhere(DialectPostgres, scope, 1)
	args = append(args, strings.TrimSpace(workflowID))
	return "SELECT " + runSelectColumns + " FROM runs WHERE " + scopeWhere + " AND workflow_id = " + DialectPostgres.placeholder(next), args
}

// BuildPostgresListRunsQuery builds the parameterized SQL query for ListRuns (testable offline).
func BuildPostgresListRunsQuery(scope auth.ReadScope, filter ListRunsFilter) (countSQL string, countArgs []any, pageSQL string, pageArgs []any) {
	where, args, next := BuildListRunsWhere(DialectPostgres, scope, filter, 1)
	countSQL = "SELECT COUNT(*) FROM runs WHERE " + where
	countArgs = slices.Clone(args)
	limit := effectivePageSize(filter.PageSize)
	offset := parsePageOffset(filter.PageToken)
	pageSQL = fmt.Sprintf(
		"SELECT "+runSelectColumns+" FROM runs WHERE %s ORDER BY updated_at DESC, workflow_id DESC LIMIT %s OFFSET %s",
		where, DialectPostgres.placeholder(next), DialectPostgres.placeholder(next+1),
	)
	pageArgs = append(slices.Clone(args), limit, offset)
	return countSQL, countArgs, pageSQL, pageArgs
}

// GetRun returns a single run if visible under scope; otherwise ErrNotFound.
func (s *PostgresStore) GetRun(ctx context.Context, scope auth.ReadScope, workflowID string) (RunRecord, error) {
	query, args := BuildPostgresGetRunQuery(scope, workflowID)
	rec, err := scanPostgresRun(s.pool.QueryRow(ctx, query, args...))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return RunRecord{}, ErrNotFound
		}
		return RunRecord{}, fmt.Errorf("index/postgres: get run: %w", err)
	}
	return rec, nil
}

// ListRuns returns scoped runs matching filter ordered by updated_at DESC.
func (s *PostgresStore) ListRuns(ctx context.Context, scope auth.ReadScope, filter ListRunsFilter) (ListRunsPage, error) {
	countSQL, countArgs, pageSQL, pageArgs := BuildPostgresListRunsQuery(scope, filter)
	var total int
	if err := s.pool.QueryRow(ctx, countSQL, countArgs...).Scan(&total); err != nil {
		return ListRunsPage{}, fmt.Errorf("index/postgres: count runs: %w", err)
	}
	rows, err := s.pool.Query(ctx, pageSQL, pageArgs...)
	if err != nil {
		return ListRunsPage{}, fmt.Errorf("index/postgres: list runs: %w", err)
	}
	defer rows.Close()

	var out []RunRecord
	for rows.Next() {
		rec, err := scanPostgresRun(rows)
		if err != nil {
			return ListRunsPage{}, err
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return ListRunsPage{}, err
	}
	offset := parsePageOffset(filter.PageToken)
	var nextToken string
	if offset+len(out) < total {
		nextToken = strconv.Itoa(offset + len(out))
	}
	return ListRunsPage{Runs: out, NextPageToken: nextToken, TotalCount: total}, nil
}

// BuildPostgresListActionInboxQuery builds parameterized summary and page SQL queries for ListActionInboxPage (testable offline).
func BuildPostgresListActionInboxQuery(scope auth.ReadScope, filter ActionInboxFilter) (summarySQL string, summaryArgs []any, pageSQL string, pageArgs []any, normFilter string, err error) {
	return buildPostgresListActionInboxQuery(scope, filter, true)
}

func buildPostgresListActionInboxQuery(scope auth.ReadScope, filter ActionInboxFilter, capPageSize bool) (summarySQL string, summaryArgs []any, pageSQL string, pageArgs []any, normFilter string, err error) {
	normFilter, err = NormalizeActionInboxFilter(filter.Filter)
	if err != nil {
		return "", nil, "", nil, "", err
	}
	baseWhere, filteredWhere, args, next := BuildActionInboxWhere(DialectPostgres, scope, normFilter, 1)
	summarySQL = BuildActionInboxSummarySelect(baseWhere)
	summaryArgs = slices.Clone(args)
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
	pageSQL = fmt.Sprintf(
		"SELECT "+runSelectColumns+" FROM runs WHERE %s ORDER BY updated_at DESC, workflow_id DESC LIMIT %s OFFSET %s",
		filteredWhere, DialectPostgres.placeholder(next), DialectPostgres.placeholder(next+1),
	)
	pageArgs = append(slices.Clone(args), limit, offset)
	return summarySQL, summaryArgs, pageSQL, pageArgs, normFilter, nil
}

// ListActionInbox returns scoped runs currently awaiting human action.
func (s *PostgresStore) ListActionInbox(ctx context.Context, scope auth.ReadScope, limit int) ([]ActionInboxItem, error) {
	page, err := s.listActionInboxPage(ctx, scope, ActionInboxFilter{Limit: limit}, false)
	if err != nil {
		return nil, err
	}
	return page.Items, nil
}

// ListActionInboxPage returns a filtered, paginated Action Inbox page plus full scoped summary counts.
func (s *PostgresStore) ListActionInboxPage(ctx context.Context, scope auth.ReadScope, filter ActionInboxFilter) (ActionInboxPage, error) {
	return s.listActionInboxPage(ctx, scope, filter, true)
}

func (s *PostgresStore) listActionInboxPage(ctx context.Context, scope auth.ReadScope, filter ActionInboxFilter, capPageSize bool) (ActionInboxPage, error) {
	summarySQL, summaryArgs, pageSQL, pageArgs, normFilter, err := buildPostgresListActionInboxQuery(scope, filter, capPageSize)
	if err != nil {
		return ActionInboxPage{}, err
	}
	var summary ActionInboxSummary
	var oldest sql.NullTime
	if err := s.pool.QueryRow(ctx, summarySQL, summaryArgs...).Scan(
		&summary.TotalCount,
		&summary.EscalatedCount,
		&summary.ApprovalsCount,
		&summary.PausedCount,
		&summary.ExternalCount,
		&oldest,
	); err != nil {
		return ActionInboxPage{}, fmt.Errorf("index/postgres: action inbox summary: %w", err)
	}
	if oldest.Valid {
		summary.OldestSince = oldest.Time.UTC()
	}

	filteredTotal := actionInboxFilterTotal(summary, normFilter)
	rows, err := s.pool.Query(ctx, pageSQL, pageArgs...)
	if err != nil {
		return ActionInboxPage{}, fmt.Errorf("index/postgres: action inbox: %w", err)
	}
	defer rows.Close()

	var out []ActionInboxItem
	for rows.Next() {
		rec, err := scanPostgresRun(rows)
		if err != nil {
			return ActionInboxPage{}, err
		}
		out = append(out, deriveActionInboxItem(rec))
	}
	if err := rows.Err(); err != nil {
		return ActionInboxPage{}, err
	}
	offset := parsePageOffset(filter.PageToken)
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

// GetFactorySummary aggregates scoped run metrics over window.
func (s *PostgresStore) GetFactorySummary(ctx context.Context, scope auth.ReadScope, window time.Duration) (FactorySummary, error) {
	now := s.now()
	if window <= 0 {
		window = 24 * time.Hour
	}
	start := now.Add(-window)
	scopeWhere, args, next := BuildRunScopeWhere(DialectPostgres, scope, 1)
	args = append(args, start)
	rows, err := s.pool.Query(ctx, "SELECT "+runSelectColumns+" FROM runs WHERE "+scopeWhere+" AND updated_at >= "+DialectPostgres.placeholder(next), args...)
	if err != nil {
		return FactorySummary{}, fmt.Errorf("index/postgres: factory summary: %w", err)
	}
	defer rows.Close()

	summary := FactorySummary{WindowStart: start, WindowEnd: now}
	var totalAttempts int
	for rows.Next() {
		rec, err := scanPostgresRun(rows)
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
func (s *PostgresStore) AppendRunEvent(ctx context.Context, workflowID, eventType string, payload []byte) (RunEvent, error) {
	workflowID = strings.TrimSpace(workflowID)
	if len(payload) == 0 {
		payload = []byte("{}")
	}
	now := s.now()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return RunEvent{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var redacted bool
	if err := tx.QueryRow(ctx, "SELECT content_redacted FROM runs WHERE workflow_id = $1", workflowID).Scan(&redacted); err == nil {
		if redacted {
			return RunEvent{}, ErrContentRedacted
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return RunEvent{}, fmt.Errorf("index/postgres: check run redaction: %w", err)
	}

	var seq int64
	if err := tx.QueryRow(ctx, `
INSERT INTO run_events (workflow_id, seq, event_type, payload_json, created_at)
VALUES ($1, COALESCE((SELECT MAX(seq) FROM run_events WHERE workflow_id = $1), 0) + 1, $2, $3::jsonb, $4)
RETURNING seq
`, workflowID, eventType, string(payload), now).Scan(&seq); err != nil {
		return RunEvent{}, fmt.Errorf("index/postgres: insert run event: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return RunEvent{}, err
	}
	return RunEvent{
		Seq:         seq,
		WorkflowID:  workflowID,
		EventType:   eventType,
		PayloadJSON: slices.Clone(payload),
		CreatedAt:   now,
	}, nil
}

// ListRunEvents lists events after afterSeq for a scoped run.
func (s *PostgresStore) ListRunEvents(ctx context.Context, scope auth.ReadScope, workflowID string, afterSeq int64, limit int) ([]RunEvent, error) {
	if _, err := s.GetRun(ctx, scope, workflowID); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.pool.Query(ctx,
		"SELECT seq, workflow_id, event_type, payload_json, created_at FROM run_events WHERE workflow_id = $1 AND seq > $2 ORDER BY seq ASC LIMIT $3",
		strings.TrimSpace(workflowID), afterSeq, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("index/postgres: list run events: %w", err)
	}
	defer rows.Close()

	var out []RunEvent
	for rows.Next() {
		var ev RunEvent
		var payloadBytes []byte
		if err := rows.Scan(&ev.Seq, &ev.WorkflowID, &ev.EventType, &payloadBytes, &ev.CreatedAt); err != nil {
			return nil, err
		}
		ev.PayloadJSON = slices.Clone(payloadBytes)
		ev.CreatedAt = ev.CreatedAt.UTC()
		out = append(out, ev)
	}
	return out, rows.Err()
}

// AppendAuthzAudit records a Class B authorization decision.
func (s *PostgresStore) AppendAuthzAudit(ctx context.Context, ev AuthzAuditEvent) error {
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = s.now()
	}
	_, err := s.pool.Exec(ctx, `
INSERT INTO authz_audit_events (
  id, data_region, principal_id, principal_kind, caller_channel, delegated_by_agent,
  action, resource_ref, allowed, rule_matched, reason, created_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
`,
		ev.ID, ev.DataRegion, ev.PrincipalID, ev.PrincipalKind, ev.CallerChannel, ev.DelegatedByAgent,
		ev.Action, ev.ResourceRef, ev.Allowed, ev.RuleMatched, ev.Reason, ev.CreatedAt,
	)
	return err
}

// RedactMissionContent scrubs Class A operational content across matching scoped runs and missions.
func (s *PostgresStore) RedactMissionContent(ctx context.Context, scope auth.ReadScope, targetID, actor, reason string) (RedactResult, error) {
	targetID = strings.TrimSpace(targetID)
	now := s.now()
	scopeWhere, scopeArgs, next := BuildRunScopeWhere(DialectPostgres, scope, 1)
	p1 := DialectPostgres.placeholder(next)

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return RedactResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var wfIDs []string
	rRows, err := tx.Query(ctx, "SELECT workflow_id FROM runs WHERE "+scopeWhere+" AND (workflow_id = "+p1+" OR mission_id = "+p1+")", append(slices.Clone(scopeArgs), targetID)...)
	if err != nil {
		return RedactResult{}, err
	}
	for rRows.Next() {
		var id string
		if err := rRows.Scan(&id); err != nil {
			rRows.Close()
			return RedactResult{}, err
		}
		wfIDs = append(wfIDs, id)
	}
	rRows.Close()

	var missionIDs []string
	mRows, err := tx.Query(ctx, "SELECT mission_id FROM missions WHERE "+scopeWhere+" AND (mission_id = "+p1+" OR workflow_id = "+p1+")", append(slices.Clone(scopeArgs), targetID)...)
	if err != nil {
		return RedactResult{}, err
	}
	for mRows.Next() {
		var id string
		if err := mRows.Scan(&id); err != nil {
			mRows.Close()
			return RedactResult{}, err
		}
		missionIDs = append(missionIDs, id)
	}
	mRows.Close()

	if len(wfIDs) == 0 && len(missionIDs) == 0 {
		return RedactResult{}, ErrNotFound
	}

	var totalRows int64
	for _, wfID := range wfIDs {
		tag, err := tx.Exec(ctx, "UPDATE runs SET waiting_on = '', reason_code = '', snapshot_json = '{}'::jsonb, content_redacted = TRUE, updated_at = $1 WHERE workflow_id = $2", now, wfID)
		if err != nil {
			return RedactResult{}, err
		}
		totalRows += tag.RowsAffected()
		tag, err = tx.Exec(ctx, "UPDATE run_events SET payload_json = '{}'::jsonb WHERE workflow_id = $1", wfID)
		if err != nil {
			return RedactResult{}, err
		}
		totalRows += tag.RowsAffected()
	}
	for _, mID := range missionIDs {
		for _, stmt := range []struct {
			sql  string
			args []any
		}{
			{"UPDATE missions SET title = '[redacted]', waiting_on = '', content_redacted = TRUE, updated_at = $1 WHERE mission_id = $2", []any{now, mID}},
			{"UPDATE mission_sources SET canonical_uri = '[redacted]', title = '[redacted]', sanitized_summary = '[redacted]' WHERE mission_id = $1", []any{mID}},
			{"UPDATE mission_spec_versions SET spec_json = '{}'::jsonb WHERE mission_id = $1", []any{mID}},
			{"UPDATE mission_messages SET body_markdown = '[redacted]', structured_card_json = NULL WHERE mission_id = $1", []any{mID}},
			{"UPDATE review_threads SET anchor_ref = '[redacted]', body = '[redacted]' WHERE mission_id = $1", []any{mID}},
		} {
			tag, err := tx.Exec(ctx, stmt.sql, stmt.args...)
			if err != nil {
				return RedactResult{}, err
			}
			totalRows += tag.RowsAffected()
		}
	}

	if err := tx.Commit(ctx); err != nil {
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
func (s *PostgresStore) PurgeExpiredContent(ctx context.Context, now time.Time) (int64, error) {
	if now.IsZero() {
		now = s.now()
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var totalRows int64
	tag, err := tx.Exec(ctx, `
UPDATE run_events SET payload_json = '{}'::jsonb
WHERE workflow_id IN (
  SELECT workflow_id FROM runs
  WHERE content_redacted = FALSE AND content_expires_at IS NOT NULL AND content_expires_at <= $1
)`, now)
	if err != nil {
		return 0, err
	}
	totalRows += tag.RowsAffected()

	tag, err = tx.Exec(ctx, `
UPDATE runs SET waiting_on = '', reason_code = '', snapshot_json = '{}'::jsonb, content_redacted = TRUE, updated_at = $1
WHERE content_redacted = FALSE AND content_expires_at IS NOT NULL AND content_expires_at <= $1`, now)
	if err != nil {
		return 0, err
	}
	totalRows += tag.RowsAffected()

	for _, q := range []string{
		`UPDATE mission_sources SET canonical_uri = '[redacted]', title = '[redacted]', sanitized_summary = '[redacted]' WHERE mission_id IN (SELECT mission_id FROM missions WHERE content_redacted = FALSE AND content_expires_at IS NOT NULL AND content_expires_at <= $1)`,
		`UPDATE mission_spec_versions SET spec_json = '{}'::jsonb WHERE mission_id IN (SELECT mission_id FROM missions WHERE content_redacted = FALSE AND content_expires_at IS NOT NULL AND content_expires_at <= $1)`,
		`UPDATE mission_messages SET body_markdown = '[redacted]', structured_card_json = NULL WHERE mission_id IN (SELECT mission_id FROM missions WHERE content_redacted = FALSE AND content_expires_at IS NOT NULL AND content_expires_at <= $1)`,
		`UPDATE review_threads SET anchor_ref = '[redacted]', body = '[redacted]' WHERE mission_id IN (SELECT mission_id FROM missions WHERE content_redacted = FALSE AND content_expires_at IS NOT NULL AND content_expires_at <= $1)`,
	} {
		tag, err := tx.Exec(ctx, q, now)
		if err != nil {
			return 0, err
		}
		totalRows += tag.RowsAffected()
	}

	tag, err = tx.Exec(ctx, `
UPDATE missions SET title = '[redacted]', waiting_on = '', content_redacted = TRUE, updated_at = $1
WHERE content_redacted = FALSE AND content_expires_at IS NOT NULL AND content_expires_at <= $1`, now)
	if err != nil {
		return 0, err
	}
	totalRows += tag.RowsAffected()

	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return totalRows, nil
}
