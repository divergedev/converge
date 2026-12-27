package index

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

var _ FailureMemoryStore = (*SQLiteStore)(nil)

func marshalProvenanceJSON(ids []string) (string, error) {
	if len(ids) == 0 {
		return "[]", nil
	}
	raw, err := json.Marshal(ids)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func unmarshalProvenanceJSON(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "[]" {
		return nil, nil
	}
	var ids []string
	if err := json.Unmarshal([]byte(raw), &ids); err != nil {
		return nil, err
	}
	return normalizeProvenanceRunIDs(ids), nil
}

func scanSQLiteFailureMemory(scanner interface{ Scan(dest ...any) error }) (FailureMemory, error) {
	var rec FailureMemory
	var provRaw string
	var graduated int
	var lastMatchedRaw, expiresRaw string
	if err := scanner.Scan(
		&rec.MemoryID,
		&rec.DataRegion,
		&rec.RepoScope,
		&rec.ToolName,
		&rec.NormalizedErrHash,
		&rec.LockfileMajorHash,
		&rec.ErrorSignature,
		&rec.VerifiedFixHint,
		&provRaw,
		&rec.TimesRetrieved,
		&rec.PreventedRetries,
		&graduated,
		&lastMatchedRaw,
		&expiresRaw,
	); err != nil {
		return FailureMemory{}, err
	}
	prov, err := unmarshalProvenanceJSON(provRaw)
	if err != nil {
		return FailureMemory{}, fmt.Errorf("index/sqlite: decode provenance_run_ids: %w", err)
	}
	rec.ProvenanceRunIDs = prov
	rec.GraduatedToSkill = graduated != 0
	rec.LastMatchedAt = parseSQLiteTime(lastMatchedRaw)
	rec.ExpiresAt = parseSQLiteTime(expiresRaw)
	return rec, nil
}

// UpsertFailureMemory validates, DLP-scrubs, and stores a residency-scoped failure memory.
func (s *SQLiteStore) UpsertFailureMemory(ctx context.Context, mem FailureMemory) (FailureMemory, error) {
	norm, err := prepareFailureMemoryForStore(mem, s.now())
	if err != nil {
		return FailureMemory{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return FailureMemory{}, fmt.Errorf("index/sqlite: begin upsert failure memory: %w", err)
	}
	row := tx.QueryRowContext(ctx, `
SELECT memory_id, data_region, repo_scope, tool_name, normalized_err_hash, lockfile_major_hash,
       error_signature, verified_fix_hint, provenance_run_ids, times_retrieved, prevented_retries,
       graduated_to_skill, last_matched_at, expires_at
FROM failure_memories
WHERE data_region = ? AND repo_scope = ? AND tool_name = ? AND normalized_err_hash = ? AND lockfile_major_hash = ?`,
		norm.DataRegion, norm.RepoScope, norm.ToolName, norm.NormalizedErrHash, norm.LockfileMajorHash,
	)
	existing, err := scanSQLiteFailureMemory(row)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		provJSON, mErr := marshalProvenanceJSON(norm.ProvenanceRunIDs)
		if mErr != nil {
			_ = tx.Rollback()
			return FailureMemory{}, fmt.Errorf("index/sqlite: encode provenance_run_ids: %w", mErr)
		}
		grad := 0
		if norm.GraduatedToSkill {
			grad = 1
		}
		if _, execErr := tx.ExecContext(ctx, `
INSERT INTO failure_memories (
  memory_id, data_region, repo_scope, tool_name, normalized_err_hash, lockfile_major_hash,
  error_signature, verified_fix_hint, provenance_run_ids, times_retrieved, prevented_retries,
  graduated_to_skill, last_matched_at, expires_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			norm.MemoryID, norm.DataRegion, norm.RepoScope, norm.ToolName, norm.NormalizedErrHash, norm.LockfileMajorHash,
			norm.ErrorSignature, norm.VerifiedFixHint, provJSON, norm.TimesRetrieved, norm.PreventedRetries,
			grad, formatSQLiteTime(norm.LastMatchedAt), formatSQLiteTime(norm.ExpiresAt),
		); execErr != nil {
			_ = tx.Rollback()
			return FailureMemory{}, fmt.Errorf("index/sqlite: insert failure memory: %w", execErr)
		}
		if err := tx.Commit(); err != nil {
			return FailureMemory{}, fmt.Errorf("index/sqlite: commit insert failure memory: %w", err)
		}
		return norm, nil
	case err != nil:
		_ = tx.Rollback()
		return FailureMemory{}, fmt.Errorf("index/sqlite: query existing failure memory: %w", err)
	default:
		existing.ErrorSignature = norm.ErrorSignature
		existing.VerifiedFixHint = norm.VerifiedFixHint
		existing.ProvenanceRunIDs = mergeProvenanceRunIDs(existing.ProvenanceRunIDs, norm.ProvenanceRunIDs)
		if norm.LastMatchedAt.After(existing.LastMatchedAt) {
			existing.LastMatchedAt = norm.LastMatchedAt
		}
		existing.ExpiresAt = norm.ExpiresAt
		provJSON, mErr := marshalProvenanceJSON(existing.ProvenanceRunIDs)
		if mErr != nil {
			_ = tx.Rollback()
			return FailureMemory{}, fmt.Errorf("index/sqlite: encode provenance_run_ids: %w", mErr)
		}
		if _, execErr := tx.ExecContext(ctx, `
UPDATE failure_memories
SET error_signature = ?,
    verified_fix_hint = ?,
    provenance_run_ids = ?,
    last_matched_at = ?,
    expires_at = ?
WHERE data_region = ? AND memory_id = ?`,
			existing.ErrorSignature, existing.VerifiedFixHint, provJSON,
			formatSQLiteTime(existing.LastMatchedAt), formatSQLiteTime(existing.ExpiresAt),
			existing.DataRegion, existing.MemoryID,
		); execErr != nil {
			_ = tx.Rollback()
			return FailureMemory{}, fmt.Errorf("index/sqlite: update failure memory: %w", execErr)
		}
		if err := tx.Commit(); err != nil {
			return FailureMemory{}, fmt.Errorf("index/sqlite: commit update failure memory: %w", err)
		}
		return existing, nil
	}
}

// LookupFailureMemories returns unexpired failure memories strictly scoped by data region, tool,
// normalized error hash, and lockfile major hash, preferring exact repo_scope before archetype fallback.
func (s *SQLiteStore) LookupFailureMemories(ctx context.Context, q FailureMemoryQuery) ([]FailureMemory, error) {
	nq, ok := normalizeFailureMemoryQuery(q, s.now())
	if !ok {
		return nil, nil
	}
	nowStr := formatSQLiteTime(nq.Now)
	var rows *sql.Rows
	var err error
	if nq.ArchetypeScope != "" {
		rows, err = s.db.QueryContext(ctx, `
SELECT memory_id, data_region, repo_scope, tool_name, normalized_err_hash, lockfile_major_hash,
       error_signature, verified_fix_hint, provenance_run_ids, times_retrieved, prevented_retries,
       graduated_to_skill, last_matched_at, expires_at
FROM failure_memories
WHERE data_region = ?
  AND tool_name = ?
  AND normalized_err_hash = ?
  AND lockfile_major_hash = ?
  AND expires_at > ?
  AND (repo_scope = ? OR repo_scope = ?)
ORDER BY CASE WHEN repo_scope = ? THEN 0 ELSE 1 END,
         prevented_retries DESC,
         last_matched_at DESC,
         memory_id ASC
LIMIT ?`,
			nq.DataRegion, nq.ToolName, nq.NormalizedErrHash, nq.LockfileMajorHash, nowStr,
			nq.RepoScope, nq.ArchetypeScope, nq.RepoScope, nq.Limit,
		)
	} else {
		rows, err = s.db.QueryContext(ctx, `
SELECT memory_id, data_region, repo_scope, tool_name, normalized_err_hash, lockfile_major_hash,
       error_signature, verified_fix_hint, provenance_run_ids, times_retrieved, prevented_retries,
       graduated_to_skill, last_matched_at, expires_at
FROM failure_memories
WHERE data_region = ?
  AND tool_name = ?
  AND normalized_err_hash = ?
  AND lockfile_major_hash = ?
  AND expires_at > ?
  AND (repo_scope = ? OR repo_scope LIKE 'archetype:%')
ORDER BY CASE WHEN repo_scope = ? THEN 0 ELSE 1 END,
         prevented_retries DESC,
         last_matched_at DESC,
         memory_id ASC
LIMIT ?`,
			nq.DataRegion, nq.ToolName, nq.NormalizedErrHash, nq.LockfileMajorHash, nowStr,
			nq.RepoScope, nq.RepoScope, nq.Limit,
		)
	}
	if err != nil {
		return nil, fmt.Errorf("index/sqlite: lookup failure memories: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []FailureMemory
	for rows.Next() {
		rec, err := scanSQLiteFailureMemory(rows)
		if err != nil {
			return nil, fmt.Errorf("index/sqlite: scan failure memory: %w", err)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("index/sqlite: iterate failure memories: %w", err)
	}
	return out, nil
}

// RecordMemoryOutcome increments retrieval and optional prevented-retry counters for a region-scoped memory.
func (s *SQLiteStore) RecordMemoryOutcome(ctx context.Context, dataRegion, memoryID string, preventedRetry bool) error {
	dataRegion = strings.ToLower(strings.TrimSpace(dataRegion))
	memoryID = strings.TrimSpace(memoryID)
	if dataRegion == "" || memoryID == "" {
		return ErrNotFound
	}
	incPrevented := 0
	if preventedRetry {
		incPrevented = 1
	}
	res, err := s.db.ExecContext(ctx, `
UPDATE failure_memories
SET times_retrieved = times_retrieved + 1,
    prevented_retries = prevented_retries + ?,
    last_matched_at = ?
WHERE data_region = ? AND memory_id = ?`,
		incPrevented, formatSQLiteTime(s.now()), dataRegion, memoryID,
	)
	if err != nil {
		return fmt.Errorf("index/sqlite: record memory outcome: %w", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return ErrNotFound
	}
	return nil
}

// ListGraduationCandidates returns unexpired, non-graduated memories in dataRegion meeting minPreventedRetries.
func (s *SQLiteStore) ListGraduationCandidates(ctx context.Context, dataRegion string, minPreventedRetries int) ([]FailureMemory, error) {
	dataRegion = strings.ToLower(strings.TrimSpace(dataRegion))
	if dataRegion == "" {
		return nil, nil
	}
	if minPreventedRetries <= 0 {
		minPreventedRetries = DefaultGraduationThreshold
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT memory_id, data_region, repo_scope, tool_name, normalized_err_hash, lockfile_major_hash,
       error_signature, verified_fix_hint, provenance_run_ids, times_retrieved, prevented_retries,
       graduated_to_skill, last_matched_at, expires_at
FROM failure_memories
WHERE data_region = ?
  AND graduated_to_skill = 0
  AND prevented_retries >= ?
  AND expires_at > ?
ORDER BY prevented_retries DESC, last_matched_at DESC, memory_id ASC`,
		dataRegion, minPreventedRetries, formatSQLiteTime(s.now()),
	)
	if err != nil {
		return nil, fmt.Errorf("index/sqlite: list graduation candidates: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []FailureMemory
	for rows.Next() {
		rec, err := scanSQLiteFailureMemory(rows)
		if err != nil {
			return nil, fmt.Errorf("index/sqlite: scan graduation candidate: %w", err)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("index/sqlite: iterate graduation candidates: %w", err)
	}
	return out, nil
}

// MarkMemoryGraduated marks a region-scoped failure memory as graduated to a skill.
func (s *SQLiteStore) MarkMemoryGraduated(ctx context.Context, dataRegion, memoryID string) error {
	dataRegion = strings.ToLower(strings.TrimSpace(dataRegion))
	memoryID = strings.TrimSpace(memoryID)
	if dataRegion == "" || memoryID == "" {
		return ErrNotFound
	}
	res, err := s.db.ExecContext(ctx, `
UPDATE failure_memories
SET graduated_to_skill = 1
WHERE data_region = ? AND memory_id = ?`,
		dataRegion, memoryID,
	)
	if err != nil {
		return fmt.Errorf("index/sqlite: mark memory graduated: %w", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return ErrNotFound
	}
	return nil
}

// PruneExpiredFailureMemories deletes all failure memories whose expires_at is at or before now.
func (s *SQLiteStore) PruneExpiredFailureMemories(ctx context.Context, now time.Time) (int64, error) {
	if now.IsZero() {
		now = s.now()
	}
	res, err := s.db.ExecContext(ctx, `
DELETE FROM failure_memories
WHERE expires_at <= ?`,
		formatSQLiteTime(now),
	)
	if err != nil {
		return 0, fmt.Errorf("index/sqlite: prune expired failure memories: %w", err)
	}
	return res.RowsAffected()
}

// ListFailureMemories returns unexpired failure memories in dataRegion optionally filtered by repoScope.
func (s *SQLiteStore) ListFailureMemories(ctx context.Context, dataRegion, repoScope string, limit int) ([]FailureMemory, error) {
	dataRegion = strings.ToLower(strings.TrimSpace(dataRegion))
	if dataRegion == "" {
		return nil, nil
	}
	repoScope = strings.TrimSpace(repoScope)
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT memory_id, data_region, repo_scope, tool_name, normalized_err_hash, lockfile_major_hash,
       error_signature, verified_fix_hint, provenance_run_ids, times_retrieved, prevented_retries,
       graduated_to_skill, last_matched_at, expires_at
FROM failure_memories
WHERE data_region = ?
  AND expires_at > ?
  AND (? = '' OR LOWER(repo_scope) = LOWER(?))
ORDER BY prevented_retries DESC, last_matched_at DESC, memory_id ASC
LIMIT ?`,
		dataRegion, formatSQLiteTime(s.now()), repoScope, repoScope, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("index/sqlite: list failure memories: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []FailureMemory
	for rows.Next() {
		rec, err := scanSQLiteFailureMemory(rows)
		if err != nil {
			return nil, fmt.Errorf("index/sqlite: scan failure memory: %w", err)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("index/sqlite: iterate failure memories: %w", err)
	}
	return out, nil
}
