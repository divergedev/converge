package index

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

var _ FailureMemoryStore = (*PostgresStore)(nil)

func scanPostgresFailureMemory(scanner interface{ Scan(dest ...any) error }) (FailureMemory, error) {
	var rec FailureMemory
	if err := scanner.Scan(
		&rec.MemoryID,
		&rec.DataRegion,
		&rec.RepoScope,
		&rec.ToolName,
		&rec.NormalizedErrHash,
		&rec.LockfileMajorHash,
		&rec.ErrorSignature,
		&rec.VerifiedFixHint,
		&rec.ProvenanceRunIDs,
		&rec.TimesRetrieved,
		&rec.PreventedRetries,
		&rec.GraduatedToSkill,
		&rec.LastMatchedAt,
		&rec.ExpiresAt,
	); err != nil {
		return FailureMemory{}, err
	}
	rec.ProvenanceRunIDs = normalizeProvenanceRunIDs(rec.ProvenanceRunIDs)
	return rec, nil
}

// UpsertFailureMemory validates, DLP-scrubs, and stores a residency-scoped failure memory.
func (s *PostgresStore) UpsertFailureMemory(ctx context.Context, mem FailureMemory) (FailureMemory, error) {
	norm, err := prepareFailureMemoryForStore(mem, s.now())
	if err != nil {
		return FailureMemory{}, err
	}
	prov := norm.ProvenanceRunIDs
	if prov == nil {
		prov = []string{}
	}
	row := s.pool.QueryRow(ctx, `
INSERT INTO failure_memories (
  memory_id, data_region, repo_scope, tool_name, normalized_err_hash, lockfile_major_hash,
  error_signature, verified_fix_hint, provenance_run_ids, times_retrieved, prevented_retries,
  graduated_to_skill, last_matched_at, expires_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
ON CONFLICT (data_region, repo_scope, tool_name, normalized_err_hash, lockfile_major_hash) DO UPDATE SET
  error_signature = EXCLUDED.error_signature,
  verified_fix_hint = EXCLUDED.verified_fix_hint,
  provenance_run_ids = ARRAY(
    SELECT DISTINCT elem
    FROM unnest(failure_memories.provenance_run_ids || EXCLUDED.provenance_run_ids) AS elem
    ORDER BY elem
  ),
  last_matched_at = GREATEST(failure_memories.last_matched_at, EXCLUDED.last_matched_at),
  expires_at = EXCLUDED.expires_at
RETURNING memory_id, data_region, repo_scope, tool_name, normalized_err_hash, lockfile_major_hash,
          error_signature, verified_fix_hint, provenance_run_ids, times_retrieved, prevented_retries,
          graduated_to_skill, last_matched_at, expires_at`,
		norm.MemoryID, norm.DataRegion, norm.RepoScope, norm.ToolName, norm.NormalizedErrHash, norm.LockfileMajorHash,
		norm.ErrorSignature, norm.VerifiedFixHint, prov, norm.TimesRetrieved, norm.PreventedRetries,
		norm.GraduatedToSkill, norm.LastMatchedAt, norm.ExpiresAt,
	)
	out, err := scanPostgresFailureMemory(row)
	if err != nil {
		return FailureMemory{}, fmt.Errorf("index/postgres: upsert failure memory: %w", err)
	}
	return out, nil
}

// LookupFailureMemories returns unexpired failure memories strictly scoped by data region, tool,
// normalized error hash, and lockfile major hash, preferring exact repo_scope before archetype fallback.
func (s *PostgresStore) LookupFailureMemories(ctx context.Context, q FailureMemoryQuery) ([]FailureMemory, error) {
	nq, ok := normalizeFailureMemoryQuery(q, s.now())
	if !ok {
		return nil, nil
	}
	var rows pgx.Rows
	var err error
	if nq.ArchetypeScope != "" {
		rows, err = s.pool.Query(ctx, `
SELECT memory_id, data_region, repo_scope, tool_name, normalized_err_hash, lockfile_major_hash,
       error_signature, verified_fix_hint, provenance_run_ids, times_retrieved, prevented_retries,
       graduated_to_skill, last_matched_at, expires_at
FROM failure_memories
WHERE data_region = $1
  AND tool_name = $2
  AND normalized_err_hash = $3
  AND lockfile_major_hash = $4
  AND expires_at > $5
  AND (repo_scope = $6 OR repo_scope = $7)
ORDER BY CASE WHEN repo_scope = $6 THEN 0 ELSE 1 END,
         prevented_retries DESC,
         last_matched_at DESC,
         memory_id ASC
LIMIT $8`,
			nq.DataRegion, nq.ToolName, nq.NormalizedErrHash, nq.LockfileMajorHash, nq.Now,
			nq.RepoScope, nq.ArchetypeScope, nq.Limit,
		)
	} else {
		rows, err = s.pool.Query(ctx, `
SELECT memory_id, data_region, repo_scope, tool_name, normalized_err_hash, lockfile_major_hash,
       error_signature, verified_fix_hint, provenance_run_ids, times_retrieved, prevented_retries,
       graduated_to_skill, last_matched_at, expires_at
FROM failure_memories
WHERE data_region = $1
  AND tool_name = $2
  AND normalized_err_hash = $3
  AND lockfile_major_hash = $4
  AND expires_at > $5
  AND (repo_scope = $6 OR repo_scope LIKE 'archetype:%')
ORDER BY CASE WHEN repo_scope = $6 THEN 0 ELSE 1 END,
         prevented_retries DESC,
         last_matched_at DESC,
         memory_id ASC
LIMIT $7`,
			nq.DataRegion, nq.ToolName, nq.NormalizedErrHash, nq.LockfileMajorHash, nq.Now,
			nq.RepoScope, nq.Limit,
		)
	}
	if err != nil {
		return nil, fmt.Errorf("index/postgres: lookup failure memories: %w", err)
	}
	defer rows.Close()

	var out []FailureMemory
	for rows.Next() {
		rec, err := scanPostgresFailureMemory(rows)
		if err != nil {
			return nil, fmt.Errorf("index/postgres: scan failure memory: %w", err)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("index/postgres: iterate failure memories: %w", err)
	}
	return out, nil
}

// RecordMemoryOutcome increments retrieval and optional prevented-retry counters for a region-scoped memory.
func (s *PostgresStore) RecordMemoryOutcome(ctx context.Context, dataRegion, memoryID string, preventedRetry bool) error {
	dataRegion = strings.ToLower(strings.TrimSpace(dataRegion))
	memoryID = strings.TrimSpace(memoryID)
	if dataRegion == "" || memoryID == "" {
		return ErrNotFound
	}
	incPrevented := 0
	if preventedRetry {
		incPrevented = 1
	}
	tag, err := s.pool.Exec(ctx, `
UPDATE failure_memories
SET times_retrieved = times_retrieved + 1,
    prevented_retries = prevented_retries + $1,
    last_matched_at = $2
WHERE data_region = $3 AND memory_id = $4`,
		incPrevented, s.now(), dataRegion, memoryID,
	)
	if err != nil {
		return fmt.Errorf("index/postgres: record memory outcome: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ListGraduationCandidates returns unexpired, non-graduated memories in dataRegion meeting minPreventedRetries.
func (s *PostgresStore) ListGraduationCandidates(ctx context.Context, dataRegion string, minPreventedRetries int) ([]FailureMemory, error) {
	dataRegion = strings.ToLower(strings.TrimSpace(dataRegion))
	if dataRegion == "" {
		return nil, nil
	}
	if minPreventedRetries <= 0 {
		minPreventedRetries = DefaultGraduationThreshold
	}
	rows, err := s.pool.Query(ctx, `
SELECT memory_id, data_region, repo_scope, tool_name, normalized_err_hash, lockfile_major_hash,
       error_signature, verified_fix_hint, provenance_run_ids, times_retrieved, prevented_retries,
       graduated_to_skill, last_matched_at, expires_at
FROM failure_memories
WHERE data_region = $1
  AND graduated_to_skill = FALSE
  AND prevented_retries >= $2
  AND expires_at > $3
ORDER BY prevented_retries DESC, last_matched_at DESC, memory_id ASC`,
		dataRegion, minPreventedRetries, s.now(),
	)
	if err != nil {
		return nil, fmt.Errorf("index/postgres: list graduation candidates: %w", err)
	}
	defer rows.Close()

	var out []FailureMemory
	for rows.Next() {
		rec, err := scanPostgresFailureMemory(rows)
		if err != nil {
			return nil, fmt.Errorf("index/postgres: scan graduation candidate: %w", err)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("index/postgres: iterate graduation candidates: %w", err)
	}
	return out, nil
}

// MarkMemoryGraduated marks a region-scoped failure memory as graduated to a skill.
func (s *PostgresStore) MarkMemoryGraduated(ctx context.Context, dataRegion, memoryID string) error {
	dataRegion = strings.ToLower(strings.TrimSpace(dataRegion))
	memoryID = strings.TrimSpace(memoryID)
	if dataRegion == "" || memoryID == "" {
		return ErrNotFound
	}
	tag, err := s.pool.Exec(ctx, `
UPDATE failure_memories
SET graduated_to_skill = TRUE
WHERE data_region = $1 AND memory_id = $2`,
		dataRegion, memoryID,
	)
	if err != nil {
		return fmt.Errorf("index/postgres: mark memory graduated: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// PruneExpiredFailureMemories deletes all failure memories whose expires_at is at or before now.
func (s *PostgresStore) PruneExpiredFailureMemories(ctx context.Context, now time.Time) (int64, error) {
	if now.IsZero() {
		now = s.now()
	}
	tag, err := s.pool.Exec(ctx, `
DELETE FROM failure_memories
WHERE expires_at <= $1`,
		now.UTC(),
	)
	if err != nil {
		return 0, fmt.Errorf("index/postgres: prune expired failure memories: %w", err)
	}
	return tag.RowsAffected(), nil
}

// ListFailureMemories returns unexpired failure memories in dataRegion optionally filtered by repoScope.
func (s *PostgresStore) ListFailureMemories(ctx context.Context, dataRegion, repoScope string, limit int) ([]FailureMemory, error) {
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
	rows, err := s.pool.Query(ctx, `
SELECT memory_id, data_region, repo_scope, tool_name, normalized_err_hash, lockfile_major_hash,
       error_signature, verified_fix_hint, provenance_run_ids, times_retrieved, prevented_retries,
       graduated_to_skill, last_matched_at, expires_at
FROM failure_memories
WHERE data_region = $1
  AND expires_at > $2
  AND ($3 = '' OR LOWER(repo_scope) = LOWER($3))
ORDER BY prevented_retries DESC, last_matched_at DESC, memory_id ASC
LIMIT $4`,
		dataRegion, s.now(), repoScope, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("index/postgres: list failure memories: %w", err)
	}
	defer rows.Close()

	var out []FailureMemory
	for rows.Next() {
		rec, err := scanPostgresFailureMemory(rows)
		if err != nil {
			return nil, fmt.Errorf("index/postgres: scan failure memory: %w", err)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("index/postgres: iterate failure memories: %w", err)
	}
	return out, nil
}
