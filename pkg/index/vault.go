package index

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/auth"
	"github.com/jackc/pgx/v5"
)

var (
	_ auth.BulkRevokeTokenBlobStore = (*MemoryStore)(nil)
	_ auth.BulkRevokeTokenBlobStore = (*SQLiteStore)(nil)
	_ auth.BulkRevokeTokenBlobStore = (*PostgresStore)(nil)
)

func tokenBlobKey(principalID, dataRegion, connector string) string {
	p := strings.TrimSpace(principalID)
	r := strings.ToLower(strings.TrimSpace(dataRegion))
	c := strings.TrimSpace(connector)
	return fmt.Sprintf("%d:%s\x00%d:%s\x00%d:%s", len(p), p, len(r), r, len(c), c)
}

func normalizeBlobRegion(dataRegion string) string {
	return strings.ToLower(strings.TrimSpace(dataRegion))
}

func cloneTokenBlobRecord(rec auth.TokenBlobRecord) auth.TokenBlobRecord {
	rec.EncryptedBlob = slices.Clone(rec.EncryptedBlob)
	rec.Scopes = slices.Clone(rec.Scopes)
	rec.DataRegion = normalizeBlobRegion(rec.DataRegion)
	rec.UpdatedAt = rec.UpdatedAt.UTC()
	return rec
}

func encodeScopes(scopes []string) (string, error) {
	if len(scopes) == 0 {
		return "[]", nil
	}
	b, err := json.Marshal(scopes)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func decodeScopes(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var scopes []string
	if err := json.Unmarshal([]byte(raw), &scopes); err == nil {
		return scopes
	}
	return nil
}

// GetTokenBlob implements auth.TokenBlobStore.
func (s *MemoryStore) GetTokenBlob(_ context.Context, principalID, dataRegion, connector string) (auth.TokenBlobRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.tokenBlobs == nil {
		return auth.TokenBlobRecord{}, auth.ErrTokenNotFound
	}
	rec, ok := s.tokenBlobs[tokenBlobKey(principalID, dataRegion, connector)]
	if !ok {
		return auth.TokenBlobRecord{}, auth.ErrTokenNotFound
	}
	return cloneTokenBlobRecord(rec), nil
}

// PutTokenBlob implements auth.TokenBlobStore.
func (s *MemoryStore) PutTokenBlob(_ context.Context, rec auth.TokenBlobRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tokenBlobs == nil {
		s.tokenBlobs = make(map[string]auth.TokenBlobRecord)
	}
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = s.now().UTC()
	}
	s.tokenBlobs[tokenBlobKey(rec.PrincipalID, rec.DataRegion, rec.Connector)] = cloneTokenBlobRecord(rec)
	return nil
}

// DeleteTokenBlob implements auth.TokenBlobStore.
func (s *MemoryStore) DeleteTokenBlob(_ context.Context, principalID, dataRegion, connector string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tokenBlobs == nil {
		return auth.ErrTokenNotFound
	}
	k := tokenBlobKey(principalID, dataRegion, connector)
	if _, ok := s.tokenBlobs[k]; !ok {
		return auth.ErrTokenNotFound
	}
	delete(s.tokenBlobs, k)
	return nil
}

// DeleteTokenBlobsByConnector implements auth.BulkRevokeTokenBlobStore.
func (s *MemoryStore) DeleteTokenBlobsByConnector(_ context.Context, dataRegion, connector string) (int64, error) {
	connector = strings.TrimSpace(connector)
	if connector == "" {
		return 0, errors.New("index/memory: connector is required")
	}
	normRegion := normalizeBlobRegion(dataRegion)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tokenBlobs == nil {
		return 0, nil
	}
	var deleted int64
	for k, rec := range s.tokenBlobs {
		if rec.Connector != connector {
			continue
		}
		if normRegion != "" && normalizeBlobRegion(rec.DataRegion) != normRegion {
			continue
		}
		delete(s.tokenBlobs, k)
		deleted++
	}
	return deleted, nil
}

// ListTokenBlobs implements auth.TokenBlobStore.
func (s *MemoryStore) ListTokenBlobs(_ context.Context, principalID, dataRegion string) ([]auth.TokenBlobRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.tokenBlobs == nil {
		return nil, nil
	}
	normRegion := normalizeBlobRegion(dataRegion)
	out := make([]auth.TokenBlobRecord, 0)
	for _, rec := range s.tokenBlobs {
		if rec.PrincipalID == principalID && normalizeBlobRegion(rec.DataRegion) == normRegion {
			out = append(out, cloneTokenBlobRecord(rec))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Connector < out[j].Connector
	})
	return out, nil
}

// GetTokenBlob implements auth.TokenBlobStore.
func (s *SQLiteStore) GetTokenBlob(ctx context.Context, principalID, dataRegion, connector string) (auth.TokenBlobRecord, error) {
	dataRegion = normalizeBlobRegion(dataRegion)
	row := s.db.QueryRowContext(ctx, `
SELECT principal_id, connector, data_region, encrypted_token_blob, scopes, updated_at
FROM connector_oauth_tokens
WHERE principal_id = ? AND LOWER(data_region) = ? AND connector = ?
`, principalID, dataRegion, connector)
	var rec auth.TokenBlobRecord
	var scopesRaw, updatedRaw string
	err := row.Scan(&rec.PrincipalID, &rec.Connector, &rec.DataRegion, &rec.EncryptedBlob, &scopesRaw, &updatedRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return auth.TokenBlobRecord{}, auth.ErrTokenNotFound
	}
	if err != nil {
		return auth.TokenBlobRecord{}, fmt.Errorf("index/sqlite: get token blob: %w", err)
	}
	rec.EncryptedBlob = slices.Clone(rec.EncryptedBlob)
	rec.Scopes = decodeScopes(scopesRaw)
	if ts, parseErr := time.Parse(sqliteTimeLayout, updatedRaw); parseErr == nil {
		rec.UpdatedAt = ts.UTC()
	} else if ts, parseErr := time.Parse(time.RFC3339Nano, updatedRaw); parseErr == nil {
		rec.UpdatedAt = ts.UTC()
	}
	return rec, nil
}

// PutTokenBlob implements auth.TokenBlobStore.
func (s *SQLiteStore) PutTokenBlob(ctx context.Context, rec auth.TokenBlobRecord) error {
	rec.DataRegion = normalizeBlobRegion(rec.DataRegion)
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = s.now().UTC()
	}
	scopesJSON, err := encodeScopes(rec.Scopes)
	if err != nil {
		return fmt.Errorf("index/sqlite: encode token scopes: %w", err)
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO connector_oauth_tokens (
  principal_id, connector, data_region, encrypted_token_blob, scopes, updated_at
) VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(principal_id, connector, data_region) DO UPDATE SET
  encrypted_token_blob = excluded.encrypted_token_blob,
  scopes = excluded.scopes,
  updated_at = excluded.updated_at
`, rec.PrincipalID, rec.Connector, rec.DataRegion, slices.Clone(rec.EncryptedBlob), scopesJSON, rec.UpdatedAt.UTC().Format(sqliteTimeLayout))
	if err != nil {
		return fmt.Errorf("index/sqlite: put token blob: %w", err)
	}
	return nil
}

// DeleteTokenBlob implements auth.TokenBlobStore.
func (s *SQLiteStore) DeleteTokenBlob(ctx context.Context, principalID, dataRegion, connector string) error {
	dataRegion = normalizeBlobRegion(dataRegion)
	res, err := s.db.ExecContext(ctx, `
DELETE FROM connector_oauth_tokens
WHERE principal_id = ? AND LOWER(data_region) = ? AND connector = ?
`, principalID, dataRegion, connector)
	if err != nil {
		return fmt.Errorf("index/sqlite: delete token blob: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("index/sqlite: delete token blob rows: %w", err)
	}
	if affected == 0 {
		return auth.ErrTokenNotFound
	}
	return nil
}

// DeleteTokenBlobsByConnector implements auth.BulkRevokeTokenBlobStore.
func (s *SQLiteStore) DeleteTokenBlobsByConnector(ctx context.Context, dataRegion, connector string) (int64, error) {
	connector = strings.TrimSpace(connector)
	if connector == "" {
		return 0, errors.New("index/sqlite: connector is required")
	}
	normRegion := normalizeBlobRegion(dataRegion)
	var (
		res sql.Result
		err error
	)
	if normRegion == "" {
		res, err = s.db.ExecContext(ctx, `
DELETE FROM connector_oauth_tokens
WHERE connector = ?
`, connector)
	} else {
		res, err = s.db.ExecContext(ctx, `
DELETE FROM connector_oauth_tokens
WHERE LOWER(data_region) = ? AND connector = ?
`, normRegion, connector)
	}
	if err != nil {
		return 0, fmt.Errorf("index/sqlite: bulk delete token blobs: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("index/sqlite: bulk delete token blobs rows: %w", err)
	}
	return affected, nil
}

// ListTokenBlobs implements auth.TokenBlobStore.
func (s *SQLiteStore) ListTokenBlobs(ctx context.Context, principalID, dataRegion string) ([]auth.TokenBlobRecord, error) {
	dataRegion = normalizeBlobRegion(dataRegion)
	rows, err := s.db.QueryContext(ctx, `
SELECT principal_id, connector, data_region, encrypted_token_blob, scopes, updated_at
FROM connector_oauth_tokens
WHERE principal_id = ? AND LOWER(data_region) = ?
ORDER BY connector ASC
`, principalID, dataRegion)
	if err != nil {
		return nil, fmt.Errorf("index/sqlite: list token blobs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []auth.TokenBlobRecord
	for rows.Next() {
		var rec auth.TokenBlobRecord
		var scopesRaw, updatedRaw string
		if err := rows.Scan(&rec.PrincipalID, &rec.Connector, &rec.DataRegion, &rec.EncryptedBlob, &scopesRaw, &updatedRaw); err != nil {
			return nil, fmt.Errorf("index/sqlite: scan token blob: %w", err)
		}
		rec.EncryptedBlob = slices.Clone(rec.EncryptedBlob)
		rec.Scopes = decodeScopes(scopesRaw)
		if ts, parseErr := time.Parse(sqliteTimeLayout, updatedRaw); parseErr == nil {
			rec.UpdatedAt = ts.UTC()
		} else if ts, parseErr := time.Parse(time.RFC3339Nano, updatedRaw); parseErr == nil {
			rec.UpdatedAt = ts.UTC()
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// GetTokenBlob implements auth.TokenBlobStore.
func (s *PostgresStore) GetTokenBlob(ctx context.Context, principalID, dataRegion, connector string) (auth.TokenBlobRecord, error) {
	dataRegion = normalizeBlobRegion(dataRegion)
	row := s.pool.QueryRow(ctx, `
SELECT principal_id, connector, data_region, encrypted_token_blob, scopes, updated_at
FROM connector_oauth_tokens
WHERE principal_id = $1 AND LOWER(data_region) = $2 AND connector = $3
`, principalID, dataRegion, connector)
	var rec auth.TokenBlobRecord
	var scopesRaw string
	err := row.Scan(&rec.PrincipalID, &rec.Connector, &rec.DataRegion, &rec.EncryptedBlob, &scopesRaw, &rec.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.TokenBlobRecord{}, auth.ErrTokenNotFound
	}
	if err != nil {
		return auth.TokenBlobRecord{}, fmt.Errorf("index/postgres: get token blob: %w", err)
	}
	rec.EncryptedBlob = slices.Clone(rec.EncryptedBlob)
	rec.Scopes = decodeScopes(scopesRaw)
	rec.UpdatedAt = rec.UpdatedAt.UTC()
	return rec, nil
}

// PutTokenBlob implements auth.TokenBlobStore.
func (s *PostgresStore) PutTokenBlob(ctx context.Context, rec auth.TokenBlobRecord) error {
	rec.DataRegion = normalizeBlobRegion(rec.DataRegion)
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = s.now().UTC()
	}
	scopesJSON, err := encodeScopes(rec.Scopes)
	if err != nil {
		return fmt.Errorf("index/postgres: encode token scopes: %w", err)
	}
	_, err = s.pool.Exec(ctx, `
INSERT INTO connector_oauth_tokens (
  principal_id, connector, data_region, encrypted_token_blob, scopes, updated_at
) VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT(principal_id, connector, data_region) DO UPDATE SET
  encrypted_token_blob = EXCLUDED.encrypted_token_blob,
  scopes = EXCLUDED.scopes,
  updated_at = EXCLUDED.updated_at
`, rec.PrincipalID, rec.Connector, rec.DataRegion, slices.Clone(rec.EncryptedBlob), scopesJSON, rec.UpdatedAt.UTC())
	if err != nil {
		return fmt.Errorf("index/postgres: put token blob: %w", err)
	}
	return nil
}

// DeleteTokenBlob implements auth.TokenBlobStore.
func (s *PostgresStore) DeleteTokenBlob(ctx context.Context, principalID, dataRegion, connector string) error {
	dataRegion = normalizeBlobRegion(dataRegion)
	tag, err := s.pool.Exec(ctx, `
DELETE FROM connector_oauth_tokens
WHERE principal_id = $1 AND LOWER(data_region) = $2 AND connector = $3
`, principalID, dataRegion, connector)
	if err != nil {
		return fmt.Errorf("index/postgres: delete token blob: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return auth.ErrTokenNotFound
	}
	return nil
}

// DeleteTokenBlobsByConnector implements auth.BulkRevokeTokenBlobStore.
func (s *PostgresStore) DeleteTokenBlobsByConnector(ctx context.Context, dataRegion, connector string) (int64, error) {
	connector = strings.TrimSpace(connector)
	if connector == "" {
		return 0, errors.New("index/postgres: connector is required")
	}
	normRegion := normalizeBlobRegion(dataRegion)
	if normRegion == "" {
		tag, err := s.pool.Exec(ctx, `
DELETE FROM connector_oauth_tokens
WHERE connector = $1
`, connector)
		if err != nil {
			return 0, fmt.Errorf("index/postgres: bulk delete token blobs: %w", err)
		}
		return tag.RowsAffected(), nil
	}
	tag, err := s.pool.Exec(ctx, `
DELETE FROM connector_oauth_tokens
WHERE LOWER(data_region) = $1 AND connector = $2
`, normRegion, connector)
	if err != nil {
		return 0, fmt.Errorf("index/postgres: bulk delete token blobs: %w", err)
	}
	return tag.RowsAffected(), nil
}

// ListTokenBlobs implements auth.TokenBlobStore.
func (s *PostgresStore) ListTokenBlobs(ctx context.Context, principalID, dataRegion string) ([]auth.TokenBlobRecord, error) {
	dataRegion = normalizeBlobRegion(dataRegion)
	rows, err := s.pool.Query(ctx, `
SELECT principal_id, connector, data_region, encrypted_token_blob, scopes, updated_at
FROM connector_oauth_tokens
WHERE principal_id = $1 AND LOWER(data_region) = $2
ORDER BY connector ASC
`, principalID, dataRegion)
	if err != nil {
		return nil, fmt.Errorf("index/postgres: list token blobs: %w", err)
	}
	defer rows.Close()
	var out []auth.TokenBlobRecord
	for rows.Next() {
		var rec auth.TokenBlobRecord
		var scopesRaw string
		if err := rows.Scan(&rec.PrincipalID, &rec.Connector, &rec.DataRegion, &rec.EncryptedBlob, &scopesRaw, &rec.UpdatedAt); err != nil {
			return nil, fmt.Errorf("index/postgres: scan token blob: %w", err)
		}
		rec.EncryptedBlob = slices.Clone(rec.EncryptedBlob)
		rec.Scopes = decodeScopes(scopesRaw)
		rec.UpdatedAt = rec.UpdatedAt.UTC()
		out = append(out, rec)
	}
	return out, rows.Err()
}
