// SPDX-License-Identifier: Apache-2.0
package remotemodule

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// IdempotencyEntry stores a committed terminal 2xx ActionResponse and its canonical payload hash.
type IdempotencyEntry struct {
	PayloadHash string
	Response    ActionResponse
}

// IdempotencyStore abstracts durable storage (Redis/Postgres) for action idempotency.
type IdempotencyStore interface {
	Get(ctx context.Context, key string) (*IdempotencyEntry, bool, error)
	Set(ctx context.Context, key string, entry IdempotencyEntry, ttl time.Duration) error
}

// MemoryIdempotencyStore is an in-memory IdempotencyStore suitable for dev/tests.
// Production deployments should plug in a Redis/Valkey or Postgres implementation.
type MemoryIdempotencyStore struct {
	mu      sync.Mutex
	entries map[string]memoryIdemRecord
	warned  bool
}

type memoryIdemRecord struct {
	entry     IdempotencyEntry
	expiresAt time.Time
}

// NewMemoryIdempotencyStore constructs a MemoryIdempotencyStore and logs a warning for prod visibility.
func NewMemoryIdempotencyStore() *MemoryIdempotencyStore {
	return &MemoryIdempotencyStore{entries: make(map[string]memoryIdemRecord)}
}

func (m *MemoryIdempotencyStore) Get(_ context.Context, key string) (*IdempotencyEntry, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.entries[key]
	if !ok {
		return nil, false, nil
	}
	if !rec.expiresAt.IsZero() && time.Now().UTC().After(rec.expiresAt) {
		delete(m.entries, key)
		return nil, false, nil
	}
	cp := rec.entry
	return &cp, true, nil
}

func (m *MemoryIdempotencyStore) Set(_ context.Context, key string, entry IdempotencyEntry, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.warned {
		m.warned = true
		slog.Warn("remotemodule: using in-memory IdempotencyStore; configure Redis/Postgres for production multi-replica safety")
	}
	var exp time.Time
	if ttl > 0 {
		exp = time.Now().UTC().Add(ttl)
	}
	m.entries[key] = memoryIdemRecord{entry: entry, expiresAt: exp}
	return nil
}

// ActionPayloadHash hashes the semantic fields of an ActionRequest, excluding
// ephemeral correlationId and client metadata. Uses \x1f section delimiters so
// params and inputs cannot collide.
func ActionPayloadHash(req ActionRequest) string {
	h := sha256.New()
	_, _ = h.Write([]byte(req.ActionID))
	_, _ = h.Write([]byte("\x00\x1f"))
	writeSortedMap(h, req.Params)
	_, _ = h.Write([]byte("\x1f"))
	writeSortedMap(h, req.Inputs)
	_, _ = h.Write([]byte("\x1f"))
	_, _ = h.Write([]byte(req.Reason))
	_, _ = h.Write([]byte("\x00"))
	_, _ = h.Write([]byte(req.DisplayedConfirmHash))
	return hex.EncodeToString(h.Sum(nil))
}

func writeSortedMap(w io.Writer, m map[string]string) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		_, _ = w.Write([]byte(k))
		_, _ = w.Write([]byte("="))
		_, _ = w.Write([]byte(m[k]))
		_, _ = w.Write([]byte("\x00"))
	}
}

// RunIdempotent executes fn at most once for (caller.Sub, req.ActionID, req.IdempotencyKey).
// Only terminal 2xx responses are committed; call strictly AFTER auth, RBAC, step-up,
// viewEtag/confirmHash verification, and 422 input validation.
func RunIdempotent(
	ctx context.Context,
	store IdempotencyStore,
	caller Caller,
	req ActionRequest,
	ttl time.Duration,
	fn func() (ActionResponse, int, *ErrorBody),
) (ActionResponse, int, *ErrorBody) {
	if store == nil {
		return fn()
	}
	idemKey := strings.TrimSpace(req.IdempotencyKey)
	if idemKey == "" {
		return ActionResponse{}, http.StatusBadRequest, &ErrorBody{
			Code:    "INVALID_ARGUMENT",
			Message: "idempotencyKey is required for mutating actions.",
		}
	}
	key := caller.Sub + "\x00" + req.ActionID + "\x00" + idemKey
	payloadHash := ActionPayloadHash(req)
	existing, found, err := store.Get(ctx, key)
	if err != nil {
		return ActionResponse{}, http.StatusServiceUnavailable, &ErrorBody{
			Code:    "INTERNAL",
			Message: "Idempotency store unavailable; retry shortly.",
		}
	}
	if found {
		if existing.PayloadHash != payloadHash {
			return ActionResponse{}, http.StatusConflict, &ErrorBody{
				Code:    "IDEMPOTENCY_KEY_CONFLICT",
				Message: "Idempotency key was already used with different parameters.",
			}
		}
		return existing.Response, http.StatusOK, nil
	}
	resp, status, errBody := fn()
	if errBody == nil && status >= 200 && status < 300 {
		if setErr := store.Set(ctx, key, IdempotencyEntry{
			PayloadHash: payloadHash,
			Response:    resp,
		}, ttl); setErr != nil {
			slog.Warn("remotemodule: failed to persist idempotency entry", "action_id", req.ActionID, "error", setErr)
		}
	}
	return resp, status, errBody
}

// RequireStepUp enforces fresh authentication age and optional phishing-resistant passkey AMR.
func RequireStepUp(caller Caller, maxAgeMinutes int, requirePasskey bool, now time.Time) (int, *ErrorBody) {
	if requirePasskey && !hasPasskeyAMR(caller.AMR) {
		return http.StatusForbidden, &ErrorBody{
			Code:    "PASSKEY_REQUIRED",
			Message: "Phishing-resistant passkey verification is required for this action.",
		}
	}
	if maxAgeMinutes > 0 {
		if caller.AuthTime.IsZero() ||
			caller.AuthTime.UTC().After(now.UTC().Add(60*time.Second)) ||
			now.UTC().Sub(caller.AuthTime.UTC()) > time.Duration(maxAgeMinutes)*time.Minute {
			return http.StatusForbidden, &ErrorBody{
				Code:    "FRESH_AUTH_REQUIRED",
				Message: "Recent re-authentication is required for this action.",
			}
		}
	}
	return 0, nil
}

func hasPasskeyAMR(amr []string) bool {
	for _, a := range amr {
		switch strings.ToLower(strings.TrimSpace(a)) {
		case "hwk", "fido", "passkey", "webauthn":
			return true
		}
	}
	return false
}

// DecodeBoundedJSON enforces POST + application/json + 64 KiB body cap with strict trailing-token rejection.
func DecodeBoundedJSON(w http.ResponseWriter, r *http.Request, dst any) (int, *ErrorBody) {
	if r.Method != http.MethodPost {
		return http.StatusMethodNotAllowed, &ErrorBody{
			Code:    "INVALID_ARGUMENT",
			Message: "Only POST is permitted on remote.module.v1alpha1 endpoints.",
		}
	}
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if !JSONContentTypeRe.MatchString(ct) {
		return http.StatusUnsupportedMediaType, &ErrorBody{
			Code:    "INVALID_ARGUMENT",
			Message: "Content-Type must be application/json.",
		}
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxBodyBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return http.StatusRequestEntityTooLarge, &ErrorBody{
				Code:    "INVALID_ARGUMENT",
				Message: "Request payload exceeds 64 KiB limit.",
			}
		}
		return http.StatusBadRequest, &ErrorBody{
			Code:    "INVALID_ARGUMENT",
			Message: "Invalid JSON request body.",
		}
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return http.StatusBadRequest, &ErrorBody{
			Code:    "INVALID_ARGUMENT",
			Message: "Unexpected trailing data after JSON body.",
		}
	}
	return 0, nil
}

// WriteJSON writes a JSON response with mandatory Cache-Control: no-store and nosniff headers.
func WriteJSON(w http.ResponseWriter, status int, payload any) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// WriteError writes a structured remote.module.v1alpha1 error response with no-store.
func WriteError(w http.ResponseWriter, status int, body ErrorBody) {
	WriteJSON(w, status, body)
}

// WriteValidationError writes a 422 VALIDATION_ERROR response carrying fieldErrors.
func WriteValidationError(w http.ResponseWriter, message string, fieldErrors map[string]string) {
	WriteError(w, http.StatusUnprocessableEntity, ErrorBody{
		Code:        "VALIDATION_ERROR",
		Message:     message,
		FieldErrors: fieldErrors,
	})
}
