// SPDX-License-Identifier: Apache-2.0

package remotemodule

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

func TestComputeDisplayedConfirmHash_GoldenVector(t *testing.T) {
	got := ComputeDisplayedConfirmHash(
		"freeze_budget",
		"Freeze task budget?",
		"Halts further spend for run wf-1.",
		map[string]string{"b": "2", "a": "1"},
	)
	const want = "ffb2bfebb3b5f79b2f800be1de5293e93c9dfa2185aea67f0233319ee64c249e"
	if got != want {
		t.Fatalf("golden confirm hash mismatch: got %s, want %s", got, want)
	}

	// BiDi chars stripped identically to client rendering.
	bidi := ComputeDisplayedConfirmHash(
		"freeze_budget",
		"Freeze\u202E task budget?",
		"Halts further spend for run wf-1.\u061C",
		map[string]string{"a": "1", "b": "2"},
	)
	if bidi != want {
		t.Fatalf("expected BiDi stripping to yield golden hash, got %s", bidi)
	}
}

func TestMintAndVerifyViewETagAndIdempotency(t *testing.T) {
	secret := []byte("test-hmac-secret-0123456789abcdef")
	now := time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC)
	caller := Caller{Sub: "alice@example.com", AuthTime: now.Add(-2 * time.Minute), AMR: []string{"hwk"}}
	action := ActionDigestInput{
		ActionID:       "freeze_budget",
		ConfirmTitle:   "Freeze task budget?",
		ConfirmSummary: "Halts further spend for run wf-1.",
		Params:         map[string]string{"b": "2", "a": "1"},
	}

	etag, err := MintViewETag(secret, caller, "spend-prod", "active:v1", []ActionDigestInput{action}, now, 10*time.Minute)
	if err != nil {
		t.Fatalf("MintViewETag: %v", err)
	}
	validHash := ComputeDisplayedConfirmHash(action.ActionID, action.ConfirmTitle, action.ConfirmSummary, action.Params)
	req := ActionRequest{
		ActionID:             action.ActionID,
		Params:               action.Params,
		ExpectedViewETag:     etag,
		DisplayedConfirmHash: validHash,
		IdempotencyKey:       "uuid-1",
	}

	if status, errBody := VerifyViewAndConfirm(secret, caller, "spend-prod", "active:v1", req, now.Add(time.Minute)); errBody != nil {
		t.Fatalf("expected valid viewEtag, got %d %+v", status, errBody)
	}
	if status, errBody := VerifyViewAndConfirm(secret, caller, "spend-prod", "frozen:v2", req, now.Add(time.Minute)); status != http.StatusConflict || errBody.Code != "VIEW_STALE" {
		t.Fatalf("expected 409 VIEW_STALE, got %d %+v", status, errBody)
	}
	tampered := req
	tampered.DisplayedConfirmHash = "0000" + validHash[4:]
	if status, errBody := VerifyViewAndConfirm(secret, caller, "spend-prod", "active:v1", tampered, now.Add(time.Minute)); status != http.StatusConflict || errBody.Code != "CONFIRM_MISMATCH" {
		t.Fatalf("expected 409 CONFIRM_MISMATCH, got %d %+v", status, errBody)
	}

	// Idempotency caches only terminal 2xx and rejects payload mismatch.
	store := NewMemoryIdempotencyStore()
	calls := 0
	_, st, eb := RunIdempotent(context.Background(), store, caller, req, time.Minute, func() (ActionResponse, int, *ErrorBody) {
		calls++
		return ActionResponse{}, http.StatusUnprocessableEntity, &ErrorBody{Code: "VALIDATION_ERROR"}
	})
	if st != http.StatusUnprocessableEntity || eb == nil || calls != 1 {
		t.Fatalf("expected 422 not cached: st=%d eb=%+v calls=%d", st, eb, calls)
	}
	_, st, _ = RunIdempotent(context.Background(), store, caller, req, time.Minute, func() (ActionResponse, int, *ErrorBody) {
		calls++
		return ActionResponse{StatusMessage: "frozen", Tone: "good", RefreshView: true}, http.StatusOK, nil
	})
	if st != http.StatusOK || calls != 2 {
		t.Fatalf("expected retry after 422 to execute, got st=%d calls=%d", st, calls)
	}
	resp, st, _ := RunIdempotent(context.Background(), store, caller, req, time.Minute, func() (ActionResponse, int, *ErrorBody) {
		calls++
		return ActionResponse{StatusMessage: "should-not-run"}, http.StatusOK, nil
	})
	if st != http.StatusOK || calls != 2 || resp.StatusMessage != "frozen" {
		t.Fatalf("expected cached 200 response, got st=%d calls=%d resp=%+v", st, calls, resp)
	}
	conflictReq := req
	conflictReq.Reason = "different reason"
	if _, st, eb := RunIdempotent(context.Background(), store, caller, conflictReq, time.Minute, func() (ActionResponse, int, *ErrorBody) {
		return ActionResponse{}, http.StatusOK, nil
	}); st != http.StatusConflict || eb.Code != "IDEMPOTENCY_KEY_CONFLICT" {
		t.Fatalf("expected 409 IDEMPOTENCY_KEY_CONFLICT, got %d %+v", st, eb)
	}
}

func TestVerifyProxyHMACAssertion(t *testing.T) {
	now := time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC)
	ts := strconv.FormatInt(now.Unix(), 10)
	authTime := strconv.FormatInt(now.Add(-5*time.Minute).Unix(), 10)
	secret := "proxy-secret-xyz"
	sig := SignProxyAssertion(secret, "spend-prod", "u-1", "alice@example.com", "eng,admin", authTime, "hwk", "WEB_INTERACTIVE", ts)

	r := httptest.NewRequest(http.MethodPost, "/v1alpha1/slot", nil)
	r.Header.Set(HeaderModuleID, "spend-prod")
	r.Header.Set(HeaderSub, "u-1")
	r.Header.Set(HeaderEmail, "alice@example.com")
	r.Header.Set(HeaderGroups, "eng,admin")
	r.Header.Set(HeaderAuthTime, authTime)
	r.Header.Set(HeaderAMR, "hwk")
	r.Header.Set(HeaderChannel, "WEB_INTERACTIVE")
	r.Header.Set(HeaderTimestamp, ts)
	r.Header.Set(HeaderSignature, sig)

	caller, err := VerifyProxyHMACAssertion(r, "spend-prod", secret, 60*time.Second, now.Add(10*time.Second))
	if err != nil {
		t.Fatalf("VerifyProxyHMACAssertion: %v", err)
	}
	if caller.Sub != "u-1" || caller.Channel != "WEB_INTERACTIVE" || len(caller.Groups) != 2 {
		t.Fatalf("unexpected caller: %+v", caller)
	}
	if _, err := VerifyProxyHMACAssertion(r, "spend-prod", secret, 60*time.Second, now.Add(2*time.Minute)); err == nil {
		t.Fatalf("expected expired assertion to fail")
	}
	if _, err := VerifyProxyHMACAssertion(r, "", secret, 60*time.Second, now); err == nil {
		t.Fatalf("expected empty expectedModuleID to fail closed")
	}
}

type failingIdemStore struct{}

func (failingIdemStore) Get(_ context.Context, _ string) (*IdempotencyEntry, bool, error) {
	return nil, false, http.ErrHandlerTimeout
}
func (failingIdemStore) Set(_ context.Context, _ string, _ IdempotencyEntry, _ time.Duration) error {
	return nil
}

func TestStage11SecurityHardening(t *testing.T) {
	now := time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC)

	// Params and inputs must not collide in ActionPayloadHash.
	a := ActionRequest{ActionID: "act", Params: map[string]string{"x": "1"}}
	b := ActionRequest{ActionID: "act", Inputs: map[string]string{"x": "1"}}
	if ActionPayloadHash(a) == ActionPayloadHash(b) {
		t.Fatalf("ActionPayloadHash collided between params and inputs")
	}

	// Idempotency fails closed on empty key and store.Get error.
	caller := Caller{Sub: "alice@example.com", AuthTime: now}
	if _, st, eb := RunIdempotent(context.Background(), NewMemoryIdempotencyStore(), caller, ActionRequest{ActionID: "act"}, time.Minute, func() (ActionResponse, int, *ErrorBody) {
		t.Fatalf("fn must not execute with empty idempotencyKey")
		return ActionResponse{}, 200, nil
	}); st != http.StatusBadRequest || eb == nil {
		t.Fatalf("expected 400 on empty idempotencyKey, got %d %+v", st, eb)
	}
	if _, st, eb := RunIdempotent(context.Background(), failingIdemStore{}, caller, ActionRequest{ActionID: "act", IdempotencyKey: "k1"}, time.Minute, func() (ActionResponse, int, *ErrorBody) {
		t.Fatalf("fn must not execute on idempotency store error")
		return ActionResponse{}, 200, nil
	}); st != http.StatusServiceUnavailable || eb == nil {
		t.Fatalf("expected 503 on store.Get error, got %d %+v", st, eb)
	}

	// Future auth_time and non-hardware "swk" AMR must fail closed.
	if st, eb := RequireStepUp(Caller{Sub: "alice", AuthTime: now.Add(5 * time.Minute)}, 15, false, now); st != http.StatusForbidden || eb.Code != "FRESH_AUTH_REQUIRED" {
		t.Fatalf("expected future auth_time rejected, got %d %+v", st, eb)
	}
	if st, eb := RequireStepUp(Caller{Sub: "alice", AuthTime: now, AMR: []string{"swk"}}, 15, true, now); st != http.StatusForbidden || eb.Code != "PASSKEY_REQUIRED" {
		t.Fatalf("expected swk rejected for passkey requirement, got %d %+v", st, eb)
	}
}
