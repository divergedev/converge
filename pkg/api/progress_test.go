package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/egress"
	"github.com/divergedev/converge/pkg/index"
)

type stubBudgetPauser struct {
	calls []struct {
		runID  string
		paused bool
	}
}

func (s *stubBudgetPauser) SetRunPaused(_ context.Context, runID string, paused bool) error {
	s.calls = append(s.calls, struct {
		runID  string
		paused bool
	}{runID: runID, paused: paused})
	return nil
}

func TestSandboxProgressHandler_HMACAuthStreamValidationAndRateLimit(t *testing.T) {
	const signingKey = "progress-test-secret"
	fixedNow := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	now := fixedNow

	mem := index.NewMemoryStore()
	t.Cleanup(func() { _ = mem.Close() })
	broker := index.NewMemoryBroker(mem)
	_ = mem.UpsertRun(t.Context(), index.RunRecord{
		WorkflowID: "converge-task-run-1",
		RunID:      "run-1",
		Team:       "platform",
		DataRegion: "us",
		RepoPath:   "org/svc",
		Visibility: auth.VisibilityTeamScoped,
		State:      "RUNNING",
		CreatedAt:  now,
		UpdatedAt:  now,
	})

	srv := NewServer(Config{
		Authenticator:      staticPrincipalAuth{p: auth.Principal{ID: "eng@example.com", Kind: auth.PrincipalHuman, Channel: auth.ChannelCLIJWT, ScopedRoles: map[string]string{"team:platform": "engineer"}}},
		RunIndex:           mem,
		Stream:             broker,
		ProgressSigningKey: signingKey,
		ProgressNow:        func() time.Time { return now },
	})
	mux := http.NewServeMux()
	srv.Register(mux)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	streamCh, unsub, err := broker.Subscribe(ctx, "converge-task-run-1", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unsub()

	post := func(runID, tok, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/internal/v1/sandbox-progress/"+runID, strings.NewReader(body))
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		return rr
	}

	tokV1 := egress.SignNonce(signingKey, "run-1", fixedNow.Add(10*time.Minute))
	tokV2 := egress.SignNonceForDispatch(signingKey, "run-1", 2, fixedNow.Add(10*time.Minute))
	tokOther := egress.SignNonce(signingKey, "run-other", fixedNow.Add(10*time.Minute))
	tokExpired := egress.SignNonce(signingKey, "run-1", fixedNow.Add(-1*time.Minute))

	// 1. Valid cvg1 token fans out to StreamBroker with zero Temporal controller configured.
	rec1 := post("run-1", tokV1, `{"event_type":"turn_started","turn":1,"tool_category":"shell","directory":"pkg/api"}`)
	if rec1.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for valid cvg1, got %d (%s)", rec1.Code, rec1.Body.String())
	}
	select {
	case ev := <-streamCh:
		if ev.Seq != 1 || ev.EventType != "sandbox_progress" {
			t.Fatalf("unexpected streamed event: %+v", ev)
		}
		var parsed SandboxProgressEvent
		if err := json.Unmarshal(ev.PayloadJSON, &parsed); err != nil {
			t.Fatal(err)
		}
		if parsed.Turn != 1 || parsed.ToolCategory != "shell" || parsed.Directory != "pkg/api" {
			t.Fatalf("unexpected parsed telemetry: %+v", parsed)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for streamed cvg1 event")
	}

	// 2. Valid cvg2 token fans out as seq 2.
	rec2 := post("run-1", tokV2, `{"event_type":"test_completed","turn":2,"command_class":"go-test","exit_code":0,"input_tokens":1200,"output_tokens":340,"cache_read_ratio":0.75,"spend_cents_usd":12}`)
	if rec2.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for valid cvg2, got %d (%s)", rec2.Code, rec2.Body.String())
	}
	select {
	case ev := <-streamCh:
		if ev.Seq != 2 || ev.EventType != "sandbox_progress" {
			t.Fatalf("unexpected streamed cvg2 event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for streamed cvg2 event")
	}

	// 3. Cross-run, expired, and tampered tokens rejected with 401.
	for name, tok := range map[string]string{
		"cross-run": tokOther,
		"expired":   tokExpired,
		"tampered":  tokV1 + "dead",
		"missing":   "",
	} {
		rr := post("run-1", tok, `{"event_type":"turn_started","turn":3}`)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for %s token, got %d", name, rr.Code)
		}
	}

	// 4. Payload > 4 KiB rejected with 413.
	now = now.Add(2 * time.Second)
	oversized := `{"event_type":"turn_started","directory":"` + strings.Repeat("a", 5000) + `"}`
	if rr := post("run-1", tokV1, oversized); rr.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for >4 KiB body, got %d", rr.Code)
	}

	// 5. Unknown fields, invalid enum, path traversal, and DLP hits rejected with 400.
	badPayloads := map[string]string{
		"unknown-stdout": `{"event_type":"test_completed","stdout":"secret output"}`,
		"unknown-diff":   `{"event_type":"files_touched","diff":"--- a/file"}`,
		"unknown-prompt": `{"event_type":"turn_started","prompt":"hello"}`,
		"invalid-enum":   `{"event_type":"raw_log_dump"}`,
		"dir-traversal":  `{"event_type":"files_touched","directory":"../secrets"}`,
		"dir-email-dlp":  `{"event_type":"files_touched","directory":"users/alice@example.com"}`,
		"dir-ssn-dlp":    `{"event_type":"files_touched","directory":"case/123-45-6789"}`,
		"bad-ratio":      `{"event_type":"budget_update","cache_read_ratio":1.5}`,
	}
	for name, body := range badPayloads {
		now = now.Add(2 * time.Second)
		if rr := post("run-1", tokV1, body); rr.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d (%s)", name, rr.Code, rr.Body.String())
		}
	}

	// 6. Rate limiter on a fresh run: burst 5 allowed immediately, 6th returns 429 Retry-After: 2, recovers after 2s.
	tokRate := egress.SignNonce(signingKey, "run-rate", now.Add(10*time.Minute))
	for i := 0; i < 5; i++ {
		if rr := post("run-rate", tokRate, `{"event_type":"budget_update","spend_cents_usd":15}`); rr.Code != http.StatusAccepted {
			t.Fatalf("expected burst event %d accepted, got %d (%s)", i+1, rr.Code, rr.Body.String())
		}
	}
	rrLimited := post("run-rate", tokRate, `{"event_type":"budget_update","spend_cents_usd":16}`)
	if rrLimited.Code != http.StatusTooManyRequests || rrLimited.Header().Get("Retry-After") != "2" {
		t.Fatalf("expected 429 Retry-After: 2 when burst exceeded, got code=%d retry-after=%q", rrLimited.Code, rrLimited.Header().Get("Retry-After"))
	}
	now = now.Add(2 * time.Second)
	if rrRecovered := post("run-rate", tokRate, `{"event_type":"checkpoint_uploaded","turn":4}`); rrRecovered.Code != http.StatusAccepted {
		t.Fatalf("expected 202 after 2s refill, got %d (%s)", rrRecovered.Code, rrRecovered.Body.String())
	}

	// 7. Fail-closed 503 when neither signing key nor nonce store is configured.
	unconfigured := NewServer(Config{})
	req503 := httptest.NewRequest(http.MethodPost, "/internal/v1/sandbox-progress/run-1", bytes.NewBufferString(`{"event_type":"turn_started"}`))
	rr503 := httptest.NewRecorder()
	unconfigured.SandboxProgressHandler().ServeHTTP(rr503, req503)
	if rr503.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when unconfigured, got %d", rr503.Code)
	}
}

func TestSandboxProgressHandler_NonceStoreAuth(t *testing.T) {
	store := egress.NewNonceBudgetStore()
	nonce, err := store.MintTaskNonce(t.Context(), "run-ns", 50)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(Config{ProgressNonceStore: store})
	h := srv.SandboxProgressHandler()

	reqBad := httptest.NewRequest(http.MethodPost, "/internal/v1/sandbox-progress/run-ns", strings.NewReader(`{"event_type":"turn_started"}`))
	reqBad.Header.Set("X-Api-Key", "wrong-nonce")
	rrBad := httptest.NewRecorder()
	h.ServeHTTP(rrBad, reqBad)
	if rrBad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong nonce, got %d", rrBad.Code)
	}

	reqOK := httptest.NewRequest(http.MethodPost, "/internal/v1/sandbox-progress/run-ns", strings.NewReader(`{"event_type":"turn_started","turn":1}`))
	reqOK.Header.Set("X-Api-Key", nonce)
	rrOK := httptest.NewRecorder()
	h.ServeHTTP(rrOK, reqOK)
	if rrOK.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for valid nonce store token, got %d (%s)", rrOK.Code, rrOK.Body.String())
	}
}

func TestControlTask_TriggersRunPauseBrakeImmediately(t *testing.T) {
	mem := index.NewMemoryStore()
	t.Cleanup(func() { _ = mem.Close() })
	now := time.Now().UTC()
	_ = mem.UpsertRun(t.Context(), index.RunRecord{
		WorkflowID: "converge-task-r-brake",
		RunID:      "r-brake",
		Team:       "platform",
		DataRegion: "us",
		Tier:       "tier_1_scoped",
		RepoPath:   "acme/svc",
		Visibility: auth.VisibilityTeamScoped,
		State:      "BUILDING",
		CreatedAt:  now,
		UpdatedAt:  now,
	})

	ctrl := &stubLiveTaskCtrl{}
	brake := &stubBudgetPauser{}
	pol, err := auth.NewPolicyEngine(auth.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(Config{
		Authenticator: staticPrincipalAuth{p: auth.Principal{
			ID:          "eng@example.com",
			Kind:        auth.PrincipalHuman,
			Channel:     auth.ChannelCLIJWT,
			ScopedRoles: map[string]string{"team:platform": "engineer"},
		}},
		Authorizer:    pol,
		Controller:    ctrl,
		RunIndex:      mem,
		RunPauseBrake: brake,
	})

	if _, err := srv.ControlTask(t.Context(), connect.NewRequest(&convergev1.ControlTaskRequest{
		WorkflowId: "converge-task-r-brake",
		Action:     "pause",
		Reason:     "inspect_run",
	})); err != nil {
		t.Fatalf("ControlTask pause failed: %v", err)
	}
	if _, err := srv.ControlTask(t.Context(), connect.NewRequest(&convergev1.ControlTaskRequest{
		WorkflowId: "converge-task-r-brake",
		Action:     "resume",
	})); err != nil {
		t.Fatalf("ControlTask resume failed: %v", err)
	}

	if len(brake.calls) != 2 || brake.calls[0].runID != "r-brake" || !brake.calls[0].paused || brake.calls[1].runID != "r-brake" || brake.calls[1].paused {
		t.Fatalf("unexpected RunPauseBrake calls: %+v", brake.calls)
	}
}
