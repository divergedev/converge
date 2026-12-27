// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/gen/converge/v1/convergev1connect"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/index"
	"github.com/divergedev/converge/pkg/residency"
)

type fakeSandboxObserver struct {
	status       SandboxStatus
	statusErr    error
	lines        []SandboxLogLine
	streamErr    error
	holdOpen     bool
	lastRunID    string
	lastTail     int
	lastFollow   bool
	cleanupCalls atomic.Int32
}

func (f *fakeSandboxObserver) GetRunSandboxStatus(_ context.Context, runID string) (SandboxStatus, error) {
	f.lastRunID = runID
	if f.statusErr != nil {
		return SandboxStatus{}, f.statusErr
	}
	return f.status, nil
}

func (f *fakeSandboxObserver) StreamRunSandboxLogs(ctx context.Context, runID string, tailLines int, follow bool) (<-chan SandboxLogLine, func(), error) {
	f.lastRunID = runID
	f.lastTail = tailLines
	f.lastFollow = follow
	if f.streamErr != nil {
		return nil, nil, f.streamErr
	}
	ch := make(chan SandboxLogLine, len(f.lines))
	for _, l := range f.lines {
		ch <- l
	}
	if !f.holdOpen {
		close(ch)
	} else {
		go func() {
			<-ctx.Done()
			close(ch)
		}()
	}
	return ch, func() { f.cleanupCalls.Add(1) }, nil
}

func newSandboxObserverTestServer(t *testing.T, obs SandboxObserver, keepalive time.Duration) (convergev1connect.ConvergeServiceClient, *index.MemoryStore, func()) {
	t.Helper()
	mem := index.NewMemoryStore()
	t.Cleanup(func() { _ = mem.Close() })
	now := time.Now().UTC()
	if err := mem.UpsertRun(t.Context(), index.RunRecord{
		WorkflowID: "wf-us-1",
		RunID:      "run-us-1",
		RepoPath:   "acme/svc",
		Team:       "platform",
		DataRegion: "us",
		Tier:       "tier_1_scoped",
		Visibility: auth.VisibilityTeamScoped,
		State:      "RUNNING",
		CreatedAt:  now,
		UpdatedAt:  now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := mem.UpsertRun(t.Context(), index.RunRecord{
		WorkflowID: "wf-eu-1",
		RunID:      "run-eu-1",
		RepoPath:   "acme/eu-svc",
		Team:       "platform",
		DataRegion: "eu",
		Tier:       "tier_1_scoped",
		Visibility: auth.VisibilityTeamScoped,
		State:      "RUNNING",
		CreatedAt:  now,
		UpdatedAt:  now,
	}); err != nil {
		t.Fatal(err)
	}

	pol, err := auth.NewPolicyEngine(auth.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	authn := missionFnAuth{fn: func(_ context.Context, r *http.Request) (auth.Principal, error) {
		switch r.Header.Get("Authorization") {
		case "Bearer eu-user":
			return auth.Principal{
				ID:          "bob@example.com",
				Email:       "bob@example.com",
				Kind:        auth.PrincipalHuman,
				Channel:     auth.ChannelCLIJWT,
				AllowedRegions: []string{"eu"},
				ScopedRoles: map[string]string{"team:platform": "engineer"},
			}, nil
		case "Bearer viewer-denied":
			return auth.Principal{
				ID:          "guest@example.com",
				Email:       "guest@example.com",
				Kind:        auth.PrincipalHuman,
				Channel:     auth.ChannelCLIJWT,
				AllowedRegions: []string{"us"},
				ScopedRoles: map[string]string{"team:other": "viewer"},
			}, nil
		default:
			return auth.Principal{
				ID:          "alice@example.com",
				Email:       "alice@example.com",
				Kind:        auth.PrincipalHuman,
				Channel:     auth.ChannelCLIJWT,
				AllowedRegions: []string{"us"},
				ScopedRoles: map[string]string{"team:platform": "engineer"},
			}, nil
		}
	}}

	srv := NewServer(Config{
		Authenticator:           authn,
		Authorizer:              pol,
		Residency:               &residency.Config{CellRegion: "us"},
		RunIndex:                mem,
		SandboxObserver:         obs,
		StreamKeepaliveInterval: keepalive,
	})
	path, handler := convergev1connect.NewConvergeServiceHandler(srv)
	mux := http.NewServeMux()
	mux.Handle(path, handler)
	ts := httptest.NewServer(mux)
	client := convergev1connect.NewConvergeServiceClient(ts.Client(), ts.URL)
	return client, mem, ts.Close
}

func TestGetRunSandboxStatus_ValidationAuthzUnimplementedAndDLP(t *testing.T) {
	ctx := t.Context()

	t.Run("unimplemented when observer is nil", func(t *testing.T) {
		client, _, closeFn := newSandboxObserverTestServer(t, nil, 0)
		defer closeFn()
		_, err := client.GetRunSandboxStatus(ctx, connect.NewRequest(&convergev1.GetRunSandboxStatusRequest{
			WorkflowId: "wf-us-1",
		}))
		if connect.CodeOf(err) != connect.CodeUnimplemented {
			t.Fatalf("expected CodeUnimplemented, got %v", err)
		}
	})

	obs := &fakeSandboxObserver{
		status: SandboxStatus{
			SandboxName:  "sbx-run-us-1",
			Namespace:    "sandboxes",
			Phase:        "Running",
			Attempt:      2,
			Iteration:    4,
			PoolRef:      "sandbox-go",
			CostCentsUSD: 42,
			StartedAt:    time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC),
			UpdatedAt:    time.Date(2026, 12, 26, 10, 5, 0, 0, time.UTC),
			Active:       true,
			Summary:      "leaked token ghp_1234567890abcdefghijklmnopqrstuvwx " + strings.Repeat("x", 700),
		},
	}
	client, _, closeFn := newSandboxObserverTestServer(t, obs, 0)
	defer closeFn()

	if _, err := client.GetRunSandboxStatus(ctx, connect.NewRequest(&convergev1.GetRunSandboxStatusRequest{})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected CodeInvalidArgument for empty workflow_id, got %v", err)
	}

	euReq := connect.NewRequest(&convergev1.GetRunSandboxStatusRequest{WorkflowId: "wf-us-1"})
	euReq.Header().Set("Authorization", "Bearer eu-user")
	if _, err := client.GetRunSandboxStatus(ctx, euReq); err == nil {
		t.Fatal("expected cross-region caller to be denied")
	}

	deniedReq := connect.NewRequest(&convergev1.GetRunSandboxStatusRequest{WorkflowId: "wf-us-1"})
	deniedReq.Header().Set("Authorization", "Bearer viewer-denied")
	if _, err := client.GetRunSandboxStatus(ctx, deniedReq); err == nil {
		t.Fatal("expected unauthorized team viewer to be denied")
	}

	resp, err := client.GetRunSandboxStatus(ctx, connect.NewRequest(&convergev1.GetRunSandboxStatusRequest{
		WorkflowId: "wf-us-1",
	}))
	if err != nil {
		t.Fatalf("GetRunSandboxStatus error: %v", err)
	}
	if obs.lastRunID != "run-us-1" {
		t.Fatalf("lastRunID = %q, want run-us-1", obs.lastRunID)
	}
	if resp.Msg.GetSummary() != redactedSandboxText {
		t.Fatalf("expected DLP-redacted summary, got %q", resp.Msg.GetSummary())
	}
	if resp.Msg.GetSandboxName() != "sbx-run-us-1" || !resp.Msg.GetActive() || resp.Msg.GetCostCentsUsd() != 42 {
		t.Fatalf("unexpected status response: %+v", resp.Msg)
	}

	// Non-sensitive long summary is truncated to 512 bytes.
	obs.status.Summary = strings.Repeat("a", 900)
	resp, err = client.GetRunSandboxStatus(ctx, connect.NewRequest(&convergev1.GetRunSandboxStatusRequest{
		WorkflowId: "wf-us-1",
	}))
	if err != nil {
		t.Fatalf("GetRunSandboxStatus long summary error: %v", err)
	}
	if len(resp.Msg.GetSummary()) != maxSandboxSummaryBytes {
		t.Fatalf("summary len = %d, want %d", len(resp.Msg.GetSummary()), maxSandboxSummaryBytes)
	}
}

func TestStreamRunSandboxLogs_ClampDLPCapAndHeartbeat(t *testing.T) {
	ctx := t.Context()

	t.Run("unimplemented when observer is nil", func(t *testing.T) {
		client, _, closeFn := newSandboxObserverTestServer(t, nil, 0)
		defer closeFn()
		st, err := client.StreamRunSandboxLogs(ctx, connect.NewRequest(&convergev1.StreamRunSandboxLogsRequest{
			WorkflowId: "wf-us-1",
		}))
		if err != nil {
			t.Fatalf("StreamRunSandboxLogs open err: %v", err)
		}
		if st.Receive() {
			t.Fatal("expected stream error, got message")
		}
		if connect.CodeOf(st.Err()) != connect.CodeUnimplemented {
			t.Fatalf("expected CodeUnimplemented, got %v", st.Err())
		}
	})

	t.Run("clamp tail lines, DLP redact, and 64KiB truncation", func(t *testing.T) {
		lines := []SandboxLogLine{
			{Line: "ok line", Stream: "stdout"},
			{Line: "secret ghp_1234567890abcdefghijklmnopqrstuvwx", Stream: "stderr"},
			{Line: strings.Repeat("L", maxSandboxLogBytes+128), Stream: "stdout"},
		}
		obs := &fakeSandboxObserver{lines: lines}
		client, _, closeFn := newSandboxObserverTestServer(t, obs, 0)
		defer closeFn()

		st, err := client.StreamRunSandboxLogs(ctx, connect.NewRequest(&convergev1.StreamRunSandboxLogsRequest{
			WorkflowId: "wf-us-1",
			TailLines:  9999,
		}))
		if err != nil {
			t.Fatalf("StreamRunSandboxLogs open err: %v", err)
		}
		var msgs []*convergev1.StreamRunSandboxLogsResponse
		for st.Receive() {
			msgs = append(msgs, st.Msg())
		}
		if err := st.Err(); err != nil {
			t.Fatalf("stream err: %v", err)
		}
		if obs.lastTail != maxSandboxTailLines {
			t.Fatalf("lastTail = %d, want %d", obs.lastTail, maxSandboxTailLines)
		}
		if len(msgs) != 3 {
			t.Fatalf("got %d msgs, want 3", len(msgs))
		}
		if msgs[0].GetLine() != "ok line" {
			t.Fatalf("msg[0] = %q", msgs[0].GetLine())
		}
		if msgs[1].GetLine() != redactedSandboxText {
			t.Fatalf("msg[1] not redacted: %q", msgs[1].GetLine())
		}
		if !msgs[2].GetTruncated() {
			t.Fatal("expected msg[2] Truncated=true")
		}
		total := len(msgs[0].GetLine()) + len(msgs[1].GetLine()) + len(msgs[2].GetLine())
		if total > maxSandboxLogBytes {
			t.Fatalf("total bytes %d exceeded cap %d", total, maxSandboxLogBytes)
		}
		if obs.cleanupCalls.Load() != 1 {
			t.Fatalf("cleanupCalls = %d, want 1", obs.cleanupCalls.Load())
		}

		// Default tail clamping when <= 0.
		stDefault, err := client.StreamRunSandboxLogs(ctx, connect.NewRequest(&convergev1.StreamRunSandboxLogsRequest{
			WorkflowId: "wf-us-1",
			TailLines:  0,
		}))
		if err != nil {
			t.Fatalf("default tail err: %v", err)
		}
		for stDefault.Receive() {
		}
		if obs.lastTail != defaultSandboxTailLines {
			t.Fatalf("default lastTail = %d, want %d", obs.lastTail, defaultSandboxTailLines)
		}
	})

	t.Run("heartbeat emission on idle follow stream", func(t *testing.T) {
		obs := &fakeSandboxObserver{holdOpen: true}
		client, _, closeFn := newSandboxObserverTestServer(t, obs, 25*time.Millisecond)
		defer closeFn()

		streamCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		st, err := client.StreamRunSandboxLogs(streamCtx, connect.NewRequest(&convergev1.StreamRunSandboxLogsRequest{
			WorkflowId: "wf-us-1",
			Follow:     true,
		}))
		if err != nil {
			t.Fatalf("open err: %v", err)
		}
		if !st.Receive() {
			t.Fatalf("expected heartbeat frame, err=%v", st.Err())
		}
		if !st.Msg().GetHeartbeat() {
			t.Fatalf("expected Heartbeat=true, got %+v", st.Msg())
		}
		cancel()
	})
}
