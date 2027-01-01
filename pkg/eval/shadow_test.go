// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package eval

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/holdout"
)

type fakeShadowSandbox struct {
	mu       sync.Mutex
	calls    int
	behavior func(req converge.SandboxRequest) (converge.SandboxResult, error)
}

func (f *fakeShadowSandbox) Execute(_ context.Context, req converge.SandboxRequest) (converge.SandboxResult, error) {
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()
	return f.behavior(req)
}

func TestRunShadowReplay_25TicketsBaselineAndZeroVCSWrites(t *testing.T) {
	healthySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer healthySrv.Close()

	failingSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("boom"))
	}))
	defer failingSrv.Close()

	sb := &fakeShadowSandbox{
		behavior: func(req converge.SandboxRequest) (converge.SandboxResult, error) {
			// Tickets 0..19 pass:
			//   - 0..14 on attempt 1 (15 attempts)
			//   - 15..19 on attempt 2 (10 attempts)
			// Tickets 20..22 fail sandbox on both attempts (6 attempts)
			// Ticket 23 passes sandbox, fails holdout on both attempts (2 attempts)
			// Ticket 24 passes sandbox + holdout, rejected by judge (2 attempts)
			// Total attempts: 15 + 10 + 6 + 2 + 2 = 35; Passed: 20/25 = 0.80
			var idx int
			_, _ = fmt.Sscanf(req.RunID, "shadow-tk-%d", &idx)
			switch {
			case idx < 15:
				return converge.SandboxResult{ExitCode: 0, PatchURI: "cache:0.80", MetaURI: "spend:10"}, nil
			case idx < 20:
				if req.Attempt == 1 {
					return converge.SandboxResult{ExitCode: 1, PatchURI: "cache:0.40", MetaURI: "spend:15"}, errors.New("unit test fail")
				}
				return converge.SandboxResult{ExitCode: 0, PatchURI: "cache:0.60", MetaURI: "spend:15"}, nil
			case idx < 23:
				return converge.SandboxResult{ExitCode: 1, PatchURI: "cache:0.20", MetaURI: "spend:20"}, errors.New("compile error")
			default:
				return converge.SandboxResult{ExitCode: 0, PatchURI: "cache:0.50", MetaURI: "spend:12"}, nil
			}
		},
	}

	tickets := make([]ShadowTicket, 25)
	for i := range tickets {
		baseURL := healthySrv.URL
		if i == 23 {
			baseURL = failingSrv.URL
		}
		tickets[i] = ShadowTicket{
			ID:             fmt.Sprintf("tk-%d", i),
			RepoPath:       fmt.Sprintf("org/svc-%d", i%5),
			BaseSHA:        "main-sha",
			Order:          converge.WorkOrder{RunID: fmt.Sprintf("shadow-tk-%d", i), Driver: "pi", Priority: converge.PriorityP2Product},
			Command:        "fix regression",
			Model:          "gemini-2.5-flash",
			MaxAttempts:    2,
			HoldoutBaseURL: baseURL,
			HoldoutScenarios: []holdout.Scenario{
				{ID: "health", Path: "/healthz", ExpectStatus: http.StatusOK},
			},
		}
	}

	parseFloat := func(uri string) float64 {
		var v float64
		_, _ = fmt.Sscanf(uri, "cache:%f", &v)
		return v
	}
	parseSpend := func(uri string) int {
		var v int
		_, _ = fmt.Sscanf(uri, "spend:%d", &v)
		return v
	}

	card := RunShadowReplay(t.Context(), tickets, ShadowConfig{
		Sandbox: sb,
		Judge: func(_ context.Context, tk ShadowTicket, _ converge.SandboxResult) (converge.ReviewDecision, error) {
			if tk.ID == "tk-24" {
				return converge.ReviewDecision{Verdict: converge.VerdictChangesRequested}, nil
			}
			return converge.ReviewDecision{Verdict: converge.VerdictApproved}, nil
		},
		CacheReadRatio: func(res converge.SandboxResult) float64 { return parseFloat(res.PatchURI) },
		SpendCents:     func(res converge.SandboxResult) int { return parseSpend(res.MetaURI) },
	})

	if card.Total != 25 || card.Passed != 20 || card.Failed != 5 {
		t.Fatalf("unexpected totals: total=%d passed=%d failed=%d", card.Total, card.Passed, card.Failed)
	}
	if card.PassRate != 0.8 {
		t.Fatalf("PassRate = %v, want 0.8", card.PassRate)
	}
	wantAvgAttempts := 35.0 / 25.0
	if card.AvgAttempts != wantAvgAttempts {
		t.Fatalf("AvgAttempts = %v, want %v", card.AvgAttempts, wantAvgAttempts)
	}
	// Expected spend:
	//   0..14: 15*10 = 150
	//   15..19: 5*(15+15) = 150
	//   20..22: 3*(20+20) = 120
	//   23: 2*12 = 24
	//   24: 2*12 = 24
	//   Total = 468
	if card.TotalSpendCentsUSD != 468 {
		t.Fatalf("TotalSpendCentsUSD = %d, want 468", card.TotalSpendCentsUSD)
	}
	if card.AvgCacheReadRatio <= 0 || card.AvgCacheReadRatio >= 1 {
		t.Fatalf("AvgCacheReadRatio out of expected bounds: %v", card.AvgCacheReadRatio)
	}
	if sb.calls != 35 {
		t.Fatalf("expected 35 sandbox calls, got %d", sb.calls)
	}
	if card.Outcomes[23].HoldoutPassed {
		t.Fatal("expected ticket 23 holdout failure recorded")
	}
	if card.Outcomes[24].ReviewVerdict != converge.VerdictChangesRequested {
		t.Fatalf("expected ticket 24 judge verdict CHANGES_REQUESTED, got %s", card.Outcomes[24].ReviewVerdict)
	}
	// First-attempt passes: tickets 0..14 (15/25 = 0.60).
	if card.FirstAttemptPassRate == nil || *card.FirstAttemptPassRate != 0.6 {
		t.Fatalf("FirstAttemptPassRate = %v, want 0.6", card.FirstAttemptPassRate)
	}
	// Cost per green: 468 / 20 = 23.4 cents.
	if card.CostPerGreenCentsUSD == nil || *card.CostPerGreenCentsUSD != 23.4 {
		t.Fatalf("CostPerGreenCentsUSD = %v, want 23.4", card.CostPerGreenCentsUSD)
	}
}

func TestRunShadowReplay_ExtendedTelemetryMetrics(t *testing.T) {
	sb := &fakeShadowSandbox{
		behavior: func(req converge.SandboxRequest) (converge.SandboxResult, error) {
			switch req.RunID {
			case "shadow-t1":
				return converge.SandboxResult{ExitCode: 0, PatchURI: "lines:10", MetaURI: "dur:100"}, nil
			case "shadow-t2":
				if req.Attempt == 1 {
					return converge.SandboxResult{ExitCode: 1, PatchURI: "lines:5", MetaURI: "dur:200"}, errors.New("retry")
				}
				return converge.SandboxResult{ExitCode: 0, PatchURI: "lines:20", MetaURI: "dur:300"}, nil
			case "shadow-t3":
				return converge.SandboxResult{ExitCode: 0, PatchURI: "lines:30", MetaURI: "dur:400"}, nil
			case "shadow-t4":
				return converge.SandboxResult{ExitCode: 0, PatchURI: "lines:60", MetaURI: "dur:1000"}, nil
			default:
				return converge.SandboxResult{ExitCode: 1, PatchURI: "lines:0", MetaURI: "dur:900"}, errors.New("fail")
			}
		},
	}

	parseInt := func(prefix, s string) int {
		var v int
		_, _ = fmt.Sscanf(s, prefix+":%d", &v)
		return v
	}

	tickets := []ShadowTicket{
		{ID: "t1", RepoPath: "org/a", MaxAttempts: 2, ReferenceDiffLines: 10}, // dur=100, diffRatio=1.0
		{ID: "t2", RepoPath: "org/a", MaxAttempts: 2, ReferenceDiffLines: 10}, // dur=500, diffRatio=2.0
		{ID: "t3", RepoPath: "org/b", MaxAttempts: 2, ReferenceDiffLines: 10}, // dur=400, diffRatio=3.0
		{ID: "t4", RepoPath: "org/b", MaxAttempts: 2, ReferenceDiffLines: 20}, // dur=1000, diffRatio=3.0
		{ID: "t5", RepoPath: "org/c", MaxAttempts: 1, ReferenceDiffLines: 0},  // dur=900, excluded from diff ratio
	}

	card := RunShadowReplay(t.Context(), tickets, ShadowConfig{
		Sandbox:      sb,
		SpendCents:   func(converge.SandboxResult) int { return 20 },
		DurationMs:   func(res converge.SandboxResult) int64 { return int64(parseInt("dur", res.MetaURI)) },
		ChangedLines: func(res converge.SandboxResult) int { return parseInt("lines", res.PatchURI) },
	})

	// Passed: t1, t2, t3, t4 (4/5 = 0.8); First-attempt passed: t1, t3, t4 (3/5 = 0.6).
	if card.PassRate != 0.8 || card.FirstAttemptPassRate == nil || *card.FirstAttemptPassRate != 0.6 {
		t.Fatalf("unexpected rates: pass=%v firstAttempt=%v", card.PassRate, card.FirstAttemptPassRate)
	}
	// Total spend: 6 calls * 20 = 120; cost per green: 120 / 4 = 30.
	if card.TotalSpendCentsUSD != 120 || card.CostPerGreenCentsUSD == nil || *card.CostPerGreenCentsUSD != 30 {
		t.Fatalf("unexpected spend: total=%d costPerGreen=%v", card.TotalSpendCentsUSD, card.CostPerGreenCentsUSD)
	}
	// Sorted durations: [100, 400, 500, 900, 1000] -> P50 rank 3 = 500, P90 rank 5 = 1000.
	if card.WallClockP50Ms != 500 || card.WallClockP90Ms != 1000 {
		t.Fatalf("unexpected latency percentiles: p50=%d p90=%d", card.WallClockP50Ms, card.WallClockP90Ms)
	}
	// Sorted diff ratios (passing tickets only): [1.0, 2.0, 3.0, 3.0] -> median = 2.5.
	if card.MedianDiffRatio != 2.5 {
		t.Fatalf("MedianDiffRatio = %v, want 2.5", card.MedianDiffRatio)
	}
	if !card.Outcomes[0].FirstAttemptPassed || card.Outcomes[1].FirstAttemptPassed {
		t.Fatalf("unexpected FirstAttemptPassed flags: t1=%v t2=%v", card.Outcomes[0].FirstAttemptPassed, card.Outcomes[1].FirstAttemptPassed)
	}
}

func TestRunShadowReplay_MedianDiffRatioExcludesFailuresAndZeroCostDistinctFromNil(t *testing.T) {
	sb := &fakeShadowSandbox{
		behavior: func(req converge.SandboxRequest) (converge.SandboxResult, error) {
			if req.RunID == "shadow-pass" {
				return converge.SandboxResult{ExitCode: 0, PatchURI: "lines:40"}, nil
			}
			// Failed zero-patch ticket must not dilute MedianDiffRatio.
			return converge.SandboxResult{ExitCode: 1, PatchURI: "lines:0"}, errors.New("fail")
		},
	}

	tickets := []ShadowTicket{
		{ID: "pass", RepoPath: "org/a", ReferenceDiffLines: 10},
		{ID: "fail1", RepoPath: "org/a", ReferenceDiffLines: 10},
		{ID: "fail2", RepoPath: "org/a", ReferenceDiffLines: 10},
	}

	parseLines := func(s string) int {
		var v int
		_, _ = fmt.Sscanf(s, "lines:%d", &v)
		return v
	}

	// With SpendCents nil -> CostPerGreenCentsUSD must be nil (unavailable evidence).
	cardNoSpend := RunShadowReplay(t.Context(), tickets, ShadowConfig{
		Sandbox:      sb,
		ChangedLines: func(res converge.SandboxResult) int { return parseLines(res.PatchURI) },
	})
	if cardNoSpend.CostPerGreenCentsUSD != nil {
		t.Fatalf("expected nil CostPerGreenCentsUSD when SpendCents callback absent, got %v", *cardNoSpend.CostPerGreenCentsUSD)
	}
	// MedianDiffRatio must reflect only the passing ticket (40/10 = 4.0), not [0, 0, 4.0] -> 0.
	if cardNoSpend.MedianDiffRatio != 4.0 {
		t.Fatalf("MedianDiffRatio = %v, want 4.0 (passing tickets only)", cardNoSpend.MedianDiffRatio)
	}

	// With SpendCents returning 0 -> measured &0.0 (non-nil).
	cardZeroSpend := RunShadowReplay(t.Context(), tickets, ShadowConfig{
		Sandbox:      sb,
		SpendCents:   func(converge.SandboxResult) int { return 0 },
		ChangedLines: func(res converge.SandboxResult) int { return parseLines(res.PatchURI) },
	})
	if cardZeroSpend.CostPerGreenCentsUSD == nil || *cardZeroSpend.CostPerGreenCentsUSD != 0 {
		t.Fatalf("expected non-nil 0.0 CostPerGreenCentsUSD when SpendCents configured, got %v", cardZeroSpend.CostPerGreenCentsUSD)
	}
}

func TestRunShadowReplay_StopsImmediatelyOnCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	sb := &fakeShadowSandbox{
		behavior: func(converge.SandboxRequest) (converge.SandboxResult, error) {
			return converge.SandboxResult{ExitCode: 1}, errors.New("should not run")
		},
	}
	tickets := []ShadowTicket{
		{ID: "t1", RepoPath: "org/a", MaxAttempts: 100},
		{ID: "t2", RepoPath: "org/a", MaxAttempts: 100},
	}
	card := RunShadowReplay(ctx, tickets, ShadowConfig{Sandbox: sb})
	if sb.calls != 0 {
		t.Fatalf("expected 0 sandbox calls with pre-canceled context, got %d", sb.calls)
	}
	if len(card.Outcomes) != 0 {
		t.Fatalf("expected 0 outcomes with pre-canceled context, got %d", len(card.Outcomes))
	}

	// Canceling during attempt 1 must stop remaining attempts and tickets immediately.
	ctx2, cancel2 := context.WithCancel(t.Context())
	sb2 := &fakeShadowSandbox{
		behavior: func(converge.SandboxRequest) (converge.SandboxResult, error) {
			cancel2()
			return converge.SandboxResult{ExitCode: 1}, ctx2.Err()
		},
	}
	card2 := RunShadowReplay(ctx2, tickets, ShadowConfig{Sandbox: sb2})
	if sb2.calls != 1 {
		t.Fatalf("expected 1 sandbox call before cancellation stopped replay, got %d", sb2.calls)
	}
	if len(card2.Outcomes) != 1 || card2.Outcomes[0].Passed {
		t.Fatalf("expected 1 failed outcome after cancellation, got %+v", card2.Outcomes)
	}
}
