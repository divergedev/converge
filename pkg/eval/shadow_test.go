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
}
