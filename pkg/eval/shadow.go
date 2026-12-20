// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package eval

import (
	"context"
	"fmt"
	"strings"

	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/holdout"
)

// ShadowTicket captures a historical ticket replayed offline with zero VCS writes.
type ShadowTicket struct {
	ID               string
	RepoPath         string
	BaseSHA          string
	Order            converge.WorkOrder
	Command          string
	Model            string
	MaxAttempts      int
	HoldoutBaseURL   string
	HoldoutScenarios []holdout.Scenario
}

// ShadowConfig supplies offline replay executors. It intentionally omits any VCSProvider
// so shadow evaluations are statically incapable of mutating remote repositories.
type ShadowConfig struct {
	Sandbox        converge.SandboxExecutor
	Holdout        *holdout.Runner
	Judge          func(ctx context.Context, ticket ShadowTicket, res converge.SandboxResult) (converge.ReviewDecision, error)
	MaxAttempts    int
	CacheReadRatio func(res converge.SandboxResult) float64
	SpendCents     func(res converge.SandboxResult) int
}

// ShadowOutcome captures per-ticket offline replay results and telemetry.
type ShadowOutcome struct {
	TicketID       string                 `json:"ticketId"`
	RepoPath       string                 `json:"repoPath"`
	Passed         bool                   `json:"passed"`
	Attempts       int                    `json:"attempts"`
	CacheReadRatio float64                `json:"cacheReadRatio"`
	SpendCentsUSD  int                    `json:"spendCentsUsd"`
	HoldoutPassed  bool                   `json:"holdoutPassed"`
	ReviewVerdict  converge.ReviewVerdict `json:"reviewVerdict,omitempty"`
	Error          string                 `json:"error,omitempty"`
}

// ShadowScorecard aggregates offline shadow replay baselines across historical tickets.
type ShadowScorecard struct {
	Total             int             `json:"total"`
	Passed            int             `json:"passed"`
	Failed            int             `json:"failed"`
	PassRate          float64         `json:"passRate"`
	AvgAttempts       float64         `json:"avgAttempts"`
	AvgCacheReadRatio float64         `json:"avgCacheReadRatio"`
	TotalSpendCentsUSD int            `json:"totalSpendCentsUsd"`
	Outcomes          []ShadowOutcome `json:"outcomes,omitempty"`
}

// RunShadowReplay executes tickets sequentially against cfg.Sandbox with zero VCS writes,
// optionally verifying out-of-repo holdout scenarios and an independent judge callback.
func RunShadowReplay(ctx context.Context, tickets []ShadowTicket, cfg ShadowConfig) ShadowScorecard {
	var card ShadowScorecard
	card.Total = len(tickets)
	if len(tickets) == 0 {
		return card
	}

	var totalAttempts int
	var sumCacheRatio float64
	var cacheSamples int

	for _, tk := range tickets {
		out := runShadowTicket(ctx, tk, cfg)
		card.Outcomes = append(card.Outcomes, out)
		totalAttempts += out.Attempts
		card.TotalSpendCentsUSD += out.SpendCentsUSD
		if cfg.CacheReadRatio != nil {
			sumCacheRatio += out.CacheReadRatio
			cacheSamples++
		}
		if out.Passed {
			card.Passed++
		} else {
			card.Failed++
		}
	}

	card.PassRate = float64(card.Passed) / float64(card.Total)
	card.AvgAttempts = float64(totalAttempts) / float64(card.Total)
	if cacheSamples > 0 {
		card.AvgCacheReadRatio = sumCacheRatio / float64(cacheSamples)
	}
	return card
}

func runShadowTicket(ctx context.Context, tk ShadowTicket, cfg ShadowConfig) ShadowOutcome {
	out := ShadowOutcome{
		TicketID:      tk.ID,
		RepoPath:      tk.RepoPath,
		HoldoutPassed: true,
	}
	if cfg.Sandbox == nil {
		out.Error = "shadow sandbox executor not configured"
		out.HoldoutPassed = false
		return out
	}

	maxAttempts := tk.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = cfg.MaxAttempts
	}
	if maxAttempts <= 0 {
		maxAttempts = 1
	}

	runID := strings.TrimSpace(tk.Order.RunID)
	if runID == "" {
		runID = "shadow-" + strings.TrimSpace(tk.ID)
	}

	var lastRes converge.SandboxResult
	var lastErr error
	var ratioSum float64
	var ratioCount int

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		out.Attempts = attempt
		req := converge.SandboxRequest{
			RunID:       runID,
			Attempt:     attempt,
			DispatchSeq: attempt,
			RepoPath:    tk.RepoPath,
			BaseSHA:     tk.BaseSHA,
			Driver:      tk.Order.Driver,
			Model:       tk.Model,
			Command:     tk.Command,
			Priority:    tk.Order.Priority,
		}
		res, err := cfg.Sandbox.Execute(ctx, req)
		lastRes = res
		lastErr = err
		if cfg.SpendCents != nil {
			out.SpendCentsUSD += cfg.SpendCents(res)
		}
		if cfg.CacheReadRatio != nil {
			ratioSum += cfg.CacheReadRatio(res)
			ratioCount++
		}
		if err != nil || res.ExitCode != 0 {
			continue
		}

		// Holdout verification (optional).
		holdoutOK := true
		if strings.TrimSpace(tk.HoldoutBaseURL) != "" {
			var runner *holdout.Runner
			if len(tk.HoldoutScenarios) > 0 {
				runner = &holdout.Runner{Scenarios: tk.HoldoutScenarios}
				if cfg.Holdout != nil && cfg.Holdout.Client != nil {
					runner.Client = cfg.Holdout.Client
				}
			} else if cfg.Holdout != nil && len(cfg.Holdout.Scenarios) > 0 {
				runner = cfg.Holdout
			}
			if runner != nil {
				hRes, hErr := runner.Verify(ctx, tk.HoldoutBaseURL, tk.RepoPath)
				if hErr != nil {
					lastErr = fmt.Errorf("holdout verify: %w", hErr)
					holdoutOK = false
				} else if !hRes.Passed {
					lastErr = fmt.Errorf("holdout failed (%d/%d scenarios)", hRes.Failed, hRes.Executed)
					holdoutOK = false
				}
			}
		}
		out.HoldoutPassed = holdoutOK
		if !holdoutOK {
			continue
		}

		// Judge verification (optional).
		if cfg.Judge != nil {
			dec, jErr := cfg.Judge(ctx, tk, res)
			if jErr != nil {
				lastErr = fmt.Errorf("judge review: %w", jErr)
				continue
			}
			out.ReviewVerdict = dec.Verdict
			if dec.Verdict != converge.VerdictApproved {
				lastErr = fmt.Errorf("judge verdict %s", dec.Verdict)
				continue
			}
		}

		out.Passed = true
		lastErr = nil
		break
	}

	if ratioCount > 0 {
		out.CacheReadRatio = ratioSum / float64(ratioCount)
	}
	if !out.Passed && lastErr != nil {
		out.Error = lastErr.Error()
	} else if !out.Passed && lastRes.ExitCode != 0 {
		out.Error = fmt.Sprintf("sandbox exited with code %d", lastRes.ExitCode)
	}
	return out
}
