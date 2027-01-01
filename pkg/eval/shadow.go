// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package eval

import (
	"context"
	"fmt"
	"math"
	"slices"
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
	MaxAttempts        int
	HoldoutBaseURL     string
	HoldoutScenarios   []holdout.Scenario
	ReferenceDiffLines int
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
	DurationMs     func(res converge.SandboxResult) int64
	ChangedLines   func(res converge.SandboxResult) int
}

// ShadowOutcome captures per-ticket offline replay results and telemetry.
type ShadowOutcome struct {
	TicketID           string                 `json:"ticketId"`
	RepoPath           string                 `json:"repoPath"`
	Passed             bool                   `json:"passed"`
	FirstAttemptPassed bool                   `json:"firstAttemptPassed,omitempty"`
	Attempts           int                    `json:"attempts"`
	CacheReadRatio     float64                `json:"cacheReadRatio"`
	SpendCentsUSD      int                    `json:"spendCentsUsd"`
	DurationMs         int64                  `json:"durationMs,omitempty"`
	ChangedLines       int                    `json:"changedLines,omitempty"`
	ReferenceDiffLines int                    `json:"referenceDiffLines,omitempty"`
	HoldoutPassed      bool                   `json:"holdoutPassed"`
	ReviewVerdict      converge.ReviewVerdict `json:"reviewVerdict,omitempty"`
	Error              string                 `json:"error,omitempty"`
}

// ShadowScorecard aggregates offline shadow replay baselines across historical tickets.
//
// FirstAttemptPassRate and CostPerGreenCentsUSD are pointers so missing evidence (nil)
// is distinguishable from a measured zero value (&0.0) in JSON and scorecard comparisons.
// MedianDiffRatio is computed exclusively across passing tickets with a positive
// ReferenceDiffLines and a ChangedLines callback configured.
type ShadowScorecard struct {
	Total                int             `json:"total"`
	Passed               int             `json:"passed"`
	Failed               int             `json:"failed"`
	PassRate             float64         `json:"passRate"`
	FirstAttemptPassRate *float64        `json:"firstAttemptPassRate,omitempty"`
	AvgAttempts          float64         `json:"avgAttempts"`
	AvgCacheReadRatio    float64         `json:"avgCacheReadRatio"`
	TotalSpendCentsUSD   int             `json:"totalSpendCentsUsd"`
	CostPerGreenCentsUSD *float64        `json:"costPerGreenCentsUsd,omitempty"`
	WallClockP50Ms       int64           `json:"wallClockP50Ms,omitempty"`
	WallClockP90Ms       int64           `json:"wallClockP90Ms,omitempty"`
	MedianDiffRatio      float64         `json:"medianDiffRatio,omitempty"`
	Outcomes             []ShadowOutcome `json:"outcomes,omitempty"`
}

func float64Ptr(v float64) *float64 {
	return &v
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
	var firstAttemptPassed int
	var sumCacheRatio float64
	var cacheSamples int
	var durationSamples []int64
	var diffRatioSamples []float64

	for _, tk := range tickets {
		if ctx.Err() != nil {
			break
		}
		out := runShadowTicket(ctx, tk, cfg)
		card.Outcomes = append(card.Outcomes, out)
		totalAttempts += out.Attempts
		card.TotalSpendCentsUSD += out.SpendCentsUSD
		if cfg.CacheReadRatio != nil {
			sumCacheRatio += out.CacheReadRatio
			cacheSamples++
		}
		if out.DurationMs > 0 {
			durationSamples = append(durationSamples, out.DurationMs)
		}
		if out.Passed && cfg.ChangedLines != nil && out.ReferenceDiffLines > 0 {
			diffRatioSamples = append(diffRatioSamples, float64(out.ChangedLines)/float64(out.ReferenceDiffLines))
		}
		if out.Passed {
			card.Passed++
			if out.FirstAttemptPassed {
				firstAttemptPassed++
			}
		} else {
			card.Failed++
		}
	}

	card.PassRate = float64(card.Passed) / float64(card.Total)
	card.FirstAttemptPassRate = float64Ptr(float64(firstAttemptPassed) / float64(card.Total))
	card.AvgAttempts = float64(totalAttempts) / float64(card.Total)
	if cacheSamples > 0 {
		card.AvgCacheReadRatio = sumCacheRatio / float64(cacheSamples)
	}
	if card.Passed > 0 && cfg.SpendCents != nil {
		card.CostPerGreenCentsUSD = float64Ptr(float64(card.TotalSpendCentsUSD) / float64(card.Passed))
	}
	if len(durationSamples) > 0 {
		card.WallClockP50Ms = percentileInt64(durationSamples, 50)
		card.WallClockP90Ms = percentileInt64(durationSamples, 90)
	}
	if len(diffRatioSamples) > 0 {
		card.MedianDiffRatio = medianFloat64(diffRatioSamples)
	}
	return card
}

func runShadowTicket(ctx context.Context, tk ShadowTicket, cfg ShadowConfig) ShadowOutcome {
	out := ShadowOutcome{
		TicketID:           tk.ID,
		RepoPath:           tk.RepoPath,
		ReferenceDiffLines: tk.ReferenceDiffLines,
		HoldoutPassed:      true,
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
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			out.Error = ctx.Err().Error()
			out.HoldoutPassed = false
			break
		}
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
		if cfg.DurationMs != nil {
			out.DurationMs += cfg.DurationMs(res)
		}
		if cfg.ChangedLines != nil {
			out.ChangedLines = cfg.ChangedLines(res)
		}
		if err != nil || res.ExitCode != 0 {
			if err != nil && ctx.Err() != nil {
				lastErr = ctx.Err()
				out.Error = ctx.Err().Error()
				out.HoldoutPassed = false
				break
			}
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
		out.FirstAttemptPassed = attempt == 1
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

// percentileInt64 computes the nearest-rank percentile for p in (0, 100].
func percentileInt64(samples []int64, p float64) int64 {
	if len(samples) == 0 {
		return 0
	}
	sorted := slices.Clone(samples)
	slices.Sort(sorted)
	rank := int(math.Ceil(p / 100.0 * float64(len(sorted))))
	if rank < 1 {
		rank = 1
	}
	if rank > len(sorted) {
		rank = len(sorted)
	}
	return sorted[rank-1]
}

func medianFloat64(samples []float64) float64 {
	if len(samples) == 0 {
		return 0
	}
	sorted := slices.Clone(samples)
	slices.Sort(sorted)
	mid := len(sorted) / 2
	if len(sorted)%2 == 1 {
		return sorted[mid]
	}
	return (sorted[mid-1] + sorted[mid]) / 2.0
}
