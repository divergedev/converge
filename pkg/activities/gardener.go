package activities

import (
	"context"
	"strings"
)

// GardenerLabel is the secondary VCS label applied alongside the configured bot label
// on every EntropyGardenerWorkflow merge/pull request.
const GardenerLabel = "converge::gardener"

// FlakeCandidate represents one deterministically identified flaky test eligible for
// root-cause repair or time-boxed metadata quarantine.
type FlakeCandidate struct {
	RepoPath     string `json:"repoPath"`
	TestID       string `json:"testId"`
	TestSuite    string `json:"testSuite,omitempty"`
	FlakeRateBps int    `json:"flakeRateBps"`
	SampleCount  int    `json:"sampleCount"`
	SameSHACount int    `json:"sameShaCount,omitempty"`
}

// DetectFlakesRequest configures a read-only flake detection scan for a team.
type DetectFlakesRequest struct {
	Team         string `json:"team"`
	DataRegion   string `json:"dataRegion,omitempty"`
	LookbackDays int    `json:"lookbackDays,omitempty"`
	MinSamples   int    `json:"minSamples,omitempty"`
}

// FlakeDetector discovers flaky tests from CI test-outcome telemetry.
type FlakeDetector interface {
	DetectFlakes(ctx context.Context, req DetectFlakesRequest) ([]FlakeCandidate, error)
}

// CountOpenGardenerMRsRequest counts open gardener MRs for a team.
type CountOpenGardenerMRsRequest struct {
	Team     string `json:"team"`
	BotLabel string `json:"botLabel,omitempty"`
}

// GardenerMRCounter counts open gardener-labeled MRs (stamped with both bot label and converge::gardener).
type GardenerMRCounter interface {
	CountOpenGardenerMRs(ctx context.Context, team string) (int, error)
}

// GetGardenerAcceptanceStatsRequest queries historical acceptance/rejection counts for a team's gardener MRs.
type GetGardenerAcceptanceStatsRequest struct {
	Team         string `json:"team"`
	LookbackDays int    `json:"lookbackDays,omitempty"`
}

// GardenerAcceptanceStats tracks pure-integer gardener MR acceptance outcomes.
type GardenerAcceptanceStats struct {
	Accepted int `json:"accepted"`
	Rejected int `json:"rejected"`
}

// GardenerStatsProvider supplies historical acceptance/rejection counts for gardener governance.
type GardenerStatsProvider interface {
	GetGardenerAcceptanceStats(ctx context.Context, req GetGardenerAcceptanceStatsRequest) (GardenerAcceptanceStats, error)
}

// DetectFlakes returns flaky test candidates for req.Team (empty when FlakeDetector is unconfigured).
func (a *Activities) DetectFlakes(ctx context.Context, req DetectFlakesRequest) ([]FlakeCandidate, error) {
	if a == nil || a.FlakeDetector == nil {
		return nil, nil
	}
	return a.FlakeDetector.DetectFlakes(ctx, req)
}

// CountOpenGardenerMRs returns the count of open gardener MRs for req.Team.
// Falls back to a.VCS.(GardenerMRCounter) when a.GardenerMRCounter is unset.
func (a *Activities) CountOpenGardenerMRs(ctx context.Context, req CountOpenGardenerMRsRequest) (int, error) {
	if a == nil {
		return 0, nil
	}
	counter := a.GardenerMRCounter
	if counter == nil {
		if c, ok := a.VCS.(GardenerMRCounter); ok {
			counter = c
		}
	}
	if counter == nil {
		return 0, nil
	}
	return counter.CountOpenGardenerMRs(ctx, strings.TrimSpace(req.Team))
}

// GetGardenerAcceptanceStats returns historical accepted/rejected gardener MR counts for req.Team.
func (a *Activities) GetGardenerAcceptanceStats(ctx context.Context, req GetGardenerAcceptanceStatsRequest) (GardenerAcceptanceStats, error) {
	if a == nil || a.GardenerStatsProvider == nil {
		return GardenerAcceptanceStats{}, nil
	}
	return a.GardenerStatsProvider.GetGardenerAcceptanceStats(ctx, req)
}
