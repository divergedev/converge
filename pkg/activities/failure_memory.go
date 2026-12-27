package activities

import (
	"context"
	"fmt"
	"strings"

	"go.temporal.io/sdk/temporal"

	"github.com/divergedev/converge/pkg/index"
)

// LookupFailureHintsRequest queries L2 failure memory for DLP-clean verified fix hints.
type LookupFailureHintsRequest struct {
	DataRegion        string `json:"dataRegion,omitempty"`
	RepoPath          string `json:"repoPath"`
	ArchetypeScope    string `json:"archetypeScope,omitempty"`
	ToolName          string `json:"toolName,omitempty"`
	RawDiagnostic     string `json:"rawDiagnostic"`
	LockfileMajorHash string `json:"lockfileMajorHash,omitempty"`
	MaxTokens         int    `json:"maxTokens,omitempty"`
}

// LookupFailureHintsResult carries bounded <historical_hint> blocks and matched memory IDs.
type LookupFailureHintsResult struct {
	HintsBlock        string   `json:"hintsBlock,omitempty"`
	MemoryIDs         []string `json:"memoryIds,omitempty"`
	NormalizedErrHash string   `json:"normalizedErrHash,omitempty"`
}

// RecordFailureMemoryOutcomeRequest updates retrieval / prevented-retry counters for matched memories.
type RecordFailureMemoryOutcomeRequest struct {
	DataRegion     string   `json:"dataRegion,omitempty"`
	MemoryIDs      []string `json:"memoryIds"`
	PreventedRetry bool     `json:"preventedRetry"`
}

func (a *Activities) resolveFailureMemoryRegion(requested string) (string, error) {
	req := strings.ToLower(strings.TrimSpace(requested))
	if a.Residency != nil {
		if pinned := strings.ToLower(strings.TrimSpace(a.Residency.CellRegion)); pinned != "" {
			if req != "" && req != pinned {
				return "", temporal.NewNonRetryableApplicationError(
					fmt.Sprintf("residency violation: failure memory region %q does not match pinned region %q", req, pinned),
					"ERR_RESIDENCY",
					nil,
				)
			}
			return pinned, nil
		}
	}
	return req, nil
}

// LookupFailureHints normalizes raw tool diagnostics and returns residency-pinned,
// DLP-clean <historical_hint> blocks for tail-only injection on attempt >= 2 retries.
func (a *Activities) LookupFailureHints(ctx context.Context, req LookupFailureHintsRequest) (LookupFailureHintsResult, error) {
	if a == nil || a.FailureMemory == nil || strings.TrimSpace(req.RawDiagnostic) == "" {
		return LookupFailureHintsResult{}, nil
	}
	region, err := a.resolveFailureMemoryRegion(req.DataRegion)
	if err != nil {
		return LookupFailureHintsResult{}, err
	}
	if region == "" {
		return LookupFailureHintsResult{}, nil
	}
	_, normHash := index.NormalizeErrorSignature(req.RawDiagnostic)
	if normHash == "" {
		return LookupFailureHintsResult{}, nil
	}
	toolName := strings.TrimSpace(req.ToolName)
	if toolName == "" {
		toolName = "ci"
	}
	lockfileHash := strings.TrimSpace(req.LockfileMajorHash)
	if lockfileHash == "" {
		lockfileHash = "default"
	}
	mems, err := a.FailureMemory.LookupFailureMemories(ctx, index.FailureMemoryQuery{
		DataRegion:        region,
		RepoScope:         strings.TrimSpace(req.RepoPath),
		ArchetypeScope:    strings.TrimSpace(req.ArchetypeScope),
		ToolName:          toolName,
		NormalizedErrHash: normHash,
		LockfileMajorHash: lockfileHash,
	})
	if err != nil {
		return LookupFailureHintsResult{}, err
	}
	if len(mems) == 0 {
		return LookupFailureHintsResult{NormalizedErrHash: normHash}, nil
	}
	hints := index.FormatHistoricalHints(mems, req.MaxTokens)
	if hints == "" {
		return LookupFailureHintsResult{NormalizedErrHash: normHash}, nil
	}
	ids := make([]string, 0, len(mems))
	seen := make(map[string]struct{}, len(mems))
	for _, m := range mems {
		id := strings.TrimSpace(m.MemoryID)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	return LookupFailureHintsResult{
		HintsBlock:        hints,
		MemoryIDs:         ids,
		NormalizedErrHash: normHash,
	}, nil
}

// RecordFailureMemoryOutcome updates retrieval and prevented_retry counters for each unique memory ID.
func (a *Activities) RecordFailureMemoryOutcome(ctx context.Context, req RecordFailureMemoryOutcomeRequest) error {
	if a == nil || a.FailureMemory == nil || len(req.MemoryIDs) == 0 {
		return nil
	}
	region, err := a.resolveFailureMemoryRegion(req.DataRegion)
	if err != nil {
		return err
	}
	if region == "" {
		return nil
	}
	seen := make(map[string]struct{}, len(req.MemoryIDs))
	var firstErr error
	for _, rawID := range req.MemoryIDs {
		id := strings.TrimSpace(rawID)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		if recErr := a.FailureMemory.RecordMemoryOutcome(ctx, region, id, req.PreventedRetry); recErr != nil && firstErr == nil {
			firstErr = recErr
		}
	}
	return firstErr
}
