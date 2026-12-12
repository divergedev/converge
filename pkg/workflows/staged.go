// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package workflows

import (
	"strings"

	"go.temporal.io/sdk/workflow"
)

// DefaultMaxRebases caps automated conflict-free rebases per change so a hot
// target branch cannot burn unbounded CI minutes.
const DefaultMaxRebases = 2

// RebaseGuard tracks and bounds automated rebases on a change request.
type RebaseGuard struct {
	MaxRebases int
	Rebases    int
}

// NewRebaseGuard constructs a RebaseGuard with a positive rebase cap.
func NewRebaseGuard(maxRebases int) RebaseGuard {
	if maxRebases <= 0 {
		maxRebases = DefaultMaxRebases
	}
	return RebaseGuard{MaxRebases: maxRebases}
}

// CanRebase reports whether another automated rebase is allowed given whether
// the VCS mergeability probe detected textual conflicts.
func (g RebaseGuard) CanRebase(hasConflict bool) bool {
	if hasConflict {
		return false
	}
	max := g.MaxRebases
	if max <= 0 {
		max = DefaultMaxRebases
	}
	return g.Rebases < max
}

// RecordRebase increments the recorded automated rebase count.
func (g *RebaseGuard) RecordRebase() {
	g.Rebases++
}

// StagedTaskInput configures a two-stage StagedTaskWorkflow execution:
// Stage 0 attempts a deterministic codemod run before optional Stage 1 LLM
// escalation.
type StagedTaskInput struct {
	Base           RepoTaskInput
	FallbackToLLM  bool
	LLMDriver      string
	LLMModel       string
	LLMBudgetCents int
}

// StagedTaskResult captures the outcome across Stage 0 and optional Stage 1.
type StagedTaskResult struct {
	Stage     int
	Stage0    RepoTaskResult
	Stage1    *RepoTaskResult
	Final     RepoTaskResult
	UsedLLM   bool
	Escalated bool
}

// StagedTaskWorkflow runs a deterministic Stage-0 codemod pass via
// RepoTaskWorkflow and only escalates to a budgeted Stage-1 LLM pass when
// Stage 0 fails or escalates for a non-policy reason.
func StagedTaskWorkflow(ctx workflow.Context, in StagedTaskInput) (StagedTaskResult, error) {
	baseID := workflow.GetInfo(ctx).WorkflowExecution.ID

	stage0In := in.Base
	stage0In.CodemodOnly = true
	stage0In.Order.RunID = in.Base.Order.RunID + "-stage0"

	stage0Ctx := workflow.WithChildOptions(ctx, workflow.ChildWorkflowOptions{
		WorkflowID: baseID + "/stage0",
	})
	var stage0Res RepoTaskResult
	if err := workflow.ExecuteChildWorkflow(stage0Ctx, RepoTaskWorkflow, stage0In).Get(stage0Ctx, &stage0Res); err != nil {
		return StagedTaskResult{
			Stage:  0,
			Stage0: stage0Res,
			Final:  stage0Res,
		}, err
	}

	switch stage0Res.Outcome {
	case "MERGED", "NOOP", "CANCELLED":
		return StagedTaskResult{
			Stage:  0,
			Stage0: stage0Res,
			Final:  stage0Res,
		}, nil
	}

	if !in.FallbackToLLM || isPolicyBlockReason(stage0Res.Reason) {
		return StagedTaskResult{
			Stage:  0,
			Stage0: stage0Res,
			Final:  stage0Res,
		}, nil
	}

	stage1In := in.Base
	stage1In.CodemodOnly = false
	stage1In.Order.RunID = in.Base.Order.RunID + "-stage1"
	if in.LLMDriver != "" {
		stage1In.Order.Driver = in.LLMDriver
	}
	if in.LLMModel != "" {
		stage1In.Model = in.LLMModel
	}
	if in.LLMBudgetCents > 0 {
		stage1In.Order.BudgetCentsUSD = in.LLMBudgetCents
	}

	stage1Ctx := workflow.WithChildOptions(ctx, workflow.ChildWorkflowOptions{
		WorkflowID: baseID + "/stage1",
	})
	var stage1Res RepoTaskResult
	if err := workflow.ExecuteChildWorkflow(stage1Ctx, RepoTaskWorkflow, stage1In).Get(stage1Ctx, &stage1Res); err != nil {
		return StagedTaskResult{
			Stage:     1,
			Stage0:    stage0Res,
			Stage1:    &stage1Res,
			Final:     stage1Res,
			UsedLLM:   true,
			Escalated: true,
		}, err
	}

	return StagedTaskResult{
		Stage:     1,
		Stage0:    stage0Res,
		Stage1:    &stage1Res,
		Final:     stage1Res,
		UsedLLM:   true,
		Escalated: true,
	}, nil
}

func isPolicyBlockReason(reason string) bool {
	switch strings.TrimSpace(reason) {
	case "high_assurance_excluded",
		"touched_protected_paths",
		"auto_merge_disabled_by_policy":
		return true
	default:
		return false
	}
}
