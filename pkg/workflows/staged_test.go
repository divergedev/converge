// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package workflows

import (
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"go.temporal.io/sdk/testsuite"
)

func TestRebaseGuard(t *testing.T) {
	guard := NewRebaseGuard(2)
	require.True(t, guard.CanRebase(false))
	require.False(t, guard.CanRebase(true))

	guard.RecordRebase()
	require.True(t, guard.CanRebase(false))

	guard.RecordRebase()
	require.False(t, guard.CanRebase(false))
}

func TestStagedTaskWorkflow_Stage0MergedSkipsStage1(t *testing.T) {
	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	env.RegisterWorkflow(StagedTaskWorkflow)
	env.RegisterWorkflow(RepoTaskWorkflow)

	in := StagedTaskInput{
		Base:           baseTier0Order(),
		FallbackToLLM:  true,
		LLMDriver:      "claude",
		LLMModel:       "claude-sonnet-4-6",
		LLMBudgetCents: 250,
	}

	env.OnWorkflow(RepoTaskWorkflow, mock.Anything, mock.MatchedBy(func(arg RepoTaskInput) bool {
		return arg.CodemodOnly && arg.Order.RunID == "run-tier0-1-stage0"
	})).Return(RepoTaskResult{
		RunID:    "run-tier0-1-stage0",
		RepoPath: in.Base.RepoPath,
		Outcome:  "MERGED",
		ChangeID: "42",
	}, nil).Once()

	env.ExecuteWorkflow(StagedTaskWorkflow, in)
	require.True(t, env.IsWorkflowCompleted())
	require.NoError(t, env.GetWorkflowError())

	var res StagedTaskResult
	require.NoError(t, env.GetWorkflowResult(&res))
	require.Equal(t, 0, res.Stage)
	require.False(t, res.UsedLLM)
	require.False(t, res.Escalated)
	require.Nil(t, res.Stage1)
	require.Equal(t, "MERGED", res.Final.Outcome)
	env.AssertExpectations(t)
}

func TestStagedTaskWorkflow_Stage0FailureEscalatesToStage1(t *testing.T) {
	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	env.RegisterWorkflow(StagedTaskWorkflow)
	env.RegisterWorkflow(RepoTaskWorkflow)

	in := StagedTaskInput{
		Base:           baseTier0Order(),
		FallbackToLLM:  true,
		LLMDriver:      "claude",
		LLMModel:       "claude-sonnet-4-6",
		LLMBudgetCents: 250,
	}

	env.OnWorkflow(RepoTaskWorkflow, mock.Anything, mock.MatchedBy(func(arg RepoTaskInput) bool {
		return arg.CodemodOnly && arg.Order.RunID == "run-tier0-1-stage0"
	})).Return(RepoTaskResult{
		RunID:    "run-tier0-1-stage0",
		RepoPath: in.Base.RepoPath,
		Outcome:  "FAILED",
		Reason:   "codemod_no_match",
	}, nil).Once()

	env.OnWorkflow(RepoTaskWorkflow, mock.Anything, mock.MatchedBy(func(arg RepoTaskInput) bool {
		return !arg.CodemodOnly &&
			arg.Order.RunID == "run-tier0-1-stage1" &&
			arg.Order.Driver == "claude" &&
			arg.Model == "claude-sonnet-4-6" &&
			arg.Order.BudgetCentsUSD == 250
	})).Return(RepoTaskResult{
		RunID:    "run-tier0-1-stage1",
		RepoPath: in.Base.RepoPath,
		Outcome:  "ESCALATED",
		ChangeID: "43",
		Reason:   "escalated_for_review",
	}, nil).Once()

	env.ExecuteWorkflow(StagedTaskWorkflow, in)
	require.True(t, env.IsWorkflowCompleted())
	require.NoError(t, env.GetWorkflowError())

	var res StagedTaskResult
	require.NoError(t, env.GetWorkflowResult(&res))
	require.Equal(t, 1, res.Stage)
	require.True(t, res.UsedLLM)
	require.True(t, res.Escalated)
	require.NotNil(t, res.Stage1)
	require.Equal(t, "ESCALATED", res.Final.Outcome)
	env.AssertExpectations(t)
}

func TestStagedTaskWorkflow_PolicyBlockSkipsStage1(t *testing.T) {
	for _, reason := range []string{
		"high_assurance_excluded",
		"touched_protected_paths",
		"auto_merge_disabled_by_policy",
	} {
		t.Run(reason, func(t *testing.T) {
			var suite testsuite.WorkflowTestSuite
			env := suite.NewTestWorkflowEnvironment()
			env.RegisterWorkflow(StagedTaskWorkflow)
			env.RegisterWorkflow(RepoTaskWorkflow)

			in := StagedTaskInput{
				Base:           baseTier0Order(),
				FallbackToLLM:  true,
				LLMDriver:      "claude",
				LLMModel:       "claude-sonnet-4-6",
				LLMBudgetCents: 250,
			}

			env.OnWorkflow(RepoTaskWorkflow, mock.Anything, mock.MatchedBy(func(arg RepoTaskInput) bool {
				return arg.CodemodOnly && arg.Order.RunID == "run-tier0-1-stage0"
			})).Return(RepoTaskResult{
				RunID:    "run-tier0-1-stage0",
				RepoPath: in.Base.RepoPath,
				Outcome:  "ESCALATED",
				Reason:   reason,
			}, nil).Once()

			env.ExecuteWorkflow(StagedTaskWorkflow, in)
			require.True(t, env.IsWorkflowCompleted())
			require.NoError(t, env.GetWorkflowError())

			var res StagedTaskResult
			require.NoError(t, env.GetWorkflowResult(&res))
			require.Equal(t, 0, res.Stage)
			require.False(t, res.UsedLLM)
			require.False(t, res.Escalated)
			require.Nil(t, res.Stage1)
			require.Equal(t, reason, res.Final.Reason)
			env.AssertExpectations(t)
		})
	}
}
