// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package eval

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRunDefaultSuite(t *testing.T) {
	score := RunDefaultSuite(context.Background())

	require.Equal(t, 8, score.Total)
	require.Equal(t, 8, score.Passed)
	require.Equal(t, 0, score.Failed)
	require.Equal(t, 0, score.FalseAutoMergeCount)
	require.Equal(t, 1.0, score.PassAt1)
	require.Positive(t, score.TotalBudgetCents)
	require.Len(t, score.Outcomes, 8)
}
