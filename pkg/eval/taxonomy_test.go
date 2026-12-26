// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package eval

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFailureBucketIsValid(t *testing.T) {
	require.True(t, FailureBucketContextGap.IsValid())
	require.True(t, FailureBucketToolEnvFlake.IsValid())
	require.True(t, FailureBucketSpecAmbiguity.IsValid())
	require.True(t, FailureBucketModelReasoningError.IsValid())
	require.False(t, FailureBucket("unknown").IsValid())
	require.False(t, FailureBucket("").IsValid())
}

func TestClassifyFailure(t *testing.T) {
	cases := []struct {
		name   string
		sample FailureSample
		want   FailureBucket
	}{
		{
			name:   "exact reason code context_gap",
			sample: FailureSample{ReasonCode: "context_gap", ErrorSignature: "timeout waiting for input"},
			want:   FailureBucketContextGap,
		},
		{
			name:   "exact reason code spec_ambiguity",
			sample: FailureSample{ReasonCode: "SPEC_AMBIGUITY", ErrorSignature: "no such file"},
			want:   FailureBucketSpecAmbiguity,
		},
		{
			name:   "exact reason code tool_env_flake",
			sample: FailureSample{ReasonCode: "tool_env_flake", ErrorSignature: "undefined: Foo"},
			want:   FailureBucketToolEnvFlake,
		},
		{
			name:   "exact reason code model_reasoning_error",
			sample: FailureSample{ReasonCode: "model_reasoning_error", ErrorSignature: "rate limit 429"},
			want:   FailureBucketModelReasoningError,
		},
		{
			name:   "reason code falls through to error signature timeout",
			sample: FailureSample{ReasonCode: "tool_failed", ErrorSignature: "context deadline exceeded talking to registry"},
			want:   FailureBucketToolEnvFlake,
		},
		{
			name:   "http 503 classified as tool env flake",
			sample: FailureSample{ToolName: "pkg-fetch", ErrorSignature: "upstream returned status 503"},
			want:   FailureBucketToolEnvFlake,
		},
		{
			name:   "word boundary prevents false match on 5030",
			sample: FailureSample{ErrorSignature: "assertion failed: got 5030 want 5031"},
			want:   FailureBucketModelReasoningError,
		},
		{
			name:   "word boundary prevents false match on sizeof",
			sample: FailureSample{ErrorSignature: "wrong sizeof buffer calculation"},
			want:   FailureBucketModelReasoningError,
		},
		{
			name:   "missing symbol classified as context gap",
			sample: FailureSample{ToolName: "go-build", ErrorSignature: "undefined: NewHandler"},
			want:   FailureBucketContextGap,
		},
		{
			name:   "truncated diff classified as context gap",
			sample: FailureSample{ReasonCode: "review_diff_truncated"},
			want:   FailureBucketContextGap,
		},
		{
			name:   "ambiguous acceptance criteria classified as spec ambiguity",
			sample: FailureSample{Outcome: "blocked", ErrorSignature: "acceptance criteria are unclear for empty input"},
			want:   FailureBucketSpecAmbiguity,
		},
		{
			name:   "tool flake takes precedence over context gap in free text",
			sample: FailureSample{ErrorSignature: "no such file after sandbox timeout"},
			want:   FailureBucketToolEnvFlake,
		},
		{
			name:   "spec ambiguity takes precedence over context gap in free text",
			sample: FailureSample{ErrorSignature: "missing doc because requirement is ambiguous"},
			want:   FailureBucketSpecAmbiguity,
		},
		{
			name:   "default fallback is model reasoning error",
			sample: FailureSample{ToolName: "go-test", ErrorSignature: "expected 42, got 41"},
			want:   FailureBucketModelReasoningError,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, ClassifyFailure(tc.sample))
		})
	}
}

func TestBuildFailureTaxonomy_EmptyAndNegativeTopN(t *testing.T) {
	_, err := BuildFailureTaxonomy(nil, -1)
	require.True(t, errors.Is(err, ErrInvalidTaxonomyTopN))

	report, err := BuildFailureTaxonomy(nil, 0)
	require.NoError(t, err)
	require.Equal(t, 0, report.TotalSamples)
	require.Len(t, report.Buckets, 4)
	for _, b := range report.Buckets {
		require.True(t, b.Bucket.IsValid())
		require.Equal(t, 0, b.Count)
		require.Equal(t, 0.0, b.Percentage)
		require.Empty(t, b.TopSignatures)
		require.Empty(t, b.Recommendation)
	}
}

func TestBuildFailureTaxonomy_CountsPercentagesOrderAndDLPRedaction(t *testing.T) {
	secretToken := "ghp_" + "AbCdEf1234567890"
	secretEmail := "operator@example.com"

	samples := []FailureSample{
		{RunID: "r1", ErrorSignature: "undefined: Alpha"},
		{RunID: "r2", ErrorSignature: "undefined: Beta"},
		{RunID: "r3", ErrorSignature: "undefined: Alpha"},
		{RunID: "r4", ErrorSignature: "context deadline exceeded"},
		{RunID: "r5", ErrorSignature: "auth failed with token " + secretToken},
		{RunID: "r6", ErrorSignature: "auth failed for " + secretEmail + " with " + secretToken},
		{RunID: "r7", ErrorSignature: "expected true got false"},
		{RunID: "r8", ErrorSignature: "   "},
	}

	report, err := BuildFailureTaxonomy(samples, 2)
	require.NoError(t, err)
	require.Equal(t, 8, report.TotalSamples)
	require.Len(t, report.Buckets, 4)

	byBucket := make(map[FailureBucket]FailureBucketSummary, len(report.Buckets))
	for _, b := range report.Buckets {
		byBucket[b.Bucket] = b
	}

	// Deterministic bucket ordering.
	require.Equal(t, FailureBucketContextGap, report.Buckets[0].Bucket)
	require.Equal(t, FailureBucketToolEnvFlake, report.Buckets[1].Bucket)
	require.Equal(t, FailureBucketSpecAmbiguity, report.Buckets[2].Bucket)
	require.Equal(t, FailureBucketModelReasoningError, report.Buckets[3].Bucket)

	// context_gap: 3 samples (37.5%), top signatures sorted count desc, sig asc.
	cg := byBucket[FailureBucketContextGap]
	require.Equal(t, 3, cg.Count)
	require.InDelta(t, 37.5, cg.Percentage, 1e-9)
	require.NotEmpty(t, cg.Recommendation)
	require.Equal(t, []FailureSignatureCount{
		{Signature: "undefined: Alpha", Count: 2},
		{Signature: "undefined: Beta", Count: 1},
	}, cg.TopSignatures)

	// tool_env_flake: 1 sample (12.5%).
	tf := byBucket[FailureBucketToolEnvFlake]
	require.Equal(t, 1, tf.Count)
	require.InDelta(t, 12.5, tf.Percentage, 1e-9)
	require.NotEmpty(t, tf.Recommendation)
	require.Equal(t, []FailureSignatureCount{
		{Signature: "context deadline exceeded", Count: 1},
	}, tf.TopSignatures)

	// spec_ambiguity: 0 samples, no recommendation.
	sa := byBucket[FailureBucketSpecAmbiguity]
	require.Equal(t, 0, sa.Count)
	require.Equal(t, 0.0, sa.Percentage)
	require.Empty(t, sa.Recommendation)
	require.Empty(t, sa.TopSignatures)

	// model_reasoning_error: 4 samples (50%), DLP-scrubbed signatures capped to topN=2.
	mr := byBucket[FailureBucketModelReasoningError]
	require.Equal(t, 4, mr.Count)
	require.InDelta(t, 50.0, mr.Percentage, 1e-9)
	require.NotEmpty(t, mr.Recommendation)
	require.Len(t, mr.TopSignatures, 2)
	for _, sc := range mr.TopSignatures {
		require.NotContains(t, sc.Signature, secretToken)
		require.NotContains(t, sc.Signature, secretEmail)
	}
	// Tie-breaking is lexicographical ascending on Signature.
	require.Less(t, mr.TopSignatures[0].Signature, mr.TopSignatures[1].Signature)
	require.True(t,
		strings.Contains(mr.TopSignatures[0].Signature, "[REDACTED: ") ||
			strings.Contains(mr.TopSignatures[1].Signature, "[REDACTED: "),
		"expected redacted placeholder in top signatures: %+v", mr.TopSignatures,
	)

	// Verify multi-hit redaction format explicitly.
	singleReport, err := BuildFailureTaxonomy([]FailureSample{
		{RunID: "s1", ErrorSignature: "email=" + secretEmail + " token=" + secretToken},
	}, 0)
	require.NoError(t, err)
	require.Equal(t, []FailureSignatureCount{
		{Signature: "[REDACTED: pii_email_pattern,secret_token_pattern]", Count: 1},
	}, singleReport.Buckets[3].TopSignatures)
}

func TestClassifyFailure_UnicodeWordBoundaries(t *testing.T) {
	// Em dash is Unicode punctuation, not a word character: "503—upstream" must match 503.
	require.Equal(t, FailureBucketToolEnvFlake, ClassifyFailure(FailureSample{
		RunID:          "u1",
		ErrorSignature: "503\u2014upstream gateway timeout",
	}))
	// Accented letter adjacent to "503" is a word character: "café503" must NOT match standalone 503.
	require.Equal(t, FailureBucketModelReasoningError, ClassifyFailure(FailureSample{
		RunID:          "u2",
		ErrorSignature: "café503",
	}))
}
