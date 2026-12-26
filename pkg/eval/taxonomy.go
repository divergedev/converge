// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package eval

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/divergedev/converge/internal/dlptext"
)

// DefaultTaxonomyTopN is the default number of top DLP-scrubbed signatures returned per bucket.
const DefaultTaxonomyTopN = 5

// ErrInvalidTaxonomyTopN is returned when BuildFailureTaxonomy receives a negative topN value.
var ErrInvalidTaxonomyTopN = errors.New("eval: topN must be non-negative")

// FailureBucket identifies a closed 4-bucket classification for agent or pipeline failures.
type FailureBucket string

const (
	// FailureBucketContextGap indicates missing, incomplete, stale, or truncated context.
	FailureBucketContextGap FailureBucket = "context_gap"
	// FailureBucketToolEnvFlake indicates transient infrastructure, network, sandbox, or tool instability.
	FailureBucketToolEnvFlake FailureBucket = "tool_env_flake"
	// FailureBucketSpecAmbiguity indicates unclear, underspecified, or conflicting requirements.
	FailureBucketSpecAmbiguity FailureBucket = "spec_ambiguity"
	// FailureBucketModelReasoningError indicates logic, implementation, compilation, or test-reasoning errors.
	FailureBucketModelReasoningError FailureBucket = "model_reasoning_error"
)

var allFailureBuckets = []FailureBucket{
	FailureBucketContextGap,
	FailureBucketToolEnvFlake,
	FailureBucketSpecAmbiguity,
	FailureBucketModelReasoningError,
}

// IsValid reports whether b is one of the 4 closed FailureBucket values.
func (b FailureBucket) IsValid() bool {
	switch b {
	case FailureBucketContextGap,
		FailureBucketToolEnvFlake,
		FailureBucketSpecAmbiguity,
		FailureBucketModelReasoningError:
		return true
	default:
		return false
	}
}

// FailureSample captures the minimal structured fields required to classify and aggregate a failure.
type FailureSample struct {
	RunID          string `json:"runId,omitempty"`
	RepoScope      string `json:"repoScope,omitempty"`
	ToolName       string `json:"toolName,omitempty"`
	ReasonCode     string `json:"reasonCode,omitempty"`
	ErrorSignature string `json:"errorSignature,omitempty"`
	Outcome        string `json:"outcome,omitempty"`
}

// FailureSignatureCount tracks occurrence counts for a single DLP-scrubbed error signature.
type FailureSignatureCount struct {
	Signature string `json:"signature"`
	Count     int    `json:"count"`
}

// FailureBucketSummary aggregates metrics, top scrubbed signatures, and remediation guidance for one bucket.
type FailureBucketSummary struct {
	Bucket         FailureBucket           `json:"bucket"`
	Count          int                     `json:"count"`
	Percentage     float64                 `json:"percentage"`
	TopSignatures  []FailureSignatureCount `json:"topSignatures,omitempty"`
	Recommendation string                  `json:"recommendation,omitempty"`
}

// FailureTaxonomyReport summarizes a deterministic 4-bucket failure breakdown across samples.
type FailureTaxonomyReport struct {
	TotalSamples int                    `json:"totalSamples"`
	Buckets      []FailureBucketSummary `json:"buckets"`
}

var (
	toolEnvFlakePhrases = []string{
		"tool_env_flake",
		"tool_flake",
		"env_flake",
		"tool_error",
		"infra_error",
		"infrastructure",
		"worker_lost",
		"runner_error",
		"timeout",
		"timed out",
		"deadline exceeded",
		"context deadline",
		"rate limit",
		"ratelimit",
		"throttl",
		"temporarily unavailable",
		"service unavailable",
		"unavailable",
		"connection reset",
		"connection refused",
		"econnreset",
		"econnrefused",
		"broken pipe",
		"network error",
		"network unreachable",
		"no space left",
		"enospc",
		"disk full",
		"out of memory",
		"sigkill",
		"exit code 137",
		"sandbox",
		"flaky",
		"flake",
		"transient",
		"permission denied",
		"unauthorized",
		"forbidden",
		"auth_failed",
		"credential",
		"cache miss",
		"registry error",
		"socket hang up",
		"bad gateway",
		"gateway timeout",
	}
	toolEnvFlakeWords = []string{
		"429", "502", "503", "504", "eof", "oom", "dns", "tls", "quota",
	}

	specAmbiguityPhrases = []string{
		"spec_ambiguity",
		"ambiguous",
		"ambiguity",
		"underspecified",
		"unclear",
		"contradict",
		"conflicting requirement",
		"missing acceptance",
		"missing criterion",
		"missing_criteria",
		"missing_spec",
		"invalid_spec",
		"needs_clarification",
		"clarification",
		"human_input",
		"product_decision",
		"policy_decision",
		"unspecified",
		"multiple interpretations",
		"acceptance criteria",
		"scope unclear",
	}
	specAmbiguityWords = []string{
		"tbd",
	}

	contextGapPhrases = []string{
		"context_gap",
		"missing_context",
		"insufficient_context",
		"no_context",
		"stale_context",
		"stale context",
		"stale_index",
		"stale index",
		"unindexed",
		"unknown_repo",
		"no such file",
		"file not found",
		"module not found",
		"package not found",
		"cannot find",
		"could not find",
		"unresolved import",
		"unknown symbol",
		"unknown package",
		"missing symbol",
		"missing dependency",
		"missing schema",
		"missing doc",
		"missing_file",
		"undefined:",
		"context truncated",
		"diff_truncated",
		"review_diff_truncated",
		"token limit",
		"context window",
	}
	contextGapWords = []string{
		"truncated",
	}

	bucketRecommendations = map[FailureBucket]string{
		FailureBucketContextGap:          "Enrich repository indexing, dependency manifests, and retrieval context before retrying; avoid truncating critical diffs or schema definitions.",
		FailureBucketToolEnvFlake:        "Stabilize sandbox/tool execution with bounded retries, jittered backoff, resource headroom, and health checks before attributing failures to agent logic.",
		FailureBucketSpecAmbiguity:       "Clarify acceptance criteria, invariants, and edge-case constraints in the work order specification before scheduling autonomous retries.",
		FailureBucketModelReasoningError: "Review failing traces and assertions, add targeted unit/regression coverage or L2 failure-memory hints, and tighten prompt verification steps.",
	}
)

// ClassifyFailure deterministically maps a FailureSample into one of the 4 closed FailureBucket values.
// Structured ReasonCode rules are evaluated before free-text ErrorSignature/Outcome/ToolName fields.
func ClassifyFailure(sample FailureSample) FailureBucket {
	reason := strings.ToLower(strings.TrimSpace(sample.ReasonCode))
	if reason != "" {
		switch FailureBucket(reason) {
		case FailureBucketContextGap,
			FailureBucketToolEnvFlake,
			FailureBucketSpecAmbiguity,
			FailureBucketModelReasoningError:
			return FailureBucket(reason)
		}
		if bucket, ok := classifyText(reason); ok {
			return bucket
		}
	}

	combined := strings.ToLower(strings.Join([]string{
		strings.TrimSpace(sample.ErrorSignature),
		strings.TrimSpace(sample.Outcome),
		strings.TrimSpace(sample.ToolName),
	}, " "))
	if bucket, ok := classifyText(combined); ok {
		return bucket
	}
	return FailureBucketModelReasoningError
}

func classifyText(lower string) (FailureBucket, bool) {
	if matchesAny(lower, toolEnvFlakePhrases, toolEnvFlakeWords) {
		return FailureBucketToolEnvFlake, true
	}
	if matchesAny(lower, specAmbiguityPhrases, specAmbiguityWords) {
		return FailureBucketSpecAmbiguity, true
	}
	if matchesAny(lower, contextGapPhrases, contextGapWords) {
		return FailureBucketContextGap, true
	}
	return "", false
}

func matchesAny(lower string, phrases, words []string) bool {
	for _, p := range phrases {
		if strings.Contains(lower, p) {
			return true
		}
	}
	for _, w := range words {
		if containsWord(lower, w) {
			return true
		}
	}
	return false
}

func containsWord(s, word string) bool {
	start := 0
	for {
		idx := strings.Index(s[start:], word)
		if idx < 0 {
			return false
		}
		pos := start + idx
		end := pos + len(word)
		leftOK := pos == 0
		if !leftOK {
			r, _ := utf8.DecodeLastRuneInString(s[:pos])
			leftOK = !isWordChar(r)
		}
		rightOK := end == len(s)
		if !rightOK {
			r, _ := utf8.DecodeRuneInString(s[end:])
			rightOK = !isWordChar(r)
		}
		if leftOK && rightOK {
			return true
		}
		start = pos + len(word)
	}
}

func isWordChar(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_'
}

func scrubFailureSignature(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if codes := dlptext.CheckText(trimmed); len(codes) > 0 {
		return "[REDACTED: " + strings.Join(codes, ",") + "]"
	}
	return trimmed
}

// BuildFailureTaxonomy classifies samples into the closed 4-bucket taxonomy, computing
// deterministic counts, percentages, top DLP-scrubbed signatures per bucket, and actionable
// recommendations for every non-zero bucket.
//
// Any signature that trips dlptext.CheckText is fail-closed redacted to "[REDACTED: <codes>]"
// without echoing raw sensitive content. When topN == 0, DefaultTaxonomyTopN is used.
func BuildFailureTaxonomy(samples []FailureSample, topN int) (FailureTaxonomyReport, error) {
	if topN < 0 {
		return FailureTaxonomyReport{}, fmt.Errorf("%w: got %d", ErrInvalidTaxonomyTopN, topN)
	}
	if topN == 0 {
		topN = DefaultTaxonomyTopN
	}

	counts := make(map[FailureBucket]int, len(allFailureBuckets))
	sigCounts := make(map[FailureBucket]map[string]int, len(allFailureBuckets))
	for _, b := range allFailureBuckets {
		sigCounts[b] = make(map[string]int)
	}

	for _, sample := range samples {
		bucket := ClassifyFailure(sample)
		counts[bucket]++
		if sig := scrubFailureSignature(sample.ErrorSignature); sig != "" {
			sigCounts[bucket][sig]++
		}
	}

	total := len(samples)
	buckets := make([]FailureBucketSummary, 0, len(allFailureBuckets))
	for _, b := range allFailureBuckets {
		c := counts[b]
		summary := FailureBucketSummary{
			Bucket: b,
			Count:  c,
		}
		if total > 0 {
			summary.Percentage = float64(c) * 100.0 / float64(total)
		}
		if c > 0 {
			summary.Recommendation = bucketRecommendations[b]
		}
		if m := sigCounts[b]; len(m) > 0 {
			sigs := make([]FailureSignatureCount, 0, len(m))
			for sig, sc := range m {
				sigs = append(sigs, FailureSignatureCount{
					Signature: sig,
					Count:     sc,
				})
			}
			sort.Slice(sigs, func(i, j int) bool {
				if sigs[i].Count != sigs[j].Count {
					return sigs[i].Count > sigs[j].Count
				}
				return sigs[i].Signature < sigs[j].Signature
			})
			if len(sigs) > topN {
				sigs = sigs[:topN]
			}
			summary.TopSignatures = sigs
		}
		buckets = append(buckets, summary)
	}

	return FailureTaxonomyReport{
		TotalSamples: total,
		Buckets:      buckets,
	}, nil
}
