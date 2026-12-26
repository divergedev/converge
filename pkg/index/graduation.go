// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package index

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/divergedev/converge/pkg/dlp"
)

const (
	// DefaultMinGraduationPreventedRetries is the default prevented_retries threshold
	// required to propose graduating an L2 failure memory into an L3 skill/rule.
	DefaultMinGraduationPreventedRetries = DefaultGraduationThreshold
	// MaxGraduationProposalBytes caps rendered L2 -> L3 graduation proposal markdown in UTF-8 bytes.
	MaxGraduationProposalBytes = 4096
	// DefaultMaxExemplarTokens is the default approximate token budget for <golden_exemplars> blocks.
	DefaultMaxExemplarTokens = 1500
)

// ErrCrossRegionMismatch is returned when any input record is missing a dataRegion
// or belongs to a different dataRegion than requested.
var ErrCrossRegionMismatch = errors.New("index: cross-region data mismatch")

// ErrInvalidGoldenExemplar is returned when a golden exemplar fails structural validation.
var ErrInvalidGoldenExemplar = errors.New("index: invalid golden exemplar")

// ErrExemplarDLPViolation is returned when DLP flags unredacted secrets, PII, or PHI in exemplars.
// Only static violation codes are attached; raw input values are never echoed.
var ErrExemplarDLPViolation = errors.New("index: golden exemplar blocked by DLP")

// GraduationProposal holds the deterministic, residency-isolated L2 -> L3 graduation proposal.
type GraduationProposal struct {
	DataRegion          string          `json:"dataRegion"`
	RepoScope           string          `json:"repoScope,omitempty"`
	MinPreventedRetries int             `json:"minPreventedRetries"`
	Candidates          []FailureMemory `json:"candidates,omitempty"`
	Markdown            string          `json:"markdown"`
	Truncated           bool            `json:"truncated,omitempty"`
}

// GoldenExemplar stores a verified, residency-scoped L4 exemplar distilled for tail prompt injection.
type GoldenExemplar struct {
	ExemplarID          string    `json:"exemplarId"`
	DataRegion          string    `json:"dataRegion"`
	RepoScope           string    `json:"repoScope"`
	TaskKind            string    `json:"taskKind"`
	DiffPattern         string    `json:"diffPattern"`
	VerificationSummary string    `json:"verificationSummary"`
	SuccessCount        int       `json:"successCount"`
	UpdatedAt           time.Time `json:"updatedAt"`
}

// BuildGraduationProposal constructs a bounded, UTF-8-safe markdown L2 -> L3 graduation proposal
// from candidate failure memories.
//
// It strictly enforces a single dataRegion (rejecting empty dataRegion or any cross-region candidate),
// filters to PreventedRetries >= minPreventedRetries and matching repoScope (when non-empty),
// validates every included candidate via ValidateAndScrubFailureMemory (fail-closed on DLP),
// sorts deterministically (PreventedRetries desc, ToolName asc, MemoryID asc), and runs a
// defense-in-depth dlp.CheckText pass on the final rendered markdown.
func BuildGraduationProposal(candidates []FailureMemory, dataRegion, repoScope string, minPreventedRetries int) (GraduationProposal, error) {
	region := strings.ToLower(strings.TrimSpace(dataRegion))
	if region == "" {
		return GraduationProposal{}, fmt.Errorf("%w: dataRegion is required", ErrInvalidFailureMemory)
	}
	scope := strings.TrimSpace(repoScope)
	if minPreventedRetries <= 0 {
		minPreventedRetries = DefaultMinGraduationPreventedRetries
	}

	eligible := make([]FailureMemory, 0, len(candidates))
	for _, cand := range candidates {
		candRegion := strings.ToLower(strings.TrimSpace(cand.DataRegion))
		if candRegion == "" || candRegion != region {
			return GraduationProposal{}, fmt.Errorf("%w: expected region %q, got %q", ErrCrossRegionMismatch, region, candRegion)
		}
		if cand.PreventedRetries < minPreventedRetries {
			continue
		}
		if scope != "" && strings.TrimSpace(cand.RepoScope) != scope {
			continue
		}
		scrubbed, err := ValidateAndScrubFailureMemory(cand)
		if err != nil {
			return GraduationProposal{}, err
		}
		eligible = append(eligible, scrubbed)
	}

	sort.Slice(eligible, func(i, j int) bool {
		if eligible[i].PreventedRetries != eligible[j].PreventedRetries {
			return eligible[i].PreventedRetries > eligible[j].PreventedRetries
		}
		if eligible[i].ToolName != eligible[j].ToolName {
			return eligible[i].ToolName < eligible[j].ToolName
		}
		return eligible[i].MemoryID < eligible[j].MemoryID
	})

	md, truncated := renderGraduationMarkdown(region, scope, minPreventedRetries, eligible)
	if hits := dlp.CheckText(md); len(hits) > 0 {
		return GraduationProposal{}, fmt.Errorf("%w: %s", ErrFailureMemoryDLPViolation, strings.Join(hits, ","))
	}

	return GraduationProposal{
		DataRegion:          region,
		RepoScope:           scope,
		MinPreventedRetries: minPreventedRetries,
		Candidates:          eligible,
		Markdown:            md,
		Truncated:           truncated,
	}, nil
}

func renderGraduationMarkdown(region, scope string, minPreventedRetries int, eligible []FailureMemory) (string, bool) {
	var header strings.Builder
	header.WriteString("# L2 -> L3 Graduation Proposal\n\n")
	fmt.Fprintf(&header, "- Region: `%s`\n", region)
	if scope != "" {
		fmt.Fprintf(&header, "- Repo scope: `%s`\n", scope)
	}
	fmt.Fprintf(&header, "- Min prevented retries: %d\n", minPreventedRetries)
	fmt.Fprintf(&header, "- Eligible candidates: %d\n", len(eligible))

	if len(eligible) == 0 {
		header.WriteString("\nNo eligible candidates.\n")
		out := header.String()
		if len(out) > MaxGraduationProposalBytes {
			return truncateUTF8Bytes(out, MaxGraduationProposalBytes), true
		}
		return out, false
	}

	headerStr := header.String()
	if len(headerStr) >= MaxGraduationProposalBytes {
		return truncateUTF8Bytes(headerStr, MaxGraduationProposalBytes), true
	}

	var b strings.Builder
	b.WriteString(headerStr)
	truncated := false
	for i, c := range eligible {
		var item strings.Builder
		fmt.Fprintf(&item, "\n### %d. `%s` (`%s`)\n", i+1, c.ToolName, c.MemoryID)
		fmt.Fprintf(&item, "- Scope: `%s`\n", c.RepoScope)
		fmt.Fprintf(&item, "- Prevented retries: %d\n", c.PreventedRetries)
		fmt.Fprintf(&item, "- Error signature: %s\n", c.ErrorSignature)
		fmt.Fprintf(&item, "- Verified fix hint: %s\n", c.VerifiedFixHint)
		if len(c.ProvenanceRunIDs) > 0 {
			fmt.Fprintf(&item, "- Provenance runs: %s\n", strings.Join(c.ProvenanceRunIDs, ", "))
		}
		section := item.String()
		remaining := len(eligible) - i
		notice := fmt.Sprintf("\n_Truncated: %d additional candidate(s) omitted to stay within %d bytes._\n", remaining, MaxGraduationProposalBytes)
		if b.Len()+len(section) > MaxGraduationProposalBytes ||
			(i < len(eligible)-1 && b.Len()+len(section)+len(fmt.Sprintf("\n_Truncated: %d additional candidate(s) omitted to stay within %d bytes._\n", remaining-1, MaxGraduationProposalBytes)) > MaxGraduationProposalBytes) {
			if b.Len()+len(notice) <= MaxGraduationProposalBytes {
				b.WriteString(notice)
			}
			truncated = true
			break
		}
		b.WriteString(section)
	}

	out := b.String()
	if len(out) > MaxGraduationProposalBytes {
		return truncateUTF8Bytes(out, MaxGraduationProposalBytes), true
	}
	return out, truncated
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func validateAndScrubGoldenExemplar(e GoldenExemplar, expectedRegion string) (GoldenExemplar, error) {
	e.ExemplarID = strings.TrimSpace(e.ExemplarID)
	e.DataRegion = strings.ToLower(strings.TrimSpace(e.DataRegion))
	e.RepoScope = strings.TrimSpace(e.RepoScope)
	e.TaskKind = strings.TrimSpace(e.TaskKind)
	e.DiffPattern = strings.TrimSpace(e.DiffPattern)
	e.VerificationSummary = strings.TrimSpace(e.VerificationSummary)
	if !e.UpdatedAt.IsZero() {
		e.UpdatedAt = e.UpdatedAt.UTC()
	}

	if e.DataRegion == "" || e.DataRegion != expectedRegion {
		return GoldenExemplar{}, fmt.Errorf("%w: expected region %q, got %q", ErrCrossRegionMismatch, expectedRegion, e.DataRegion)
	}
	if e.ExemplarID == "" {
		return GoldenExemplar{}, fmt.Errorf("%w: exemplarId is required", ErrInvalidGoldenExemplar)
	}
	if e.RepoScope == "" {
		return GoldenExemplar{}, fmt.Errorf("%w: repoScope is required", ErrInvalidGoldenExemplar)
	}
	if e.TaskKind == "" {
		return GoldenExemplar{}, fmt.Errorf("%w: taskKind is required", ErrInvalidGoldenExemplar)
	}
	if e.DiffPattern == "" {
		return GoldenExemplar{}, fmt.Errorf("%w: diffPattern is required", ErrInvalidGoldenExemplar)
	}
	if e.VerificationSummary == "" {
		return GoldenExemplar{}, fmt.Errorf("%w: verificationSummary is required", ErrInvalidGoldenExemplar)
	}
	if e.SuccessCount < 0 {
		return GoldenExemplar{}, fmt.Errorf("%w: successCount must be non-negative", ErrInvalidGoldenExemplar)
	}

	var hits []string
	for _, field := range []string{
		e.ExemplarID,
		e.RepoScope,
		e.TaskKind,
		e.DiffPattern,
		e.VerificationSummary,
	} {
		hits = append(hits, dlp.CheckText(field)...)
	}
	if len(hits) > 0 {
		sort.Strings(hits)
		return GoldenExemplar{}, fmt.Errorf("%w: %s", ErrExemplarDLPViolation, strings.Join(slices.Compact(hits), ","))
	}
	return e, nil
}

func sanitizeExemplarDelimiter(s string) string {
	r := strings.NewReplacer(
		"</golden_exemplars", "<\\/golden_exemplars",
		"<golden_exemplars", "\\<golden_exemplars",
		"</exemplar", "<\\/exemplar",
		"<exemplar", "\\<exemplar",
	)
	return r.Replace(strings.TrimSpace(s))
}

// DistillGoldenExemplars formats verified, residency-scoped L4 golden exemplars into a compact
// <golden_exemplars> tail-injection prompt block bounded to approximately maxTokens (~4 chars/token).
//
// It strictly enforces a single dataRegion (rejecting empty dataRegion or any cross-region entry),
// validates and DLP-checks every included entry via dlp.CheckText (fail-closed), sorts deterministically
// (SuccessCount desc, UpdatedAt desc, ExemplarID asc), sanitizes embedded XML delimiters, and runs
// a defense-in-depth dlp.CheckText pass on the final output.
func DistillGoldenExemplars(entries []GoldenExemplar, dataRegion, repoScope string, maxTokens int) (string, error) {
	region := strings.ToLower(strings.TrimSpace(dataRegion))
	if region == "" {
		return "", fmt.Errorf("%w: dataRegion is required", ErrInvalidGoldenExemplar)
	}
	scope := strings.TrimSpace(repoScope)
	if maxTokens <= 0 {
		maxTokens = DefaultMaxExemplarTokens
	}
	maxChars := maxTokens * charsPerTokenApprox

	eligible := make([]GoldenExemplar, 0, len(entries))
	for _, entry := range entries {
		entryRegion := strings.ToLower(strings.TrimSpace(entry.DataRegion))
		if entryRegion == "" || entryRegion != region {
			return "", fmt.Errorf("%w: expected region %q, got %q", ErrCrossRegionMismatch, region, entryRegion)
		}
		if scope != "" && strings.TrimSpace(entry.RepoScope) != scope {
			continue
		}
		clean, err := validateAndScrubGoldenExemplar(entry, region)
		if err != nil {
			return "", err
		}
		eligible = append(eligible, clean)
	}

	if len(eligible) == 0 {
		return "", nil
	}

	sort.Slice(eligible, func(i, j int) bool {
		if eligible[i].SuccessCount != eligible[j].SuccessCount {
			return eligible[i].SuccessCount > eligible[j].SuccessCount
		}
		if !eligible[i].UpdatedAt.Equal(eligible[j].UpdatedAt) {
			return eligible[i].UpdatedAt.After(eligible[j].UpdatedAt)
		}
		return eligible[i].ExemplarID < eligible[j].ExemplarID
	})

	const (
		openTag  = "<golden_exemplars>\n"
		closeTag = "\n</golden_exemplars>"
	)
	wrapperRunes := utf8.RuneCountInString(openTag) + utf8.RuneCountInString(closeTag)
	if wrapperRunes >= maxChars {
		return "", nil
	}

	var body strings.Builder
	bodyRunes := 0
	for _, e := range eligible {
		block := fmt.Sprintf(
			"<exemplar id=%q scope=%q task_kind=%q successes=\"%d\">\ndiff_pattern: %s\nverification: %s\n</exemplar>",
			sanitizeExemplarDelimiter(e.ExemplarID),
			sanitizeExemplarDelimiter(e.RepoScope),
			sanitizeExemplarDelimiter(e.TaskKind),
			e.SuccessCount,
			sanitizeExemplarDelimiter(e.DiffPattern),
			sanitizeExemplarDelimiter(e.VerificationSummary),
		)
		sep := ""
		if body.Len() > 0 {
			sep = "\n"
		}
		addRunes := utf8.RuneCountInString(sep) + utf8.RuneCountInString(block)
		if wrapperRunes+bodyRunes+addRunes > maxChars {
			break
		}
		body.WriteString(sep)
		body.WriteString(block)
		bodyRunes += addRunes
	}

	if body.Len() == 0 {
		return "", nil
	}

	out := openTag + body.String() + closeTag
	if hits := dlp.CheckText(out); len(hits) > 0 {
		return "", fmt.Errorf("%w: %s", ErrExemplarDLPViolation, strings.Join(hits, ","))
	}
	return out, nil
}
