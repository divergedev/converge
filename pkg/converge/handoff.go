package converge

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/divergedev/converge/internal/dlptext"
)

const (
	// MaxHandoffSummaryBytes is the hard UTF-8 byte ceiling for BuildHandoffSummaryMarkdown output.
	MaxHandoffSummaryBytes = 4096
	// MaxHandoffFieldChars caps individual scalar metadata fields in a handoff summary.
	MaxHandoffFieldChars = 256
	// MaxHandoffDeadEndSummaries caps the number of dead-end entries emitted in a handoff summary.
	MaxHandoffDeadEndSummaries = 10
	// MaxHandoffDeadEndSummaryChars caps each individual dead-end summary line.
	MaxHandoffDeadEndSummaryChars = 240
)

// HandoffBundle captures bounded, prompt-free metadata for transferring a paused
// workspace between automated execution and a human operator.
type HandoffBundle struct {
	RunID             string   `json:"runId"`
	RepoPath          string   `json:"repoPath"`
	Branch            string   `json:"branch"`
	HeadSHA           string   `json:"headSha"`
	TrustedBaseSHA    string   `json:"trustedBaseSha,omitempty"`
	DeadEndSummaries  []string `json:"deadEndSummaries,omitempty"`
	LastFailureDigest string   `json:"lastFailureDigest,omitempty"`
	DataBranchRef     string   `json:"dataBranchRef,omitempty"`
}

// ComputeInstructionsSHA256 returns the lowercase hex-encoded SHA-256 digest of instructions.
func ComputeInstructionsSHA256(instructions string) string {
	sum := sha256.Sum256([]byte(instructions))
	return hex.EncodeToString(sum[:])
}

// BuildHandoffSummaryMarkdown renders a deterministic, bounded, DLP-scrubbed markdown
// summary for a HandoffBundle. Raw prompt text is never represented in HandoffBundle,
// and any field triggering DLP patterns is replaced fail-closed with static violation codes.
func BuildHandoffSummaryMarkdown(bundle HandoffBundle) string {
	var b strings.Builder
	b.WriteString("## Workspace Handoff Summary\n\n")

	writeField := func(label, raw string) {
		val := scrubHandoffField(raw, MaxHandoffFieldChars)
		if val == "" {
			return
		}
		fmt.Fprintf(&b, "- **%s:** %s\n", label, val)
	}

	writeField("Run ID", bundle.RunID)
	writeField("Repository", bundle.RepoPath)
	writeField("Branch", bundle.Branch)
	writeField("Head SHA", bundle.HeadSHA)
	writeField("Trusted Base SHA", bundle.TrustedBaseSHA)
	writeField("Data Branch Ref", bundle.DataBranchRef)
	writeField("Last Failure Digest", bundle.LastFailureDigest)

	deadEnds := scrubAndOrderDeadEnds(bundle.DeadEndSummaries)
	b.WriteString("\n### Dead-End Summaries\n\n")
	if len(deadEnds) == 0 {
		b.WriteString("- None\n")
	} else {
		limit := min(len(deadEnds), MaxHandoffDeadEndSummaries)
		for _, entry := range deadEnds[:limit] {
			fmt.Fprintf(&b, "- %s\n", entry)
		}
		if len(deadEnds) > limit {
			fmt.Fprintf(&b, "- ... (%d more omitted)\n", len(deadEnds)-limit)
		}
	}

	out := b.String()
	// Defense-in-depth fail-closed scan on the full rendered markdown.
	if hits := dlptext.CheckText(out); len(hits) > 0 {
		out = fmt.Sprintf("## Workspace Handoff Summary\n\n- **Status:** [REDACTED: %s]\n", strings.Join(hits, ","))
	}
	return truncateUTF8(out, MaxHandoffSummaryBytes)
}

func scrubHandoffField(raw string, maxRunes int) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if hits := dlptext.CheckText(trimmed); len(hits) > 0 {
		return fmt.Sprintf("[REDACTED: %s]", strings.Join(hits, ","))
	}
	collapsed := collapseSingleLine(trimmed)
	if collapsed == "" {
		return ""
	}
	return truncateRunes(collapsed, maxRunes)
}

func scrubAndOrderDeadEnds(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	cleaned := make([]string, 0, len(raw))
	for _, entry := range raw {
		val := scrubHandoffField(entry, MaxHandoffDeadEndSummaryChars)
		if val == "" {
			continue
		}
		cleaned = append(cleaned, val)
	}
	if len(cleaned) == 0 {
		return nil
	}
	sort.Strings(cleaned)
	return slices.Compact(cleaned)
}

func collapseSingleLine(s string) string {
	fields := strings.Fields(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " "))
	return strings.Join(fields, " ")
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	const ellipsis = "..."
	if maxRunes <= len(ellipsis) {
		runes := []rune(s)
		return string(runes[:maxRunes])
	}
	runes := []rune(s)
	return string(runes[:maxRunes-len(ellipsis)]) + ellipsis
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	const marker = "\n...[truncated]\n"
	if maxBytes <= len(marker) {
		return trimToUTF8Boundary(s, maxBytes)
	}
	prefix := trimToUTF8Boundary(s, maxBytes-len(marker))
	return prefix + marker
}

func trimToUTF8Boundary(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
