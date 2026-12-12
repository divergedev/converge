package repair

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

var (
	timestampPattern = regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?`)
	uuidPattern      = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	hexPtrPattern    = regexp.MustCompile(`\b0x[0-9a-fA-F]+\b`)
	whitespaceRegex  = regexp.MustCompile(`\s+`)
)

// FindingRef identifies a verification finding by location and rule ID without source snippets.
type FindingRef struct {
	File string `json:"file"`
	Line int    `json:"line,omitempty"`
	Rule string `json:"rule"`
}

// FailurePacket carries structured, snippet-free diagnostics fed into bounded repair loops.
type FailurePacket struct {
	RunID      string       `json:"runId"`
	Attempt    int          `json:"attempt"`
	Job        string       `json:"job"`
	Diagnostic string       `json:"diagnostic"`
	Findings   []FindingRef `json:"findings,omitempty"`
}

// NormalizeDiagnostic strips ephemeral timestamps, UUIDs, hex pointers, and extra whitespace.
func NormalizeDiagnostic(raw string) string {
	s := strings.TrimSpace(raw)
	s = timestampPattern.ReplaceAllString(s, "<TS>")
	s = uuidPattern.ReplaceAllString(s, "<UUID>")
	s = hexPtrPattern.ReplaceAllString(s, "<HEX>")
	s = whitespaceRegex.ReplaceAllString(s, " ")
	return strings.TrimSpace(s)
}

// Fingerprint returns a deterministic SHA-256 hex digest of pkt independent of Attempt,
// timestamps, UUIDs, and memory addresses so identical recurring failures match across retries.
func Fingerprint(pkt FailurePacket) string {
	findings := append([]FindingRef(nil), pkt.Findings...)
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		return findings[i].Rule < findings[j].Rule
	})

	var b strings.Builder
	fmt.Fprintf(&b, "job=%s\ndiag=%s\n", strings.TrimSpace(pkt.Job), NormalizeDiagnostic(pkt.Diagnostic))
	for _, f := range findings {
		fmt.Fprintf(&b, "f=%s:%d:%s\n", strings.TrimSpace(f.File), f.Line, strings.TrimSpace(f.Rule))
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// StuckLoopDetector aborts repair loops early when the same failure fingerprint repeats.
type StuckLoopDetector struct {
	MaxRepeats int
	counts     map[string]int
}

// NewStuckLoopDetector constructs a StuckLoopDetector defaulting to MaxRepeats = 2.
func NewStuckLoopDetector(maxRepeats int) *StuckLoopDetector {
	if maxRepeats <= 0 {
		maxRepeats = 2
	}
	return &StuckLoopDetector{
		MaxRepeats: maxRepeats,
		counts:     make(map[string]int),
	}
}

// Record hashes pkt and reports stuck=true once that normalized failure has occurred >= MaxRepeats times.
func (d *StuckLoopDetector) Record(pkt FailurePacket) (fp string, stuck bool) {
	if d.MaxRepeats <= 0 {
		d.MaxRepeats = 2
	}
	if d.counts == nil {
		d.counts = make(map[string]int)
	}
	fp = Fingerprint(pkt)
	d.counts[fp]++
	return fp, d.counts[fp] >= d.MaxRepeats
}
