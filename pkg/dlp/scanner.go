package dlp

import (
	"bytes"
	"context"
	"errors"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/divergedev/converge/internal/dlptext"
	"github.com/divergedev/converge/pkg/converge"
)

const maxWorkOrderTextBytes = 32 * 1024

// ErrInspectorFailed is a fixed, input-free sentinel error returned when a pluggable
// Inspector fails. Underlying inspector error text is intentionally never wrapped so
// raw input values cannot leak via err.Error().
var ErrInspectorFailed = errors.New("dlp: external inspector failed")

// Inspector evaluates text for sensitive data (secrets, PII, PHI) and returns
// violation codes. Implementations must fail closed by returning a non-nil error
// whenever inspection cannot be completed.
type Inspector interface {
	CheckText(ctx context.Context, text string) ([]string, error)
}

// InspectorFunc adapts a function to the Inspector interface.
type InspectorFunc func(ctx context.Context, text string) ([]string, error)

// CheckText calls f(ctx, text).
func (f InspectorFunc) CheckText(ctx context.Context, text string) ([]string, error) {
	return f(ctx, text)
}

// DiffDLPHit records DLP violation codes found on added lines for a single file in a unified diff.
// Raw line content is intentionally omitted so sensitive values never propagate into errors or logs.
type DiffDLPHit struct {
	File       string
	Violations []string
}

// CheckText scans an arbitrary text string for secrets, PII, HL7 segments, and PHI patterns,
// returning sorted deduplicated violation codes. Scanning is strictly fail-closed (no sanitization).
func CheckText(raw string) []string {
	return dlptext.CheckText(raw)
}

// CheckTextWith runs deterministic CheckText plus an optional pluggable Inspector.
// Inspector failures fail closed by returning "dlp_inspector_error" alongside the fixed
// ErrInspectorFailed sentinel (never wrapping the inspector's raw error text).
func CheckTextWith(ctx context.Context, extra Inspector, raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	hits := CheckText(raw)
	if extra != nil {
		extraHits, err := extra.CheckText(ctx, raw)
		if len(extraHits) > 0 {
			hits = append(hits, extraHits...)
		}
		if err != nil {
			hits = append(hits, "dlp_inspector_error")
			sort.Strings(hits)
			return slices.Compact(hits), ErrInspectorFailed
		}
	}
	if len(hits) == 0 {
		return nil, nil
	}
	sort.Strings(hits)
	return slices.Compact(hits), nil
}

// CheckUnifiedDiff tracks unified-diff hunk boundaries and scans both file paths and
// every added line ('+') inside each hunk using CheckTextWith. Inside a hunk, lines
// such as "+++ssn=..." or "+++ /dev/null" are treated as added content, never headers.
// Removed lines ('-') and diff headers are excluded from added-line scanning.
func CheckUnifiedDiff(ctx context.Context, extra Inspector, diff []byte) ([]DiffDLPHit, error) {
	if len(diff) == 0 {
		return nil, nil
	}
	var (
		currentFile string
		inHunk      bool
		oldRem      int
		newRem      int
	)
	seenFiles := make(map[string]struct{})
	addedByFile := make(map[string][]string)

	for _, rawLine := range bytes.Split(diff, []byte{'\n'}) {
		s := strings.TrimRight(string(rawLine), "\r")
		if inHunk && (oldRem > 0 || newRem > 0) {
			switch {
			case strings.HasPrefix(s, "+"):
				if currentFile != "" {
					addedByFile[currentFile] = append(addedByFile[currentFile], s[1:])
				}
				newRem--
			case strings.HasPrefix(s, "-"):
				oldRem--
			case strings.HasPrefix(s, `\`):
				// "\ No newline at end of file" does not consume line counts.
			default:
				oldRem--
				newRem--
			}
			if oldRem <= 0 && newRem <= 0 {
				inHunk = false
			}
			continue
		}

		switch {
		case strings.HasPrefix(s, "diff --git "):
			currentFile = ""
			inHunk = false
		case strings.HasPrefix(s, "+++ "):
			p := normalizeDiffPath(strings.TrimPrefix(s, "+++ "))
			currentFile = p
			if currentFile != "" {
				seenFiles[currentFile] = struct{}{}
			}
		case strings.HasPrefix(s, "@@ "):
			if oc, nc, ok := parseHunkCounts(s); ok {
				oldRem = oc
				newRem = nc
				inHunk = oldRem > 0 || newRem > 0
			}
		}
	}
	if len(seenFiles) == 0 {
		return nil, nil
	}
	files := make([]string, 0, len(seenFiles))
	for f := range seenFiles {
		files = append(files, f)
	}
	sort.Strings(files)

	var results []DiffDLPHit
	var firstErr error
	for _, f := range files {
		var merged []string
		if nameHits, err := CheckTextWith(ctx, extra, f); len(nameHits) > 0 || err != nil {
			merged = append(merged, nameHits...)
			if err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if lines := addedByFile[f]; len(lines) > 0 {
			joined := strings.Join(lines, "\n")
			if bodyHits, err := CheckTextWith(ctx, extra, joined); len(bodyHits) > 0 || err != nil {
				merged = append(merged, bodyHits...)
				if err != nil && firstErr == nil {
					firstErr = err
				}
			}
		}
		if len(merged) > 0 {
			sort.Strings(merged)
			results = append(results, DiffDLPHit{File: f, Violations: slices.Compact(merged)})
		}
	}
	return results, firstErr
}

func normalizeDiffPath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if idx := strings.IndexByte(trimmed, '\t'); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	trimmed = strings.Trim(trimmed, `"`)
	if trimmed == "" || trimmed == "/dev/null" {
		return ""
	}
	trimmed = strings.TrimPrefix(trimmed, "b/")
	clean := path.Clean(strings.TrimSpace(trimmed))
	if clean == "." || clean == "" || clean == "/dev/null" {
		return ""
	}
	return clean
}

func parseHunkCounts(header string) (oldCount, newCount int, ok bool) {
	if !strings.HasPrefix(header, "@@ ") {
		return 0, 0, false
	}
	end := strings.Index(header[3:], " @@")
	if end < 0 {
		return 0, 0, false
	}
	fields := strings.Fields(header[3 : 3+end])
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "-") || !strings.HasPrefix(fields[1], "+") {
		return 0, 0, false
	}
	oc, okOld := parseRangeCount(fields[0][1:])
	nc, okNew := parseRangeCount(fields[1][1:])
	if !okOld || !okNew {
		return 0, 0, false
	}
	return oc, nc, true
}

func parseRangeCount(spec string) (int, bool) {
	if idx := strings.IndexByte(spec, ','); idx >= 0 {
		n, err := strconv.Atoi(spec[idx+1:])
		if err != nil || n < 0 {
			return 0, false
		}
		return n, true
	}
	if _, err := strconv.Atoi(spec); err != nil {
		return 0, false
	}
	return 1, true
}

// CheckWorkOrder performs a deterministic pre-ingestion secret, PII/PHI, and payload-size
// scan on inbound WorkOrder text fields, returning sorted rule violation identifiers.
func CheckWorkOrder(order converge.WorkOrder) []string {
	var hits []string
	totalLen := len(order.RunID) + len(order.SourceRef) + len(order.IntentSummary)
	for _, repo := range order.TargetRepos {
		totalLen += len(repo)
	}
	if totalLen > maxWorkOrderTextBytes {
		hits = append(hits, "payload_too_large")
	}

	fields := make([]string, 0, 3+len(order.TargetRepos))
	fields = append(fields, order.RunID, order.SourceRef, order.IntentSummary)
	fields = append(fields, order.TargetRepos...)

	for _, raw := range fields {
		hits = append(hits, CheckText(raw)...)
	}

	if len(hits) == 0 {
		return nil
	}
	sort.Strings(hits)
	return slices.Compact(hits)
}
