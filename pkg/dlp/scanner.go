package dlp

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/divergedev/converge/internal/diffwalk"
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

const unknownDiffFile = "<unknown>"

// CheckUnifiedDiff tracks unified-diff hunk boundaries and scans raw and unquoted
// header paths ('diff --git', '--- ', '+++ ', 'rename from/to', 'copy from/to') as well
// as every added line ('+') inside each hunk (including when currentFile is empty,
// grouped under "<unknown>"). When a header path triggers DLP violations, DiffDLPHit.File
// is replaced with a hashed redaction label so raw sensitive paths are never echoed.
// Removed lines ('-') are excluded from added-line scanning.
func CheckUnifiedDiff(ctx context.Context, extra Inspector, diff []byte) ([]DiffDLPHit, error) {
	if len(diff) == 0 {
		return nil, nil
	}

	type diffSection struct {
		file        string
		sawNewFile  bool
		sawHunk     bool
		headerTexts []string
		addedLines  []string
	}

	var sections []*diffSection
	var cur *diffSection
	newSection := func() *diffSection {
		s := &diffSection{}
		sections = append(sections, s)
		cur = s
		return s
	}
	ensureSection := func() *diffSection {
		if cur == nil {
			return newSection()
		}
		return cur
	}
	addHeader := func(s *diffSection, values ...string) {
		for _, v := range values {
			if strings.TrimSpace(v) != "" {
				s.headerTexts = append(s.headerTexts, v)
			}
		}
	}

	walkErr := diffwalk.WalkLenient(diff, func(ev diffwalk.Event) error {
		switch ev.Kind {
		case diffwalk.KindDiffGit:
			s := newSection()
			oldP, newP := diffwalk.ParseGitDiffHeaderPaths(ev.RawArg)
			addHeader(s, ev.RawArg, oldP, newP)
		case diffwalk.KindOldFile:
			if cur == nil || cur.sawNewFile || cur.sawHunk {
				newSection()
			}
			addHeader(cur, ev.RawArg, ev.Path)
		case diffwalk.KindNewFile:
			if cur == nil || cur.sawNewFile || cur.sawHunk {
				newSection()
			}
			cur.sawNewFile = true
			addHeader(cur, ev.RawArg, ev.Path)
			cur.file = normalizeCleanDiffPath(ev.Path)
		case diffwalk.KindRenameFrom, diffwalk.KindRenameTo, diffwalk.KindCopyFrom, diffwalk.KindCopyTo:
			s := ensureSection()
			addHeader(s, ev.RawArg, ev.Path)
		case diffwalk.KindHunkHeader:
			s := ensureSection()
			s.sawHunk = true
		case diffwalk.KindAdd:
			s := ensureSection()
			s.addedLines = append(s.addedLines, ev.Text)
		}
		return nil
	})

	type fileBucket struct {
		headerTexts []string
		addedLines  []string
	}
	buckets := make(map[string]*fileBucket)
	for _, s := range sections {
		key := s.file
		if key == "" {
			key = unknownDiffFile
		}
		b, ok := buckets[key]
		if !ok {
			b = &fileBucket{}
			buckets[key] = b
		}
		b.headerTexts = append(b.headerTexts, s.headerTexts...)
		b.addedLines = append(b.addedLines, s.addedLines...)
	}

	keys := make([]string, 0, len(buckets))
	for k := range buckets {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var results []DiffDLPHit
	var firstErr error
	for _, key := range keys {
		b := buckets[key]
		var merged []string
		nameHit := false

		seenHdr := make(map[string]struct{}, len(b.headerTexts))
		for _, hdr := range b.headerTexts {
			if _, dup := seenHdr[hdr]; dup {
				continue
			}
			seenHdr[hdr] = struct{}{}
			hits, err := CheckTextWith(ctx, extra, hdr)
			if len(hits) > 0 {
				nameHit = true
				merged = append(merged, hits...)
			}
			if err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if key != unknownDiffFile {
			if _, dup := seenHdr[key]; !dup {
				hits, err := CheckTextWith(ctx, extra, key)
				if len(hits) > 0 {
					nameHit = true
					merged = append(merged, hits...)
				}
				if err != nil && firstErr == nil {
					firstErr = err
				}
			}
		}
		if len(b.addedLines) > 0 {
			joined := strings.Join(b.addedLines, "\n")
			hits, err := CheckTextWith(ctx, extra, joined)
			if len(hits) > 0 {
				merged = append(merged, hits...)
			}
			if err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if len(merged) > 0 {
			sort.Strings(merged)
			outFile := key
			if nameHit {
				sum := sha256.Sum256([]byte(key))
				outFile = fmt.Sprintf("<redacted-path:%x>", sum[:6])
			}
			results = append(results, DiffDLPHit{File: outFile, Violations: slices.Compact(merged)})
		}
	}

	if walkErr != nil {
		results = append(results, DiffDLPHit{File: unknownDiffFile, Violations: []string{"malformed_diff"}})
		if firstErr == nil {
			firstErr = errors.New("malformed unified diff")
		}
	}
	return results, firstErr
}

func normalizeCleanDiffPath(unquoted string) string {
	trimmed := strings.TrimSpace(unquoted)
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
