package diffwalk

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

var (
	// ErrEmptyLineInHunk indicates a bare empty line appeared inside an active hunk.
	ErrEmptyLineInHunk = errors.New("diffwalk: bare empty line inside diff hunk")
	// ErrHunkCountExceeded indicates more old or new lines appeared than declared in the hunk header.
	ErrHunkCountExceeded = errors.New("diffwalk: hunk body exceeds header counts")
	// ErrUnexpectedHunkLine indicates a non-hunk line appeared before the active hunk finished.
	ErrUnexpectedHunkLine = errors.New("diffwalk: unexpected line inside unfinished diff hunk")
	// ErrMalformedHunkHeader indicates a unified-diff "@@ ..." header could not be parsed.
	ErrMalformedHunkHeader = errors.New("diffwalk: malformed hunk header")
	// ErrHunkTruncated indicates EOF was reached while a hunk still expected old or new lines.
	ErrHunkTruncated = errors.New("diffwalk: truncated diff hunk")
)

// Kind classifies a single line yielded while walking a unified diff.
type Kind int

const (
	KindEmpty Kind = iota
	KindDiffGit
	KindOldFile
	KindNewFile
	KindRenameFrom
	KindRenameTo
	KindCopyFrom
	KindCopyTo
	KindMode
	KindOtherHeader
	KindHunkHeader
	KindContext
	KindAdd
	KindDelete
	KindNoNewline
)

// Event represents one line parsed by Walk.
type Event struct {
	Kind     Kind
	LineNum  int
	RawLine  string // Original line without trailing '\n' (preserves trailing '\r').
	Line     string // RawLine without trailing '\r'.
	InHunk   bool   // True when the line belongs to an active counted hunk body.
	Text     string // Content after leading '+', '-', or ' ' sigil for diff body lines.
	RawArg   string // Raw header argument after the prefix, before '\t' stripping or unquoting.
	Path     string // Unquoted header path (with '\t' timestamp stripped for '--- '/'+++ ').
	OldStart int
	OldCount int
	NewStart int
	NewCount int
}

// Walk traverses a unified diff line-by-line while strictly enforcing hunk boundaries.
//
// Inside an active hunk (oldRem > 0 || newRem > 0), lines beginning with '+++ ', '--- ',
// 'diff --git ', or rename/copy prefixes are emitted strictly as content lines (KindAdd,
// KindDelete, KindContext) and never interpreted as headers. Unexpected lines or bare empty
// lines inside an active hunk return an error instead of falling through to header parsing.
// Trailing '\ No newline at end of file' markers are also permitted immediately after a hunk
// finishes (when both remaining counts reach zero).
func Walk(diff []byte, fn func(Event) error) error {
	return walk(diff, false, fn)
}

// WalkLenient behaves like Walk for valid hunks and still isolates active hunk bodies from
// injected headers (such as '+++ /dev/null' or 'diff --git '), but does not abort early
// on hunk count overflows, bare empty lines, or unexpected lines inside an active hunk.
// Security scanners should prefer WalkLenient so malformed hunk headers cannot hide
// violations appearing later in the diff. Any structural error encountered is returned
// after the full diff has been scanned (callback errors still stop immediately).
func WalkLenient(diff []byte, fn func(Event) error) error {
	return walk(diff, true, fn)
}

func walk(diff []byte, lenient bool, fn func(Event) error) error {
	rawLines := bytes.Split(diff, []byte{'\n'})
	if len(rawLines) > 0 && len(rawLines[len(rawLines)-1]) == 0 {
		rawLines = rawLines[:len(rawLines)-1]
	}

	var (
		inHunk         bool
		oldRem         int
		newRem         int
		allowNoNewline bool
		firstStructErr error
	)
	recordStructErr := func(err error) error {
		if !lenient {
			return err
		}
		if firstStructErr == nil {
			firstStructErr = err
		}
		return nil
	}

	for i, rawBytes := range rawLines {
		lineNum := i + 1
		rawLine := string(rawBytes)
		line := strings.TrimSuffix(rawLine, "\r")

		if inHunk {
			if len(line) == 0 {
				if err := recordStructErr(fmt.Errorf("%w at line %d", ErrEmptyLineInHunk, lineNum)); err != nil {
					return err
				}
				if err := fn(Event{Kind: KindEmpty, LineNum: lineNum, RawLine: rawLine, Line: line, InHunk: true}); err != nil {
					return err
				}
				continue
			}
			switch line[0] {
			case '\\':
				if err := fn(Event{
					Kind:    KindNoNewline,
					LineNum: lineNum,
					RawLine: rawLine,
					Line:    line,
					InHunk:  true,
				}); err != nil {
					return err
				}
			case ' ':
				oldRem--
				newRem--
				if oldRem < 0 || newRem < 0 {
					if err := recordStructErr(fmt.Errorf("%w at line %d", ErrHunkCountExceeded, lineNum)); err != nil {
						return err
					}
					if oldRem < 0 {
						oldRem = 0
					}
					if newRem < 0 {
						newRem = 0
					}
				}
				if oldRem == 0 && newRem == 0 {
					inHunk = false
					allowNoNewline = true
				}
				if err := fn(Event{
					Kind:    KindContext,
					LineNum: lineNum,
					RawLine: rawLine,
					Line:    line,
					InHunk:  true,
					Text:    line[1:],
				}); err != nil {
					return err
				}
			case '-':
				oldRem--
				if oldRem < 0 {
					if err := recordStructErr(fmt.Errorf("%w at line %d", ErrHunkCountExceeded, lineNum)); err != nil {
						return err
					}
					oldRem = 0
				}
				if oldRem == 0 && newRem == 0 {
					inHunk = false
					allowNoNewline = true
				}
				if err := fn(Event{
					Kind:    KindDelete,
					LineNum: lineNum,
					RawLine: rawLine,
					Line:    line,
					InHunk:  true,
					Text:    line[1:],
				}); err != nil {
					return err
				}
			case '+':
				newRem--
				if newRem < 0 {
					if err := recordStructErr(fmt.Errorf("%w at line %d", ErrHunkCountExceeded, lineNum)); err != nil {
						return err
					}
					newRem = 0
				}
				if oldRem == 0 && newRem == 0 {
					inHunk = false
					allowNoNewline = true
				}
				if err := fn(Event{
					Kind:    KindAdd,
					LineNum: lineNum,
					RawLine: rawLine,
					Line:    line,
					InHunk:  true,
					Text:    line[1:],
				}); err != nil {
					return err
				}
			default:
				if err := recordStructErr(fmt.Errorf("%w at line %d", ErrUnexpectedHunkLine, lineNum)); err != nil {
					return err
				}
				if err := fn(Event{
					Kind:    KindOtherHeader,
					LineNum: lineNum,
					RawLine: rawLine,
					Line:    line,
					InHunk:  true,
					RawArg:  line,
				}); err != nil {
					return err
				}
			}
			continue
		}

		if allowNoNewline && strings.HasPrefix(line, `\`) {
			if err := fn(Event{
				Kind:    KindNoNewline,
				LineNum: lineNum,
				RawLine: rawLine,
				Line:    line,
				InHunk:  false,
			}); err != nil {
				return err
			}
			continue
		}
		allowNoNewline = false

		if len(line) == 0 {
			if err := fn(Event{Kind: KindEmpty, LineNum: lineNum, RawLine: rawLine, Line: line}); err != nil {
				return err
			}
			continue
		}

		var ev Event
		switch {
		case strings.HasPrefix(line, "@@ "):
			oldStart, oldCount, newStart, newCount, err := ParseHunkHeader(line)
			if err != nil {
				if err2 := recordStructErr(fmt.Errorf("%w at line %d: %v", ErrMalformedHunkHeader, lineNum, err)); err2 != nil {
					return err2
				}
				ev = Event{Kind: KindOtherHeader, LineNum: lineNum, RawLine: rawLine, Line: line, RawArg: line}
				break
			}
			oldRem = oldCount
			newRem = newCount
			inHunk = oldRem > 0 || newRem > 0
			ev = Event{
				Kind:     KindHunkHeader,
				LineNum:  lineNum,
				RawLine:  rawLine,
				Line:     line,
				OldStart: oldStart,
				OldCount: oldCount,
				NewStart: newStart,
				NewCount: newCount,
			}
		case strings.HasPrefix(line, "diff --git "):
			rawArg := strings.TrimPrefix(line, "diff --git ")
			ev = Event{Kind: KindDiffGit, LineNum: lineNum, RawLine: rawLine, Line: line, RawArg: rawArg}
		case strings.HasPrefix(line, "--- "):
			rawArg := strings.TrimPrefix(line, "--- ")
			ev = Event{Kind: KindOldFile, LineNum: lineNum, RawLine: rawLine, Line: line, RawArg: rawArg, Path: parseHeaderPath(rawArg, true)}
		case strings.HasPrefix(line, "+++ "):
			rawArg := strings.TrimPrefix(line, "+++ ")
			ev = Event{Kind: KindNewFile, LineNum: lineNum, RawLine: rawLine, Line: line, RawArg: rawArg, Path: parseHeaderPath(rawArg, true)}
		case strings.HasPrefix(line, "rename from "):
			rawArg := strings.TrimPrefix(line, "rename from ")
			ev = Event{Kind: KindRenameFrom, LineNum: lineNum, RawLine: rawLine, Line: line, RawArg: rawArg, Path: parseHeaderPath(rawArg, false)}
		case strings.HasPrefix(line, "rename to "):
			rawArg := strings.TrimPrefix(line, "rename to ")
			ev = Event{Kind: KindRenameTo, LineNum: lineNum, RawLine: rawLine, Line: line, RawArg: rawArg, Path: parseHeaderPath(rawArg, false)}
		case strings.HasPrefix(line, "copy from "):
			rawArg := strings.TrimPrefix(line, "copy from ")
			ev = Event{Kind: KindCopyFrom, LineNum: lineNum, RawLine: rawLine, Line: line, RawArg: rawArg, Path: parseHeaderPath(rawArg, false)}
		case strings.HasPrefix(line, "copy to "):
			rawArg := strings.TrimPrefix(line, "copy to ")
			ev = Event{Kind: KindCopyTo, LineNum: lineNum, RawLine: rawLine, Line: line, RawArg: rawArg, Path: parseHeaderPath(rawArg, false)}
		case strings.HasPrefix(line, "new file mode "),
			strings.HasPrefix(line, "deleted file mode "),
			strings.HasPrefix(line, "old mode "),
			strings.HasPrefix(line, "new mode "):
			ev = Event{Kind: KindMode, LineNum: lineNum, RawLine: rawLine, Line: line, RawArg: line}
		case strings.HasPrefix(line, "index "),
			strings.HasPrefix(line, "similarity index "),
			strings.HasPrefix(line, "dissimilarity index "),
			strings.HasPrefix(line, "GIT binary patch"),
			strings.HasPrefix(line, "Binary files "):
			ev = Event{Kind: KindOtherHeader, LineNum: lineNum, RawLine: rawLine, Line: line, RawArg: line}
		case line[0] == '+':
			ev = Event{Kind: KindAdd, LineNum: lineNum, RawLine: rawLine, Line: line, InHunk: false, Text: line[1:]}
		case line[0] == '-':
			ev = Event{Kind: KindDelete, LineNum: lineNum, RawLine: rawLine, Line: line, InHunk: false, Text: line[1:]}
		case line[0] == ' ':
			ev = Event{Kind: KindContext, LineNum: lineNum, RawLine: rawLine, Line: line, InHunk: false, Text: line[1:]}
		default:
			ev = Event{Kind: KindOtherHeader, LineNum: lineNum, RawLine: rawLine, Line: line, RawArg: line}
		}

		if err := fn(ev); err != nil {
			return err
		}
	}
	if inHunk && (oldRem > 0 || newRem > 0) {
		if err := recordStructErr(fmt.Errorf("%w at EOF", ErrHunkTruncated)); err != nil {
			return err
		}
	}
	return firstStructErr
}

// ParseHunkHeader parses a unified-diff hunk header such as "@@ -1,3 +2,4 @@ fn".
func ParseHunkHeader(header string) (oldStart, oldCount, newStart, newCount int, err error) {
	if !strings.HasPrefix(header, "@@ ") {
		return 0, 0, 0, 0, errors.New("missing opening @@")
	}
	end := strings.Index(header[3:], " @@")
	if end < 0 {
		return 0, 0, 0, 0, errors.New("missing closing @@")
	}
	fields := strings.Fields(header[3 : 3+end])
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "-") || !strings.HasPrefix(fields[1], "+") {
		return 0, 0, 0, 0, errors.New("invalid hunk ranges")
	}
	oldStart, oldCount, err = parseHunkRange(fields[0][1:])
	if err != nil {
		return 0, 0, 0, 0, err
	}
	newStart, newCount, err = parseHunkRange(fields[1][1:])
	if err != nil {
		return 0, 0, 0, 0, err
	}
	return oldStart, oldCount, newStart, newCount, nil
}

func parseHunkRange(spec string) (start, count int, err error) {
	if comma := strings.IndexByte(spec, ','); comma >= 0 {
		start, err = strconv.Atoi(spec[:comma])
		if err != nil || start < 0 {
			return 0, 0, fmt.Errorf("invalid range start %q", spec)
		}
		count, err = strconv.Atoi(spec[comma+1:])
		if err != nil || count < 0 {
			return 0, 0, fmt.Errorf("invalid range count %q", spec)
		}
		return start, count, nil
	}
	start, err = strconv.Atoi(spec)
	if err != nil || start < 0 {
		return 0, 0, fmt.Errorf("invalid range start %q", spec)
	}
	return start, 1, nil
}

// StripTimestamp removes an optional trailing "\t<timestamp>" suffix from a '--- ' or '+++ ' path.
func StripTimestamp(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if idx := strings.IndexByte(trimmed, '\t'); idx >= 0 {
		return trimmed[:idx]
	}
	return trimmed
}

func parseHeaderPath(raw string, stripTab bool) string {
	s := strings.TrimSpace(raw)
	if stripTab {
		s = StripTimestamp(s)
	}
	if unquoted, err := UnquoteGitPath(s); err == nil {
		return unquoted
	}
	return strings.Trim(s, `"`)
}

// UnquoteGitPath decodes a git C-quoted path (for example `"a/caf\303\251.txt"`).
// Unquoted inputs are returned verbatim.
func UnquoteGitPath(raw string) (string, error) {
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return raw, nil
	}
	body := raw[1 : len(raw)-1]
	if !strings.ContainsRune(body, '\\') {
		return body, nil
	}
	out := make([]byte, 0, len(body))
	for i := 0; i < len(body); i++ {
		if body[i] != '\\' {
			out = append(out, body[i])
			continue
		}
		i++
		if i >= len(body) {
			return "", errors.New("diffwalk: dangling backslash in quoted git path")
		}
		switch body[i] {
		case 'a':
			out = append(out, '\a')
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'v':
			out = append(out, '\v')
		case '\\':
			out = append(out, '\\')
		case '"':
			out = append(out, '"')
		case '0', '1', '2', '3':
			if i+2 >= len(body) {
				return "", errors.New("diffwalk: truncated octal escape in quoted git path")
			}
			val, err := strconv.ParseUint(body[i:i+3], 8, 8)
			if err != nil {
				return "", fmt.Errorf("diffwalk: invalid octal escape in quoted git path: %w", err)
			}
			out = append(out, byte(val))
			i += 2
		default:
			return "", fmt.Errorf("diffwalk: unsupported escape \\%c in quoted git path", body[i])
		}
	}
	return string(out), nil
}

// ParseGitDiffHeaderPaths splits the argument of a "diff --git <old> <new>" header into
// unquoted repository-relative paths with leading "a/" and "b/" prefixes removed.
func ParseGitDiffHeaderPaths(rawArg string) (oldPath, newPath string) {
	trimmed := strings.TrimSpace(rawArg)
	if trimmed == "" {
		return "", ""
	}
	if strings.HasPrefix(trimmed, `"`) {
		first, rest, ok := consumeQuotedToken(trimmed)
		if ok {
			oldRaw := unquoteBestEffort(first)
			rest = strings.TrimSpace(rest)
			if strings.HasPrefix(rest, `"`) {
				second, _, ok2 := consumeQuotedToken(rest)
				if ok2 {
					return strings.TrimPrefix(oldRaw, "a/"), strings.TrimPrefix(unquoteBestEffort(second), "b/")
				}
			}
			return strings.TrimPrefix(oldRaw, "a/"), strings.TrimPrefix(unquoteBestEffort(rest), "b/")
		}
	}
	if strings.HasPrefix(trimmed, "a/") {
		if idx := strings.Index(trimmed, ` "b/`); idx > 0 {
			oldRaw := trimmed[2:idx]
			newRaw := unquoteBestEffort(strings.TrimSpace(trimmed[idx+1:]))
			return oldRaw, strings.TrimPrefix(newRaw, "b/")
		}
		if idx := strings.Index(trimmed, " b/"); idx > 0 {
			return trimmed[2:idx], trimmed[idx+3:]
		}
	}
	fields := strings.Fields(trimmed)
	if len(fields) >= 2 {
		oldRaw := unquoteBestEffort(fields[0])
		newRaw := unquoteBestEffort(fields[1])
		return strings.TrimPrefix(oldRaw, "a/"), strings.TrimPrefix(newRaw, "b/")
	}
	return "", ""
}

func consumeQuotedToken(s string) (token, rest string, ok bool) {
	if len(s) < 2 || s[0] != '"' {
		return "", s, false
	}
	for i := 1; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == '"' {
			return s[:i+1], s[i+1:], true
		}
	}
	return "", s, false
}

func unquoteBestEffort(raw string) string {
	if u, err := UnquoteGitPath(raw); err == nil {
		return u
	}
	return strings.Trim(raw, `"`)
}
