package ingest

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/divergedev/converge/pkg/dlp"
)

// ErrRawRowDataDisallowed is returned when a warehouse schema profile payload contains raw row dumps.
var ErrRawRowDataDisallowed = errors.New("ingest: raw sql row data is prohibited in warehouse schema profiles")

var insertValuesRe = regexp.MustCompile(`(?is)\binsert\s+(?:ignore\s+|or\s+\w+\s+)?into\s+[^\s(]+(?:\s*\([^)]*\))?\s+values\s*\(`)

// RejectRawRowData rejects explicit SQL INSERT ... VALUES (...) row dumps fail-closed.
func RejectRawRowData(raw string) error {
	if insertValuesRe.MatchString(raw) {
		return ErrRawRowDataDisallowed
	}
	return nil
}

// SanitizeWarehouseProfileText rejects raw SQL row dumps, strips SQL literals, and verifies
// the resulting profile text passes fail-closed DLP scanning.
func SanitizeWarehouseProfileText(raw string) (string, error) {
	if err := RejectRawRowData(raw); err != nil {
		return "", err
	}
	stripped := StripSQLLiterals(raw)
	if hits := dlp.CheckText(stripped); len(hits) > 0 {
		return "", fmt.Errorf("%w: %s", ErrDLPViolation, strings.Join(hits, ", "))
	}
	return stripped, nil
}

// StripSQLLiterals replaces single-quoted strings (including doubled-quote and backslash escapes),
// prefixed hex/binary/escape string literals, dollar-quoted strings, hex/binary numeric literals,
// and standalone numeric filter literals with "?", while preserving SQL keywords and identifiers
// containing digits (such as col_2, table1, v2_orders, and p95_ms).
func StripSQLLiterals(raw string) string {
	n := len(raw)
	if n == 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(n)

	for i := 0; i < n; {
		ch := raw[i]

		// Prefixed string literals: X'...', B'...', E'...', N'...' (when not part of an identifier).
		if (ch == 'x' || ch == 'X' || ch == 'b' || ch == 'B' || ch == 'e' || ch == 'E' || ch == 'n' || ch == 'N') &&
			i+1 < n && raw[i+1] == '\'' && (i == 0 || !isIdentChar(raw[i-1])) {
			i = consumeSingleQuoted(raw, i+1)
			b.WriteByte('?')
			continue
		}

		// Standard single-quoted string literal: '...'.
		if ch == '\'' {
			i = consumeSingleQuoted(raw, i)
			b.WriteByte('?')
			continue
		}

		// Dollar-quoted string literal: $$...$$ or $tag$...$tag$.
		if ch == '$' {
			if endTag, ok := matchDollarTag(raw, i); ok {
				tag := raw[i:endTag]
				closeIdx := strings.Index(raw[endTag:], tag)
				if closeIdx >= 0 {
					i = endTag + closeIdx + len(tag)
				} else {
					// Fail-closed on unclosed dollar-quoted literal.
					i = n
				}
				b.WriteByte('?')
				continue
			}
		}

		// Hex or binary numeric literals: 0x..., 0X..., 0b..., 0B... (when not part of an identifier).
		if ch == '0' && i+2 < n && (i == 0 || !isIdentChar(raw[i-1])) {
			next := raw[i+1]
			if (next == 'x' || next == 'X') && isHexDigit(raw[i+2]) {
				j := i + 2
				for j < n && isHexDigit(raw[j]) {
					j++
				}
				if j == n || !isIdentStartOrDollar(raw[j]) {
					i = j
					b.WriteByte('?')
					continue
				}
			}
			if (next == 'b' || next == 'B') && (raw[i+2] == '0' || raw[i+2] == '1') {
				j := i + 2
				for j < n && (raw[j] == '0' || raw[j] == '1') {
					j++
				}
				if j == n || !isIdentStartOrDollar(raw[j]) {
					i = j
					b.WriteByte('?')
					continue
				}
			}
		}

		// Standalone numeric literal (e.g. 12345, 98.6, 1.5e-3, or .5 after operator/whitespace).
		if (isDigit(ch) && (i == 0 || !isIdentChar(raw[i-1]))) ||
			(ch == '.' && i+1 < n && isDigit(raw[i+1]) && (i == 0 || (!isIdentChar(raw[i-1]) && raw[i-1] != '.'))) {
			j := consumeNumber(raw, i)
			if j == n || !isIdentStartOrDollar(raw[j]) {
				i = j
				b.WriteByte('?')
				continue
			}
		}

		b.WriteByte(ch)
		i++
	}
	return b.String()
}

func consumeSingleQuoted(s string, start int) int {
	n := len(s)
	for i := start + 1; i < n; i++ {
		if s[i] == '\\' && i+1 < n {
			i++
			continue
		}
		if s[i] == '\'' {
			if i+1 < n && s[i+1] == '\'' {
				i++
				continue
			}
			return i + 1
		}
	}
	// Fail-closed on unclosed single-quoted literal.
	return n
}

func matchDollarTag(s string, start int) (int, bool) {
	n := len(s)
	if start+1 >= n || s[start] != '$' {
		return 0, false
	}
	if s[start+1] == '$' {
		return start + 2, true
	}
	if !isAlphaOrUnderscore(s[start+1]) {
		return 0, false
	}
	for i := start + 2; i < n; i++ {
		c := s[i]
		if c == '$' {
			return i + 1, true
		}
		if !isAlphaOrUnderscore(c) && !isDigit(c) {
			return 0, false
		}
	}
	return 0, false
}

func consumeNumber(s string, start int) int {
	n := len(s)
	i := start
	for i < n && isDigit(s[i]) {
		i++
	}
	if i < n && s[i] == '.' && i+1 < n && isDigit(s[i+1]) {
		i++
		for i < n && isDigit(s[i]) {
			i++
		}
	}
	if i < n && (s[i] == 'e' || s[i] == 'E') {
		j := i + 1
		if j < n && (s[j] == '+' || s[j] == '-') {
			j++
		}
		if j < n && isDigit(s[j]) {
			for j < n && isDigit(s[j]) {
				j++
			}
			i = j
		}
	}
	return i
}

func isDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func isHexDigit(c byte) bool {
	return isDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func isAlphaOrUnderscore(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isIdentStartOrDollar(c byte) bool {
	return isAlphaOrUnderscore(c) || c == '$'
}

func isIdentChar(c byte) bool {
	return isIdentStartOrDollar(c) || isDigit(c)
}
