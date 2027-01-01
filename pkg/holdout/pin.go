package holdout

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/divergedev/converge/pkg/dlp"
)

const (
	// DefaultMaxSanitizedFeedbackBytes is the default 1 KiB ceiling for builder-facing holdout feedback.
	DefaultMaxSanitizedFeedbackBytes = 1024

	maxSanitizedScenarioIDBytes = 64
	redactedPlaceholder         = "holdout_feedback: [REDACTED_BY_DLP]"
	redactedIDToken             = "[redacted-id]"
	truncationSuffix            = "\n... (truncated)"
)

var (
	// ErrBundleSHA256Invalid is returned when an expected bundle digest is empty or not a 64-character hex SHA-256.
	ErrBundleSHA256Invalid = errors.New("holdout: expected SHA-256 must be a 64-character hex digest")
	// ErrBundleSHA256Mismatch is returned when bundle bytes do not match the pinned SHA-256 digest.
	ErrBundleSHA256Mismatch = errors.New("holdout: bundle SHA-256 digest mismatch")

	statusMismatchReasonRe = regexp.MustCompile(`^status (\d{3}) != expected (\d{3})$`)
)

// PinnedBundle identifies an out-of-repo holdout bundle pinned by its immutable SHA-256 digest.
type PinnedBundle struct {
	Ref           string `json:"ref"`
	SHA256        string `json:"sha256"`
	ScenarioCount int    `json:"scenarioCount"`
}

// ComputeBundleSHA256 returns the lowercase hex-encoded SHA-256 digest of raw bundle bytes.
func ComputeBundleSHA256(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// ValidateBundleSHA256 checks that expectedSHA256 is a strict 64-character hex SHA-256 digest.
func ValidateBundleSHA256(expectedSHA256 string) error {
	if len(expectedSHA256) != sha256.Size*2 {
		return ErrBundleSHA256Invalid
	}
	for i := 0; i < len(expectedSHA256); i++ {
		if !isHexByte(expectedSHA256[i]) {
			return ErrBundleSHA256Invalid
		}
	}
	return nil
}

// VerifyBundleSHA256 validates that expectedSHA256 is a strict 64-character hex SHA-256 digest
// and matches raw in constant time. Empty, malformed, or mismatched inputs fail closed.
func VerifyBundleSHA256(raw []byte, expectedSHA256 string) error {
	if err := ValidateBundleSHA256(expectedSHA256); err != nil {
		return err
	}
	actual := ComputeBundleSHA256(raw)
	normalized := strings.ToLower(expectedSHA256)
	if subtle.ConstantTimeCompare([]byte(actual), []byte(normalized)) != 1 {
		return ErrBundleSHA256Mismatch
	}
	return nil
}

// SanitizeResultForBuilder formats a holdout Result for builder feedback using only scenario IDs,
// pass/fail counts, HTTP status mismatch codes, and fixed failure categories. Raw response bodies,
// headers, URLs, and expected/forbidden substrings are never emitted. Output is checked with pkg/dlp
// fail-closed and strictly capped at maxBytes (defaulting to 1024 bytes when maxBytes <= 0).
func SanitizeResultForBuilder(res Result, maxBytes int) string {
	return sanitizeResultForBuilder(context.Background(), nil, res, maxBytes)
}

// SanitizeResultForBuilderWithDLP formats a holdout Result for builder feedback using extra
// DLP inspection BEFORE scenario-ID (64B) and output (maxBytes) truncation so secrets split
// across truncation boundaries are still caught and redacted fail-closed.
func SanitizeResultForBuilderWithDLP(ctx context.Context, extra dlp.Inspector, res Result, maxBytes int) string {
	return sanitizeResultForBuilder(ctx, extra, res, maxBytes)
}

func sanitizeResultForBuilder(ctx context.Context, extra dlp.Inspector, res Result, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxSanitizedFeedbackBytes
	}

	verdict := "FAIL"
	if res.Passed && res.Failed == 0 {
		verdict = "PASS"
	}
	passedCount := max(res.Executed-res.Failed, 0)

	lines := make([]string, 0, len(res.Outcomes)+1)
	lines = append(lines, fmt.Sprintf("holdout: %s executed=%d passed=%d failed=%d", verdict, res.Executed, passedCount, res.Failed))

	// Emit failing scenarios first so truncation never hides actionable failures behind passing checks.
	var passLines []string
	dlpErr := false
	for _, so := range res.Outcomes {
		safeID, err := sanitizeScenarioID(ctx, extra, so.ID)
		if err != nil {
			dlpErr = true
			break
		}
		if so.Passed {
			passLines = append(passLines, fmt.Sprintf("- id=%s result=pass", safeID))
			continue
		}
		category := classifyOutcomeReason(so.Reason)
		parts := []string{"- id=" + safeID, "result=fail"}
		if so.FailedStep > 0 {
			parts = append(parts, "step="+strconv.Itoa(so.FailedStep))
		}
		parts = append(parts, "category="+category)
		gotStatus, expectedStatus, hasExpected := parseStatusCodes(so)
		if gotStatus >= 100 && gotStatus <= 599 {
			parts = append(parts, "status="+strconv.Itoa(gotStatus))
		}
		if hasExpected && expectedStatus >= 100 && expectedStatus <= 599 {
			parts = append(parts, "expected="+strconv.Itoa(expectedStatus))
		}
		lines = append(lines, strings.Join(parts, " "))
	}
	if dlpErr {
		return truncateUTF8(redactedPlaceholder, maxBytes)
	}
	lines = append(lines, passLines...)

	out := strings.Join(lines, "\n")
	if hits, err := dlp.CheckTextWith(ctx, extra, out); err != nil || len(hits) > 0 {
		return truncateUTF8(redactedPlaceholder, maxBytes)
	}
	return capWithMarkerUTF8(out, maxBytes)
}

func sanitizeScenarioID(ctx context.Context, extra dlp.Inspector, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "unnamed", nil
	}
	// Check raw ID with DLP before truncating so secrets split across truncation boundaries are still caught.
	hits, err := dlp.CheckTextWith(ctx, extra, trimmed)
	if err != nil {
		return "", err
	}
	if len(hits) > 0 || containsURLIndicator(trimmed) {
		return redactedIDToken, nil
	}
	var b strings.Builder
	b.Grow(len(trimmed))
	for _, r := range trimmed {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			b.WriteByte('_')
			continue
		}
		b.WriteRune(r)
	}
	return truncateUTF8(b.String(), maxSanitizedScenarioIDBytes), nil
}

func containsURLIndicator(s string) bool {
	lower := strings.ToLower(s)
	return strings.Contains(lower, "://") || strings.Contains(lower, "http:") || strings.Contains(lower, "https:")
}

func classifyOutcomeReason(reason string) string {
	r := strings.TrimSpace(reason)
	switch {
	case strings.HasPrefix(r, "status "):
		return "status_mismatch"
	case strings.HasPrefix(r, "latency "):
		return "latency_exceeded"
	case strings.HasPrefix(r, "missing required substring"):
		return "required_assertion_failed"
	case strings.HasPrefix(r, "matched forbidden substring"):
		return "forbidden_assertion_failed"
	case strings.HasPrefix(r, "request error:"):
		return "request_error"
	case strings.HasPrefix(r, "read response:"):
		return "read_error"
	case strings.HasPrefix(r, "wait_timeout"):
		return "wait_timeout"
	case strings.HasPrefix(r, "var_extract_failed"):
		return "var_extract_failed"
	case strings.HasPrefix(r, "var_invalid"):
		return "var_invalid"
	case strings.HasPrefix(r, "var_dlp_blocked"):
		return "var_dlp_blocked"
	case strings.HasPrefix(r, "build request:"):
		return "build_error"
	default:
		return "verification_failed"
	}
}

func parseStatusCodes(so ScenarioOutcome) (got, expected int, hasExpected bool) {
	got = so.StatusCode
	matches := statusMismatchReasonRe.FindStringSubmatch(strings.TrimSpace(so.Reason))
	if len(matches) != 3 {
		return got, 0, false
	}
	parsedGot, errGot := strconv.Atoi(matches[1])
	parsedExp, errExp := strconv.Atoi(matches[2])
	if errGot != nil || errExp != nil {
		return got, 0, false
	}
	if got == 0 {
		got = parsedGot
	}
	return got, parsedExp, true
}

func isHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func capWithMarkerUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= len(truncationSuffix) {
		return truncateUTF8(s, maxBytes)
	}
	budget := maxBytes - len(truncationSuffix)
	head := truncateUTF8(s, budget)
	if idx := strings.LastIndexByte(head, '\n'); idx > 0 {
		head = head[:idx]
	}
	return head + truncationSuffix
}

func truncateUTF8(s string, maxBytes int) string {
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
