package index

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/divergedev/converge/pkg/dlp"
)

const (
	// DefaultFailureMemoryTTL is the default retention window for L2 failure-signature memories.
	DefaultFailureMemoryTTL = 30 * 24 * time.Hour
	// MaxErrorSignatureChars is the maximum character count stored for normalized error signatures.
	MaxErrorSignatureChars = 240
	// MaxVerifiedFixHintChars is the maximum character count stored for verified fix hints.
	MaxVerifiedFixHintChars = 400
	// DefaultHistoricalHintsMaxTokens is the default token budget for <historical_hint> blocks.
	DefaultHistoricalHintsMaxTokens = 400
	// DefaultGraduationThreshold is the minimum prevented_retries required for skill graduation.
	DefaultGraduationThreshold = 3
	// defaultFailureMemoryLookupLimit caps LookupFailureMemories results when Query.Limit <= 0.
	defaultFailureMemoryLookupLimit = 8

	charsPerTokenApprox = 4
	archetypePrefix     = "archetype:"
)

// ErrInvalidFailureMemory is returned when a failure memory fails structural validation.
var ErrInvalidFailureMemory = errors.New("index: invalid failure memory")

// ErrFailureMemoryDLPViolation is returned when DLP flags unredacted secrets, PII, or PHI.
// Only static violation codes are attached; raw input values are never echoed.
var ErrFailureMemoryDLPViolation = errors.New("index: failure memory blocked by DLP")

// FailureMemory stores a residency-scoped, DLP-scrubbed failure signature and verified fix hint.
type FailureMemory struct {
	MemoryID          string    `json:"memoryId"`
	DataRegion        string    `json:"dataRegion"`
	RepoScope         string    `json:"repoScope"`
	ToolName          string    `json:"toolName"`
	NormalizedErrHash string    `json:"normalizedErrHash"`
	LockfileMajorHash string    `json:"lockfileMajorHash"`
	ErrorSignature    string    `json:"errorSignature"`
	VerifiedFixHint   string    `json:"verifiedFixHint"`
	ProvenanceRunIDs  []string  `json:"provenanceRunIds,omitempty"`
	TimesRetrieved    int       `json:"timesRetrieved"`
	PreventedRetries  int       `json:"preventedRetries"`
	GraduatedToSkill  bool      `json:"graduatedToSkill"`
	LastMatchedAt     time.Time `json:"lastMatchedAt"`
	ExpiresAt         time.Time `json:"expiresAt"`
}

// FailureMemoryQuery specifies strict scoping filters for retrieving matching failure memories.
type FailureMemoryQuery struct {
	DataRegion        string
	RepoScope         string
	ArchetypeScope    string
	ToolName          string
	NormalizedErrHash string
	LockfileMajorHash string
	Now               time.Time
	Limit             int
}

// FailureMemoryStore persists residency-scoped, DLP-scrubbed L2 failure signatures and verified fix hints.
type FailureMemoryStore interface {
	UpsertFailureMemory(ctx context.Context, mem FailureMemory) (FailureMemory, error)
	LookupFailureMemories(ctx context.Context, q FailureMemoryQuery) ([]FailureMemory, error)
	RecordMemoryOutcome(ctx context.Context, dataRegion, memoryID string, preventedRetry bool) error
	ListGraduationCandidates(ctx context.Context, dataRegion string, minPreventedRetries int) ([]FailureMemory, error)
	MarkMemoryGraduated(ctx context.Context, dataRegion, memoryID string) error
	PruneExpiredFailureMemories(ctx context.Context, now time.Time) (int64, error)
}

// FailureMemoryLister is an optional extension to FailureMemoryStore for listing
// active (unexpired) region-scoped failure memories in Studio APIs and dashboards.
type FailureMemoryLister interface {
	ListFailureMemories(ctx context.Context, dataRegion, repoScope string, limit int) ([]FailureMemory, error)
}

var (
	fmTimestampRe = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b`)
	fmUUIDRe      = regexp.MustCompile(`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`)
	fmHexPtrRe    = regexp.MustCompile(`\b0[xX][0-9a-fA-F]{4,}\b`)
	fmWinPathRe   = regexp.MustCompile(`(^|[\s'"=(,\[{])[A-Za-z]:\\(?:[A-Za-z0-9._-]+\\)+[A-Za-z0-9._-]+`)
	fmUnixPathRe  = regexp.MustCompile(`(^|[^A-Za-z0-9_:/.-])(?:/[A-Za-z0-9._-]+){2,}`)
	fmLineColRe   = regexp.MustCompile(`:\d+(?::\d+)?\b`)
	fmWordLineRe  = regexp.MustCompile(`(?i)\bline\s+\d+(?:\s*,?\s*col(?:umn)?\s+\d+)?\b`)
	fmWordColRe   = regexp.MustCompile(`(?i)\bcol(?:umn)?\s+\d+\b`)
)

// NormalizeErrorSignature deterministically normalizes raw tool error text by stripping
// RFC3339 timestamps, UUIDs, hex pointers, absolute paths, and line/column numbers,
// collapsing whitespace, capping the result at MaxErrorSignatureChars, and returning its SHA-256 hex hash.
func NormalizeErrorSignature(raw string) (normalized string, hash string) {
	s := strings.ReplaceAll(raw, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = fmTimestampRe.ReplaceAllString(s, "<ts>")
	s = fmUUIDRe.ReplaceAllString(s, "<uuid>")
	s = fmHexPtrRe.ReplaceAllString(s, "<ptr>")
	// Run path replacement twice so back-to-back space-delimited paths both match.
	for i := 0; i < 2; i++ {
		s = fmWinPathRe.ReplaceAllString(s, "${1}<path>")
		s = fmUnixPathRe.ReplaceAllString(s, "${1}<path>")
	}
	s = fmLineColRe.ReplaceAllString(s, ":<loc>")
	s = fmWordLineRe.ReplaceAllString(s, "line <loc>")
	s = fmWordColRe.ReplaceAllString(s, "col <loc>")
	s = strings.Join(strings.Fields(s), " ")
	if s == "" {
		return "", ""
	}
	if utf8.RuneCountInString(s) > MaxErrorSignatureChars {
		runes := []rune(s)
		s = strings.TrimSpace(string(runes[:MaxErrorSignatureChars]))
	}
	sum := sha256.Sum256([]byte(s))
	return s, hex.EncodeToString(sum[:])
}

// ValidateAndScrubFailureMemory validates required structural bounds and runs fail-closed DLP checks.
// Any detected secret, PII, or PHI pattern causes an ErrFailureMemoryDLPViolation error without echoing input text.
func ValidateAndScrubFailureMemory(mem FailureMemory) (FailureMemory, error) {
	mem.MemoryID = strings.TrimSpace(mem.MemoryID)
	mem.DataRegion = strings.ToLower(strings.TrimSpace(mem.DataRegion))
	mem.RepoScope = strings.TrimSpace(mem.RepoScope)
	mem.ToolName = strings.TrimSpace(mem.ToolName)
	mem.NormalizedErrHash = strings.ToLower(strings.TrimSpace(mem.NormalizedErrHash))
	mem.LockfileMajorHash = strings.ToLower(strings.TrimSpace(mem.LockfileMajorHash))
	mem.ErrorSignature = strings.TrimSpace(mem.ErrorSignature)
	mem.VerifiedFixHint = strings.TrimSpace(mem.VerifiedFixHint)
	mem.ProvenanceRunIDs = normalizeProvenanceRunIDs(mem.ProvenanceRunIDs)

	if mem.DataRegion == "" {
		return FailureMemory{}, fmt.Errorf("%w: dataRegion is required", ErrInvalidFailureMemory)
	}
	if mem.RepoScope == "" {
		return FailureMemory{}, fmt.Errorf("%w: repoScope is required", ErrInvalidFailureMemory)
	}
	if mem.ToolName == "" {
		return FailureMemory{}, fmt.Errorf("%w: toolName is required", ErrInvalidFailureMemory)
	}
	if mem.LockfileMajorHash == "" {
		return FailureMemory{}, fmt.Errorf("%w: lockfileMajorHash is required", ErrInvalidFailureMemory)
	}
	if mem.ErrorSignature == "" {
		return FailureMemory{}, fmt.Errorf("%w: errorSignature is required", ErrInvalidFailureMemory)
	}
	if mem.VerifiedFixHint == "" {
		return FailureMemory{}, fmt.Errorf("%w: verifiedFixHint is required", ErrInvalidFailureMemory)
	}
	if utf8.RuneCountInString(mem.ErrorSignature) > MaxErrorSignatureChars {
		return FailureMemory{}, fmt.Errorf("%w: errorSignature exceeds %d chars", ErrInvalidFailureMemory, MaxErrorSignatureChars)
	}
	if utf8.RuneCountInString(mem.VerifiedFixHint) > MaxVerifiedFixHintChars {
		return FailureMemory{}, fmt.Errorf("%w: verifiedFixHint exceeds %d chars", ErrInvalidFailureMemory, MaxVerifiedFixHintChars)
	}
	if mem.TimesRetrieved < 0 || mem.PreventedRetries < 0 {
		return FailureMemory{}, fmt.Errorf("%w: outcome counters must be non-negative", ErrInvalidFailureMemory)
	}

	var hits []string
	fieldsToScan := make([]string, 0, 5+len(mem.ProvenanceRunIDs))
	fieldsToScan = append(fieldsToScan, mem.MemoryID, mem.RepoScope, mem.ToolName, mem.ErrorSignature, mem.VerifiedFixHint)
	fieldsToScan = append(fieldsToScan, mem.ProvenanceRunIDs...)
	for _, field := range fieldsToScan {
		hits = append(hits, dlp.CheckText(field)...)
	}
	if len(hits) > 0 {
		sort.Strings(hits)
		return FailureMemory{}, fmt.Errorf("%w: %s", ErrFailureMemoryDLPViolation, strings.Join(slices.Compact(hits), ","))
	}

	if mem.NormalizedErrHash == "" {
		_, hash := NormalizeErrorSignature(mem.ErrorSignature)
		if hash == "" {
			return FailureMemory{}, fmt.Errorf("%w: normalizedErrHash is required", ErrInvalidFailureMemory)
		}
		mem.NormalizedErrHash = hash
	}
	if mem.MemoryID == "" {
		mem.MemoryID = deriveFailureMemoryID(mem.DataRegion, mem.RepoScope, mem.ToolName, mem.NormalizedErrHash, mem.LockfileMajorHash)
	}
	return mem, nil
}

func prepareFailureMemoryForStore(mem FailureMemory, now time.Time) (FailureMemory, error) {
	scrubbed, err := ValidateAndScrubFailureMemory(mem)
	if err != nil {
		return FailureMemory{}, err
	}
	now = now.UTC()
	if scrubbed.LastMatchedAt.IsZero() {
		scrubbed.LastMatchedAt = now
	} else {
		scrubbed.LastMatchedAt = scrubbed.LastMatchedAt.UTC()
	}
	if scrubbed.ExpiresAt.IsZero() {
		scrubbed.ExpiresAt = now.Add(DefaultFailureMemoryTTL)
	} else {
		scrubbed.ExpiresAt = scrubbed.ExpiresAt.UTC()
	}
	return scrubbed, nil
}

func normalizeFailureMemoryQuery(q FailureMemoryQuery, defaultNow time.Time) (FailureMemoryQuery, bool) {
	q.DataRegion = strings.ToLower(strings.TrimSpace(q.DataRegion))
	q.RepoScope = strings.TrimSpace(q.RepoScope)
	q.ArchetypeScope = strings.TrimSpace(q.ArchetypeScope)
	q.ToolName = strings.TrimSpace(q.ToolName)
	q.NormalizedErrHash = strings.ToLower(strings.TrimSpace(q.NormalizedErrHash))
	q.LockfileMajorHash = strings.ToLower(strings.TrimSpace(q.LockfileMajorHash))
	if q.Now.IsZero() {
		q.Now = defaultNow.UTC()
	} else {
		q.Now = q.Now.UTC()
	}
	if q.Limit <= 0 {
		q.Limit = defaultFailureMemoryLookupLimit
	}
	if q.DataRegion == "" || q.ToolName == "" || q.NormalizedErrHash == "" || q.LockfileMajorHash == "" {
		return FailureMemoryQuery{}, false
	}
	if q.RepoScope == "" && q.ArchetypeScope == "" {
		return FailureMemoryQuery{}, false
	}
	return q, true
}

func deriveFailureMemoryID(dataRegion, repoScope, toolName, normalizedErrHash, lockfileMajorHash string) string {
	key := failureMemoryUniqueKey(dataRegion, repoScope, toolName, normalizedErrHash, lockfileMajorHash)
	sum := sha256.Sum256([]byte(key))
	return "fm-" + hex.EncodeToString(sum[:12])
}

func failureMemoryUniqueKey(dataRegion, repoScope, toolName, normalizedErrHash, lockfileMajorHash string) string {
	return dataRegion + "\x00" + repoScope + "\x00" + toolName + "\x00" + normalizedErrHash + "\x00" + lockfileMajorHash
}

func normalizeProvenanceRunIDs(ids []string) []string {
	if len(ids) == 0 {
		return nil
	}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id != "" {
			out = append(out, id)
		}
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return slices.Compact(out)
}

func mergeProvenanceRunIDs(existing, incoming []string) []string {
	if len(existing) == 0 && len(incoming) == 0 {
		return nil
	}
	combined := make([]string, 0, len(existing)+len(incoming))
	combined = append(combined, existing...)
	combined = append(combined, incoming...)
	return normalizeProvenanceRunIDs(combined)
}

func sanitizeHintDelimiter(s string) string {
	r := strings.NewReplacer(
		"</historical_hint", "<\\/historical_hint",
		"<historical_hint", "\\<historical_hint",
	)
	return r.Replace(strings.TrimSpace(s))
}

// FormatHistoricalHints renders DLP-clean historical failure hints wrapped in <historical_hint>
// delimiters within the requested approximate token budget (default 400 tokens ≈ 1600 chars)
// for tail-only attempt >= 2 retry injection.
func FormatHistoricalHints(memories []FailureMemory, maxTokens int) string {
	if len(memories) == 0 {
		return ""
	}
	if maxTokens <= 0 {
		maxTokens = DefaultHistoricalHintsMaxTokens
	}
	maxChars := maxTokens * charsPerTokenApprox
	var b strings.Builder
	for _, mem := range memories {
		if len(dlp.CheckText(mem.ErrorSignature)) > 0 ||
			len(dlp.CheckText(mem.VerifiedFixHint)) > 0 ||
			len(dlp.CheckText(mem.RepoScope)) > 0 ||
			len(dlp.CheckText(mem.ToolName)) > 0 {
			continue
		}
		block := fmt.Sprintf(
			"<historical_hint tool=%q scope=%q prevented_retries=\"%d\">\nsignature: %s\nfix: %s\n</historical_hint>",
			sanitizeHintDelimiter(mem.ToolName),
			sanitizeHintDelimiter(mem.RepoScope),
			mem.PreventedRetries,
			sanitizeHintDelimiter(mem.ErrorSignature),
			sanitizeHintDelimiter(mem.VerifiedFixHint),
		)
		sep := ""
		if b.Len() > 0 {
			sep = "\n"
		}
		if utf8.RuneCountInString(b.String())+utf8.RuneCountInString(sep)+utf8.RuneCountInString(block) > maxChars {
			break
		}
		b.WriteString(sep)
		b.WriteString(block)
	}
	return b.String()
}
