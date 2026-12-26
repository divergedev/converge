package canary

import (
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"sync"
)

const (
	// RevertBlockedReasonSchemaMigration is returned when automated revert is blocked
	// because a commit modifies schema or migration files.
	RevertBlockedReasonSchemaMigration = "SCHEMA_MIGRATION_PRESENT"

	// GlobalScopeKey trips every scope when passed to ScopedBreaker.TripScope.
	GlobalScopeKey = "*"

	// DefaultBisectMaxSteps is the default probe budget for PlanBinaryBisect.
	DefaultBisectMaxSteps = 3
)

// ErrSchemaMigrationPresent indicates that a commit touches schema or migration files
// and cannot be safely auto-reverted.
var ErrSchemaMigrationPresent = errors.New(RevertBlockedReasonSchemaMigration)

// GuardRevertCommit rejects commits touching database schema or migration paths.
// Matching is case-insensitive and path-normalized across POSIX and Windows separators.
func GuardRevertCommit(changedFiles []string) error {
	for _, raw := range changedFiles {
		norm := normalizeGuardPath(raw)
		if norm == "" {
			continue
		}
		if isSchemaMigrationPath(norm) {
			return fmt.Errorf("%w: %s", ErrSchemaMigrationPresent, norm)
		}
	}
	return nil
}

func normalizeGuardPath(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, `\`, "/")
	s = strings.ToLower(s)
	s = path.Clean(s)
	s = strings.TrimPrefix(s, "./")
	s = strings.TrimLeft(s, "/")
	if s == "." || s == "" {
		return ""
	}
	return s
}

func isSchemaMigrationPath(norm string) bool {
	base := path.Base(norm)
	switch base {
	case "atlas.hcl", "atlas.sum", "schema.sql":
		return true
	}

	dirPrefixes := []string{
		"migrations/",
		"db/migrate/",
		"alembic/versions/",
		"prisma/migrations/",
	}
	for _, prefix := range dirPrefixes {
		if strings.HasPrefix(norm, prefix) || strings.Contains(norm, "/"+prefix) {
			return true
		}
	}

	if strings.HasSuffix(base, ".sql") {
		segments := strings.Split(norm, "/")
		for _, seg := range segments[:len(segments)-1] {
			if strings.Contains(seg, "migration") || strings.Contains(seg, "migrate") || strings.Contains(seg, "schema") {
				return true
			}
		}
	}

	return false
}

// ScopedBreaker tracks independent circuit-breaker trips per scope key (for example
// repository path or pod name) without halting unrelated scopes. Tripping GlobalScopeKey ("*")
// trips every scope until reset.
type ScopedBreaker struct {
	mu      sync.RWMutex
	tripped map[string]string
}

// NewScopedBreaker constructs an empty ScopedBreaker.
func NewScopedBreaker() *ScopedBreaker {
	return &ScopedBreaker{
		tripped: make(map[string]string),
	}
}

// TripScope trips the circuit breaker for scopeKey with reason.
func (b *ScopedBreaker) TripScope(scopeKey, reason string) {
	key := strings.TrimSpace(scopeKey)
	if key == "" {
		return
	}
	b.mu.Lock()
	if b.tripped == nil {
		b.tripped = make(map[string]string)
	}
	b.tripped[key] = strings.TrimSpace(reason)
	b.mu.Unlock()
}

// ResetScope clears the tripped state for scopeKey.
func (b *ScopedBreaker) ResetScope(scopeKey string) {
	key := strings.TrimSpace(scopeKey)
	if key == "" {
		return
	}
	b.mu.Lock()
	delete(b.tripped, key)
	b.mu.Unlock()
}

// IsScopeTripped reports whether scopeKey is tripped directly or via wildcard "*".
func (b *ScopedBreaker) IsScopeTripped(scopeKey string) bool {
	key := strings.TrimSpace(scopeKey)
	b.mu.RLock()
	defer b.mu.RUnlock()
	if _, global := b.tripped[GlobalScopeKey]; global {
		return true
	}
	if key == "" {
		return false
	}
	_, ok := b.tripped[key]
	return ok
}

// TrippedScopes returns a sorted snapshot of all currently tripped scope keys.
func (b *ScopedBreaker) TrippedScopes() []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if len(b.tripped) == 0 {
		return nil
	}
	out := make([]string, 0, len(b.tripped))
	for k := range b.tripped {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// BisectVerdict represents the soak outcome for a probed commit.
type BisectVerdict string

const (
	BisectGood BisectVerdict = "good"
	BisectBad  BisectVerdict = "bad"
)

// BisectStatus represents the lifecycle state of a BisectPlan.
type BisectStatus string

const (
	BisectInProgress   BisectStatus = "in_progress"
	BisectComplete     BisectStatus = "complete"
	BisectInconclusive BisectStatus = "inconclusive"
)

// BisectPlan tracks a deterministic binary soak-bisect over chronologically ordered
// suspect commits (oldest to newest) within a fixed probe budget.
type BisectPlan struct {
	Commits    []string     `json:"commits"`
	MaxSteps   int          `json:"maxSteps"`
	StepsTaken int          `json:"stepsTaken"`
	Low        int          `json:"low"`
	High       int          `json:"high"`
	NextIndex  int          `json:"nextIndex"`
	NextSHA    string       `json:"nextSha,omitempty"`
	CulpritSHA string       `json:"culpritSha,omitempty"`
	Status     BisectStatus `json:"status"`
}

// PlanBinaryBisect creates a deterministic binary bisect plan over commits (ordered oldest
// to newest). When maxSteps <= 0, DefaultBisectMaxSteps (3) is used.
func PlanBinaryBisect(commits []string, maxSteps int) BisectPlan {
	if maxSteps <= 0 {
		maxSteps = DefaultBisectMaxSteps
	}
	clean := make([]string, 0, len(commits))
	for _, raw := range commits {
		sha := strings.TrimSpace(raw)
		if sha != "" {
			clean = append(clean, sha)
		}
	}
	if len(clean) == 0 {
		return BisectPlan{
			MaxSteps:  maxSteps,
			NextIndex: -1,
			Status:    BisectInconclusive,
		}
	}
	if len(clean) == 1 {
		return BisectPlan{
			Commits:    clean,
			MaxSteps:   maxSteps,
			Low:        0,
			High:       0,
			NextIndex:  -1,
			CulpritSHA: clean[0],
			Status:     BisectComplete,
		}
	}
	hi := len(clean) - 1
	mid := hi / 2
	return BisectPlan{
		Commits:   clean,
		MaxSteps:  maxSteps,
		Low:       0,
		High:      hi,
		NextIndex: mid,
		NextSHA:   clean[mid],
		Status:    BisectInProgress,
	}
}

// Step advances the bisect search using the soak verdict for NextSHA and returns the
// updated BisectStatus (BisectInProgress, BisectComplete, or BisectInconclusive).
func (p *BisectPlan) Step(verdict BisectVerdict) BisectStatus {
	if p == nil {
		return BisectInconclusive
	}
	if p.Status != BisectInProgress {
		return p.Status
	}
	if p.StepsTaken >= p.MaxSteps || p.NextIndex < p.Low || p.NextIndex > p.High {
		p.NextIndex = -1
		p.NextSHA = ""
		p.Status = BisectInconclusive
		return p.Status
	}

	switch verdict {
	case BisectBad:
		p.High = p.NextIndex
	case BisectGood:
		p.Low = p.NextIndex + 1
	default:
		p.NextIndex = -1
		p.NextSHA = ""
		p.Status = BisectInconclusive
		return p.Status
	}
	p.StepsTaken++

	if p.Low >= p.High {
		p.CulpritSHA = p.Commits[p.Low]
		p.NextIndex = -1
		p.NextSHA = ""
		p.Status = BisectComplete
		return p.Status
	}
	if p.StepsTaken >= p.MaxSteps {
		p.NextIndex = -1
		p.NextSHA = ""
		p.Status = BisectInconclusive
		return p.Status
	}

	mid := p.Low + (p.High-p.Low)/2
	p.NextIndex = mid
	p.NextSHA = p.Commits[mid]
	p.Status = BisectInProgress
	return p.Status
}
