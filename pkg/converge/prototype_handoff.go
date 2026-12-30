package converge

import (
	"strings"
	"time"
)

const (
	// PrototypeHandoffBranchPrefix marks isolated prototype handoff branches so
	// WIP caps and engineering review-rollup metrics can exclude them cleanly.
	PrototypeHandoffBranchPrefix = "prototype-handoff/"

	// DefaultPrototypeHandoffTTL is the default retention window before an idle
	// prototype handoff draft branch/MR is eligible for janitor auto-close.
	DefaultPrototypeHandoffTTL = 7 * 24 * time.Hour
)

// IsPrototypeHandoffBranch reports whether branch targets the isolated
// prototype-handoff/* namespace with a non-empty suffix.
func IsPrototypeHandoffBranch(branch string) bool {
	b := strings.TrimSpace(branch)
	b = strings.TrimPrefix(b, "refs/heads/")
	lower := strings.ToLower(b)
	return strings.HasPrefix(lower, PrototypeHandoffBranchPrefix) && len(b) > len(PrototypeHandoffBranchPrefix)
}

// IsPrototypeHandoffChange reports whether a change request belongs to the
// isolated prototype handoff lane by branch prefix or bot author identity.
func IsPrototypeHandoffChange(branch, author string, handoffAuthors []string) bool {
	if IsPrototypeHandoffBranch(branch) {
		return true
	}
	a := strings.TrimSpace(author)
	if a == "" {
		return false
	}
	for _, candidate := range handoffAuthors {
		c := strings.TrimSpace(candidate)
		if c != "" && strings.EqualFold(a, c) {
			return true
		}
	}
	return false
}

// IsStalePrototypeHandoff reports whether a prototype handoff branch/MR has
// been idle for at least ttl (defaulting to DefaultPrototypeHandoffTTL).
func IsStalePrototypeHandoff(branch string, updatedAt, now time.Time, ttl time.Duration) bool {
	if !IsPrototypeHandoffBranch(branch) || updatedAt.IsZero() || now.IsZero() || now.Before(updatedAt) {
		return false
	}
	if ttl <= 0 {
		ttl = DefaultPrototypeHandoffTTL
	}
	return now.Sub(updatedAt) >= ttl
}
