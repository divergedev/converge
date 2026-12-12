package dlp

import (
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/divergedev/converge/pkg/converge"
)

const maxWorkOrderTextBytes = 32 * 1024

var (
	privateKeyRe = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	tokenRe      = regexp.MustCompile(`\b(?:glpat-|ghp_|github_pat_|AIza|sk-)[A-Za-z0-9_-]+`)
	ssnRe        = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	emailRe      = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)
	phoneRe      = regexp.MustCompile(`(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b`)
)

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
		if strings.TrimSpace(raw) == "" {
			continue
		}
		if privateKeyRe.MatchString(raw) {
			hits = append(hits, "private_key_material")
		}
		if tokenRe.MatchString(raw) {
			hits = append(hits, "secret_token_pattern")
		}
		if ssnRe.MatchString(raw) {
			hits = append(hits, "phi_ssn_pattern")
		}
		if emailRe.MatchString(raw) {
			hits = append(hits, "pii_email_pattern")
		}
		if phoneRe.MatchString(raw) {
			hits = append(hits, "pii_phone_pattern")
		}
	}

	if len(hits) == 0 {
		return nil
	}
	sort.Strings(hits)
	return slices.Compact(hits)
}
