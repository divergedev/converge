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
	hl7MSHRe     = regexp.MustCompile(`(?m)^MSH\|[^\r\n]*`)
	hl7PIDRe     = regexp.MustCompile(`(?m)^PID\|[^\r\n]*`)
	mrnRe         = regexp.MustCompile(`(?i)\b(?:mrn|medical[\s_-]?record[\s_-]?(?:number|no|id))\s*[:=#]?\s*[A-Z0-9-]{4,}`)
	patientDOBRe  = regexp.MustCompile(`(?i)\b(?:dob|date[\s_-]?of[\s_-]?birth|patient[\s_-]?birth(?:date)?)\s*[:=#]?\s*(?:\d{4}[-/]\d{2}[-/]\d{2}|\d{2}[-/]\d{2}[-/]\d{4})`)
	patientNameRe = regexp.MustCompile(`(?i)\b(?:patient[\s_-]?name|patient[\s_-]?id|first[\s_-]?name|last[\s_-]?name)\s*[:=#]\s*\S+`)
)

// CheckText scans an arbitrary text string for secrets, PII, HL7 segments, and PHI patterns,
// returning sorted deduplicated violation codes. Scanning is strictly fail-closed (no sanitization).
func CheckText(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var hits []string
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
	if hl7MSHRe.MatchString(raw) {
		hits = append(hits, "phi_hl7_msh")
	}
	if hl7PIDRe.MatchString(raw) {
		hits = append(hits, "phi_hl7_pid")
	}
	if mrnRe.MatchString(raw) {
		hits = append(hits, "phi_mrn_pattern")
	}
	if patientDOBRe.MatchString(raw) {
		hits = append(hits, "phi_patient_dob")
	}
	if patientNameRe.MatchString(raw) {
		hits = append(hits, "phi_patient_identifier")
	}
	if len(hits) == 0 {
		return nil
	}
	sort.Strings(hits)
	return slices.Compact(hits)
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
