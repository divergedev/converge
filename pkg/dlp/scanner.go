package dlp

import (
	"bytes"
	"context"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/divergedev/converge/pkg/converge"
)

const maxWorkOrderTextBytes = 32 * 1024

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

var (
	privateKeyRe    = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	tokenRe         = regexp.MustCompile(`\b(?:glpat-|ghp_|github_pat_|AIza|sk-)[A-Za-z0-9_-]+`)
	ssnRe           = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	emailRe         = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)
	phoneRe         = regexp.MustCompile(`(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b`)
	hl7MSHRe        = regexp.MustCompile(`(?m)(?:^|[\s:;,"'(])MSH\|[^\r\n]*`)
	hl7PIDRe        = regexp.MustCompile(`(?m)(?:^|[\s:;,"'(])PID\|[^\r\n]*`)
	hl7SegmentRe    = regexp.MustCompile(`(?m)(?:^|[\s:;,"'(])(?:OBX|OBR|PV1|NK1)\|[^\r\n]*`)
	mrnRe           = regexp.MustCompile(`(?i)\b(?:mrn|medical[\s_-]?record[\s_-]?(?:number|no|id))\s*[:=#]?\s*[A-Z0-9-]{4,}`)
	patientDOBRe    = regexp.MustCompile(`(?i)\b(?:dob|date[\s_-]?of[\s_-]?birth|patient[\s_-]?birth(?:date)?)\s*[:=#]?\s*(?:\d{4}[-/]\d{2}[-/]\d{2}|\d{2}[-/]\d{2}[-/]\d{4})`)
	patientNameRe   = regexp.MustCompile(`(?i)\b(?:patient[\s_-]?name|patient[\s_-]?id|first[\s_-]?name|last[\s_-]?name)\s*[:=#]\s*\S+`)
	fhirResourceRe  = regexp.MustCompile(`(?i)"resourceType"\s*:\s*"(?:Patient|Observation|DiagnosticReport|DocumentReference|Condition|Encounter|MedicationRequest|AllergyIntolerance)"`)
	clinicalIDRe    = regexp.MustCompile(`(?i)\b(?:acc(?:ession)?|enc(?:ounter)?|chart)[\s_-]?(?:number|no|id)\s*[:=#]\s*[A-Z0-9-]{4,}`)
	encodedHL7Re    = regexp.MustCompile(`(?:TVNIf|UElEf)[A-Za-z0-9+/=]{6,}`)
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
	if hl7SegmentRe.MatchString(raw) {
		hits = append(hits, "phi_hl7_segment")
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
	if fhirResourceRe.MatchString(raw) {
		hits = append(hits, "phi_fhir_resource")
	}
	if clinicalIDRe.MatchString(raw) {
		hits = append(hits, "phi_clinical_identifier")
	}
	if encodedHL7Re.MatchString(raw) {
		hits = append(hits, "phi_encoded_hl7")
	}
	if len(hits) == 0 {
		return nil
	}
	sort.Strings(hits)
	return slices.Compact(hits)
}

// CheckTextWith runs deterministic CheckText plus an optional pluggable Inspector.
// Inspector failures fail closed by returning "dlp_inspector_error" alongside a wrapped error
// that never embeds raw input text.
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
			return slices.Compact(hits), fmt.Errorf("dlp inspector failed: %w", err)
		}
	}
	if len(hits) == 0 {
		return nil, nil
	}
	sort.Strings(hits)
	return slices.Compact(hits), nil
}

// CheckUnifiedDiff scans added lines ('+' excluding '+++') grouped by file path
// using CheckTextWith so multi-line secrets and structured clinical segments are detected.
// Removed lines ('-') and diff headers are ignored. Returns sorted DiffDLPHit entries
// containing only file paths and deduplicated violation codes.
func CheckUnifiedDiff(ctx context.Context, extra Inspector, diff []byte) ([]DiffDLPHit, error) {
	if len(diff) == 0 {
		return nil, nil
	}
	var currentFile string
	addedByFile := make(map[string][]string)
	for _, rawLine := range bytes.Split(diff, []byte{'\n'}) {
		s := strings.TrimRight(string(rawLine), "\r")
		if strings.HasPrefix(s, "+++ ") {
			p := strings.TrimSpace(strings.TrimPrefix(s, "+++ "))
			p = strings.TrimPrefix(p, "b/")
			if p == "/dev/null" {
				currentFile = ""
			} else {
				currentFile = path.Clean(p)
			}
			continue
		}
		if currentFile == "" || !strings.HasPrefix(s, "+") || strings.HasPrefix(s, "+++") {
			continue
		}
		addedByFile[currentFile] = append(addedByFile[currentFile], strings.TrimPrefix(s, "+"))
	}
	if len(addedByFile) == 0 {
		return nil, nil
	}
	files := make([]string, 0, len(addedByFile))
	for f := range addedByFile {
		files = append(files, f)
	}
	sort.Strings(files)

	var results []DiffDLPHit
	var firstErr error
	for _, f := range files {
		joined := strings.Join(addedByFile[f], "\n")
		hits, err := CheckTextWith(ctx, extra, joined)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		if len(hits) > 0 {
			results = append(results, DiffDLPHit{File: f, Violations: hits})
		}
	}
	return results, firstErr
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
