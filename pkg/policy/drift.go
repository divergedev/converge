package policy

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/divergedev/converge/internal/dlptext"
)

// DriftCode identifies a closed repository policy-drift condition.
type DriftCode string

const (
	DriftCodeMissingCodeowners         DriftCode = "MISSING_CODEOWNERS"
	DriftCodeMissingNpmrcIgnoreScripts DriftCode = "MISSING_NPMRC_IGNORE_SCRIPTS"
	DriftCodeUnprotectedDefaultBranch  DriftCode = "UNPROTECTED_DEFAULT_BRANCH"
	DriftCodeMissingRequiredChecks     DriftCode = "MISSING_REQUIRED_CHECKS"
	DriftCodeAllowAutoMergeMismatch    DriftCode = "ALLOW_AUTO_MERGE_MISMATCH"
	DriftCodeStalePolicyDigest         DriftCode = "STALE_POLICY_DIGEST"
)

// DriftSeverity ranks the operational risk of a policy drift finding.
type DriftSeverity string

const (
	DriftSeverityCritical DriftSeverity = "critical"
	DriftSeverityHigh     DriftSeverity = "high"
	DriftSeverityMedium   DriftSeverity = "medium"
)

// MaxDriftReportBytes caps rendered fleet drift markdown in UTF-8 bytes.
const MaxDriftReportBytes = 4096

// ErrDriftReportDLPViolation is returned when DLP detects secrets, PII, or PHI in drift report inputs or output.
var ErrDriftReportDLPViolation = errors.New("policy: drift report blocked by DLP")

// DriftCheckInput describes the observed vs expected policy posture of a single enrolled repository.
type DriftCheckInput struct {
	RepoPath                  string `json:"repoPath"`
	Language                  string `json:"language,omitempty"`
	EnrolledStage             string `json:"enrolledStage,omitempty"`
	HasCodeowners             bool   `json:"hasCodeowners"`
	HasNpmrcIgnoreScripts     bool   `json:"hasNpmrcIgnoreScripts"`
	DefaultBranchProtected    bool   `json:"defaultBranchProtected"`
	RequiredStatusChecksCount int    `json:"requiredStatusChecksCount"`
	ExpectedAllowAutoMerge    bool   `json:"expectedAllowAutoMerge"`
	ObservedAllowAutoMerge    bool   `json:"observedAllowAutoMerge"`
	ExpectedPolicyDigest      string `json:"expectedPolicyDigest,omitempty"`
	ObservedPolicyDigest      string `json:"observedPolicyDigest,omitempty"`
}

// DriftFinding records one deterministic policy drift finding for a repository.
type DriftFinding struct {
	RepoPath string        `json:"repoPath"`
	Code     DriftCode     `json:"code"`
	Severity DriftSeverity `json:"severity"`
	Message  string        `json:"message"`
}

// DriftReport captures the policy drift audit result for a single repository.
type DriftReport struct {
	RepoPath      string         `json:"repoPath"`
	EnrolledStage string         `json:"enrolledStage,omitempty"`
	FailClosed    bool           `json:"failClosed"`
	Findings      []DriftFinding `json:"findings,omitempty"`
}

// FleetDriftReport aggregates deterministic drift findings across enrolled repositories.
type FleetDriftReport struct {
	TotalRepos    int            `json:"totalRepos"`
	DriftedRepos  int            `json:"driftedRepos"`
	CriticalCount int            `json:"criticalCount"`
	HighCount     int            `json:"highCount"`
	MediumCount   int            `json:"mediumCount"`
	FailClosed    bool           `json:"failClosed"`
	Repos         []DriftReport  `json:"repos,omitempty"`
	Findings      []DriftFinding `json:"findings,omitempty"`
}

func severityRank(s DriftSeverity) int {
	switch s {
	case DriftSeverityCritical:
		return 0
	case DriftSeverityHigh:
		return 1
	case DriftSeverityMedium:
		return 2
	default:
		return 3
	}
}

func requiresNpmrcIgnoreScripts(lang string) bool {
	switch strings.ToLower(strings.TrimSpace(lang)) {
	case "node", "nodejs", "node.js", "js", "javascript", "ts", "typescript":
		return true
	default:
		return false
	}
}

func sortDriftFindings(findings []DriftFinding) {
	sort.Slice(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.RepoPath != b.RepoPath {
			return a.RepoPath < b.RepoPath
		}
		if severityRank(a.Severity) != severityRank(b.Severity) {
			return severityRank(a.Severity) < severityRank(b.Severity)
		}
		if a.Code != b.Code {
			return a.Code < b.Code
		}
		return a.Message < b.Message
	})
}

// AuditRepoDrift evaluates a single repository against expected tier policy guardrails.
// Any critical or high finding sets FailClosed=true.
func AuditRepoDrift(in DriftCheckInput) DriftReport {
	repoPath := strings.TrimSpace(in.RepoPath)
	stage := strings.TrimSpace(in.EnrolledStage)
	rep := DriftReport{
		RepoPath:      repoPath,
		EnrolledStage: stage,
	}

	add := func(code DriftCode, sev DriftSeverity, msg string) {
		rep.Findings = append(rep.Findings, DriftFinding{
			RepoPath: repoPath,
			Code:     code,
			Severity: sev,
			Message:  msg,
		})
		if sev == DriftSeverityCritical || sev == DriftSeverityHigh {
			rep.FailClosed = true
		}
	}

	if !in.HasCodeowners {
		add(DriftCodeMissingCodeowners, DriftSeverityHigh, "CODEOWNERS file is missing")
	}
	if requiresNpmrcIgnoreScripts(in.Language) && !in.HasNpmrcIgnoreScripts {
		add(DriftCodeMissingNpmrcIgnoreScripts, DriftSeverityHigh, ".npmrc ignore-scripts=true is missing")
	}
	if !in.DefaultBranchProtected {
		add(DriftCodeUnprotectedDefaultBranch, DriftSeverityCritical, "default branch protection is disabled")
	}
	if in.RequiredStatusChecksCount <= 0 {
		add(DriftCodeMissingRequiredChecks, DriftSeverityHigh, "no required status checks configured on default branch")
	}
	if in.ExpectedAllowAutoMerge != in.ObservedAllowAutoMerge {
		sev := DriftSeverityHigh
		msg := "allow_auto_merge is disabled when expected enabled"
		if in.ObservedAllowAutoMerge && !in.ExpectedAllowAutoMerge {
			sev = DriftSeverityCritical
			msg = "allow_auto_merge is enabled when expected disabled"
		}
		add(DriftCodeAllowAutoMergeMismatch, sev, msg)
	}
	expDigest := strings.TrimSpace(in.ExpectedPolicyDigest)
	obsDigest := strings.TrimSpace(in.ObservedPolicyDigest)
	if expDigest != "" && expDigest != obsDigest {
		add(DriftCodeStalePolicyDigest, DriftSeverityMedium, "observed policy digest does not match expected digest")
	}

	sortDriftFindings(rep.Findings)
	return rep
}

// AuditFleetDrift evaluates all repositories and returns a deterministically sorted fleet report.
func AuditFleetDrift(inputs []DriftCheckInput) FleetDriftReport {
	fleet := FleetDriftReport{
		TotalRepos: len(inputs),
		Repos:      make([]DriftReport, 0, len(inputs)),
	}
	for _, in := range inputs {
		rep := AuditRepoDrift(in)
		fleet.Repos = append(fleet.Repos, rep)
		if len(rep.Findings) > 0 {
			fleet.DriftedRepos++
			if rep.FailClosed {
				fleet.FailClosed = true
			}
		}
		for _, f := range rep.Findings {
			fleet.Findings = append(fleet.Findings, f)
			switch f.Severity {
			case DriftSeverityCritical:
				fleet.CriticalCount++
			case DriftSeverityHigh:
				fleet.HighCount++
			case DriftSeverityMedium:
				fleet.MediumCount++
			}
		}
	}

	sort.Slice(fleet.Repos, func(i, j int) bool {
		a, b := fleet.Repos[i], fleet.Repos[j]
		if a.RepoPath != b.RepoPath {
			return a.RepoPath < b.RepoPath
		}
		if a.EnrolledStage != b.EnrolledStage {
			return a.EnrolledStage < b.EnrolledStage
		}
		if a.FailClosed != b.FailClosed {
			return a.FailClosed
		}
		return len(a.Findings) < len(b.Findings)
	})
	sortDriftFindings(fleet.Findings)
	return fleet
}

func checkDriftDLP(fields ...string) error {
	var hits []string
	for _, f := range fields {
		if f == "" {
			continue
		}
		hits = append(hits, dlptext.CheckText(f)...)
	}
	if len(hits) == 0 {
		return nil
	}
	sort.Strings(hits)
	return fmt.Errorf("%w: %s", ErrDriftReportDLPViolation, strings.Join(slices.Compact(hits), ","))
}

// FormatDriftReportMarkdown renders a bounded (<= MaxDriftReportBytes) UTF-8-safe markdown summary
// of fleet policy drift. Performs pre-truncation DLP checks on all RepoPath/Message metadata and
// a defense-in-depth DLP check on the final rendered markdown. Never echoes unchecked input in errors.
func FormatDriftReportMarkdown(report FleetDriftReport) (string, error) {
	// Pre-truncation fail-closed DLP checks across all repos and findings.
	for _, rep := range report.Repos {
		if err := checkDriftDLP(rep.RepoPath, rep.EnrolledStage); err != nil {
			return "", err
		}
		for _, f := range rep.Findings {
			if err := checkDriftDLP(f.RepoPath, f.Message); err != nil {
				return "", err
			}
		}
	}
	for _, f := range report.Findings {
		if err := checkDriftDLP(f.RepoPath, f.Message); err != nil {
			return "", err
		}
	}

	findings := make([]DriftFinding, len(report.Findings))
	copy(findings, report.Findings)
	sortDriftFindings(findings)

	var b strings.Builder
	b.WriteString("# Fleet Policy Drift Audit\n\n")
	fmt.Fprintf(&b, "- Total repos: %d\n", report.TotalRepos)
	fmt.Fprintf(&b, "- Drifted repos: %d\n", report.DriftedRepos)
	fmt.Fprintf(&b, "- Critical / High / Medium: %d / %d / %d\n", report.CriticalCount, report.HighCount, report.MediumCount)
	fmt.Fprintf(&b, "- Fail closed: %t\n", report.FailClosed)

	if len(findings) == 0 {
		b.WriteString("\nNo policy drift detected.\n")
		out := b.String()
		if err := checkDriftDLP(out); err != nil {
			return "", err
		}
		return truncateUTF8Bytes(out, MaxDriftReportBytes), nil
	}

	b.WriteString("\n## Findings\n")
	for i, f := range findings {
		line := fmt.Sprintf("- [%s] `%s` (`%s`): %s\n", f.Severity, f.RepoPath, f.Code, f.Message)
		remaining := len(findings) - i
		notice := fmt.Sprintf("\n_Truncated: %d additional finding(s) omitted to stay within %d bytes._\n", remaining, MaxDriftReportBytes)
		nextNotice := fmt.Sprintf("\n_Truncated: %d additional finding(s) omitted to stay within %d bytes._\n", remaining-1, MaxDriftReportBytes)
		if b.Len()+len(line) > MaxDriftReportBytes ||
			(i < len(findings)-1 && b.Len()+len(line)+len(nextNotice) > MaxDriftReportBytes) {
			if b.Len()+len(notice) <= MaxDriftReportBytes {
				b.WriteString(notice)
			}
			break
		}
		b.WriteString(line)
	}

	out := truncateUTF8Bytes(b.String(), MaxDriftReportBytes)
	if err := checkDriftDLP(out); err != nil {
		return "", err
	}
	return out, nil
}

func truncateUTF8Bytes(s string, maxBytes int) string {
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
