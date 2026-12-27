package lockdown

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/dlp"
)

// ProofBundleSchemaVersion identifies the canonical ComplianceProofBundle format.
const ProofBundleSchemaVersion = "converge.v1.ComplianceProofBundle.v1"

// ErrProofBundleInvalid indicates schema, DLP, or SHA-256 tamper failure on a compliance proof bundle.
var ErrProofBundleInvalid = errors.New("lockdown: compliance proof bundle verification failed")

// AuditWindowSummary captures zero-PII WORM hash-chain verification results across a UTC date window.
type AuditWindowSummary struct {
	StartDate        string `json:"startDate"`
	EndDate          string `json:"endDate"`
	DaysChecked      int    `json:"daysChecked"`
	RecordsChecked   int    `json:"recordsChecked"`
	AllValid         bool   `json:"allValid"`
	FirstError       string `json:"firstError,omitempty"`
	LatestRecordHash string `json:"latestRecordHash,omitempty"`
	SchemaVersion    string `json:"schemaVersion,omitempty"`
}

// ComplianceProofBundle is a canonical, SHA-256-sealed, zero-PII compliance receipt.
type ComplianceProofBundle struct {
	SchemaVersion      string             `json:"schemaVersion"`
	Profile            string             `json:"profile"`
	DataRegion         string             `json:"dataRegion"`
	PolicyDigestSHA256 string             `json:"policyDigestSha256"`
	GeneratedAt        time.Time          `json:"generatedAt"`
	OverallPassed      bool               `json:"overallPassed"`
	Controls           []ControlCheck     `json:"controls"`
	AuditSummary       AuditWindowSummary `json:"auditSummary"`
	BundleSHA256       string             `json:"bundleSha256"`
}

func checkBundleDLP(b ComplianceProofBundle) error {
	fields := []struct {
		name string
		val  string
	}{
		{"profile", b.Profile},
		{"dataRegion", b.DataRegion},
		{"policyDigestSha256", b.PolicyDigestSHA256},
		{"auditSummary.startDate", b.AuditSummary.StartDate},
		{"auditSummary.endDate", b.AuditSummary.EndDate},
		{"auditSummary.firstError", b.AuditSummary.FirstError},
		{"auditSummary.latestRecordHash", b.AuditSummary.LatestRecordHash},
		{"auditSummary.schemaVersion", b.AuditSummary.SchemaVersion},
	}
	for _, f := range fields {
		if hits := dlp.CheckText(f.val); len(hits) > 0 {
			return fmt.Errorf("%w: dlp violation in %s: %s", ErrProofBundleInvalid, f.name, strings.Join(hits, ","))
		}
	}
	for _, c := range b.Controls {
		if hits := dlp.CheckText(c.ID); len(hits) > 0 {
			return fmt.Errorf("%w: dlp violation in control.id: %s", ErrProofBundleInvalid, strings.Join(hits, ","))
		}
		if hits := dlp.CheckText(c.Summary); len(hits) > 0 {
			return fmt.Errorf("%w: dlp violation in control.summary: %s", ErrProofBundleInvalid, strings.Join(hits, ","))
		}
	}
	return nil
}

func computeBundleSHA256(b ComplianceProofBundle) string {
	controls := b.Controls
	if controls == nil {
		controls = []ControlCheck{}
	}
	payload, _ := json.Marshal(struct {
		SchemaVersion      string             `json:"schemaVersion"`
		Profile            string             `json:"profile"`
		DataRegion         string             `json:"dataRegion"`
		PolicyDigestSHA256 string             `json:"policyDigestSha256"`
		GeneratedAt        string             `json:"generatedAt"`
		OverallPassed      bool               `json:"overallPassed"`
		Controls           []ControlCheck     `json:"controls"`
		AuditSummary       AuditWindowSummary `json:"auditSummary"`
	}{
		SchemaVersion:      b.SchemaVersion,
		Profile:            b.Profile,
		DataRegion:         b.DataRegion,
		PolicyDigestSHA256: b.PolicyDigestSHA256,
		GeneratedAt:        b.GeneratedAt.UTC().Format(time.RFC3339Nano),
		OverallPassed:      b.OverallPassed,
		Controls:           controls,
		AuditSummary:       b.AuditSummary,
	})
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// BuildComplianceProofBundle constructs and SHA-256-seals a zero-PII ComplianceProofBundle.
func BuildComplianceProofBundle(report PostureReport, auditSummary AuditWindowSummary, now time.Time) (ComplianceProofBundle, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	controls := make([]ControlCheck, len(report.Controls))
	copy(controls, report.Controls)
	bundle := ComplianceProofBundle{
		SchemaVersion:      ProofBundleSchemaVersion,
		Profile:            strings.TrimSpace(report.Profile),
		DataRegion:         strings.ToLower(strings.TrimSpace(report.DataRegion)),
		PolicyDigestSHA256: strings.ToLower(strings.TrimSpace(report.PolicyDigestSHA256)),
		GeneratedAt:        now,
		OverallPassed:      report.Passed && auditSummary.AllValid,
		Controls:           controls,
		AuditSummary:       auditSummary,
	}
	if err := checkBundleDLP(bundle); err != nil {
		return ComplianceProofBundle{}, err
	}
	bundle.BundleSHA256 = computeBundleSHA256(bundle)
	return bundle, nil
}

// VerifyComplianceProofBundle verifies schema version, DLP cleanliness, and exact SHA-256 seal integrity.
func VerifyComplianceProofBundle(bundle ComplianceProofBundle) error {
	if bundle.SchemaVersion != ProofBundleSchemaVersion {
		return fmt.Errorf("%w: unexpected schemaVersion %q", ErrProofBundleInvalid, bundle.SchemaVersion)
	}
	if bundle.GeneratedAt.IsZero() {
		return fmt.Errorf("%w: generatedAt is required", ErrProofBundleInvalid)
	}
	digest := strings.TrimSpace(bundle.BundleSHA256)
	if len(digest) != 64 || strings.ToLower(digest) != digest {
		return fmt.Errorf("%w: invalid bundleSha256 format", ErrProofBundleInvalid)
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return fmt.Errorf("%w: invalid bundleSha256 hex", ErrProofBundleInvalid)
	}
	if err := checkBundleDLP(bundle); err != nil {
		return err
	}
	expected := computeBundleSHA256(bundle)
	if expected != digest {
		return fmt.Errorf("%w: bundleSha256 mismatch (got %s, want %s)", ErrProofBundleInvalid, digest, expected)
	}
	return nil
}
