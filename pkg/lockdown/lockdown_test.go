package lockdown

import (
	"errors"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/residency"
)

func boolPtr(v bool) *bool { return &v }
func intPtr(v int) *int    { return &v }

func fullSovereignInput() PostureInput {
	pol := auth.DefaultPolicy()
	return PostureInput{
		AuthzPolicy: pol,
		Residency: &residency.Config{
			Mode:                residency.ModeSovereignCell,
			CellRegion:          "eu",
			AllowedCloudRegions: []string{"europe-west3"},
			Auth: residency.AuthResidencyConfig{
				RequirePrincipalRegionClaim: true,
			},
			Retention: residency.RetentionResidencyConfig{
				MaxOperationalContentTTLDays: 90,
			},
			Connectors: residency.ConnectorsResidencyConfig{
				LLMEgress: residency.LLMEgressPolicy{
					ForbidGlobalLocation: true,
				},
			},
		},
		WORMAuditEnabled:    true,
		DLPInspectorEnabled: true,
		RequirePatchSHA256:  true,
		RoleSplitWorkers:    true,
	}
}

func TestBuiltInProfile_AndMonotonicCompose(t *testing.T) {
	if _, err := BuiltInProfile("loose"); !errors.Is(err, ErrUnknownProfile) {
		t.Fatalf("expected ErrUnknownProfile, got %v", err)
	}
	reg, err := BuiltInProfile(ProfileRegulated)
	if err != nil {
		t.Fatalf("BuiltInProfile(regulated): %v", err)
	}
	if _, err := Compose(reg, ProfileOverlay{RequireWORM: boolPtr(false)}); !errors.Is(err, ErrLockdownRelaxation) {
		t.Fatalf("expected ErrLockdownRelaxation when disabling WORM, got %v", err)
	}
	if _, err := Compose(reg, ProfileOverlay{MaxOperationalTTLDays: intPtr(120)}); !errors.Is(err, ErrLockdownRelaxation) {
		t.Fatalf("expected ErrLockdownRelaxation when raising TTL, got %v", err)
	}
	if _, err := Compose(reg, ProfileOverlay{MaxOperationalTTLDays: intPtr(0)}); !errors.Is(err, ErrLockdownRelaxation) {
		t.Fatalf("expected ErrLockdownRelaxation when unsetting TTL cap, got %v", err)
	}
	tight, err := Compose(reg, ProfileOverlay{
		Name:                  "regulated-strict",
		MaxOperationalTTLDays: intPtr(30),
		RequireRoleSplitWorkers: boolPtr(true),
		ExtraChecks:           []CustomControlSpec{{ID: "custom.check", Category: "custom", Required: true}},
	})
	if err != nil {
		t.Fatalf("Compose valid tightening: %v", err)
	}
	if tight.MaxOperationalTTLDays != 30 || !tight.RequireRoleSplitWorkers || len(tight.ExtraChecks) != 1 {
		t.Fatalf("unexpected tightened profile: %+v", tight)
	}
}

func TestEvaluateAndValidateStartup_FailClosed(t *testing.T) {
	sov, _ := BuiltInProfile(ProfileSovereignCell)
	in := fullSovereignInput()
	if err := ValidateStartup(sov, in); err != nil {
		t.Fatalf("expected full sovereign posture to pass, got %v", err)
	}

	// Remove each critical requirement and confirm fail-closed.
	broken := in
	broken.WORMAuditEnabled = false
	broken.DLPInspectorEnabled = false
	broken.RequirePatchSHA256 = false
	broken.RoleSplitWorkers = false
	broken.Residency = &residency.Config{Mode: residency.ModeSingle}
	if err := ValidateStartup(sov, broken); !errors.Is(err, ErrLockdownViolation) {
		t.Fatalf("expected ErrLockdownViolation, got %v", err)
	}

	// Custom wrapper evaluator failure fails closed.
	inWithCustom := in
	inWithCustom.CustomEvaluators = []CustomControlEvaluator{
		func() ControlCheck {
			return ControlCheck{ID: "wrapper.dlp_redaction", Category: "dlp", Required: true, Passed: false, Summary: "missing"}
		},
	}
	if err := ValidateStartup(sov, inWithCustom); !errors.Is(err, ErrLockdownViolation) {
		t.Fatalf("expected ErrLockdownViolation for custom check, got %v", err)
	}
}

func TestComplianceProofBundle_BuildVerifyAndTamper(t *testing.T) {
	sov, _ := BuiltInProfile(ProfileSovereignCell)
	report := Evaluate(sov, fullSovereignInput())
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	bundle, err := BuildComplianceProofBundle(report, AuditWindowSummary{
		StartDate:      "2026-12-20",
		EndDate:        "2026-12-26",
		DaysChecked:    7,
		RecordsChecked: 42,
		AllValid:       true,
		SchemaVersion:  "converge.v1.AuditChainRecord.v1",
	}, now)
	if err != nil {
		t.Fatalf("BuildComplianceProofBundle: %v", err)
	}
	if !bundle.OverallPassed || len(bundle.BundleSHA256) != 64 {
		t.Fatalf("unexpected bundle: %+v", bundle)
	}
	if err := VerifyComplianceProofBundle(bundle); err != nil {
		t.Fatalf("VerifyComplianceProofBundle: %v", err)
	}

	// Tamper detection.
	tampered := bundle
	tampered.AuditSummary.RecordsChecked = 999
	if err := VerifyComplianceProofBundle(tampered); !errors.Is(err, ErrProofBundleInvalid) {
		t.Fatalf("expected ErrProofBundleInvalid on tamper, got %v", err)
	}

	// DLP fail-closed sealing.
	tainted := report
	tainted.Controls = append(append([]ControlCheck(nil), report.Controls...), ControlCheck{
		ID:       "bad",
		Category: "dlp",
		Summary:  "leaked ghp_123456789012345678901234567890123456",
	})
	if _, err := BuildComplianceProofBundle(tainted, AuditWindowSummary{AllValid: true}, now); !errors.Is(err, ErrProofBundleInvalid) {
		t.Fatalf("expected ErrProofBundleInvalid on DLP taint, got %v", err)
	}
}
