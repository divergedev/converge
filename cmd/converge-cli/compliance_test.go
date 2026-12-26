package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/lockdown"
	"github.com/divergedev/converge/pkg/residency"
)

func TestCLI_VerifyComplianceProof(t *testing.T) {
	dir := t.TempDir()
	spec, _ := lockdown.BuiltInProfile(lockdown.ProfileSovereignCell)
	rep := lockdown.Evaluate(spec, lockdown.PostureInput{
		AuthzPolicy: auth.DefaultPolicy(),
		Residency: &residency.Config{
			Mode:                residency.ModeSovereignCell,
			CellRegion:          "us",
			AllowedCloudRegions: []string{"us-central1"},
			Auth:                residency.AuthResidencyConfig{RequirePrincipalRegionClaim: true},
			Retention:           residency.RetentionResidencyConfig{MaxOperationalContentTTLDays: 90},
			Connectors:          residency.ConnectorsResidencyConfig{LLMEgress: residency.LLMEgressPolicy{ForbidGlobalLocation: true}},
		},
		WORMAuditEnabled:    true,
		DLPInspectorEnabled: true,
		RequirePatchSHA256:  true,
		RoleSplitWorkers:    true,
	})
	bundle, err := lockdown.BuildComplianceProofBundle(rep, lockdown.AuditWindowSummary{
		StartDate:      "2026-12-20",
		EndDate:        "2026-12-26",
		DaysChecked:    7,
		RecordsChecked: 14,
		AllValid:       true,
	}, time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("BuildComplianceProofBundle: %v", err)
	}
	raw, _ := json.Marshal(bundle)
	goodPath := filepath.Join(dir, "good.json")
	if err := os.WriteFile(goodPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if code := run([]string{"verify-compliance-proof", "--file", goodPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("expected exit 0, got %d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"overallPassed": true`) {
		t.Fatalf("unexpected stdout: %s", stdout.String())
	}

	// Tampered bundle exits non-zero.
	bundle.AuditSummary.RecordsChecked = 999
	badRaw, _ := json.Marshal(bundle)
	badPath := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(badPath, badRaw, 0o600)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"verify-compliance-proof", "--file", badPath}, &stdout, &stderr); code == 0 {
		t.Fatal("expected non-zero exit for tampered bundle")
	}

	// Missing --file exits 2.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"verify-compliance-proof"}, &stdout, &stderr); code != 2 {
		t.Fatalf("expected exit 2 for missing --file, got %d", code)
	}
}
