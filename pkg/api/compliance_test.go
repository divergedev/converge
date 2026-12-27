package api

import (
	"context"
	"encoding/json"
	"testing"

	"connectrpc.com/connect"
	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/lockdown"
	"github.com/divergedev/converge/pkg/residency"
)

type stubComplianceAuditVerifier struct {
	valid bool
	hash  string
}

func (v stubComplianceAuditVerifier) VerifyAuditChain(_ context.Context, _ AuditVerifyRequest) (AuditVerifyResult, error) {
	if !v.valid {
		return AuditVerifyResult{Valid: false, FirstError: "hash mismatch", RecordsChecked: 2, SchemaVersion: "v1"}, nil
	}
	return AuditVerifyResult{Valid: true, RecordsChecked: 5, LatestRecordHash: v.hash, SchemaVersion: "v1"}, nil
}

func TestComplianceRPCs_AuthValidationAndProofSeal(t *testing.T) {
	ctx := context.Background()
	eng, err := auth.NewPolicyEngine(auth.DefaultPolicy())
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	sov, err := lockdown.BuiltInProfile(lockdown.ProfileSovereignCell)
	if err != nil {
		t.Fatalf("profile: %v", err)
	}
	reporter := &StaticComplianceReporter{
		Spec: sov,
		Input: lockdown.PostureInput{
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
		},
	}

	srv := NewServer(Config{
		AuthToken:          "tok",
		Authorizer:         eng,
		ComplianceProvider: reporter,
		AuditVerifier:      stubComplianceAuditVerifier{valid: true, hash: "abc123"},
	})

	// Unauthenticated fails closed.
	if _, err := srv.GetCompliancePosture(ctx, connect.NewRequest(&convergev1.GetCompliancePostureRequest{})); err == nil {
		t.Fatal("expected unauthenticated error")
	}

	auditorCtx := auth.WithPrincipal(ctx, auth.Principal{
		ID:          "auditor-1",
		Kind:        auth.PrincipalHuman,
		GlobalRoles: []string{"security-auditor"},
	})

	posture, err := srv.GetCompliancePosture(auditorCtx, connect.NewRequest(&convergev1.GetCompliancePostureRequest{}))
	if err != nil {
		t.Fatalf("GetCompliancePosture: %v", err)
	}
	if !posture.Msg.GetOverallPassed() || posture.Msg.GetProfile() != lockdown.ProfileSovereignCell {
		t.Fatalf("unexpected posture: %+v", posture.Msg)
	}

	// Reject >31d window and bad dates.
	_, err = srv.ExportComplianceProof(auditorCtx, connect.NewRequest(&convergev1.ExportComplianceProofRequest{
		StartDate: "2026-01-01",
		EndDate:   "2026-03-01",
	}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument for >31d window, got %v", err)
	}
	_, err = srv.ExportComplianceProof(auditorCtx, connect.NewRequest(&convergev1.ExportComplianceProofRequest{
		StartDate: "bad",
	}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument for bad date, got %v", err)
	}

	// Export valid 2-day proof and verify canonical bundle SHA-256.
	proofResp, err := srv.ExportComplianceProof(auditorCtx, connect.NewRequest(&convergev1.ExportComplianceProofRequest{
		StartDate: "2026-12-25",
		EndDate:   "2026-12-26",
	}))
	if err != nil {
		t.Fatalf("ExportComplianceProof: %v", err)
	}
	if !proofResp.Msg.GetOverallPassed() || proofResp.Msg.GetAuditSummary().GetDaysChecked() != 2 || proofResp.Msg.GetAuditSummary().GetRecordsChecked() != 10 {
		t.Fatalf("unexpected proof response: %+v", proofResp.Msg)
	}
	var bundle lockdown.ComplianceProofBundle
	if err := json.Unmarshal([]byte(proofResp.Msg.GetBundleJson()), &bundle); err != nil {
		t.Fatalf("unmarshal bundle_json: %v", err)
	}
	if err := lockdown.VerifyComplianceProofBundle(bundle); err != nil {
		t.Fatalf("VerifyComplianceProofBundle failed: %v", err)
	}

	// Nil provider fails closed with Unimplemented.
	nilSrv := NewServer(Config{AuthToken: "tok", Authorizer: eng})
	_, err = nilSrv.GetCompliancePosture(auditorCtx, connect.NewRequest(&convergev1.GetCompliancePostureRequest{}))
	if connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Fatalf("expected Unimplemented, got %v", err)
	}

	// Invalid audit chain flips OverallPassed=false.
	badAuditSrv := NewServer(Config{
		AuthToken:          "tok",
		Authorizer:         eng,
		ComplianceProvider: reporter,
		AuditVerifier:      stubComplianceAuditVerifier{valid: false},
	})
	badResp, err := badAuditSrv.ExportComplianceProof(auditorCtx, connect.NewRequest(&convergev1.ExportComplianceProofRequest{
		StartDate: "2026-12-26",
		EndDate:   "2026-12-26",
	}))
	if err != nil {
		t.Fatalf("badAudit ExportComplianceProof: %v", err)
	}
	if badResp.Msg.GetOverallPassed() || badResp.Msg.GetAuditSummary().GetAllValid() {
		t.Fatalf("expected OverallPassed=false when audit invalid, got %+v", badResp.Msg)
	}
}
