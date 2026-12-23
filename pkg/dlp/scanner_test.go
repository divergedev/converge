package dlp

import (
	"context"
	"fmt"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/divergedev/converge/pkg/converge"
)

func TestCheckWorkOrder(t *testing.T) {
	clean := converge.WorkOrder{
		RunID:         "run-123",
		Team:          "platform",
		SourceRef:     "PLAT-42",
		IntentSummary: "Bump runtime dependency from v0.27.1 to v0.27.2 across service workers.",
		TargetRepos:   []string{"acme/platform/directory-service"},
	}
	if hits := CheckWorkOrder(clean); len(hits) != 0 {
		t.Fatalf("expected clean work order, got hits: %v", hits)
	}

	cases := []struct {
		name string
		text string
		want string
	}{
		{"private key", "-----BEGIN RSA PRIVATE KEY-----\nabc", "private_key_material"},
		{"gitlab token", "use " + "glpat-" + "synthetic12345", "secret_token_pattern"},
		{"ssn", "record ssn 123-45-6789 included", "phi_ssn_pattern"},
		{"email", "contact user@example.org immediately", "pii_email_pattern"},
		{"phone", "call 512-555-0199 now", "pii_phone_pattern"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			order := clean
			order.IntentSummary = tc.text
			hits := CheckWorkOrder(order)
			if !slices.Contains(hits, tc.want) {
				t.Fatalf("expected hit %q, got %v", tc.want, hits)
			}
		})
	}

	oversized := clean
	oversized.IntentSummary = strings.Repeat("a", 33*1024)
	if hits := CheckWorkOrder(oversized); !slices.Contains(hits, "payload_too_large") {
		t.Fatalf("expected payload_too_large, got %v", hits)
	}
}

func TestDLPRefusesHL7PIDAndPHI(t *testing.T) {
	cases := []struct {
		name string
		text string
		want string
	}{
		{"hl7_msh", "MSH|^~\\&|ADT|HOSP|LAB|SYS|20261217||ADT^A01|123|P|2.5", "phi_hl7_msh"},
		{"hl7_pid", "PID|1||99887766^^^HOSP^MR||DOE^JANE||19800101|F", "phi_hl7_pid"},
		{"mrn", "Investigate lookup failure for MRN: A12345678", "phi_mrn_pattern"},
		{"patient_dob", "Verify chart import where patient dob: 1984-07-12 fails", "phi_patient_dob"},
		{"patient_name_colon", "error log: patient_name: Jane Doe", "phi_patient_identifier"},
		{"patient_name_space_eq", "patient name = Alice", "phi_patient_identifier"},
		{"patient_id_hash", "trace patient-id#P9981", "phi_patient_identifier"},
		{"first_name", "first_name: John", "phi_patient_identifier"},
		{"last_name", "last-name=Smith", "phi_patient_identifier"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hits := CheckText(tc.text)
			if !slices.Contains(hits, tc.want) {
				t.Fatalf("CheckText(%q) missing %q, got %v", tc.text, tc.want, hits)
			}
		})
	}
	if hits := CheckText("Upgrade API schema contract for vitals summary counters"); len(hits) != 0 {
		t.Fatalf("expected zero hits for clean engineering text, got %v", hits)
	}
}

func TestCheckTextExpandedPatterns(t *testing.T) {
	cases := []struct {
		name string
		text string
		want string
	}{
		{"hl7_obx", "OBX|1|NM|718-7^Hemoglobin||13.5|g/dL", "phi_hl7_segment"},
		{"hl7_obr", "OBR|1|ORD123|FIL456|CBC", "phi_hl7_segment"},
		{"hl7_pv1", "PV1|1|I|WARD^101", "phi_hl7_segment"},
		{"hl7_nk1", "NK1|1|DOE^JOHN|SPO", "phi_hl7_segment"},
		{"fhir_patient", `{"resourceType": "Patient", "id": "p1"}`, "phi_fhir_resource"},
		{"fhir_observation", `{"resourceType":"Observation","status":"final"}`, "phi_fhir_resource"},
		{"fhir_diag_report", `{"resourceType":"DiagnosticReport","id":"dr-9"}`, "phi_fhir_resource"},
		{"accession_id", "accession_id: ACC99881", "phi_clinical_identifier"},
		{"encounter_id", "encounter-no=ENC44210", "phi_clinical_identifier"},
		{"chart_id", "chart_id: CHRT1234", "phi_clinical_identifier"},
		{"encoded_hl7_msh", "payload TVNIfF5+XCZ8QURUfA==", "phi_encoded_hl7"},
		{"encoded_hl7_pid", "payload UElEfDF8fDk5ODg3NzY2", "phi_encoded_hl7"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hits := CheckText(tc.text)
			if !slices.Contains(hits, tc.want) {
				t.Fatalf("CheckText(%q) missing %q, got %v", tc.text, tc.want, hits)
			}
		})
	}

	// Ensure routine coding references do not false-positive.
	cleanCases := []string{
		"Fix port 54321 timeout on https://example.com/org/repo/issues/12345",
		"Service listens on 127.0.0.1:8080 and returns 200 OK",
		"Bump dependency from 1.2.3 to 1.2.4",
	}
	for _, text := range cleanCases {
		if hits := CheckText(text); len(hits) != 0 {
			t.Fatalf("expected no hits for %q, got %v", text, hits)
		}
	}
}

func TestCheckTextWithFailClosed(t *testing.T) {
	ctx := t.Context()

	custom := InspectorFunc(func(_ context.Context, text string) ([]string, error) {
		if strings.Contains(text, "SENSITIVE_MARKER") {
			return []string{"custom_ner_hit"}, nil
		}
		return nil, nil
	})
	hits, err := CheckTextWith(ctx, custom, "clean text with SENSITIVE_MARKER")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !slices.Equal(hits, []string{"custom_ner_hit"}) {
		t.Fatalf("got hits %v, want [custom_ner_hit]", hits)
	}

	failing := InspectorFunc(func(_ context.Context, text string) ([]string, error) {
		return nil, fmt.Errorf("cannot inspect %q", text)
	})
	rawSecret := "SECRET-VAL-123-45-6789"
	hits, err = CheckTextWith(ctx, failing, rawSecret)
	if !errors.Is(err, ErrInspectorFailed) {
		t.Fatalf("expected ErrInspectorFailed sentinel, got %v", err)
	}
	if strings.Contains(err.Error(), rawSecret) {
		t.Fatalf("error leaked raw text: %v", err)
	}
	if !slices.Contains(hits, "dlp_inspector_error") || !slices.Contains(hits, "phi_ssn_pattern") {
		t.Fatalf("expected both dlp_inspector_error and deterministic hit, got %v", hits)
	}
}

func TestCheckUnifiedDiff(t *testing.T) {
	ctx := t.Context()

	// Removing PHI lines and diff headers must not trigger hits.
	removalDiff := strings.Join([]string{
		"diff --git a/fixture.txt b/fixture.txt",
		"--- a/fixture.txt",
		"+++ b/fixture.txt",
		"@@ -1,2 +1,1 @@",
		"-ssn 123-45-6789",
		"+removed legacy test value",
	}, "\n")
	if hits, err := CheckUnifiedDiff(ctx, nil, []byte(removalDiff)); err != nil || len(hits) != 0 {
		t.Fatalf("expected no hits on removal-only diff, got hits=%v err=%v", hits, err)
	}

	// Added PHI and multi-line private key must be detected without echoing raw lines.
	addDiff := strings.Join([]string{
		"diff --git a/a.json b/a.json",
		"--- /dev/null",
		"+++ b/a.json",
		"@@ -0,0 +1,2 @@",
		`+{"resourceType":"Patient","id":"x"}`,
		"+mrn: AB123456",
		"diff --git a/key.pem b/key.pem",
		"--- /dev/null",
		"+++ b/key.pem",
		"@@ -0,0 +1,2 @@",
		"+-----BEGIN RSA PRIVATE KEY-----",
		"+MIIEowIBAAKCAQEA",
	}, "\n")
	hits, err := CheckUnifiedDiff(ctx, nil, []byte(addDiff))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(hits) != 2 {
		t.Fatalf("expected 2 file hits, got %+v", hits)
	}
	if hits[0].File != "a.json" || !slices.Contains(hits[0].Violations, "phi_fhir_resource") || !slices.Contains(hits[0].Violations, "phi_mrn_pattern") {
		t.Fatalf("unexpected hits[0]: %+v", hits[0])
	}
	if hits[1].File != "key.pem" || !slices.Contains(hits[1].Violations, "private_key_material") {
		t.Fatalf("unexpected hits[1]: %+v", hits[1])
	}

	// Added lines starting with "++" (encoded as "+++") and "+++ /dev/null" inside a hunk
	// must be scanned as content and must NOT reset currentFile.
	hunkEdgeDiff := strings.Join([]string{
		"diff --git a/notes.txt b/notes.txt",
		"--- /dev/null",
		"+++ b/notes.txt",
		"@@ -0,0 +1,3 @@",
		"+++ /dev/null",
		"+++ssn=123-45-6789",
		"+mrn: CD987654",
	}, "\n")
	edgeHits, err := CheckUnifiedDiff(ctx, nil, []byte(hunkEdgeDiff))
	if err != nil {
		t.Fatalf("unexpected error on hunk edge diff: %v", err)
	}
	if len(edgeHits) != 1 || edgeHits[0].File != "notes.txt" {
		t.Fatalf("expected notes.txt hit, got %+v", edgeHits)
	}
	if !slices.Contains(edgeHits[0].Violations, "phi_ssn_pattern") || !slices.Contains(edgeHits[0].Violations, "phi_mrn_pattern") {
		t.Fatalf("expected ssn and mrn hits from inside hunk, got %+v", edgeHits[0])
	}

	// Sensitive filename with clean content must still be flagged.
	nameDiff := strings.Join([]string{
		"diff --git a/records/123-45-6789.txt b/records/123-45-6789.txt",
		"--- /dev/null",
		"+++ b/records/123-45-6789.txt",
		"@@ -0,0 +1,1 @@",
		"+clean body",
	}, "\n")
	nameHits, err := CheckUnifiedDiff(ctx, nil, []byte(nameDiff))
	if err != nil {
		t.Fatalf("unexpected error on sensitive filename diff: %v", err)
	}
	if len(nameHits) != 1 || !slices.Contains(nameHits[0].Violations, "phi_ssn_pattern") {
		t.Fatalf("expected phi_ssn_pattern for sensitive filename, got %+v", nameHits)
	}
}
