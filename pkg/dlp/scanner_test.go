package dlp

import (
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
