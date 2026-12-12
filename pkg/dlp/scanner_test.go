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
