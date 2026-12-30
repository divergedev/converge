package metrics

import (
	"strings"
	"testing"
	"time"
)

func TestExternalTriageAndDigestMetrics(t *testing.T) {
	reg := NewRegistry()
	fixed := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	reg.Now = func() time.Time { return fixed }

	reg.IncExternalRunOutcome("ESCALATED", "approve_failed:HTTP 403")
	reg.IncExternalRunOutcome("ESCALATED", "not_mergeable:not_approved")
	reg.IncExternalRunOutcome("MERGED", "allowed")
	reg.SetExternalEscalatedRepos(map[string]int{
		"not_mergeable:not_approved": 4,
		"ci_failed":                  10,
	})
	reg.RecordExternalTriageSuccess()
	reg.IncDigestDelivery("platform-issue", "ok")
	reg.IncAlertResolution("platform-goalert", "ok")

	out := reg.Render()
	wants := []string{
		`converge_external_runs_total{outcome="ESCALATED",reason="not_approved"} 2`,
		`converge_external_runs_total{outcome="MERGED",reason="allowed"} 1`,
		`converge_external_escalated_repos{reason="ci_failed"} 10`,
		`converge_external_escalated_repos{reason="not_approved"} 4`,
		`converge_external_triage_last_success_timestamp_seconds `,
		`converge_digest_deliveries_total{sink="platform-issue",outcome="ok"} 1`,
		`converge_alert_resolutions_total{sink="platform-goalert",outcome="ok"} 1`,
	}
	for _, want := range wants {
		if !strings.Contains(out, want) {
			t.Fatalf("missing metric line %q in:\n%s", want, out)
		}
	}
}
