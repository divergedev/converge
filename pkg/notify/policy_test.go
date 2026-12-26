package notify

import "testing"

func TestParseNotificationPolicy_ValidAndInvalid(t *testing.T) {
	valid := `
apiVersion: converge.divergedev.io/v1alpha1
kind: NotificationPolicy
default_team: platform
cluster_min_repos: 5
cluster_min_teams: 2
sla_remind_after: 168h
codeowners_exclude:
  - dependency-mergers
sinks:
  platform-issue:
    type: forge_issue
    repo_path: org/platform/factory
    labels: [converge-digest]
  platform-teams:
    type: teams
    url_env: TEAMS_PLATFORM
  sec-ce:
    type: cloudevents
    url_env: SEC_WEBHOOK
    hmac_secret_env: SEC_HMAC
routes:
  - match: { origin: external, priorities: [PRIORITY_P0_SECURITY] }
    mode: immediate
    route_to: sec-ce
  - match: { origin: external, fault_domains: [systemic, governance] }
    mode: digest
    route_to: platform-issue
  - match: { origin: external, fault_domains: [repo_local] }
    mode: digest
    route_by: team
    team_sinks:
      platform: platform-teams
    fallback_sink: platform-issue
  - match: { reason_codes: [prerequisite_mr_pending] }
    mode: silent
`
	pol, err := ParseNotificationPolicy([]byte(valid))
	if err != nil {
		t.Fatalf("expected valid policy, got error: %v", err)
	}
	if pol.ClusterMinRepos != 5 || pol.ClusterMinTeams != 2 {
		t.Fatalf("unexpected cluster thresholds: %+v", pol)
	}

	// Reject plain http on non-loopback host.
	badHTTP := `
apiVersion: converge.divergedev.io/v1alpha1
kind: NotificationPolicy
sinks:
  bad:
    type: teams
    url: http://example.com/hook
routes: []
`
	if _, err := ParseNotificationPolicy([]byte(badHTTP)); err == nil {
		t.Fatal("expected error for non-HTTPS non-loopback webhook URL")
	}

	// Reject unknown sink reference.
	badSink := `
apiVersion: converge.divergedev.io/v1alpha1
kind: NotificationPolicy
sinks: {}
routes:
  - match: { fault_domains: [governance] }
    mode: digest
    route_to: missing
`
	if _, err := ParseNotificationPolicy([]byte(badSink)); err == nil {
		t.Fatal("expected error for unknown sink reference")
	}
}
