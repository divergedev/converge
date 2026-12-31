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

func TestParseNotificationPolicy_GoAlertAndHumanGate(t *testing.T) {
	valid := `
apiVersion: converge.divergedev.io/v1alpha1
kind: NotificationPolicy
default_team: platform
sla_remind_after: 168h
sinks:
  queue:
    type: goalert
    url: http://goalert.goalert.svc.cluster.local:8081/api/v2/generic/incoming?token=test
    allow_cluster_local_http: true
    granularity: batch
  oncall:
    type: goalert
    url_env: GOALERT_ONCALL_URL
    allow_cluster_local_http: true
    granularity: per_item
routes:
  - match:
      origin: external
      fault_domains: [human_gate]
      repo_patterns: ["org/infra/*"]
      sla_breached: true
      proofs_verified: true
    mode: digest
    sla_remind_after: 24h
    route_to: queue
  - match:
      origin: external
      priorities: [PRIORITY_P0_SECURITY]
    mode: immediate
    route_to: oncall
`
	if _, err := ParseNotificationPolicy([]byte(valid)); err != nil {
		t.Fatalf("expected valid GoAlert policy, got error: %v", err)
	}

	// Reject http://*.svc.cluster.local without allow_cluster_local_http.
	noFlag := `
apiVersion: converge.divergedev.io/v1alpha1
kind: NotificationPolicy
sinks:
  queue:
    type: goalert
    url: http://goalert.goalert.svc.cluster.local:8081/api/v2/generic/incoming
routes: []
`
	if _, err := ParseNotificationPolicy([]byte(noFlag)); err == nil {
		t.Fatal("expected error when allow_cluster_local_http is false")
	}

	// Reject arbitrary http:// host even when allow_cluster_local_http is true.
	extHTTP := `
apiVersion: converge.divergedev.io/v1alpha1
kind: NotificationPolicy
sinks:
  queue:
    type: goalert
    url: http://oncall.example.com/api/v2/generic/incoming
    allow_cluster_local_http: true
routes: []
`
	if _, err := ParseNotificationPolicy([]byte(extHTTP)); err == nil {
		t.Fatal("expected error for external plain http URL")
	}

	// Reject invalid granularity.
	badGran := `
apiVersion: converge.divergedev.io/v1alpha1
kind: NotificationPolicy
sinks:
  queue:
    type: goalert
    url_env: GOALERT_URL
    granularity: invalid
routes: []
`
	if _, err := ParseNotificationPolicy([]byte(badGran)); err == nil {
		t.Fatal("expected error for invalid granularity")
	}

	// Reject invalid route sla_remind_after.
	badSLA := `
apiVersion: converge.divergedev.io/v1alpha1
kind: NotificationPolicy
sinks:
  queue:
    type: goalert
    url_env: GOALERT_URL
routes:
  - match: { fault_domains: [human_gate] }
    mode: digest
    sla_remind_after: not-a-duration
    route_to: queue
`
	if _, err := ParseNotificationPolicy([]byte(badSLA)); err == nil {
		t.Fatal("expected error for invalid route sla_remind_after")
	}
}

func TestNotificationPolicy_BusinessHoursQuietHoursMinItemsAndTokenEnv(t *testing.T) {
	valid := `
apiVersion: converge.divergedev.io/v1alpha1
kind: NotificationPolicy
business_hours:
  timezone: America/Los_Angeles
  days: [mon, tue, wed, thu, fri]
  start: "09:00"
  end: "17:00"
sinks:
  queue:
    type: goalert
    url_env: GOALERT_URL
    token_env: GOALERT_TOKEN
    allow_cluster_local_http: true
routes:
  - match: { fault_domains: [human_gate], sla_breached: true }
    mode: digest
    sla_remind_after: 16h
    sla_clock: business_hours
    suppress_off_hours: true
    min_items: 3
    route_to: queue
`
	if _, err := ParseNotificationPolicy([]byte(valid)); err != nil {
		t.Fatalf("expected valid business_hours policy, got: %v", err)
	}

	for name, yamlDoc := range map[string]string{
		"missing business_hours for business_hours clock": `
apiVersion: converge.divergedev.io/v1alpha1
kind: NotificationPolicy
sinks: { q: { type: goalert, url_env: U } }
routes:
  - match: { fault_domains: [human_gate] }
    mode: digest
    sla_clock: business_hours
    route_to: q
`,
		"missing business_hours for suppress_off_hours": `
apiVersion: converge.divergedev.io/v1alpha1
kind: NotificationPolicy
sinks: { q: { type: goalert, url_env: U } }
routes:
  - match: { fault_domains: [human_gate] }
    mode: digest
    suppress_off_hours: true
    route_to: q
`,
		"invalid sla_clock": `
apiVersion: converge.divergedev.io/v1alpha1
kind: NotificationPolicy
sinks: { q: { type: goalert, url_env: U } }
routes:
  - match: { fault_domains: [human_gate] }
    mode: digest
    sla_clock: solar
    route_to: q
`,
		"negative min_items": `
apiVersion: converge.divergedev.io/v1alpha1
kind: NotificationPolicy
sinks: { q: { type: goalert, url_env: U } }
routes:
  - match: { fault_domains: [human_gate] }
    mode: digest
    min_items: -1
    route_to: q
`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseNotificationPolicy([]byte(yamlDoc)); err == nil {
				t.Fatalf("expected validation error for %s", name)
			}
		})
	}
}
