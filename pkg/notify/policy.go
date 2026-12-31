package notify

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

const (
	// NotificationPolicyAPIVersion is the canonical API version for NotificationPolicy YAML.
	NotificationPolicyAPIVersion = "converge.divergedev.io/v1alpha1"
	// NotificationPolicyKind is the canonical kind for NotificationPolicy YAML.
	NotificationPolicyKind = "NotificationPolicy"

	// SinkTypeCloudEvents delivers CloudEvents v1.0 JSON payloads with optional HMAC-SHA256 signing.
	SinkTypeCloudEvents = "cloudevents"
	// SinkTypeTeams delivers MS Teams Adaptive Card v1.4 webhook payloads.
	SinkTypeTeams = "teams"
	// SinkTypeForgeIssue upserts a deterministic tracking issue via converge.IssueUpserter.
	SinkTypeForgeIssue = "forge_issue"
	// SinkTypeGoAlert delivers deduplicated create/close alerts to a GoAlert Generic API endpoint.
	SinkTypeGoAlert = "goalert"

	// GranularityBatch emits one aggregated alert per (sink, team).
	GranularityBatch = "batch"
	// GranularityPerItem emits one deduplicated alert per (repoPath, changeID).
	GranularityPerItem = "per_item"

	// RouteModeImmediate dispatches matching escalations immediately when they occur.
	RouteModeImmediate = "immediate"
	// RouteModeDigest batches matching escalations into the scheduled digest run.
	RouteModeDigest = "digest"
	// RouteModeSilent suppresses notifications for matching escalations.
	RouteModeSilent = "silent"

	defaultClusterMinRepos = 5
	defaultClusterMinTeams = 2
)

// NotificationPolicy defines vendor-neutral escalation notification routing, clustering, and sinks.
type NotificationPolicy struct {
	APIVersion        string                `yaml:"apiVersion" json:"apiVersion"`
	Kind              string                `yaml:"kind" json:"kind"`
	DefaultTeam       string                `yaml:"default_team,omitempty" json:"defaultTeam,omitempty"`
	ClusterMinRepos   int                   `yaml:"cluster_min_repos,omitempty" json:"clusterMinRepos,omitempty"`
	ClusterMinTeams   int                   `yaml:"cluster_min_teams,omitempty" json:"clusterMinTeams,omitempty"`
	SLARemindAfter    string                `yaml:"sla_remind_after,omitempty" json:"slaRemindAfter,omitempty"`
	BusinessHours     *BusinessHoursConfig  `yaml:"business_hours,omitempty" json:"businessHours,omitempty"`
	CodeownersExclude []string              `yaml:"codeowners_exclude,omitempty" json:"codeownersExclude,omitempty"`
	Sinks             map[string]SinkConfig `yaml:"sinks" json:"sinks"`
	Routes            []NotificationRoute   `yaml:"routes" json:"routes"`
}

// SinkConfig declares a logical notification delivery sink without embedding raw secrets.
type SinkConfig struct {
	Type                  string   `yaml:"type" json:"type"`
	URL                   string   `yaml:"url,omitempty" json:"url,omitempty"`
	URLEnv                string   `yaml:"url_env,omitempty" json:"urlEnv,omitempty"`
	TokenEnv              string   `yaml:"token_env,omitempty" json:"tokenEnv,omitempty"`
	HMACSecretEnv         string   `yaml:"hmac_secret_env,omitempty" json:"hmacSecretEnv,omitempty"`
	RepoPath              string   `yaml:"repo_path,omitempty" json:"repoPath,omitempty"`
	Labels                []string `yaml:"labels,omitempty" json:"labels,omitempty"`
	Granularity           string   `yaml:"granularity,omitempty" json:"granularity,omitempty"`
	AllowInsecureLoopback bool     `yaml:"allow_insecure_loopback,omitempty" json:"allowInsecureLoopback,omitempty"`
	AllowClusterLocalHTTP bool     `yaml:"allow_cluster_local_http,omitempty" json:"allowClusterLocalHttp,omitempty"`
}

// NotificationRoute matches escalated runs and routes them to one or more sinks.
type NotificationRoute struct {
	Match            RouteMatch           `yaml:"match" json:"match"`
	Mode             string               `yaml:"mode" json:"mode"`
	SLARemindAfter   string               `yaml:"sla_remind_after,omitempty" json:"slaRemindAfter,omitempty"`
	SLAClock         string               `yaml:"sla_clock,omitempty" json:"slaClock,omitempty"`
	BusinessHours    *BusinessHoursConfig `yaml:"business_hours,omitempty" json:"businessHours,omitempty"`
	SuppressOffHours bool                 `yaml:"suppress_off_hours,omitempty" json:"suppressOffHours,omitempty"`
	MinItems         int                  `yaml:"min_items,omitempty" json:"minItems,omitempty"`
	RouteTo          string               `yaml:"route_to,omitempty" json:"routeTo,omitempty"`
	RouteBy          string               `yaml:"route_by,omitempty" json:"routeBy,omitempty"`
	TeamSinks        map[string]string    `yaml:"team_sinks,omitempty" json:"teamSinks,omitempty"`
	FallbackSink     string               `yaml:"fallback_sink,omitempty" json:"fallbackSink,omitempty"`
}

// RouteMatch specifies predicates for a NotificationRoute (empty fields match any value).
type RouteMatch struct {
	Origin         string   `yaml:"origin,omitempty" json:"origin,omitempty"`
	Priorities     []string `yaml:"priorities,omitempty" json:"priorities,omitempty"`
	Outcomes       []string `yaml:"outcomes,omitempty" json:"outcomes,omitempty"`
	ReasonCodes    []string `yaml:"reason_codes,omitempty" json:"reasonCodes,omitempty"`
	FaultDomains   []string `yaml:"fault_domains,omitempty" json:"faultDomains,omitempty"`
	SLABreached    *bool    `yaml:"sla_breached,omitempty" json:"slaBreached,omitempty"`
	ProofsVerified *bool    `yaml:"proofs_verified,omitempty" json:"proofsVerified,omitempty"`
	RepoPatterns   []string `yaml:"repo_patterns,omitempty" json:"repoPatterns,omitempty"`
}

// LoadNotificationPolicy reads, parses, and validates a NotificationPolicy YAML file.
func LoadNotificationPolicy(path string) (NotificationPolicy, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return NotificationPolicy{}, errors.New("notify: notification policy path is required")
	}
	clean := filepath.Clean(trimmed)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return NotificationPolicy{}, fmt.Errorf("notify: open policy directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	raw, err := root.ReadFile(filepath.Base(clean))
	if err != nil {
		return NotificationPolicy{}, fmt.Errorf("notify: read policy %q: %w", trimmed, err)
	}
	return ParseNotificationPolicy(raw)
}

// ParseNotificationPolicy decodes strict YAML and validates policy invariants.
func ParseNotificationPolicy(raw []byte) (NotificationPolicy, error) {
	var pol NotificationPolicy
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&pol); err != nil {
		return NotificationPolicy{}, fmt.Errorf("notify: parse notification policy: %w", err)
	}
	if err := pol.Validate(); err != nil {
		return NotificationPolicy{}, err
	}
	return pol, nil
}

// Validate checks schema metadata, durations, sink definitions, and route references.
func (p *NotificationPolicy) Validate() error {
	if p == nil {
		return errors.New("notify: notification policy is nil")
	}
	if p.APIVersion != NotificationPolicyAPIVersion {
		return fmt.Errorf("notify: unsupported apiVersion %q (expected %q)", p.APIVersion, NotificationPolicyAPIVersion)
	}
	if p.Kind != NotificationPolicyKind {
		return fmt.Errorf("notify: unsupported kind %q (expected %q)", p.Kind, NotificationPolicyKind)
	}
	if p.ClusterMinRepos <= 0 {
		p.ClusterMinRepos = defaultClusterMinRepos
	}
	if p.ClusterMinTeams <= 0 {
		p.ClusterMinTeams = defaultClusterMinTeams
	}
	if _, err := p.SLADuration(); err != nil {
		return err
	}
	if p.BusinessHours != nil {
		if err := p.BusinessHours.Validate(); err != nil {
			return err
		}
	}
	for name, sink := range p.Sinks {
		if strings.TrimSpace(name) == "" {
			return errors.New("notify: sink name must not be empty")
		}
		switch strings.ToLower(strings.TrimSpace(sink.Type)) {
		case SinkTypeCloudEvents, SinkTypeTeams:
			if strings.TrimSpace(sink.URL) == "" && strings.TrimSpace(sink.URLEnv) == "" {
				return fmt.Errorf("notify: sink %q requires url or url_env", name)
			}
			if rawURL := strings.TrimSpace(sink.URL); rawURL != "" {
				if err := validateSinkURL(rawURL, sink.AllowInsecureLoopback, sink.AllowClusterLocalHTTP); err != nil {
					return fmt.Errorf("notify: sink %q: %w", name, err)
				}
			}
		case SinkTypeGoAlert:
			if strings.TrimSpace(sink.URL) == "" && strings.TrimSpace(sink.URLEnv) == "" {
				return fmt.Errorf("notify: sink %q requires url or url_env", name)
			}
			switch strings.ToLower(strings.TrimSpace(sink.Granularity)) {
			case "", GranularityBatch, GranularityPerItem:
			default:
				return fmt.Errorf("notify: sink %q has unsupported granularity %q (expected %q or %q)", name, sink.Granularity, GranularityBatch, GranularityPerItem)
			}
			if rawURL := strings.TrimSpace(sink.URL); rawURL != "" {
				if err := validateSinkURL(rawURL, sink.AllowInsecureLoopback, sink.AllowClusterLocalHTTP); err != nil {
					return fmt.Errorf("notify: sink %q: %w", name, err)
				}
			}
		case SinkTypeForgeIssue:
			if strings.Trim(strings.TrimSpace(sink.RepoPath), "/") == "" {
				return fmt.Errorf("notify: forge_issue sink %q requires repo_path", name)
			}
		default:
			return fmt.Errorf("notify: sink %q has unsupported type %q", name, sink.Type)
		}
	}
	for i, route := range p.Routes {
		if _, err := route.SLADuration(); err != nil {
			return fmt.Errorf("notify: route[%d]: %w", i, err)
		}
		if route.MinItems < 0 {
			return fmt.Errorf("notify: route[%d] min_items must not be negative", i)
		}
		clock := strings.ToLower(strings.TrimSpace(route.SLAClock))
		switch clock {
		case "", SLAClockWall, SLAClockBusinessHours:
		default:
			return fmt.Errorf("notify: route[%d] has unsupported sla_clock %q (expected %q or %q)", i, route.SLAClock, SLAClockWall, SLAClockBusinessHours)
		}
		if route.BusinessHours != nil {
			if err := route.BusinessHours.Validate(); err != nil {
				return fmt.Errorf("notify: route[%d]: %w", i, err)
			}
		}
		if (clock == SLAClockBusinessHours || route.SuppressOffHours) && route.BusinessHours == nil && p.BusinessHours == nil {
			return fmt.Errorf("notify: route[%d] requires business_hours (on route or policy) when sla_clock=business_hours or suppress_off_hours=true", i)
		}
		for _, pat := range route.Match.RepoPatterns {
			if _, err := path.Match(strings.TrimSpace(pat), "org/repo"); err != nil {
				return fmt.Errorf("notify: route[%d] invalid repo_pattern %q: %w", i, pat, err)
			}
		}
		mode := strings.ToLower(strings.TrimSpace(route.Mode))
		switch mode {
		case RouteModeSilent:
			continue
		case RouteModeImmediate, RouteModeDigest:
		default:
			return fmt.Errorf("notify: route[%d] has unsupported mode %q", i, route.Mode)
		}
		for _, fd := range route.Match.FaultDomains {
			switch strings.ToLower(strings.TrimSpace(fd)) {
			case string(FaultDomainSecurity), string(FaultDomainGovernance), string(FaultDomainHumanGate), string(FaultDomainSystemic), string(FaultDomainRepoLocal), string(FaultDomainSilent):
			default:
				return fmt.Errorf("notify: route[%d] has unsupported fault_domain %q", i, fd)
			}
		}
		routeTo := strings.TrimSpace(route.RouteTo)
		routeBy := strings.ToLower(strings.TrimSpace(route.RouteBy))
		if routeTo == "" && routeBy == "" {
			return fmt.Errorf("notify: route[%d] requires route_to or route_by", i)
		}
		if routeTo != "" {
			if _, ok := p.Sinks[routeTo]; !ok {
				return fmt.Errorf("notify: route[%d] references unknown sink %q", i, routeTo)
			}
		}
		if routeBy != "" && routeBy != "team" {
			return fmt.Errorf("notify: route[%d] has unsupported route_by %q (expected \"team\")", i, route.RouteBy)
		}
		for team, sinkName := range route.TeamSinks {
			if strings.TrimSpace(team) == "" {
				return fmt.Errorf("notify: route[%d] team_sinks key must not be empty", i)
			}
			if _, ok := p.Sinks[strings.TrimSpace(sinkName)]; !ok {
				return fmt.Errorf("notify: route[%d] team_sinks[%q] references unknown sink %q", i, team, sinkName)
			}
		}
		if fb := strings.TrimSpace(route.FallbackSink); fb != "" {
			if _, ok := p.Sinks[fb]; !ok {
				return fmt.Errorf("notify: route[%d] fallback_sink references unknown sink %q", i, fb)
			}
		}
	}
	return nil
}

// SLADuration parses SLARemindAfter, returning 0 when unset.
func (p NotificationPolicy) SLADuration() (time.Duration, error) {
	raw := strings.TrimSpace(p.SLARemindAfter)
	if raw == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("notify: invalid sla_remind_after %q", p.SLARemindAfter)
	}
	return d, nil
}

// SLADuration parses the route's optional SLA override, returning 0 when unset.
func (r NotificationRoute) SLADuration() (time.Duration, error) {
	raw := strings.TrimSpace(r.SLARemindAfter)
	if raw == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("invalid sla_remind_after %q", r.SLARemindAfter)
	}
	return d, nil
}

func validateSinkURL(rawURL string, allowLoopback, allowClusterLocal bool) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid webhook URL %q", rawURL)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if allowLoopback && isLoopbackHost(host) {
			return nil
		}
		if allowClusterLocal && isClusterLocalHost(host) {
			return nil
		}
		return errors.New("webhook URL must use https")
	default:
		return fmt.Errorf("unsupported webhook scheme %q", u.Scheme)
	}
}

func isClusterLocalHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	const suffix = ".svc.cluster.local"
	if !strings.HasSuffix(h, suffix) {
		return false
	}
	prefix := strings.TrimSuffix(h, suffix)
	if prefix == "" || strings.HasPrefix(prefix, ".") || strings.HasSuffix(prefix, ".") || strings.ContainsAny(prefix, " \t/") {
		return false
	}
	return true
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
