package notify

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/index"
)

// FaultDomain categorizes an escalated change so routing happens by fault domain before team fan-out.
type FaultDomain string

const (
	FaultDomainSecurity  FaultDomain = "security"
	FaultDomainGovernance FaultDomain = "governance"
	FaultDomainSystemic  FaultDomain = "systemic"
	FaultDomainRepoLocal FaultDomain = "repo_local"
	FaultDomainSilent    FaultDomain = "silent"
)

// ClassifyFaultDomain categorizes a RunRecord into a routing fault domain.
func ClassifyFaultDomain(rec index.RunRecord) FaultDomain {
	prio := strings.ToUpper(strings.TrimSpace(rec.Priority))
	if prio == "PRIORITY_P0_SECURITY" || prio == "0" || prio == "P0" {
		return FaultDomainSecurity
	}
	switch converge.NormalizeEscalationReason(rec.ReasonCode) {
	case "prerequisite_pending", "cooldown":
		return FaultDomainSilent
	case "not_approved", "ci_monotonic", "low_confidence", "paused":
		return FaultDomainGovernance
	default:
		return FaultDomainRepoLocal
	}
}

// DigestItem is a strictly zero-PII, Class B escalation record included in a DigestBatch.
type DigestItem struct {
	WorkflowID       string      `json:"workflowId"`
	RepoPath         string      `json:"repoPath"`
	ChangeID         string      `json:"changeId"`
	ChangeURL        string      `json:"changeUrl,omitempty"`
	StudioURL        string      `json:"studioUrl,omitempty"`
	HeadSHA          string      `json:"headSha,omitempty"`
	ShortSHA         string      `json:"shortSha,omitempty"`
	Origin           string      `json:"origin,omitempty"`
	Priority         string      `json:"priority,omitempty"`
	Outcome          string      `json:"outcome"`
	ReasonCode       string      `json:"reasonCode"`
	NormalizedReason string      `json:"normalizedReason"`
	FaultDomain      FaultDomain `json:"faultDomain"`
	Team             string      `json:"team"`
	Leads            []string    `json:"leads,omitempty"`
	SLABreached      bool        `json:"slaBreached,omitempty"`
	FirstNotifiedAt  time.Time   `json:"firstNotifiedAt,omitempty"`
}

// ClusterSummary collapses repeated repo_local escalations sharing one normalized reason across
// many repos or teams into a single systemic notification.
type ClusterSummary struct {
	NormalizedReason string   `json:"normalizedReason"`
	RepoCount        int      `json:"repoCount"`
	TeamCount        int      `json:"teamCount"`
	ItemCount        int      `json:"itemCount"`
	SampleRepos      []string `json:"sampleRepos,omitempty"`
	Teams            []string `json:"teams,omitempty"`
}

// DigestBatch is the deterministic payload delivered to one logical sink (optionally scoped to one team).
type DigestBatch struct {
	SinkKey     string           `json:"sinkKey"`
	DataRegion  string           `json:"dataRegion"`
	Team        string           `json:"team,omitempty"`
	FaultDomain FaultDomain      `json:"faultDomain,omitempty"`
	Immediate   bool             `json:"immediate,omitempty"`
	GeneratedAt time.Time        `json:"generatedAt"`
	StudioURL   string           `json:"studioUrl,omitempty"`
	TotalItems  int              `json:"totalItems"`
	Clusters    []ClusterSummary `json:"clusters,omitempty"`
	Items       []DigestItem     `json:"items,omitempty"`
	Checkpoints []index.DigestDeliveryRecord `json:"-"`
}

// DigestPlanRequest configures a single BuildDigestPlan computation.
type DigestPlanRequest struct {
	DataRegion     string
	Origin         string
	Now            time.Time
	Policy         NotificationPolicy
	Runs           []index.RunRecord
	PrevDeliveries []index.DigestDeliveryRecord
	OwnerResolver  OwnerResolver
	StudioBaseURL  string
}

// DigestPlan holds the computed per-sink batches and summary counters.
type DigestPlan struct {
	Batches          []DigestBatch
	SuppressedSilent int
	SuppressedDedup  int
	ClusteredItems   int
}

type deliveryKey struct {
	sinkKey  string
	repoPath string
	changeID string
}

// BuildDigestPlan classifies, deduplicates, suppresses systemic cross-repo clusters from team
// fan-out, and groups escalated runs into deterministic per-sink DigestBatches.
func BuildDigestPlan(ctx context.Context, req DigestPlanRequest) (DigestPlan, error) {
	var plan DigestPlan
	now := req.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	slaDur, err := req.Policy.SLADuration()
	if err != nil {
		return plan, err
	}
	minRepos := req.Policy.ClusterMinRepos
	if minRepos <= 0 {
		minRepos = defaultClusterMinRepos
	}
	minTeams := req.Policy.ClusterMinTeams
	if minTeams <= 0 {
		minTeams = defaultClusterMinTeams
	}
	originFilter := strings.ToLower(strings.TrimSpace(req.Origin))
	region := strings.ToLower(strings.TrimSpace(req.DataRegion))
	studioBase := strings.TrimSuffix(strings.TrimRight(strings.TrimSpace(req.StudioBaseURL), "/"), "/ui")

	prevMap := make(map[deliveryKey]index.DigestDeliveryRecord, len(req.PrevDeliveries))
	for _, rec := range req.PrevDeliveries {
		if region != "" && strings.ToLower(strings.TrimSpace(rec.DataRegion)) != region {
			continue
		}
		k := deliveryKey{
			sinkKey:  strings.TrimSpace(rec.SinkKey),
			repoPath: strings.TrimSpace(rec.RepoPath),
			changeID: strings.TrimSpace(rec.ChangeID),
		}
		prevMap[k] = rec
	}

	// Step 1: filter & resolve owners for active escalated runs.
	var candidates []DigestItem
	for _, run := range req.Runs {
		if !strings.EqualFold(strings.TrimSpace(run.State), "ESCALATED") {
			continue
		}
		if originFilter != "" && !strings.EqualFold(strings.TrimSpace(run.Origin), originFilter) {
			continue
		}
		if region != "" && run.DataRegion != "" && !strings.EqualFold(strings.TrimSpace(run.DataRegion), region) {
			continue
		}
		domain := ClassifyFaultDomain(run)
		if domain == FaultDomainSilent {
			plan.SuppressedSilent++
			continue
		}
		team := strings.TrimSpace(run.Team)
		var leads []string
		if team == "" && req.OwnerResolver != nil {
			owner, err := req.OwnerResolver.Resolve(ctx, run.RepoPath, nil)
			if err == nil {
				team = strings.TrimSpace(owner.Team)
				leads = trimNonEmpty(owner.Leads)
			}
		} else if team != "" && req.OwnerResolver != nil {
			if owner, err := req.OwnerResolver.Resolve(ctx, run.RepoPath, nil); err == nil {
				leads = trimNonEmpty(owner.Leads)
			}
		}
		if team == "" {
			team = strings.TrimSpace(req.Policy.DefaultTeam)
		}
		if team == "" {
			team = "unassigned"
		}
		shortSHA := strings.TrimSpace(run.HeadSHA)
		if len(shortSHA) > 12 {
			shortSHA = shortSHA[:12]
		}
		sURL := ""
		if studioBase != "" {
			sURL = sanitizeURL(studioBase + "/ui/")
		}
		item := DigestItem{
			WorkflowID:       strings.TrimSpace(run.WorkflowID),
			RepoPath:         strings.TrimSpace(run.RepoPath),
			ChangeID:         strings.TrimSpace(run.ChangeID),
			ChangeURL:        sanitizeURL(run.ChangeURL),
			StudioURL:        sURL,
			HeadSHA:          strings.TrimSpace(run.HeadSHA),
			ShortSHA:         shortSHA,
			Origin:           strings.TrimSpace(run.Origin),
			Priority:         strings.TrimSpace(run.Priority),
			Outcome:          "ESCALATED",
			ReasonCode:       strings.TrimSpace(run.ReasonCode),
			NormalizedReason: converge.NormalizeEscalationReason(run.ReasonCode),
			FaultDomain:      domain,
			Team:             team,
			Leads:            leads,
		}
		candidates = append(candidates, item)
	}

	// Step 2: detect systemic cross-repo clusters among repo_local items BEFORE team fan-out.
	type clusterStats struct {
		repos map[string]struct{}
		teams map[string]struct{}
		items []DigestItem
	}
	byNorm := make(map[string]*clusterStats)
	for _, item := range candidates {
		if item.FaultDomain != FaultDomainRepoLocal {
			continue
		}
		st, ok := byNorm[item.NormalizedReason]
		if !ok {
			st = &clusterStats{
				repos: make(map[string]struct{}),
				teams: make(map[string]struct{}),
			}
			byNorm[item.NormalizedReason] = st
		}
		st.repos[item.RepoPath] = struct{}{}
		st.teams[item.Team] = struct{}{}
		st.items = append(st.items, item)
	}
	clusteredReasons := make(map[string]bool)
	var clusters []ClusterSummary
	for reason, st := range byNorm {
		if len(st.repos) >= minRepos || len(st.teams) >= minTeams {
			clusteredReasons[reason] = true
			plan.ClusteredItems += len(st.items)
			repoNames := sortedKeys(st.repos)
			if len(repoNames) > 10 {
				repoNames = repoNames[:10]
			}
			clusters = append(clusters, ClusterSummary{
				NormalizedReason: reason,
				RepoCount:        len(st.repos),
				TeamCount:        len(st.teams),
				ItemCount:        len(st.items),
				SampleRepos:      repoNames,
				Teams:            sortedKeys(st.teams),
			})
		}
	}
	sort.Slice(clusters, func(i, j int) bool {
		if clusters[i].RepoCount != clusters[j].RepoCount {
			return clusters[i].RepoCount > clusters[j].RepoCount
		}
		return clusters[i].NormalizedReason < clusters[j].NormalizedReason
	})

	// Step 3: route items to logical sinks, deduplicating per (sinkKey, repoPath, changeID).
	type batchKey struct {
		sinkKey string
		team    string
	}
	batchMap := make(map[batchKey]*DigestBatch)
	getBatch := func(sinkKey, team string, domain FaultDomain) *DigestBatch {
		k := batchKey{sinkKey: sinkKey, team: team}
		b, ok := batchMap[k]
		if !ok {
			studioURL := ""
			if studioBase != "" {
				studioURL = sanitizeURL(studioBase + "/ui/")
			}
			b = &DigestBatch{
				SinkKey:     sinkKey,
				DataRegion:  region,
				Team:        team,
				FaultDomain: domain,
				GeneratedAt: now,
				StudioURL:   studioURL,
			}
			batchMap[k] = b
		}
		return b
	}

	// Track checkpoints per cluster item so systemic clusters also advance dedup state.
	for _, item := range candidates {
		effectiveItem := item
		if item.FaultDomain == FaultDomainRepoLocal && clusteredReasons[item.NormalizedReason] {
			effectiveItem.FaultDomain = FaultDomainSystemic
		}
		sinks, silent := matchRouteSinks(req.Policy.Routes, RouteModeDigest, effectiveItem)
		if silent {
			plan.SuppressedSilent++
			continue
		}
		if len(sinks) == 0 {
			continue
		}
		for _, sinkKey := range sinks {
			dk := deliveryKey{sinkKey: sinkKey, repoPath: item.RepoPath, changeID: item.ChangeID}
			prev, hasPrev := prevMap[dk]
			slaBreached := false
			firstNotified := now
			if hasPrev {
				firstNotified = prev.FirstNotifiedAt
				sameState := strings.EqualFold(strings.TrimSpace(prev.LastHeadSHA), item.HeadSHA) &&
					strings.EqualFold(strings.TrimSpace(prev.LastReasonCode), item.ReasonCode)
				if sameState {
					if slaDur <= 0 || now.Sub(prev.LastNotifiedAt) < slaDur {
						plan.SuppressedDedup++
						continue
					}
					slaBreached = true
				}
			}
			outItem := effectiveItem
			outItem.SLABreached = slaBreached
			outItem.FirstNotifiedAt = firstNotified
			if !slaBreached {
				// Keep leads for SLA breach escalation and immediate security alerts.
				if outItem.FaultDomain != FaultDomainSecurity {
					outItem.Leads = nil
				}
			}
			teamScope := item.Team
			if effectiveItem.FaultDomain == FaultDomainSystemic || effectiveItem.FaultDomain == FaultDomainGovernance {
				teamScope = req.Policy.DefaultTeam
			}
			batch := getBatch(sinkKey, teamScope, effectiveItem.FaultDomain)
			batch.Items = append(batch.Items, outItem)
			batch.Checkpoints = append(batch.Checkpoints, index.DigestDeliveryRecord{
				DataRegion:      region,
				SinkKey:         sinkKey,
				RepoPath:        item.RepoPath,
				ChangeID:        item.ChangeID,
				LastHeadSHA:     item.HeadSHA,
				LastReasonCode:  item.ReasonCode,
				FirstNotifiedAt: firstNotified,
				LastNotifiedAt:  now,
			})
		}
	}

	// Attach ClusterSummary entries only to systemic batches that contain at least one new/SLA item.
	for _, b := range batchMap {
		present := make(map[string]bool)
		for _, it := range b.Items {
			if it.FaultDomain == FaultDomainSystemic {
				present[it.NormalizedReason] = true
			}
		}
		for _, cl := range clusters {
			if present[cl.NormalizedReason] {
				b.Clusters = append(b.Clusters, cl)
			}
		}
		sort.Slice(b.Items, func(i, j int) bool {
			if b.Items[i].RepoPath != b.Items[j].RepoPath {
				return b.Items[i].RepoPath < b.Items[j].RepoPath
			}
			if b.Items[i].ChangeID != b.Items[j].ChangeID {
				return b.Items[i].ChangeID < b.Items[j].ChangeID
			}
			return b.Items[i].WorkflowID < b.Items[j].WorkflowID
		})
		b.TotalItems = len(b.Items)
		plan.Batches = append(plan.Batches, *b)
	}
	sort.Slice(plan.Batches, func(i, j int) bool {
		if plan.Batches[i].SinkKey != plan.Batches[j].SinkKey {
			return plan.Batches[i].SinkKey < plan.Batches[j].SinkKey
		}
		return plan.Batches[i].Team < plan.Batches[j].Team
	})
	return plan, nil
}

// MatchImmediateSinks returns deduplicated sink keys matching mode=immediate for item.
func MatchImmediateSinks(pol NotificationPolicy, item DigestItem) []string {
	sinks, silent := matchRouteSinks(pol.Routes, RouteModeImmediate, item)
	if silent {
		return nil
	}
	return sinks
}

func matchRouteSinks(routes []NotificationRoute, wantMode string, item DigestItem) ([]string, bool) {
	seen := make(map[string]struct{})
	var sinks []string
	for _, r := range routes {
		if !routeMatches(r.Match, item) {
			continue
		}
		mode := strings.ToLower(strings.TrimSpace(r.Mode))
		if mode == RouteModeSilent {
			return nil, true
		}
		if mode != wantMode {
			continue
		}
		if s := strings.TrimSpace(r.RouteTo); s != "" {
			if _, ok := seen[s]; !ok {
				seen[s] = struct{}{}
				sinks = append(sinks, s)
			}
		}
		if strings.EqualFold(strings.TrimSpace(r.RouteBy), "team") {
			teamKey := strings.ToLower(strings.TrimSpace(item.Team))
			target := ""
			for k, v := range r.TeamSinks {
				if strings.ToLower(strings.TrimSpace(k)) == teamKey {
					target = strings.TrimSpace(v)
					break
				}
			}
			if target == "" {
				target = strings.TrimSpace(r.FallbackSink)
			}
			if target != "" {
				if _, ok := seen[target]; !ok {
					seen[target] = struct{}{}
					sinks = append(sinks, target)
				}
			}
		}
	}
	sort.Strings(sinks)
	return sinks, false
}

func routeMatches(m RouteMatch, item DigestItem) bool {
	if origin := strings.TrimSpace(m.Origin); origin != "" && !strings.EqualFold(origin, item.Origin) {
		return false
	}
	if len(m.Priorities) > 0 && !containsCI(m.Priorities, item.Priority) {
		return false
	}
	if len(m.Outcomes) > 0 && !containsCI(m.Outcomes, item.Outcome) {
		return false
	}
	if len(m.FaultDomains) > 0 && !containsCI(m.FaultDomains, string(item.FaultDomain)) {
		return false
	}
	if len(m.ReasonCodes) > 0 {
		matched := false
		for _, pat := range m.ReasonCodes {
			p := strings.ToLower(strings.TrimSpace(pat))
			if p == "" {
				continue
			}
			raw := strings.ToLower(item.ReasonCode)
			norm := strings.ToLower(item.NormalizedReason)
			if strings.HasSuffix(p, "*") {
				prefix := strings.TrimSuffix(p, "*")
				if strings.HasPrefix(raw, prefix) || strings.HasPrefix(norm, prefix) {
					matched = true
					break
				}
			} else if raw == p || norm == p {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func containsCI(haystack []string, needle string) bool {
	n := strings.ToLower(strings.TrimSpace(needle))
	for _, h := range haystack {
		if strings.ToLower(strings.TrimSpace(h)) == n {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sanitizeURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "https://") || strings.HasPrefix(trimmed, "http://") {
		return trimmed
	}
	return ""
}
