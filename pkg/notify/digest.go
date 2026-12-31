package notify

import (
	"context"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/index"
)

// FaultDomain categorizes an escalated change so routing happens by fault domain before team fan-out.
type FaultDomain string

const (
	FaultDomainSecurity   FaultDomain = "security"
	FaultDomainHumanGate  FaultDomain = "human_gate"
	FaultDomainGovernance FaultDomain = "governance"
	FaultDomainSystemic   FaultDomain = "systemic"
	FaultDomainRepoLocal  FaultDomain = "repo_local"
	FaultDomainSilent     FaultDomain = "silent"
)

const humanGateInboxQuery = "/ui/?tab=inbox&origin=external&reason=human_merge_ready"

// ClassifyFaultDomain categorizes a RunRecord into a routing fault domain.
func ClassifyFaultDomain(rec index.RunRecord) FaultDomain {
	prio := strings.ToUpper(strings.TrimSpace(rec.Priority))
	if prio == "PRIORITY_P0_SECURITY" || prio == "0" || prio == "P0" {
		return FaultDomainSecurity
	}
	if rec.ProofsVerified && converge.IsHumanGateReason(rec.ReasonCode, rec.ProofsVerified) {
		return FaultDomainHumanGate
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
	ProofsVerified   bool        `json:"proofsVerified,omitempty"`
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

// RetiredBatchAlert tracks a change that moved off a previous GoAlert batch dedup key
// so the caller can close the old batch alert if no other active members remain before
// overwriting the delivery checkpoint.
type RetiredBatchAlert struct {
	SinkKey          string
	RepoPath         string
	ChangeID         string
	OldAlertDedupKey string
}

// DigestBatch is the deterministic payload delivered to one logical sink (optionally scoped to one team).
type DigestBatch struct {
	SinkKey            string                       `json:"sinkKey"`
	DataRegion         string                       `json:"dataRegion"`
	Team               string                       `json:"team,omitempty"`
	FaultDomain        FaultDomain                  `json:"faultDomain,omitempty"`
	AlertDedupKey      string                       `json:"alertDedupKey,omitempty"`
	Immediate          bool                         `json:"immediate,omitempty"`
	GeneratedAt        time.Time                    `json:"generatedAt"`
	StudioURL          string                       `json:"studioUrl,omitempty"`
	TotalItems         int                          `json:"totalItems"`
	Clusters           []ClusterSummary             `json:"clusters,omitempty"`
	Items              []DigestItem                 `json:"items,omitempty"`
	Checkpoints        []index.DigestDeliveryRecord `json:"-"`
	RetiredBatchAlerts []RetiredBatchAlert          `json:"-"`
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

// DigestPlan holds the computed per-sink batches, resolved stateful alerts, and summary counters.
type DigestPlan struct {
	Batches            []DigestBatch
	ResolvedDeliveries []index.DigestDeliveryRecord
	SuppressedSilent   int
	SuppressedDedup    int
	SuppressedOffHours int
	ClusteredItems     int
}

type deliveryKey struct {
	sinkKey  string
	repoPath string
	changeID string
}

type changeKey struct {
	repoPath string
	changeID string
}

type slaTimer struct {
	dur   time.Duration
	clock string
	bh    *BusinessHoursConfig
}

type matchedSink struct {
	sinkKey            string
	slaTimers          []slaTimer
	slaBreached        bool
	suppressedOffHours bool
	hasEligible        bool
	minItems           int
}

func anySLATimerDue(timers []slaTimer, lastNotified, now time.Time) bool {
	for _, t := range timers {
		if t.dur <= 0 {
			continue
		}
		elapsed := now.Sub(lastNotified)
		if t.clock == SLAClockBusinessHours && t.bh != nil {
			if bhElapsed, err := BusinessHoursElapsed(lastNotified, now, *t.bh); err == nil {
				elapsed = bhElapsed
			}
		}
		if elapsed >= t.dur {
			return true
		}
	}
	return false
}

// BuildDigestPlan classifies, deduplicates, suppresses systemic cross-repo clusters from team
// fan-out, computes per-route SLA escalation matches, and identifies resolved stateful alerts.
func BuildDigestPlan(ctx context.Context, req DigestPlanRequest) (DigestPlan, error) {
	var plan DigestPlan
	now := req.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	policySLA, err := req.Policy.SLADuration()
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
	earliestActiveByChange := make(map[changeKey]time.Time)
	for _, rec := range req.PrevDeliveries {
		if region != "" && strings.ToLower(strings.TrimSpace(rec.DataRegion)) != region {
			continue
		}
		if rec.ResolvedAt != nil {
			continue
		}
		k := deliveryKey{
			sinkKey:  strings.TrimSpace(rec.SinkKey),
			repoPath: strings.TrimSpace(rec.RepoPath),
			changeID: strings.TrimSpace(rec.ChangeID),
		}
		prevMap[k] = rec
		if !rec.FirstNotifiedAt.IsZero() {
			ck := changeKey{repoPath: k.repoPath, changeID: k.changeID}
			if prevEarliest, ok := earliestActiveByChange[ck]; !ok || rec.FirstNotifiedAt.Before(prevEarliest) {
				earliestActiveByChange[ck] = rec.FirstNotifiedAt.UTC()
			}
		}
	}

	// Step 1: filter & resolve owners for active escalated runs.
	type candidateEntry struct {
		item      DigestItem
		ageAnchor time.Time
	}
	var candidates []candidateEntry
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
		sURL := studioDeepLink(studioBase, domain)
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
			ProofsVerified:   run.ProofsVerified,
			Team:             team,
			Leads:            leads,
		}
		ck := changeKey{repoPath: item.RepoPath, changeID: item.ChangeID}
		var ageAnchor time.Time
		if !run.CreatedAt.IsZero() {
			ageAnchor = run.CreatedAt.UTC()
		} else if !run.UpdatedAt.IsZero() {
			ageAnchor = run.UpdatedAt.UTC()
		}
		if prevFirst := earliestActiveByChange[ck]; !prevFirst.IsZero() {
			if ageAnchor.IsZero() || prevFirst.Before(ageAnchor) {
				ageAnchor = prevFirst
			}
		}
		candidates = append(candidates, candidateEntry{item: item, ageAnchor: ageAnchor})
	}

	// Step 2: detect systemic cross-repo clusters among repo_local items BEFORE team fan-out.
	type clusterStats struct {
		repos map[string]struct{}
		teams map[string]struct{}
		items []DigestItem
	}
	byNorm := make(map[string]*clusterStats)
	for _, ce := range candidates {
		item := ce.item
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
	batchActiveCount := make(map[batchKey]int)
	batchHasPrevActive := make(map[batchKey]bool)
	batchMinItems := make(map[batchKey]int)
	matchedActiveKeys := make(map[deliveryKey]struct{})
	getBatch := func(sinkKey, team string, domain FaultDomain) *DigestBatch {
		k := batchKey{sinkKey: sinkKey, team: team}
		b, ok := batchMap[k]
		if !ok {
			b = &DigestBatch{
				SinkKey:     sinkKey,
				DataRegion:  region,
				Team:        team,
				FaultDomain: domain,
				GeneratedAt: now,
				StudioURL:   studioDeepLink(studioBase, domain),
			}
			if sinkCfg, ok := req.Policy.Sinks[sinkKey]; ok && strings.EqualFold(strings.TrimSpace(sinkCfg.Type), SinkTypeGoAlert) {
				if strings.ToLower(strings.TrimSpace(sinkCfg.Granularity)) != GranularityPerItem {
					b.AlertDedupKey = BatchDedupKey(region, sinkKey, team)
				}
			}
			batchMap[k] = b
		} else if domain == FaultDomainHumanGate && b.StudioURL == studioDeepLink(studioBase, "") {
			b.StudioURL = studioDeepLink(studioBase, FaultDomainHumanGate)
		}
		return b
	}

	for _, ce := range candidates {
		effectiveItem := ce.item
		if effectiveItem.FaultDomain == FaultDomainRepoLocal && clusteredReasons[effectiveItem.NormalizedReason] {
			effectiveItem.FaultDomain = FaultDomainSystemic
		}
		matches, silent := matchRouteSinksWithSLA(req.Policy.Routes, RouteModeDigest, effectiveItem, policySLA, req.Policy.BusinessHours, ce.ageAnchor, now)
		if silent {
			plan.SuppressedSilent++
			continue
		}
		// Retain still-ESCALATED alerts matched by immediate routes so digests never auto-close them.
		immMatches, _ := matchRouteSinksWithSLA(req.Policy.Routes, RouteModeImmediate, effectiveItem, policySLA, req.Policy.BusinessHours, ce.ageAnchor, now)
		for _, im := range immMatches {
			idk := deliveryKey{sinkKey: im.sinkKey, repoPath: effectiveItem.RepoPath, changeID: effectiveItem.ChangeID}
			matchedActiveKeys[idk] = struct{}{}
		}
		if len(matches) == 0 {
			continue
		}
		for _, m := range matches {
			dk := deliveryKey{sinkKey: m.sinkKey, repoPath: effectiveItem.RepoPath, changeID: effectiveItem.ChangeID}
			// Mark active before dedup/off-hours/min-items skip so open alerts are never auto-closed.
			matchedActiveKeys[dk] = struct{}{}

			teamScope := effectiveItem.Team
			if effectiveItem.FaultDomain == FaultDomainSystemic ||
				effectiveItem.FaultDomain == FaultDomainGovernance ||
				effectiveItem.FaultDomain == FaultDomainHumanGate {
				if def := strings.TrimSpace(req.Policy.DefaultTeam); def != "" {
					teamScope = def
				}
			}
			bk := batchKey{sinkKey: m.sinkKey, team: teamScope}
			batchActiveCount[bk]++

			alertDedup := ""
			isGoAlertBatch := false
			if sinkCfg, ok := req.Policy.Sinks[m.sinkKey]; ok && strings.EqualFold(strings.TrimSpace(sinkCfg.Type), SinkTypeGoAlert) {
				if strings.ToLower(strings.TrimSpace(sinkCfg.Granularity)) == GranularityPerItem {
					alertDedup = PerItemDedupKey(region, effectiveItem.RepoPath, effectiveItem.ChangeID)
				} else {
					alertDedup = BatchDedupKey(region, m.sinkKey, teamScope)
					isGoAlertBatch = true
				}
			}

			prev, hasPrev := prevMap[dk]
			if hasPrev && alertDedup != "" && strings.TrimSpace(prev.AlertDedupKey) == alertDedup {
				batchHasPrevActive[bk] = true
			}
			if m.suppressedOffHours {
				plan.SuppressedOffHours++
				continue
			}
			if m.minItems > 1 {
				if prevMin, exists := batchMinItems[bk]; !exists || m.minItems < prevMin {
					batchMinItems[bk] = m.minItems
				}
			} else {
				batchMinItems[bk] = 0
			}
			prevDedup := strings.TrimSpace(prev.AlertDedupKey)
			alertKeyChanged := hasPrev && prevDedup != "" && alertDedup != "" && prevDedup != alertDedup

			slaBreached := m.slaBreached
			firstNotified := now
			if hasPrev {
				firstNotified = prev.FirstNotifiedAt
				sameState := strings.EqualFold(strings.TrimSpace(prev.LastHeadSHA), effectiveItem.HeadSHA) &&
					strings.EqualFold(strings.TrimSpace(prev.LastReasonCode), effectiveItem.ReasonCode)
				if sameState && !alertKeyChanged {
					if !anySLATimerDue(m.slaTimers, prev.LastNotifiedAt, now) {
						plan.SuppressedDedup++
						continue
					}
					slaBreached = true
				}
			}
			outItem := effectiveItem
			outItem.SLABreached = slaBreached
			outItem.FirstNotifiedAt = firstNotified
			if !slaBreached && outItem.FaultDomain != FaultDomainSecurity {
				outItem.Leads = nil
			}
			batch := getBatch(m.sinkKey, teamScope, effectiveItem.FaultDomain)
			batch.Items = append(batch.Items, outItem)
			if isGoAlertBatch && alertKeyChanged {
				batch.RetiredBatchAlerts = append(batch.RetiredBatchAlerts, RetiredBatchAlert{
					SinkKey:          m.sinkKey,
					RepoPath:         effectiveItem.RepoPath,
					ChangeID:         effectiveItem.ChangeID,
					OldAlertDedupKey: prevDedup,
				})
			}
			batch.Checkpoints = append(batch.Checkpoints, index.DigestDeliveryRecord{
				DataRegion:      region,
				SinkKey:         m.sinkKey,
				RepoPath:        effectiveItem.RepoPath,
				ChangeID:        effectiveItem.ChangeID,
				LastHeadSHA:     effectiveItem.HeadSHA,
				LastReasonCode:  effectiveItem.ReasonCode,
				AlertDedupKey:   alertDedup,
				FirstNotifiedAt: firstNotified,
				LastNotifiedAt:  now,
			})
		}
	}

	// Step 4: identify active stateful alert deliveries that are no longer active/matching.
	for dk, rec := range prevMap {
		sinkCfg, ok := req.Policy.Sinks[dk.sinkKey]
		if !ok || !strings.EqualFold(strings.TrimSpace(sinkCfg.Type), SinkTypeGoAlert) {
			continue
		}
		if _, stillActive := matchedActiveKeys[dk]; !stillActive {
			plan.ResolvedDeliveries = append(plan.ResolvedDeliveries, rec)
		}
	}
	sort.Slice(plan.ResolvedDeliveries, func(i, j int) bool {
		if plan.ResolvedDeliveries[i].SinkKey != plan.ResolvedDeliveries[j].SinkKey {
			return plan.ResolvedDeliveries[i].SinkKey < plan.ResolvedDeliveries[j].SinkKey
		}
		if plan.ResolvedDeliveries[i].RepoPath != plan.ResolvedDeliveries[j].RepoPath {
			return plan.ResolvedDeliveries[i].RepoPath < plan.ResolvedDeliveries[j].RepoPath
		}
		return plan.ResolvedDeliveries[i].ChangeID < plan.ResolvedDeliveries[j].ChangeID
	})

	// Attach ClusterSummary entries only to systemic batches that contain at least one new/SLA item.
	for bk, b := range batchMap {
		if minReq := batchMinItems[bk]; minReq > 1 && batchActiveCount[bk] < minReq && !batchHasPrevActive[bk] {
			continue
		}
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
	return MatchImmediateSinksAt(pol, item, time.Time{})
}

// MatchImmediateSinksAt returns deduplicated sink keys matching mode=immediate for item at now,
// evaluating business-hours off-hours suppression when now is non-zero.
func MatchImmediateSinksAt(pol NotificationPolicy, item DigestItem, now time.Time) []string {
	matches, silent := matchRouteSinksWithSLA(pol.Routes, RouteModeImmediate, item, 0, pol.BusinessHours, time.Time{}, now)
	if silent {
		return nil
	}
	sinks := make([]string, 0, len(matches))
	for _, m := range matches {
		if !m.suppressedOffHours {
			sinks = append(sinks, m.sinkKey)
		}
	}
	return sinks
}

func matchRouteSinksWithSLA(routes []NotificationRoute, wantMode string, item DigestItem, policySLA time.Duration, policyBH *BusinessHoursConfig, ageAnchor, now time.Time) ([]matchedSink, bool) {
	byKey := make(map[string]matchedSink)
	for _, r := range routes {
		routeSLA := policySLA
		if d, err := r.SLADuration(); err == nil && d > 0 {
			routeSLA = d
		}
		effectiveBH := r.BusinessHours
		if effectiveBH == nil {
			effectiveBH = policyBH
		}
		clock := strings.ToLower(strings.TrimSpace(r.SLAClock))
		slaBreached := false
		if routeSLA > 0 && !ageAnchor.IsZero() && !now.IsZero() {
			elapsed := now.Sub(ageAnchor)
			if clock == SLAClockBusinessHours && effectiveBH != nil {
				if bhElapsed, err := BusinessHoursElapsed(ageAnchor, now, *effectiveBH); err == nil {
					elapsed = bhElapsed
				}
			}
			slaBreached = elapsed >= routeSLA
		}
		if !routeMatches(r.Match, item, slaBreached) {
			continue
		}
		mode := strings.ToLower(strings.TrimSpace(r.Mode))
		if mode == RouteModeSilent {
			return nil, true
		}
		if mode != wantMode {
			continue
		}
		suppressedOffHours := false
		if r.SuppressOffHours && effectiveBH != nil && !now.IsZero() {
			if within, err := IsWithinBusinessHours(now, *effectiveBH); err == nil && !within {
				suppressedOffHours = true
			}
		}
		record := func(sinkKey string) {
			if sinkKey == "" {
				return
			}
			prev, exists := byKey[sinkKey]
			if suppressedOffHours {
				if !exists {
					byKey[sinkKey] = matchedSink{
						sinkKey:            sinkKey,
						suppressedOffHours: true,
					}
				}
				return
			}
			var timers []slaTimer
			if routeSLA > 0 {
				timers = []slaTimer{{dur: routeSLA, clock: clock, bh: effectiveBH}}
			}
			if !exists || !prev.hasEligible {
				byKey[sinkKey] = matchedSink{
					sinkKey:            sinkKey,
					slaTimers:          timers,
					slaBreached:        slaBreached,
					suppressedOffHours: false,
					hasEligible:        true,
					minItems:           r.MinItems,
				}
				return
			}
			prev.slaTimers = append(prev.slaTimers, timers...)
			prev.slaBreached = prev.slaBreached || slaBreached
			if r.MinItems <= 1 {
				prev.minItems = 0
			} else if prev.minItems > 1 && r.MinItems < prev.minItems {
				prev.minItems = r.MinItems
			}
			byKey[sinkKey] = prev
		}
		if s := strings.TrimSpace(r.RouteTo); s != "" {
			record(s)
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
			record(target)
		}
	}
	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]matchedSink, 0, len(keys))
	for _, k := range keys {
		out = append(out, byKey[k])
	}
	return out, false
}

func routeMatches(m RouteMatch, item DigestItem, slaBreached bool) bool {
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
	if m.SLABreached != nil && *m.SLABreached != slaBreached {
		return false
	}
	if m.ProofsVerified != nil && *m.ProofsVerified != item.ProofsVerified {
		return false
	}
	if len(m.RepoPatterns) > 0 {
		repo := strings.Trim(strings.TrimSpace(item.RepoPath), "/")
		matched := false
		for _, rawPat := range m.RepoPatterns {
			pat := strings.Trim(strings.TrimSpace(rawPat), "/")
			if pat == "" {
				continue
			}
			if strings.EqualFold(repo, pat) {
				matched = true
				break
			}
			if ok, _ := path.Match(pat, repo); ok {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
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

func studioDeepLink(studioBase string, domain FaultDomain) string {
	if studioBase == "" {
		return ""
	}
	if domain == FaultDomainHumanGate {
		return sanitizeURL(studioBase + humanGateInboxQuery)
	}
	return sanitizeURL(studioBase + "/ui/")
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
