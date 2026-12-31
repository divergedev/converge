package notify

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/index"
)

const (
	digestListPageSize        = 200
	maxReconcileUnseenChecks  = 100
)

// EscalationService implements activities.EscalationDigestRunner,
// activities.ImmediateEscalationSender, and activities.AlertResolver over
// RunIndex, DigestDeliveryStore, and DigestSinks/AlertSinks.
type EscalationService struct {
	RunIndex          index.RunIndex
	Deliveries        index.DigestDeliveryStore
	Policy            NotificationPolicy
	Sinks             map[string]DigestSink
	OwnerResolver     OwnerResolver
	StudioBaseURL     string
	OnDelivery        func(sink, outcome string)
	OnAlertResolution func(sink, outcome string)
}

var (
	_ activities.EscalationDigestRunner    = (*EscalationService)(nil)
	_ activities.ImmediateEscalationSender = (*EscalationService)(nil)
	_ activities.AlertResolver             = (*EscalationService)(nil)
)

// RunEscalationDigest pages through active ESCALATED runs, updates distinct-repo counts by
// normalized reason, computes a deduplicated/clustered DigestPlan, delivers each batch,
// persists checkpoints only for succeeded deliveries, and auto-resolves closed stateful alerts.
func (s *EscalationService) RunEscalationDigest(ctx context.Context, req activities.RunEscalationDigestRequest) (activities.RunEscalationDigestResult, error) {
	var res activities.RunEscalationDigestResult
	if s == nil || s.RunIndex == nil {
		return res, nil
	}
	origin := strings.TrimSpace(req.Origin)
	if origin == "" {
		origin = string(converge.OriginExternal)
	}
	region := strings.ToLower(strings.TrimSpace(req.DataRegion))
	now := req.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	runs, err := listAllEscalatedRuns(ctx, s.RunIndex, origin, region)
	if err != nil {
		return res, err
	}

	// Compute distinct escalated repo counts per normalized reason for Prometheus gauges.
	repoSets := make(map[string]map[string]struct{})
	for _, run := range runs {
		norm := converge.NormalizeEscalationReason(run.ReasonCode)
		set, ok := repoSets[norm]
		if !ok {
			set = make(map[string]struct{})
			repoSets[norm] = set
		}
		if r := strings.TrimSpace(run.RepoPath); r != "" {
			set[r] = struct{}{}
		}
	}
	res.EscalatedRepos = make(map[string]int, len(repoSets))
	for norm, set := range repoSets {
		res.EscalatedRepos[norm] = len(set)
	}

	var prev []index.DigestDeliveryRecord
	if s.Deliveries != nil && region != "" {
		prev, err = s.Deliveries.ListActiveDigestDeliveries(ctx, region)
		if err != nil {
			return res, err
		}
	}

	plan, err := BuildDigestPlan(ctx, DigestPlanRequest{
		DataRegion:     region,
		Origin:         origin,
		Now:            now,
		Policy:         s.Policy,
		Runs:           runs,
		PrevDeliveries: prev,
		OwnerResolver:  s.OwnerResolver,
		StudioBaseURL:  s.StudioBaseURL,
	})
	if err != nil {
		return res, err
	}
	res.BatchesPlanned = len(plan.Batches)
	res.SuppressedSilent = plan.SuppressedSilent
	res.SuppressedDedup = plan.SuppressedDedup
	res.ClusteredItems = plan.ClusteredItems

	if req.DryRun {
		return res, nil
	}

	var deliveryErrs []error
	for _, batch := range plan.Batches {
		sink, ok := s.Sinks[batch.SinkKey]
		if !ok || sink == nil {
			res.BatchesSkipped++
			s.recordDelivery(batch.SinkKey, "skipped")
			continue
		}
		if alertSink, isAlert := sink.(AlertSink); isAlert && alertSink.Granularity() == GranularityPerItem {
			cpByKey := make(map[changeKey]index.DigestDeliveryRecord, len(batch.Checkpoints))
			for _, cp := range batch.Checkpoints {
				cpByKey[changeKey{repoPath: cp.RepoPath, changeID: cp.ChangeID}] = cp
			}
			itemFailed := false
			for _, it := range batch.Items {
				singleBatch := DigestBatch{
					SinkKey:     batch.SinkKey,
					DataRegion:  batch.DataRegion,
					Team:        batch.Team,
					FaultDomain: it.FaultDomain,
					GeneratedAt: batch.GeneratedAt,
					StudioURL:   batch.StudioURL,
					TotalItems:  1,
					Items:       []DigestItem{it},
				}
				if err := sink.DeliverDigest(ctx, singleBatch); err != nil {
					itemFailed = true
					deliveryErrs = append(deliveryErrs, err)
					continue
				}
				if s.Deliveries != nil {
					if cp, hasCP := cpByKey[changeKey{repoPath: it.RepoPath, changeID: it.ChangeID}]; hasCP {
						if err := s.Deliveries.UpsertDigestDeliveries(ctx, []index.DigestDeliveryRecord{cp}); err != nil {
							itemFailed = true
							deliveryErrs = append(deliveryErrs, err)
						}
					}
				}
			}
			if itemFailed {
				res.BatchesFailed++
				s.recordDelivery(batch.SinkKey, "error")
			} else {
				res.BatchesDelivered++
				s.recordDelivery(batch.SinkKey, "ok")
			}
			continue
		}
		if err := sink.DeliverDigest(ctx, batch); err != nil {
			res.BatchesFailed++
			s.recordDelivery(batch.SinkKey, "error")
			deliveryErrs = append(deliveryErrs, err)
			continue
		}
		if s.Deliveries != nil && len(batch.Checkpoints) > 0 {
			toUpsert := batch.Checkpoints
			if len(batch.RetiredBatchAlerts) > 0 {
				failedMoves, retireErr := s.retireMovedBatchAlerts(ctx, region, batch.RetiredBatchAlerts)
				if retireErr != nil {
					deliveryErrs = append(deliveryErrs, retireErr)
				}
				if len(failedMoves) > 0 {
					filtered := make([]index.DigestDeliveryRecord, 0, len(batch.Checkpoints))
					for _, cp := range batch.Checkpoints {
						dk := deliveryKey{sinkKey: cp.SinkKey, repoPath: cp.RepoPath, changeID: cp.ChangeID}
						if _, blocked := failedMoves[dk]; blocked {
							continue
						}
						filtered = append(filtered, cp)
					}
					toUpsert = filtered
				}
			}
			if len(toUpsert) > 0 {
				if err := s.Deliveries.UpsertDigestDeliveries(ctx, toUpsert); err != nil {
					deliveryErrs = append(deliveryErrs, err)
				}
			}
		}
		res.BatchesDelivered++
		s.recordDelivery(batch.SinkKey, "ok")
	}

	if len(plan.ResolvedDeliveries) > 0 && s.Deliveries != nil {
		if err := s.resolveDeliveryRecords(ctx, region, plan.ResolvedDeliveries, now); err != nil {
			deliveryErrs = append(deliveryErrs, err)
		}
	}

	return res, errors.Join(deliveryErrs...)
}

// SendImmediateEscalation dispatches a single-item batch to every configured sink matching mode=immediate.
func (s *EscalationService) SendImmediateEscalation(ctx context.Context, req activities.ImmediateEscalationRequest) error {
	if s == nil {
		return nil
	}
	now := req.Timestamp.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	region := strings.ToLower(strings.TrimSpace(req.DataRegion))
	rec := index.RunRecord{
		WorkflowID:     req.WorkflowID,
		DataRegion:     region,
		Team:           req.Team,
		RepoPath:       req.RepoPath,
		ChangeID:       req.ChangeID,
		ChangeURL:      req.ChangeURL,
		HeadSHA:        req.HeadSHA,
		Origin:         req.Origin,
		Priority:       req.Priority,
		State:          "ESCALATED",
		Outcome:        "ESCALATED",
		ReasonCode:     req.ReasonCode,
		ProofsVerified: req.ProofsVerified,
	}
	team := strings.TrimSpace(req.Team)
	var leads []string
	if s.OwnerResolver != nil {
		if owner, err := s.OwnerResolver.Resolve(ctx, req.RepoPath, nil); err == nil {
			if team == "" {
				team = strings.TrimSpace(owner.Team)
			}
			leads = trimNonEmpty(owner.Leads)
		}
	}
	if team == "" {
		team = strings.TrimSpace(s.Policy.DefaultTeam)
	}
	shortSHA := strings.TrimSpace(req.HeadSHA)
	if len(shortSHA) > 12 {
		shortSHA = shortSHA[:12]
	}
	domain := ClassifyFaultDomain(rec)
	studioBase := strings.TrimSuffix(strings.TrimRight(strings.TrimSpace(s.StudioBaseURL), "/"), "/ui")
	sURL := studioDeepLink(studioBase, domain)
	item := DigestItem{
		WorkflowID:       req.WorkflowID,
		RepoPath:         req.RepoPath,
		ChangeID:         req.ChangeID,
		ChangeURL:        sanitizeURL(req.ChangeURL),
		StudioURL:        sURL,
		HeadSHA:          req.HeadSHA,
		ShortSHA:         shortSHA,
		Origin:           req.Origin,
		Priority:         req.Priority,
		Outcome:          "ESCALATED",
		ReasonCode:       req.ReasonCode,
		NormalizedReason: converge.NormalizeEscalationReason(req.ReasonCode),
		FaultDomain:      domain,
		ProofsVerified:   req.ProofsVerified,
		Team:             team,
		Leads:            leads,
		FirstNotifiedAt:  now,
	}
	sinkKeys := MatchImmediateSinks(s.Policy, item)
	if len(sinkKeys) == 0 {
		return nil
	}
	var errs []error
	for _, key := range sinkKeys {
		sink, ok := s.Sinks[key]
		if !ok || sink == nil {
			s.recordDelivery(key, "skipped")
			continue
		}
		dedupKey := ""
		if alertSink, isAlert := sink.(AlertSink); isAlert {
			if alertSink.Granularity() == GranularityPerItem {
				dedupKey = PerItemDedupKey(region, item.RepoPath, item.ChangeID)
			} else {
				dedupKey = BatchDedupKey(region, key, team)
			}
		}
		batch := DigestBatch{
			SinkKey:       key,
			DataRegion:    region,
			Team:          team,
			FaultDomain:   item.FaultDomain,
			AlertDedupKey: dedupKey,
			Immediate:     true,
			GeneratedAt:   now,
			StudioURL:     sURL,
			TotalItems:    1,
			Items:         []DigestItem{item},
		}
		if err := sink.DeliverDigest(ctx, batch); err != nil {
			s.recordDelivery(key, "error")
			errs = append(errs, err)
			continue
		}
		if dedupKey != "" && s.Deliveries != nil && region != "" {
			if err := s.Deliveries.UpsertDigestDeliveries(ctx, []index.DigestDeliveryRecord{{
				DataRegion:      region,
				SinkKey:         key,
				RepoPath:        item.RepoPath,
				ChangeID:        item.ChangeID,
				LastHeadSHA:     item.HeadSHA,
				LastReasonCode:  item.ReasonCode,
				AlertDedupKey:   dedupKey,
				FirstNotifiedAt: now,
				LastNotifiedAt:  now,
			}}); err != nil {
				errs = append(errs, err)
			}
		}
		s.recordDelivery(key, "ok")
	}
	return errors.Join(errs...)
}

// ResolveChangeAlerts immediately closes active stateful alerts for (region, repoPath, changeID)
// and transitions matching ESCALATED external runs on terminal or CI-failure events.
func (s *EscalationService) ResolveChangeAlerts(ctx context.Context, req activities.ResolveChangeAlertsRequest) error {
	if s == nil {
		return nil
	}
	region := strings.ToLower(strings.TrimSpace(req.DataRegion))
	repo := strings.Trim(strings.TrimSpace(req.RepoPath), "/")
	changeID := strings.TrimSpace(req.ChangeID)
	if region == "" || repo == "" || changeID == "" {
		return nil
	}
	now := req.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var errs []error
	if err := s.transitionExternalRuns(ctx, region, repo, changeID, req.Reason, now); err != nil {
		errs = append(errs, err)
	}
	if s.Deliveries != nil {
		active, err := s.Deliveries.ListActiveDigestDeliveries(ctx, region)
		if err != nil {
			errs = append(errs, err)
			return errors.Join(errs...)
		}
		var matching []index.DigestDeliveryRecord
		for _, rec := range active {
			if strings.EqualFold(strings.Trim(strings.TrimSpace(rec.RepoPath), "/"), repo) &&
				strings.TrimSpace(rec.ChangeID) == changeID {
				if _, ok := s.alertSinkFor(rec.SinkKey); ok {
					matching = append(matching, rec)
				}
			}
		}
		if len(matching) > 0 {
			if err := s.resolveDeliveryRecords(ctx, region, matching, now); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// ListUnseenAlertChanges returns up to maxReconcileUnseenChecks unique external changes
// with active stateful alerts or ProofsVerified=true ESCALATED runs that were absent from req.OpenChanges.
func (s *EscalationService) ListUnseenAlertChanges(ctx context.Context, req activities.ListUnseenAlertChangesRequest) ([]activities.OpenChangeRef, error) {
	if s == nil {
		return nil, nil
	}
	region := strings.ToLower(strings.TrimSpace(req.DataRegion))
	if region == "" {
		return nil, nil
	}
	openSet := make(map[changeKey]struct{}, len(req.OpenChanges))
	for _, ch := range req.OpenChanges {
		openSet[changeKey{
			repoPath: strings.ToLower(strings.Trim(strings.TrimSpace(ch.RepoPath), "/")),
			changeID: strings.TrimSpace(ch.ChangeID),
		}] = struct{}{}
	}
	seen := make(map[changeKey]activities.OpenChangeRef)
	addCandidate := func(repoPath, changeID string) {
		repo := strings.Trim(strings.TrimSpace(repoPath), "/")
		id := strings.TrimSpace(changeID)
		if repo == "" || id == "" {
			return
		}
		if len(req.Groups) > 0 && !matchesAnyGroupPrefix(repo, req.Groups) {
			return
		}
		ck := changeKey{repoPath: strings.ToLower(repo), changeID: id}
		if _, isOpen := openSet[ck]; isOpen {
			return
		}
		if _, exists := seen[ck]; !exists {
			seen[ck] = activities.OpenChangeRef{RepoPath: repo, ChangeID: id}
		}
	}

	if s.Deliveries != nil {
		active, err := s.Deliveries.ListActiveDigestDeliveries(ctx, region)
		if err != nil {
			return nil, err
		}
		for _, rec := range active {
			if _, ok := s.alertSinkFor(rec.SinkKey); !ok {
				continue
			}
			addCandidate(rec.RepoPath, rec.ChangeID)
		}
	}
	if s.RunIndex != nil {
		runs, err := listAllEscalatedRuns(ctx, s.RunIndex, string(converge.OriginExternal), region)
		if err != nil {
			return nil, err
		}
		for _, run := range runs {
			if run.ProofsVerified {
				addCandidate(run.RepoPath, run.ChangeID)
			}
		}
	}

	if len(seen) == 0 {
		return nil, nil
	}
	out := make([]activities.OpenChangeRef, 0, len(seen))
	for _, ref := range seen {
		out = append(out, ref)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RepoPath != out[j].RepoPath {
			return out[i].RepoPath < out[j].RepoPath
		}
		return out[i].ChangeID < out[j].ChangeID
	})
	if len(out) > maxReconcileUnseenChecks {
		out = out[:maxReconcileUnseenChecks]
	}
	return out, nil
}

// ReconcileClosedExternalAlerts resolves active stateful alerts and transitions ESCALATED runs
// for confirmed-closed external changes (or omitted changes only when CompleteInventory is true).
func (s *EscalationService) ReconcileClosedExternalAlerts(ctx context.Context, req activities.ReconcileClosedExternalAlertsRequest) error {
	if s == nil {
		return nil
	}
	region := strings.ToLower(strings.TrimSpace(req.DataRegion))
	if region == "" {
		return nil
	}
	now := req.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	if len(req.ConfirmedClosed) > 0 {
		var errs []error
		closedMap := make(map[changeKey]string, len(req.ConfirmedClosed))
		for _, ch := range req.ConfirmedClosed {
			repo := strings.Trim(strings.TrimSpace(ch.RepoPath), "/")
			id := strings.TrimSpace(ch.ChangeID)
			if repo == "" || id == "" {
				continue
			}
			state := strings.ToLower(strings.TrimSpace(ch.State))
			reason := "close"
			if state == "merged" || state == "merge" {
				reason = "merge"
			}
			closedMap[changeKey{repoPath: strings.ToLower(repo), changeID: id}] = reason
			if err := s.transitionExternalRuns(ctx, region, repo, id, reason, now); err != nil {
				errs = append(errs, err)
			}
		}
		if s.Deliveries != nil && len(closedMap) > 0 {
			active, err := s.Deliveries.ListActiveDigestDeliveries(ctx, region)
			if err != nil {
				errs = append(errs, err)
				return errors.Join(errs...)
			}
			var closed []index.DigestDeliveryRecord
			for _, rec := range active {
				if _, ok := s.alertSinkFor(rec.SinkKey); !ok {
					continue
				}
				ck := changeKey{
					repoPath: strings.ToLower(strings.Trim(strings.TrimSpace(rec.RepoPath), "/")),
					changeID: strings.TrimSpace(rec.ChangeID),
				}
				if _, isClosed := closedMap[ck]; isClosed {
					closed = append(closed, rec)
				}
			}
			if len(closed) > 0 {
				if err := s.resolveDeliveryRecords(ctx, region, closed, now); err != nil {
					errs = append(errs, err)
				}
			}
		}
		return errors.Join(errs...)
	}

	// Refuse omission-based closure unless the caller explicitly guarantees a complete inventory.
	if !req.CompleteInventory {
		return nil
	}
	if s.Deliveries == nil {
		return nil
	}
	openSet := make(map[changeKey]struct{}, len(req.OpenChanges))
	for _, ch := range req.OpenChanges {
		openSet[changeKey{
			repoPath: strings.ToLower(strings.Trim(strings.TrimSpace(ch.RepoPath), "/")),
			changeID: strings.TrimSpace(ch.ChangeID),
		}] = struct{}{}
	}
	scannedSet := make(map[string]struct{}, len(req.ScannedRepos))
	for _, r := range req.ScannedRepos {
		if cleaned := strings.ToLower(strings.Trim(strings.TrimSpace(r), "/")); cleaned != "" {
			scannedSet[cleaned] = struct{}{}
		}
	}

	active, err := s.Deliveries.ListActiveDigestDeliveries(ctx, region)
	if err != nil {
		return err
	}
	var closed []index.DigestDeliveryRecord
	transitioned := make(map[changeKey]struct{})
	var errs []error
	for _, rec := range active {
		if _, ok := s.alertSinkFor(rec.SinkKey); !ok {
			continue
		}
		repoClean := strings.Trim(strings.TrimSpace(rec.RepoPath), "/")
		repoLower := strings.ToLower(repoClean)
		if len(scannedSet) > 0 {
			if _, wasScanned := scannedSet[repoLower]; !wasScanned {
				continue
			}
		}
		ck := changeKey{repoPath: repoLower, changeID: strings.TrimSpace(rec.ChangeID)}
		if _, stillOpen := openSet[ck]; !stillOpen {
			closed = append(closed, rec)
			if _, done := transitioned[ck]; !done {
				transitioned[ck] = struct{}{}
				if err := s.transitionExternalRuns(ctx, region, repoClean, ck.changeID, "close", now); err != nil {
					errs = append(errs, err)
				}
			}
		}
	}
	if len(closed) > 0 {
		if err := s.resolveDeliveryRecords(ctx, region, closed, now); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *EscalationService) transitionExternalRuns(ctx context.Context, region, repoPath, changeID, reason string, now time.Time) error {
	if s.RunIndex == nil {
		return nil
	}
	r := strings.ToLower(strings.TrimSpace(reason))
	isMerge := r == "merge" || r == "merged"
	isClose := r == "close" || r == "closed"
	isCIFail := r == "ci_failed" || strings.HasPrefix(r, "ci_failed:")
	isHeadAdv := r == "head_advanced"
	if !isMerge && !isClose && !isCIFail && !isHeadAdv {
		return nil
	}
	page, err := s.RunIndex.ListRuns(ctx, auth.ReadScope{GlobalRead: true}, index.ListRunsFilter{
		States:     []string{"ESCALATED"},
		Origin:     string(converge.OriginExternal),
		DataRegion: region,
		RepoPath:   repoPath,
		ChangeID:   changeID,
		PageSize:   50,
	})
	if err != nil {
		return err
	}
	var errs []error
	for _, run := range page.Runs {
		updated := now.UTC()
		if !updated.After(run.UpdatedAt) {
			updated = run.UpdatedAt.UTC().Add(time.Millisecond)
		}
		changed := false
		switch {
		case isMerge:
			run.State = "MERGED"
			run.Outcome = "MERGED"
			run.ReasonCode = "human_merged"
			run.ProofsVerified = false
			run.ReevaluateAfter = nil
			changed = true
		case isClose:
			run.State = "CANCELLED"
			run.Outcome = "CANCELLED"
			run.ReasonCode = "change_closed"
			run.ProofsVerified = false
			run.LastEvaluatedHeadSHA = ""
			run.ReevaluateAfter = nil
			changed = true
		case isCIFail && run.ProofsVerified:
			run.ProofsVerified = false
			run.ReasonCode = "ci_failed"
			run.LastEvaluatedHeadSHA = ""
			run.ReevaluateAfter = nil
			changed = true
		case isHeadAdv && run.ProofsVerified:
			run.ProofsVerified = false
			run.ReasonCode = "head_advanced"
			run.LastEvaluatedHeadSHA = ""
			run.ReevaluateAfter = nil
			changed = true
		}
		if !changed {
			continue
		}
		if run.StateVersion > 0 {
			run.StateVersion++
		}
		run.UpdatedAt = updated
		if err := s.RunIndex.UpsertRun(ctx, run); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *EscalationService) retireMovedBatchAlerts(ctx context.Context, region string, moved []RetiredBatchAlert) (map[deliveryKey]struct{}, error) {
	failedMoves := make(map[deliveryKey]struct{})
	if s.Deliveries == nil || len(moved) == 0 {
		return failedMoves, nil
	}
	allActive, err := s.Deliveries.ListActiveDigestDeliveries(ctx, region)
	if err != nil {
		for _, m := range moved {
			failedMoves[deliveryKey{sinkKey: m.SinkKey, repoPath: m.RepoPath, changeID: m.ChangeID}] = struct{}{}
		}
		return failedMoves, err
	}
	movedKeys := make(map[deliveryKey]struct{}, len(moved))
	type batchGroup struct {
		sinkKey string
		dedup   string
		items   []RetiredBatchAlert
	}
	groups := make(map[string]*batchGroup)
	for _, m := range moved {
		dk := deliveryKey{sinkKey: m.SinkKey, repoPath: m.RepoPath, changeID: m.ChangeID}
		movedKeys[dk] = struct{}{}
		combo := m.SinkKey + "\x00" + strings.TrimSpace(m.OldAlertDedupKey)
		g, ok := groups[combo]
		if !ok {
			g = &batchGroup{sinkKey: m.SinkKey, dedup: strings.TrimSpace(m.OldAlertDedupKey)}
			groups[combo] = g
		}
		g.items = append(g.items, m)
	}
	stillActiveCombos := make(map[string]struct{})
	for _, rec := range allActive {
		dedup := strings.TrimSpace(rec.AlertDedupKey)
		if dedup == "" {
			continue
		}
		dk := deliveryKey{sinkKey: rec.SinkKey, repoPath: rec.RepoPath, changeID: rec.ChangeID}
		if _, isMoving := movedKeys[dk]; isMoving {
			continue
		}
		stillActiveCombos[rec.SinkKey+"\x00"+dedup] = struct{}{}
	}
	var errs []error
	for combo, g := range groups {
		if g.dedup == "" {
			continue
		}
		if _, active := stillActiveCombos[combo]; active {
			continue
		}
		alertSink, ok := s.alertSinkFor(g.sinkKey)
		if !ok {
			continue
		}
		if err := alertSink.ResolveAlert(ctx, g.dedup); err != nil {
			s.recordAlertResolution(g.sinkKey, "error")
			errs = append(errs, err)
			for _, m := range g.items {
				failedMoves[deliveryKey{sinkKey: m.SinkKey, repoPath: m.RepoPath, changeID: m.ChangeID}] = struct{}{}
			}
			continue
		}
		s.recordAlertResolution(g.sinkKey, "ok")
	}
	return failedMoves, errors.Join(errs...)
}

func (s *EscalationService) resolveDeliveryRecords(ctx context.Context, region string, records []index.DigestDeliveryRecord, now time.Time) error {
	var errs []error
	type batchGroup struct {
		sinkKey string
		dedup   string
		keys    []index.DigestDeliveryKey
	}
	batchGroups := make(map[string]*batchGroup)
	resolvingKeys := make(map[deliveryKey]struct{})

	for _, rec := range records {
		alertSink, ok := s.alertSinkFor(rec.SinkKey)
		if !ok {
			continue
		}
		dedup := strings.TrimSpace(rec.AlertDedupKey)
		key := index.DigestDeliveryKey{
			DataRegion: region,
			SinkKey:    rec.SinkKey,
			RepoPath:   rec.RepoPath,
			ChangeID:   rec.ChangeID,
		}
		if alertSink.Granularity() == GranularityPerItem {
			if dedup == "" {
				dedup = PerItemDedupKey(region, rec.RepoPath, rec.ChangeID)
			}
			if err := alertSink.ResolveAlert(ctx, dedup); err != nil {
				s.recordAlertResolution(rec.SinkKey, "error")
				errs = append(errs, err)
				continue
			}
			if err := s.Deliveries.MarkDigestDeliveriesResolved(ctx, region, []index.DigestDeliveryKey{key}, now); err != nil {
				errs = append(errs, err)
			}
			s.recordAlertResolution(rec.SinkKey, "ok")
			continue
		}
		resolvingKeys[deliveryKey{sinkKey: rec.SinkKey, repoPath: rec.RepoPath, changeID: rec.ChangeID}] = struct{}{}
		combo := rec.SinkKey + "\x00" + dedup
		g, exists := batchGroups[combo]
		if !exists {
			g = &batchGroup{sinkKey: rec.SinkKey, dedup: dedup}
			batchGroups[combo] = g
		}
		g.keys = append(g.keys, key)
	}

	if len(batchGroups) > 0 {
		allActive, err := s.Deliveries.ListActiveDigestDeliveries(ctx, region)
		if err != nil {
			errs = append(errs, err)
			return errors.Join(errs...)
		}
		stillActiveBatches := make(map[string]struct{}, len(allActive))
		for _, rec := range allActive {
			d := strings.TrimSpace(rec.AlertDedupKey)
			if d == "" {
				continue
			}
			dk := deliveryKey{sinkKey: rec.SinkKey, repoPath: rec.RepoPath, changeID: rec.ChangeID}
			if _, resolving := resolvingKeys[dk]; resolving {
				continue
			}
			stillActiveBatches[rec.SinkKey+"\x00"+d] = struct{}{}
		}
		combos := make([]string, 0, len(batchGroups))
		for combo := range batchGroups {
			combos = append(combos, combo)
		}
		sort.Strings(combos)
		shrunkBatches := make(map[string]string)
		for _, combo := range combos {
			g := batchGroups[combo]
			if g.dedup == "" {
				if err := s.Deliveries.MarkDigestDeliveriesResolved(ctx, region, g.keys, now); err != nil {
					errs = append(errs, err)
				}
				continue
			}
			if _, active := stillActiveBatches[combo]; active {
				if err := s.Deliveries.MarkDigestDeliveriesResolved(ctx, region, g.keys, now); err != nil {
					errs = append(errs, err)
					continue
				}
				shrunkBatches[combo] = g.sinkKey
				continue
			}
			alertSink, ok := s.alertSinkFor(g.sinkKey)
			if !ok {
				continue
			}
			// Close the shared batch alert BEFORE marking the final checkpoint(s) resolved
			// so transient sink/network errors remain retryable on the next sweep.
			if err := alertSink.ResolveAlert(ctx, g.dedup); err != nil {
				s.recordAlertResolution(g.sinkKey, "error")
				errs = append(errs, err)
				continue
			}
			if err := s.Deliveries.MarkDigestDeliveriesResolved(ctx, region, g.keys, now); err != nil {
				errs = append(errs, err)
			}
			s.recordAlertResolution(g.sinkKey, "ok")
		}
		if len(shrunkBatches) > 0 && s.RunIndex != nil {
			s.refreshShrunkBatchAlerts(ctx, region, shrunkBatches, now)
		}
	}

	return errors.Join(errs...)
}

func (s *EscalationService) refreshShrunkBatchAlerts(ctx context.Context, region string, shrunkBatches map[string]string, now time.Time) {
	remaining, err := s.Deliveries.ListActiveDigestDeliveries(ctx, region)
	if err != nil {
		for _, sinkKey := range shrunkBatches {
			s.recordDelivery(sinkKey, "refresh_error")
		}
		return
	}
	runs, err := listAllEscalatedRuns(ctx, s.RunIndex, "", region)
	if err != nil {
		for _, sinkKey := range shrunkBatches {
			s.recordDelivery(sinkKey, "refresh_error")
		}
		return
	}
	runByChange := make(map[changeKey]index.RunRecord, len(runs))
	for _, r := range runs {
		ck := changeKey{
			repoPath: strings.ToLower(strings.Trim(strings.TrimSpace(r.RepoPath), "/")),
			changeID: strings.TrimSpace(r.ChangeID),
		}
		if prev, exists := runByChange[ck]; !exists || r.UpdatedAt.After(prev.UpdatedAt) {
			runByChange[ck] = r
		}
	}
	studioBase := strings.TrimSuffix(strings.TrimRight(strings.TrimSpace(s.StudioBaseURL), "/"), "/ui")

	combos := make([]string, 0, len(shrunkBatches))
	for combo := range shrunkBatches {
		combos = append(combos, combo)
	}
	sort.Strings(combos)
	for _, combo := range combos {
		sinkKey := shrunkBatches[combo]
		dedup := strings.TrimPrefix(combo, sinkKey+"\x00")
		alertSink, ok := s.alertSinkFor(sinkKey)
		if !ok {
			continue
		}
		var items []DigestItem
		team := strings.TrimSpace(s.Policy.DefaultTeam)
		domain := FaultDomain("")
		for _, rec := range remaining {
			if rec.SinkKey != sinkKey || strings.TrimSpace(rec.AlertDedupKey) != dedup {
				continue
			}
			ck := changeKey{
				repoPath: strings.ToLower(strings.Trim(strings.TrimSpace(rec.RepoPath), "/")),
				changeID: strings.TrimSpace(rec.ChangeID),
			}
			run, hasRun := runByChange[ck]
			item := DigestItem{
				RepoPath:         rec.RepoPath,
				ChangeID:         rec.ChangeID,
				HeadSHA:          rec.LastHeadSHA,
				Outcome:          "ESCALATED",
				ReasonCode:       rec.LastReasonCode,
				NormalizedReason: converge.NormalizeEscalationReason(rec.LastReasonCode),
				FirstNotifiedAt:  rec.FirstNotifiedAt,
				Team:             team,
			}
			if hasRun {
				item.WorkflowID = run.WorkflowID
				item.ChangeURL = sanitizeURL(run.ChangeURL)
				item.Origin = run.Origin
				item.Priority = run.Priority
				item.ProofsVerified = run.ProofsVerified
				item.FaultDomain = ClassifyFaultDomain(run)
				if domain == "" {
					domain = item.FaultDomain
				}
				if strings.TrimSpace(run.Team) != "" {
					item.Team = strings.TrimSpace(run.Team)
				}
			}
			if len(item.HeadSHA) > 12 {
				item.ShortSHA = item.HeadSHA[:12]
			} else {
				item.ShortSHA = item.HeadSHA
			}
			item.StudioURL = studioDeepLink(studioBase, item.FaultDomain)
			items = append(items, item)
		}
		if len(items) == 0 {
			continue
		}
		sort.Slice(items, func(i, j int) bool {
			if items[i].RepoPath != items[j].RepoPath {
				return items[i].RepoPath < items[j].RepoPath
			}
			return items[i].ChangeID < items[j].ChangeID
		})
		batch := DigestBatch{
			SinkKey:       sinkKey,
			DataRegion:    region,
			Team:          team,
			FaultDomain:   domain,
			AlertDedupKey: dedup,
			GeneratedAt:   now,
			StudioURL:     studioDeepLink(studioBase, domain),
			TotalItems:    len(items),
			Items:         items,
		}
		if err := alertSink.DeliverDigest(ctx, batch); err != nil {
			s.recordDelivery(sinkKey, "refresh_error")
			continue
		}
		s.recordDelivery(sinkKey, "refresh_ok")
	}
}

func matchesAnyGroupPrefix(repoPath string, groups []string) bool {
	repo := strings.ToLower(strings.Trim(strings.TrimSpace(repoPath), "/"))
	for _, raw := range groups {
		grp := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "/"))
		if grp == "" {
			continue
		}
		if repo == grp || strings.HasPrefix(repo, grp+"/") {
			return true
		}
	}
	return false
}

func (s *EscalationService) alertSinkFor(sinkKey string) (AlertSink, bool) {
	sink, ok := s.Sinks[sinkKey]
	if !ok || sink == nil {
		return nil, false
	}
	as, ok := sink.(AlertSink)
	return as, ok
}

func (s *EscalationService) recordDelivery(sink, outcome string) {
	if s.OnDelivery != nil {
		s.OnDelivery(sink, outcome)
	}
}

func (s *EscalationService) recordAlertResolution(sink, outcome string) {
	if s.OnAlertResolution != nil {
		s.OnAlertResolution(sink, outcome)
	}
}

func listAllEscalatedRuns(ctx context.Context, idx index.RunIndex, origin, region string) ([]index.RunRecord, error) {
	scope := auth.ReadScope{GlobalRead: true}
	var out []index.RunRecord
	pageToken := ""
	for {
		page, err := idx.ListRuns(ctx, scope, index.ListRunsFilter{
			States:     []string{"ESCALATED"},
			Origin:     origin,
			DataRegion: region,
			PageSize:   digestListPageSize,
			PageToken:  pageToken,
		})
		if err != nil {
			return nil, err
		}
		out = append(out, page.Runs...)
		if strings.TrimSpace(page.NextPageToken) == "" {
			break
		}
		pageToken = page.NextPageToken
	}
	return out, nil
}
