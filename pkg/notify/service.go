package notify

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/index"
)

const digestListPageSize = 200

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
		if err := sink.DeliverDigest(ctx, batch); err != nil {
			res.BatchesFailed++
			s.recordDelivery(batch.SinkKey, "error")
			deliveryErrs = append(deliveryErrs, err)
			continue
		}
		if s.Deliveries != nil && len(batch.Checkpoints) > 0 {
			if err := s.Deliveries.UpsertDigestDeliveries(ctx, batch.Checkpoints); err != nil {
				deliveryErrs = append(deliveryErrs, err)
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

// ResolveChangeAlerts immediately closes active stateful alerts for (region, repoPath, changeID).
func (s *EscalationService) ResolveChangeAlerts(ctx context.Context, req activities.ResolveChangeAlertsRequest) error {
	if s == nil || s.Deliveries == nil {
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
	active, err := s.Deliveries.ListActiveDigestDeliveries(ctx, region)
	if err != nil {
		return err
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
	if len(matching) == 0 {
		return nil
	}
	return s.resolveDeliveryRecords(ctx, region, matching, now)
}

// ReconcileClosedExternalAlerts resolves active stateful alerts whose changes are no longer open.
func (s *EscalationService) ReconcileClosedExternalAlerts(ctx context.Context, req activities.ReconcileClosedExternalAlertsRequest) error {
	if s == nil || s.Deliveries == nil {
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
	for _, rec := range active {
		if _, ok := s.alertSinkFor(rec.SinkKey); !ok {
			continue
		}
		repoLower := strings.ToLower(strings.Trim(strings.TrimSpace(rec.RepoPath), "/"))
		if len(scannedSet) > 0 {
			if _, wasScanned := scannedSet[repoLower]; !wasScanned {
				continue
			}
		}
		ck := changeKey{repoPath: repoLower, changeID: strings.TrimSpace(rec.ChangeID)}
		if _, stillOpen := openSet[ck]; !stillOpen {
			closed = append(closed, rec)
		}
	}
	if len(closed) == 0 {
		return nil
	}
	return s.resolveDeliveryRecords(ctx, region, closed, now)
}

func (s *EscalationService) resolveDeliveryRecords(ctx context.Context, region string, records []index.DigestDeliveryRecord, now time.Time) error {
	var errs []error
	var batchResolved []index.DigestDeliveryKey
	batchDedupChecks := make(map[string]string) // sinkKey+"\x00"+dedupKey -> sinkKey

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
		batchResolved = append(batchResolved, key)
		if dedup != "" {
			batchDedupChecks[rec.SinkKey+"\x00"+dedup] = rec.SinkKey
		}
	}

	if len(batchResolved) > 0 {
		if err := s.Deliveries.MarkDigestDeliveriesResolved(ctx, region, batchResolved, now); err != nil {
			errs = append(errs, err)
			return errors.Join(errs...)
		}
		remaining, err := s.Deliveries.ListActiveDigestDeliveries(ctx, region)
		if err != nil {
			errs = append(errs, err)
			return errors.Join(errs...)
		}
		stillActiveBatches := make(map[string]struct{}, len(remaining))
		for _, rec := range remaining {
			if d := strings.TrimSpace(rec.AlertDedupKey); d != "" {
				stillActiveBatches[rec.SinkKey+"\x00"+d] = struct{}{}
			}
		}
		for combo, sinkKey := range batchDedupChecks {
			if _, active := stillActiveBatches[combo]; active {
				continue
			}
			dedup := strings.TrimPrefix(combo, sinkKey+"\x00")
			alertSink, ok := s.alertSinkFor(sinkKey)
			if !ok {
				continue
			}
			if err := alertSink.ResolveAlert(ctx, dedup); err != nil {
				s.recordAlertResolution(sinkKey, "error")
				errs = append(errs, err)
				continue
			}
			s.recordAlertResolution(sinkKey, "ok")
		}
	}

	return errors.Join(errs...)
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
