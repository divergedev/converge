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

// EscalationService implements activities.EscalationDigestRunner and
// activities.ImmediateEscalationSender over RunIndex, DigestDeliveryStore, and DigestSinks.
type EscalationService struct {
	RunIndex       index.RunIndex
	Deliveries     index.DigestDeliveryStore
	Policy         NotificationPolicy
	Sinks          map[string]DigestSink
	OwnerResolver  OwnerResolver
	StudioBaseURL  string
	OnDelivery     func(sink, outcome string)
}

var (
	_ activities.EscalationDigestRunner    = (*EscalationService)(nil)
	_ activities.ImmediateEscalationSender = (*EscalationService)(nil)
)

// RunEscalationDigest pages through active ESCALATED runs, updates distinct-repo counts by
// normalized reason, computes a deduplicated/clustered DigestPlan, delivers each batch, and
// persists checkpoints only for succeeded deliveries.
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
		prev, err = s.Deliveries.ListDigestDeliveries(ctx, region)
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
		WorkflowID: req.WorkflowID,
		DataRegion: region,
		Team:       req.Team,
		RepoPath:   req.RepoPath,
		ChangeID:   req.ChangeID,
		ChangeURL:  req.ChangeURL,
		HeadSHA:    req.HeadSHA,
		Origin:     req.Origin,
		Priority:   req.Priority,
		State:      "ESCALATED",
		Outcome:    "ESCALATED",
		ReasonCode: req.ReasonCode,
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
	studioBase := strings.TrimSuffix(strings.TrimRight(strings.TrimSpace(s.StudioBaseURL), "/"), "/ui")
	sURL := ""
	if studioBase != "" {
		sURL = sanitizeURL(studioBase + "/ui/")
	}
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
		FaultDomain:      ClassifyFaultDomain(rec),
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
		batch := DigestBatch{
			SinkKey:     key,
			DataRegion:  region,
			Team:        team,
			FaultDomain: item.FaultDomain,
			Immediate:   true,
			GeneratedAt: now,
			StudioURL:   sURL,
			TotalItems:  1,
			Items:       []DigestItem{item},
		}
		if err := sink.DeliverDigest(ctx, batch); err != nil {
			s.recordDelivery(key, "error")
			errs = append(errs, err)
			continue
		}
		s.recordDelivery(key, "ok")
	}
	return errors.Join(errs...)
}

func (s *EscalationService) recordDelivery(sink, outcome string) {
	if s.OnDelivery != nil {
		s.OnDelivery(sink, outcome)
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
