package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/index"
	"github.com/divergedev/converge/pkg/repair"
	"github.com/divergedev/converge/pkg/residency"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// ChangeCommenter posts a review comment onto a pull/merge request on a VCS forge.
type ChangeCommenter interface {
	PostChangeComment(ctx context.Context, repoPath, changeID, body string) error
}

// ControlFlagsWriter persists global factory pause and auto-merge switches.
type ControlFlagsWriter interface {
	SetControlFlags(ctx context.Context, paused, autoMergePaused bool, actor, reason string) (activities.ControlFlags, error)
}

// CanaryResetter inspects and resets canary/fleet circuit breakers.
type CanaryResetter interface {
	ResetCanaryCircuit(ctx context.Context, actor, reason string) error
	IsCanaryCircuitOpen(ctx context.Context) (bool, error)
}

// AuditVerifyRequest bounds WORM audit chain verification.
type AuditVerifyRequest struct {
	Date       string
	MaxRecords int
}

// AuditVerifyResult summarizes WORM hash-chain verification output.
type AuditVerifyResult struct {
	Valid            bool
	RecordsChecked   int
	FirstError       string
	LatestRecordHash string
	SchemaVersion    string
}

// AuditVerifier verifies immutable WORM provenance chains.
type AuditVerifier interface {
	VerifyAuditChain(ctx context.Context, req AuditVerifyRequest) (AuditVerifyResult, error)
}

// DiffFile describes a single modified file in a run's inspected diff.
type DiffFile struct {
	Path      string
	Status    string
	Additions int
	Deletions int
	Patch     string
	Truncated bool
}

// RunDiff contains bounded diff files for a workflow run.
type RunDiff struct {
	WorkflowID string
	RepoPath   string
	BaseSHA    string
	HeadSHA    string
	ChangeID   string
	Files      []DiffFile
	Truncated  bool
	TotalFiles int
}

// DiffReader retrieves sanitized diffs for a scoped workflow run.
type DiffReader interface {
	ReadRunDiff(ctx context.Context, rec index.RunRecord, path string, maxBytes int) (RunDiff, error)
}

// RunArtifact contains a bounded binary artifact (raster screenshots only for Studio display).
type RunArtifact struct {
	WorkflowID  string
	ArtifactID  string
	Name        string
	ContentType string
	Data        []byte
	SHA256      string
	SizeBytes   int64
	CreatedAt   time.Time
}

// MaxRunArtifactSummaries bounds the number of artifact summaries attached to RunDetail.
const MaxRunArtifactSummaries = 32

// RunArtifactSummary describes bounded metadata for a raster artifact linked to a workflow run.
type RunArtifactSummary struct {
	ArtifactID  string
	Name        string
	ContentType string
	SHA256      string
	SizeBytes   int64
	Kind        string
	ScenarioID  string
	StepIndex   int32
	CreatedAt   time.Time
}

// ArtifactReader fetches an artifact belonging to a scoped workflow run.
type ArtifactReader interface {
	ReadRunArtifact(ctx context.Context, rec index.RunRecord, artifactID string) (RunArtifact, error)
}

// ArtifactLister is an optional extension to ArtifactReader that lists raster artifact metadata
// for a scoped workflow run. Callers must gate invocation on auth.ActionArtifactRead and !rec.ContentRedacted.
type ArtifactLister interface {
	ListRunArtifacts(ctx context.Context, rec index.RunRecord) ([]RunArtifactSummary, error)
}

// LeaseInfo describes a currently held repository write lease.
type LeaseInfo struct {
	RepoPath         string
	HolderWorkflowID string
	HolderRunID      string
	Kind             string
	Team             string
	TenantID         string
	DataRegion       string
	AcquiredAt       time.Time
	ExpiresAt        time.Time
}

// LeaseLister lists active repository leases visible within caller ReadScope.
type LeaseLister interface {
	ListLeases(ctx context.Context, scope auth.ReadScope, repoPath string) ([]LeaseInfo, error)
}

// CatalogRepo describes a repository enrolled in the factory catalog.
type CatalogRepo struct {
	RepoPath         string
	VCSHost          string
	DefaultBranch    string
	Team             string
	TenantID         string
	Environment      string
	DataRegion       string
	Visibility       string
	MaxTier          int
	Paused           bool
	AutoMergeAllowed bool
	Tags             []string
}

// CatalogLister lists catalog repositories visible within caller ReadScope.
type CatalogLister interface {
	ListCatalogRepos(ctx context.Context, scope auth.ReadScope, team, tenantID, dataRegion, query string) ([]CatalogRepo, error)
}

func (s *Server) scopedReadScope(ctx context.Context, p auth.Principal) (auth.ReadScope, error) {
	scope, err := s.effectiveAuthorizer().ReadScope(ctx, p)
	if err != nil {
		return auth.ReadScope{}, err
	}
	return s.applyResidencyScope(scope), nil
}

func (s *Server) scopedReadScopeForAction(ctx context.Context, p auth.Principal, action auth.Action) (auth.ReadScope, error) {
	authz := s.effectiveAuthorizer()
	var (
		scope auth.ReadScope
		err   error
	)
	if scoped, ok := authz.(interface {
		ReadScopeForAction(context.Context, auth.Principal, auth.Action) (auth.ReadScope, error)
	}); ok {
		scope, err = scoped.ReadScopeForAction(ctx, p, action)
	} else {
		scope, err = authz.ReadScope(ctx, p)
	}
	if err != nil {
		return auth.ReadScope{}, err
	}
	return s.applyResidencyScope(scope), nil
}

func (s *Server) applyResidencyScope(scope auth.ReadScope) auth.ReadScope {
	if s.cfg.Residency != nil && strings.EqualFold(strings.TrimSpace(s.cfg.Residency.Mode), residency.ModeSovereignCell) && strings.TrimSpace(s.cfg.Residency.CellRegion) != "" {
		if len(scope.AllowedRegions) == 0 {
			scope.AllowedRegions = []string{strings.TrimSpace(s.cfg.Residency.CellRegion)}
		}
	}
	return scope
}

func (s *Server) authorizeStrict(ctx context.Context, p auth.Principal, req auth.AuthzRequest) *authFailure {
	req.Principal = p
	if req.ConfirmationBaseURL == "" {
		req.ConfirmationBaseURL = s.cfg.ConfirmationBaseURL
	}
	if s.cfg.Residency != nil && strings.TrimSpace(req.DataRegion) != "" {
		if err := residency.CheckRepoRegion(s.cfg.Residency, req.DataRegion); err != nil {
			return &authFailure{
				httpStatus:  http.StatusForbidden,
				connectCode: connect.CodePermissionDenied,
				code:        "REPO_REGION_DENIED",
				err:         err,
			}
		}
	}
	dec, err := s.effectiveAuthorizer().Authorize(ctx, req)
	if err != nil {
		return &authFailure{
			httpStatus:  http.StatusInternalServerError,
			connectCode: connect.CodeInternal,
			code:        "AUTHZ_ERROR",
			err:         err,
		}
	}
	if !dec.Allowed {
		msg := fmt.Sprintf("%s: %s", dec.Code, dec.Reason)
		if dec.ConfirmationURL != "" {
			msg = fmt.Sprintf("%s (confirm at: %s)", msg, dec.ConfirmationURL)
		}
		return &authFailure{
			httpStatus:  http.StatusForbidden,
			connectCode: connect.CodePermissionDenied,
			code:        dec.Code,
			err:         errors.New(msg),
		}
	}
	return nil
}

func (s *Server) recordAuthzAudit(ctx context.Context, p auth.Principal, action auth.Action, resourceRef string, fail *authFailure) {
	if s.cfg.RunIndex == nil {
		return
	}
	var cellRegion string
	if s.cfg.Residency != nil {
		cellRegion = s.cfg.Residency.CellRegion
	}
	if cellRegion == "" && len(p.AllowedRegions) > 0 {
		cellRegion = p.AllowedRegions[0]
	}
	ev := index.AuthzAuditEvent{
		ID:               fmt.Sprintf("%s-%d", string(action), time.Now().UTC().UnixNano()),
		DataRegion:       cellRegion,
		PrincipalID:      p.ID,
		PrincipalKind:    string(p.Kind),
		CallerChannel:    string(p.Channel),
		DelegatedByAgent: p.DelegatedByAgent,
		Action:           string(action),
		ResourceRef:      resourceRef,
		Allowed:          fail == nil,
		RuleMatched:      "policy",
		CreatedAt:        time.Now().UTC(),
	}
	if fail != nil {
		ev.RuleMatched = fail.code
		ev.Reason = fail.code
	} else {
		ev.Reason = "OK"
	}
	_ = s.cfg.RunIndex.AppendAuthzAudit(ctx, ev)
}

// MaxRunArtifactBytes bounds the maximum binary artifact size served by GetRunArtifact (1 MiB).
const MaxRunArtifactBytes = 1 << 20

var artifactIDPattern = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

func validateArtifactID(id string) error {
	if id == "" || strings.Contains(id, "..") || !artifactIDPattern.MatchString(id) {
		return errors.New("invalid artifact_id")
	}
	return nil
}

func sniffRasterMagic(contentType string, data []byte) error {
	switch contentType {
	case "image/png":
		if !bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n")) {
			return errors.New("artifact content does not match image/png magic bytes")
		}
		return nil
	case "image/webp":
		if len(data) < 12 || string(data[0:4]) != "RIFF" || string(data[8:12]) != "WEBP" {
			return errors.New("artifact content does not match image/webp magic bytes")
		}
		return nil
	default:
		return fmt.Errorf("disallowed artifact content type %q: only image/png and image/webp are permitted", contentType)
	}
}

func requireRasterContentType(raw string) (string, error) {
	mediaType, _, err := mime.ParseMediaType(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("invalid artifact content type %q", raw)
	}
	mediaType = strings.ToLower(mediaType)
	switch mediaType {
	case "image/png", "image/webp":
		return mediaType, nil
	default:
		return "", fmt.Errorf("disallowed artifact content type %q: only image/png and image/webp are permitted", mediaType)
	}
}

func runRecordToProto(rec index.RunRecord) *convergev1.RunSummary {
	out := &convergev1.RunSummary{
		WorkflowId:          rec.WorkflowID,
		RunId:               rec.RunID,
		Kind:                rec.Kind,
		RepoPath:            rec.RepoPath,
		State:               rec.State,
		WaitingOn:           rec.WaitingOn,
		Attempts:            int32(rec.Attempts),
		MaxAttempts:         int32(rec.MaxAttempts),
		Tier:                rec.Tier,
		ChangeId:            rec.ChangeID,
		ChangeUrl:           rec.ChangeURL,
		HeadSha:             rec.HeadSHA,
		PreviewUrl:          rec.PreviewURL,
		Team:                rec.Team,
		TenantId:            rec.TenantID,
		Environment:         rec.Environment,
		DataRegion:          rec.DataRegion,
		Visibility:          rec.Visibility,
		MissionId:           rec.MissionID,
		Actor:               rec.Actor,
		IntentSummarySha256: rec.IntentSummarySHA256,
		BudgetSpentCentsUsd: int32(rec.SpendCentsUSD),
		BudgetLimitCentsUsd: int32(rec.BudgetLimitCentsUSD),
		ContentRedacted:     rec.ContentRedacted,
		StateVersion:        rec.StateVersion,
		Origin:              rec.Origin,
	}
	if !rec.CreatedAt.IsZero() {
		out.CreatedAt = timestamppb.New(rec.CreatedAt)
	}
	if !rec.UpdatedAt.IsZero() {
		out.UpdatedAt = timestamppb.New(rec.UpdatedAt)
	}
	return out
}

func runEventToProto(ev index.RunEvent) *convergev1.RunEvent {
	out := &convergev1.RunEvent{
		Seq:         ev.Seq,
		WorkflowId:  ev.WorkflowID,
		EventType:   ev.EventType,
		PayloadJson: string(ev.PayloadJSON),
	}
	if !ev.CreatedAt.IsZero() {
		out.CreatedAt = timestamppb.New(ev.CreatedAt)
	}
	return out
}

func buildMergeGates(rec index.RunRecord) []*convergev1.MergeGateCheck {
	return []*convergev1.MergeGateCheck{
		{
			Name:     "head_sha_pinned",
			Passed:   rec.HeadSHA != "",
			Status:   boolStatus(rec.HeadSHA != ""),
			Detail:   rec.HeadSHA,
			Required: true,
		},
		{
			Name:     "ci_source_sha_match",
			Passed:   rec.CISourceSHA != "" && rec.CISourceSHA == rec.HeadSHA,
			Status:   boolStatus(rec.CISourceSHA != "" && rec.CISourceSHA == rec.HeadSHA),
			Detail:   rec.CISourceSHA,
			Required: true,
		},
		{
			Name:     "protected_paths_clear",
			Passed:   !rec.TouchedProtectedPaths,
			Status:   boolStatus(!rec.TouchedProtectedPaths),
			Required: true,
		},
	}
}

func boolStatus(ok bool) string {
	if ok {
		return "passed"
	}
	return "pending"
}

// ListRuns returns scoped runs matching filter criteria.
func (s *Server) ListRuns(ctx context.Context, req *connect.Request[convergev1.ListRunsRequest]) (*connect.Response[convergev1.ListRunsResponse], error) {
	var hdr http.Header
	if req != nil {
		hdr = req.Header()
	}
	p, err := s.authenticateConnect(ctx, hdr)
	if err != nil {
		return nil, err
	}
	if s.cfg.RunIndex == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("run index not configured"))
	}
	scope, err := s.scopedReadScopeForAction(ctx, p, auth.ActionRunRead)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	msg := req.Msg
	if msg == nil {
		msg = &convergev1.ListRunsRequest{}
	}
	if !scope.GlobalRead && len(scope.ReadableTeams) == 0 && len(scope.ReadableTenants) == 0 && len(scope.NonRestrictedTenants) == 0 {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("caller has no readable team or tenant scopes"))
	}

	page, err := s.cfg.RunIndex.ListRuns(ctx, scope, index.ListRunsFilter{
		States:      msg.GetStates(),
		RepoPath:    msg.GetRepoPath(),
		Team:        msg.GetTeam(),
		TenantID:    msg.GetTenantId(),
		Environment: msg.GetEnvironment(),
		DataRegion:  msg.GetDataRegion(),
		MissionID:   msg.GetMissionId(),
		PageSize:    int(msg.GetPageSize()),
		PageToken:   msg.GetPageToken(),
	})
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	runs := make([]*convergev1.RunSummary, 0, len(page.Runs))
	for _, rec := range page.Runs {
		runs = append(runs, runRecordToProto(rec))
	}
	return connect.NewResponse(&convergev1.ListRunsResponse{
		Runs:          runs,
		NextPageToken: page.NextPageToken,
		TotalCount:    int32(page.TotalCount),
	}), nil
}

func (s *Server) getScopedRunAndAuthorize(ctx context.Context, hdr http.Header, wfID string, action auth.Action) (auth.Principal, auth.ReadScope, index.RunRecord, error) {
	p, err := s.authenticateConnect(ctx, hdr)
	if err != nil {
		return auth.Principal{}, auth.ReadScope{}, index.RunRecord{}, err
	}
	if s.cfg.RunIndex == nil {
		return auth.Principal{}, auth.ReadScope{}, index.RunRecord{}, connect.NewError(connect.CodeUnimplemented, errors.New("run index not configured"))
	}
	scope, err := s.scopedReadScope(ctx, p)
	if err != nil {
		return auth.Principal{}, auth.ReadScope{}, index.RunRecord{}, connect.NewError(connect.CodeInternal, err)
	}
	rec, err := s.cfg.RunIndex.GetRun(ctx, scope, wfID)
	if err != nil {
		if errors.Is(err, index.ErrNotFound) {
			return auth.Principal{}, auth.ReadScope{}, index.RunRecord{}, connect.NewError(connect.CodeNotFound, errors.New("run not found"))
		}
		return auth.Principal{}, auth.ReadScope{}, index.RunRecord{}, connect.NewError(connect.CodeInternal, err)
	}

	if fail := s.authorize(ctx, auth.AuthzRequest{
		Principal:   p,
		Action:      action,
		ResourceID:  rec.WorkflowID,
		RepoPath:    rec.RepoPath,
		Team:        rec.Team,
		TenantID:    rec.TenantID,
		Environment: rec.Environment,
		DataRegion:  rec.DataRegion,
		Visibility:  rec.Visibility,
	}); fail != nil {
		mapped := mapReadAuthzFailure(action, fail)
		return auth.Principal{}, auth.ReadScope{}, index.RunRecord{}, connect.NewError(mapped.connectCode, mapped.err)
	}
	return p, scope, rec, nil
}

// GetRunDetail returns full workflow execution metadata, gates, and recent events with 404 anti-IDOR masking.
func (s *Server) GetRunDetail(ctx context.Context, req *connect.Request[convergev1.GetRunDetailRequest]) (*connect.Response[convergev1.GetRunDetailResponse], error) {
	var hdr http.Header
	if req != nil {
		hdr = req.Header()
	}
	wfID := strings.TrimSpace(req.Msg.GetWorkflowId())
	if wfID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("workflow_id is required"))
	}
	p, scope, rec, err := s.getScopedRunAndAuthorize(ctx, hdr, wfID, auth.ActionRunRead)
	if err != nil {
		return nil, err
	}

	events, err := s.cfg.RunIndex.ListRunEvents(ctx, scope, wfID, 0, 50)
	if err != nil && !errors.Is(err, index.ErrNotFound) {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	pbEvents := make([]*convergev1.RunEvent, 0, len(events))
	for _, ev := range events {
		pbEvents = append(pbEvents, runEventToProto(ev))
	}

	snap := &convergev1.TaskStateSnapshot{
		RunId:       rec.RunID,
		RepoPath:    rec.RepoPath,
		State:       rec.State,
		Attempts:    int32(rec.Attempts),
		ChangeId:    rec.ChangeID,
		HeadSha:     rec.HeadSHA,
		ChangeUrl:   rec.ChangeURL,
		PreviewUrl:  rec.PreviewURL,
		WaitingOn:   rec.WaitingOn,
		DataRegion:  rec.DataRegion,
		Environment: rec.Environment,
		TenantId:    rec.TenantID,
		Visibility:  rec.Visibility,
	}
	if len(rec.SnapshotJSON) > 0 && !rec.ContentRedacted {
		var parsed struct {
			State        string               `json:"state"`
			ChangeURL    string               `json:"changeUrl"`
			PreviewURL   string               `json:"previewUrl"`
			PausedFrom   string               `json:"pausedFrom"`
			PauseReason  string               `json:"pauseReason"`
			ArchiveCells []repair.AttemptCell `json:"archiveCells"`
			Checkpoint   *struct {
				URI          string   `json:"uri"`
				SHA256       string   `json:"sha256"`
				BaseSHA      string   `json:"baseSha"`
				DiffBytes    int      `json:"diffBytes"`
				FilesChanged []string `json:"filesChanged"`
			} `json:"checkpoint"`
		}
		if json.Unmarshal(rec.SnapshotJSON, &parsed) == nil {
			if parsed.ChangeURL != "" {
				snap.ChangeUrl = parsed.ChangeURL
			}
			if parsed.PreviewURL != "" {
				snap.PreviewUrl = parsed.PreviewURL
			}
			if parsed.PausedFrom != "" {
				snap.PausedFrom = parsed.PausedFrom
			}
			if parsed.PauseReason != "" {
				snap.PauseReason = parsed.PauseReason
			}
			if len(parsed.ArchiveCells) > 0 {
				snap.ArchiveCells = AttemptCellsToProto(parsed.ArchiveCells)
			}
			if parsed.Checkpoint != nil {
				snap.Checkpoint = &convergev1.CheckpointSummary{
					Uri:          parsed.Checkpoint.URI,
					Sha256:       parsed.Checkpoint.SHA256,
					BaseSha:      parsed.Checkpoint.BaseSHA,
					DiffBytes:    int32(parsed.Checkpoint.DiffBytes),
					FilesChanged: slices.Clone(parsed.Checkpoint.FilesChanged),
				}
			}
		}
	}

	var pbArtifacts []*convergev1.RunArtifactSummary
	if !rec.ContentRedacted && s.cfg.ArtifactReader != nil {
		if lister, ok := s.cfg.ArtifactReader.(ArtifactLister); ok {
			if s.authorize(ctx, auth.AuthzRequest{
				Principal:   p,
				Action:      auth.ActionArtifactRead,
				ResourceID:  rec.WorkflowID,
				RepoPath:    rec.RepoPath,
				Team:        rec.Team,
				TenantID:    rec.TenantID,
				Environment: rec.Environment,
				DataRegion:  rec.DataRegion,
				Visibility:  rec.Visibility,
			}) == nil {
				if listed, listErr := lister.ListRunArtifacts(ctx, rec); listErr == nil && len(listed) > 0 {
					pbArtifacts = normalizeRunArtifactSummaries(listed)
				}
			}
		}
	}

	return connect.NewResponse(&convergev1.GetRunDetailResponse{
		Detail: &convergev1.RunDetail{
			Summary:      runRecordToProto(rec),
			ActiveStep:   rec.ActiveStep,
			ReasonCode:   rec.ReasonCode,
			MergeGates:   buildMergeGates(rec),
			Snapshot:     snap,
			RecentEvents: pbEvents,
			Artifacts:    pbArtifacts,
		},
	}), nil
}

func normalizeRunArtifactSummaries(items []RunArtifactSummary) []*convergev1.RunArtifactSummary {
	valid := make([]RunArtifactSummary, 0, len(items))
	for _, it := range items {
		id := strings.TrimSpace(it.ArtifactID)
		if err := validateArtifactID(id); err != nil {
			continue
		}
		ct, err := requireRasterContentType(it.ContentType)
		if err != nil {
			continue
		}
		if it.SizeBytes < 0 || it.SizeBytes > MaxRunArtifactBytes {
			continue
		}
		it.ArtifactID = id
		it.ContentType = ct
		it.SHA256 = strings.ToLower(strings.TrimSpace(it.SHA256))
		valid = append(valid, it)
	}
	slices.SortFunc(valid, func(a, b RunArtifactSummary) int {
		if c := strings.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		if c := strings.Compare(a.ScenarioID, b.ScenarioID); c != 0 {
			return c
		}
		if a.StepIndex != b.StepIndex {
			if a.StepIndex < b.StepIndex {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ArtifactID, b.ArtifactID)
	})
	if len(valid) > MaxRunArtifactSummaries {
		valid = valid[:MaxRunArtifactSummaries]
	}
	out := make([]*convergev1.RunArtifactSummary, 0, len(valid))
	for _, it := range valid {
		pb := &convergev1.RunArtifactSummary{
			ArtifactId:  it.ArtifactID,
			Name:        it.Name,
			ContentType: it.ContentType,
			Sha256:      it.SHA256,
			SizeBytes:   it.SizeBytes,
			Kind:        it.Kind,
			ScenarioId:  it.ScenarioID,
			StepIndex:   it.StepIndex,
		}
		if !it.CreatedAt.IsZero() {
			pb.CreatedAt = timestamppb.New(it.CreatedAt)
		}
		out = append(out, pb)
	}
	return out
}

// ListActionInbox returns scoped runs currently awaiting human intervention or approval.
func (s *Server) ListActionInbox(ctx context.Context, req *connect.Request[convergev1.ListActionInboxRequest]) (*connect.Response[convergev1.ListActionInboxResponse], error) {
	var hdr http.Header
	if req != nil {
		hdr = req.Header()
	}
	p, err := s.authenticateConnect(ctx, hdr)
	if err != nil {
		return nil, err
	}
	if s.cfg.RunIndex == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("run index not configured"))
	}
	scope, err := s.scopedReadScopeForAction(ctx, p, auth.ActionRunRead)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	normFilter, err := index.NormalizeActionInboxFilter(req.Msg.GetFilter())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	mapInboxItems := func(items []index.ActionInboxItem) []*convergev1.ActionInboxItem {
		out := make([]*convergev1.ActionInboxItem, 0, len(items))
		for _, it := range items {
			pbItem := &convergev1.ActionInboxItem{
				Run:             runRecordToProto(it.Run),
				RequiredAction:  it.RequiredAction,
				WaitingOn:       it.WaitingOn,
				ReasonCode:      it.ReasonCode,
				ConfirmationUrl: it.ConfirmationURL,
			}
			if !it.Since.IsZero() {
				pbItem.Since = timestamppb.New(it.Since)
			}
			out = append(out, pbItem)
		}
		return out
	}
	if pager, ok := s.cfg.RunIndex.(index.ActionInboxPager); ok {
		page, err := pager.ListActionInboxPage(ctx, scope, index.ActionInboxFilter{
			Filter:    normFilter,
			Limit:     int(req.Msg.GetLimit()),
			PageToken: req.Msg.GetPageToken(),
		})
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
		pbSummary := &convergev1.ActionInboxSummary{
			TotalCount:     int32(page.Summary.TotalCount),
			EscalatedCount: int32(page.Summary.EscalatedCount),
			ApprovalsCount: int32(page.Summary.ApprovalsCount),
			PausedCount:    int32(page.Summary.PausedCount),
			ExternalCount:  int32(page.Summary.ExternalCount),
		}
		if !page.Summary.OldestSince.IsZero() {
			pbSummary.OldestSince = timestamppb.New(page.Summary.OldestSince)
		}
		return connect.NewResponse(&convergev1.ListActionInboxResponse{
			Items:         mapInboxItems(page.Items),
			NextPageToken: page.NextPageToken,
			TotalCount:    int32(page.TotalCount),
			Summary:       pbSummary,
		}), nil
	}
	if normFilter != "all" || strings.TrimSpace(req.Msg.GetPageToken()) != "" {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("action inbox filtering and pagination require ActionInboxPager support"))
	}
	items, err := s.cfg.RunIndex.ListActionInbox(ctx, scope, int(req.Msg.GetLimit()))
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&convergev1.ListActionInboxResponse{Items: mapInboxItems(items)}), nil
}

// ListLeases lists active repository write leases filtered by caller ReadScope.
func (s *Server) ListLeases(ctx context.Context, req *connect.Request[convergev1.ListLeasesRequest]) (*connect.Response[convergev1.ListLeasesResponse], error) {
	var hdr http.Header
	if req != nil {
		hdr = req.Header()
	}
	p, err := s.authenticateConnect(ctx, hdr)
	if err != nil {
		return nil, err
	}
	scope, err := s.scopedReadScope(ctx, p)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if s.cfg.LeaseLister == nil {
		return connect.NewResponse(&convergev1.ListLeasesResponse{}), nil
	}
	leases, err := s.cfg.LeaseLister.ListLeases(ctx, scope, req.Msg.GetRepoPath())
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	out := make([]*convergev1.LeaseInfo, 0, len(leases))
	for _, l := range leases {
		if !index.ScopeAllows(scope, index.RunRecord{Team: l.Team, TenantID: l.TenantID, DataRegion: l.DataRegion, Visibility: auth.VisibilityTeamScoped}) {
			continue
		}
		pbLease := &convergev1.LeaseInfo{
			RepoPath:         l.RepoPath,
			HolderWorkflowId: l.HolderWorkflowID,
			HolderRunId:      l.HolderRunID,
			Kind:             l.Kind,
			Team:             l.Team,
			DataRegion:       l.DataRegion,
		}
		if !l.AcquiredAt.IsZero() {
			pbLease.AcquiredAt = timestamppb.New(l.AcquiredAt)
		}
		if !l.ExpiresAt.IsZero() {
			pbLease.ExpiresAt = timestamppb.New(l.ExpiresAt)
		}
		out = append(out, pbLease)
	}
	return connect.NewResponse(&convergev1.ListLeasesResponse{Leases: out}), nil
}

// ListCatalogRepos lists enrolled catalog repositories filtered by caller ReadScope.
func (s *Server) ListCatalogRepos(ctx context.Context, req *connect.Request[convergev1.ListCatalogReposRequest]) (*connect.Response[convergev1.ListCatalogReposResponse], error) {
	var hdr http.Header
	if req != nil {
		hdr = req.Header()
	}
	p, err := s.authenticateConnect(ctx, hdr)
	if err != nil {
		return nil, err
	}
	scope, err := s.scopedReadScope(ctx, p)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	msg := req.Msg
	if msg == nil {
		msg = &convergev1.ListCatalogReposRequest{}
	}

	var repos []CatalogRepo
	if s.cfg.CatalogLister != nil {
		repos, err = s.cfg.CatalogLister.ListCatalogRepos(ctx, scope, msg.GetTeam(), msg.GetTenantId(), msg.GetDataRegion(), msg.GetQuery())
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
	}

	out := make([]*convergev1.CatalogRepo, 0, len(repos))
	q := strings.ToLower(strings.TrimSpace(msg.GetQuery()))
	for _, r := range repos {
		if !index.ScopeAllows(scope, index.RunRecord{Team: r.Team, TenantID: r.TenantID, DataRegion: r.DataRegion, Visibility: r.Visibility}) {
			continue
		}
		if msg.GetTeam() != "" && !strings.EqualFold(r.Team, msg.GetTeam()) {
			continue
		}
		if msg.GetTenantId() != "" && !strings.EqualFold(r.TenantID, msg.GetTenantId()) {
			continue
		}
		if msg.GetDataRegion() != "" && !strings.EqualFold(r.DataRegion, msg.GetDataRegion()) {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(r.RepoPath), q) && !strings.Contains(strings.ToLower(r.Team), q) {
			continue
		}
		out = append(out, &convergev1.CatalogRepo{
			RepoPath:         r.RepoPath,
			VcsHost:          r.VCSHost,
			DefaultBranch:    r.DefaultBranch,
			Team:             r.Team,
			TenantId:         r.TenantID,
			Environment:      r.Environment,
			DataRegion:       r.DataRegion,
			Visibility:       r.Visibility,
			MaxTier:          int32(r.MaxTier),
			Paused:           r.Paused,
			AutoMergeAllowed: r.AutoMergeAllowed,
			Tags:             r.Tags,
		})
	}
	return connect.NewResponse(&convergev1.ListCatalogReposResponse{Repos: out}), nil
}

// GetFactorySummary aggregates scoped factory metrics and live control switch state.
func (s *Server) GetFactorySummary(ctx context.Context, req *connect.Request[convergev1.GetFactorySummaryRequest]) (*connect.Response[convergev1.GetFactorySummaryResponse], error) {
	var hdr http.Header
	if req != nil {
		hdr = req.Header()
	}
	p, err := s.authenticateConnect(ctx, hdr)
	if err != nil {
		return nil, err
	}
	if s.cfg.RunIndex == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("run index not configured"))
	}
	scope, err := s.scopedReadScopeForAction(ctx, p, auth.ActionRunRead)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if !scope.GlobalRead && len(scope.ReadableTeams) == 0 && len(scope.ReadableTenants) == 0 && len(scope.NonRestrictedTenants) == 0 {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("FORBIDDEN: principal lacks run:read scope"))
	}
	var sumTeam, sumTenant, sumRegion string
	if len(scope.ReadableTeams) > 0 {
		sumTeam = scope.ReadableTeams[0]
	}
	if len(scope.ReadableTenants) > 0 {
		sumTenant = scope.ReadableTenants[0]
	}
	if len(scope.AllowedRegions) > 0 {
		sumRegion = scope.AllowedRegions[0]
	}
	if fail := s.authorize(ctx, auth.AuthzRequest{
		Principal:  p,
		Action:     auth.ActionRunRead,
		Team:       sumTeam,
		TenantID:   sumTenant,
		DataRegion: sumRegion,
	}); fail != nil {
		return nil, connect.NewError(fail.connectCode, fail.err)
	}
	var window time.Duration
	if req.Msg != nil && req.Msg.GetWindow() != nil {
		window = req.Msg.GetWindow().AsDuration()
	}
	sum, err := s.cfg.RunIndex.GetFactorySummary(ctx, scope, window)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	var flags activities.ControlFlags
	if s.cfg.ControlFlags != nil {
		flags, _ = s.cfg.ControlFlags.GetControlFlags(ctx)
	}
	var canaryOpen bool
	if s.cfg.CanaryResetter != nil {
		canaryOpen, _ = s.cfg.CanaryResetter.IsCanaryCircuitOpen(ctx)
	}
	return connect.NewResponse(&convergev1.GetFactorySummaryResponse{
		Summary: &convergev1.FactorySummary{
			ActiveRuns:          int32(sum.ActiveRuns),
			QueuedRuns:          int32(sum.QueuedRuns),
			PausedRuns:          int32(sum.PausedRuns),
			EscalatedRuns:       int32(sum.EscalatedRuns),
			WaitingApprovalRuns: int32(sum.WaitingApprovalRuns),
			MergedRuns:          int32(sum.MergedRuns),
			FailedRuns:          int32(sum.FailedRuns),
			TotalRuns:           int32(sum.TotalRuns),
			SpendCentsUsd:       sum.SpendCentsUSD,
			AvgAttempts:         sum.AvgAttempts,
			CanaryCircuitOpen:   canaryOpen,
			ControlFlags:        ControlFlagsToProto(flags),
			WindowStart:         timestamppb.New(sum.WindowStart),
			WindowEnd:           timestamppb.New(sum.WindowEnd),
		},
	}), nil
}

// GetRunDiff retrieves bounded diff files for a scoped workflow run with 404 anti-IDOR masking.
func (s *Server) GetRunDiff(ctx context.Context, req *connect.Request[convergev1.GetRunDiffRequest]) (*connect.Response[convergev1.GetRunDiffResponse], error) {
	var hdr http.Header
	if req != nil {
		hdr = req.Header()
	}
	wfID := strings.TrimSpace(req.Msg.GetWorkflowId())
	if wfID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("workflow_id is required"))
	}
	_, _, rec, err := s.getScopedRunAndAuthorize(ctx, hdr, wfID, auth.ActionDiffRead)
	if err != nil {
		return nil, err
	}
	if s.cfg.DiffReader == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("diff reader not configured"))
	}
	diff, err := s.cfg.DiffReader.ReadRunDiff(ctx, rec, req.Msg.GetPath(), int(req.Msg.GetMaxBytes()))
	if err != nil {
		if errors.Is(err, index.ErrNotFound) {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("diff not found"))
		}
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	files := make([]*convergev1.DiffFile, 0, len(diff.Files))
	for _, f := range diff.Files {
		files = append(files, &convergev1.DiffFile{
			Path:      f.Path,
			Status:    f.Status,
			Additions: int32(f.Additions),
			Deletions: int32(f.Deletions),
			Patch:     f.Patch,
			Truncated: f.Truncated,
		})
	}
	return connect.NewResponse(&convergev1.GetRunDiffResponse{
		Diff: &convergev1.RunDiff{
			WorkflowId: diff.WorkflowID,
			RepoPath:   diff.RepoPath,
			BaseSha:    diff.BaseSHA,
			HeadSha:    diff.HeadSHA,
			ChangeId:   diff.ChangeID,
			Files:      files,
			Truncated:  diff.Truncated,
			TotalFiles: int32(diff.TotalFiles),
		},
	}), nil
}

// GetRunArtifact fetches a scoped run artifact, strictly enforcing the raster-only allowlist (image/png, image/webp),
// magic-byte sniffing, size bounds, integrity checks, and Cache-Control: no-store.
func (s *Server) GetRunArtifact(ctx context.Context, req *connect.Request[convergev1.GetRunArtifactRequest]) (*connect.Response[convergev1.GetRunArtifactResponse], error) {
	var hdr http.Header
	if req != nil {
		hdr = req.Header()
	}
	wfID := strings.TrimSpace(req.Msg.GetWorkflowId())
	artID := strings.TrimSpace(req.Msg.GetArtifactId())
	if wfID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("workflow_id is required"))
	}
	if err := validateArtifactID(artID); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	_, _, rec, err := s.getScopedRunAndAuthorize(ctx, hdr, wfID, auth.ActionArtifactRead)
	if err != nil {
		return nil, err
	}
	if rec.ContentRedacted {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("artifact not found"))
	}
	if s.cfg.ArtifactReader == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("artifact reader not configured"))
	}
	art, err := s.cfg.ArtifactReader.ReadRunArtifact(ctx, rec, artID)
	if err != nil {
		if errors.Is(err, index.ErrNotFound) {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("artifact not found"))
		}
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	ct, err := requireRasterContentType(art.ContentType)
	if err != nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, err)
	}
	if len(art.Data) == 0 {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("artifact data is empty"))
	}
	if len(art.Data) > MaxRunArtifactBytes {
		return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("artifact exceeds maximum size of %d bytes", MaxRunArtifactBytes))
	}
	if err := sniffRasterMagic(ct, art.Data); err != nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, err)
	}
	sum := sha256.Sum256(art.Data)
	computedSHA := hex.EncodeToString(sum[:])
	computedSize := int64(len(art.Data))
	if declaredSHA := strings.ToLower(strings.TrimSpace(art.SHA256)); declaredSHA != "" && declaredSHA != computedSHA {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("artifact sha256 mismatch"))
	}
	if art.SizeBytes != 0 && art.SizeBytes != computedSize {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("artifact size_bytes mismatch"))
	}
	pbArt := &convergev1.RunArtifact{
		WorkflowId:  art.WorkflowID,
		ArtifactId:  art.ArtifactID,
		Name:        art.Name,
		ContentType: ct,
		Data:        art.Data,
		Sha256:      computedSHA,
		SizeBytes:   computedSize,
	}
	if !art.CreatedAt.IsZero() {
		pbArt.CreatedAt = timestamppb.New(art.CreatedAt)
	}
	resp := connect.NewResponse(&convergev1.GetRunArtifactResponse{Artifact: pbArt})
	resp.Header().Set("Cache-Control", "no-store")
	return resp, nil
}

// WatchRunEvents server-streams missed and live workflow execution events until context cancellation.
func (s *Server) WatchRunEvents(ctx context.Context, req *connect.Request[convergev1.WatchRunEventsRequest], stream *connect.ServerStream[convergev1.WatchRunEventsResponse]) error {
	var hdr http.Header
	if req != nil {
		hdr = req.Header()
	}
	wfID := strings.TrimSpace(req.Msg.GetWorkflowId())
	if wfID == "" {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("workflow_id is required"))
	}
	_, scope, rec, err := s.getScopedRunAndAuthorize(ctx, hdr, wfID, auth.ActionRunRead)
	if err != nil {
		return err
	}
	afterSeq := req.Msg.GetAfterSeq()

	if s.cfg.Stream != nil {
		ch, unsub, err := s.cfg.Stream.Subscribe(ctx, rec.WorkflowID, afterSeq)
		if err != nil {
			return connect.NewError(connect.CodeInternal, err)
		}
		defer unsub()
		interval := s.keepaliveInterval()
		keepalive := time.NewTicker(interval)
		defer keepalive.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-keepalive.C:
				if err := stream.Send(&convergev1.WatchRunEventsResponse{Heartbeat: true}); err != nil {
					return err
				}
			case ev, ok := <-ch:
				if !ok {
					return nil
				}
				if err := stream.Send(&convergev1.WatchRunEventsResponse{Event: runEventToProto(ev)}); err != nil {
					return err
				}
				keepalive.Reset(interval)
			}
		}
	}

	// Polling fallback when StreamBroker is not explicitly wired.
	cursor := afterSeq
	sendBacklog := func() (bool, error) {
		events, err := s.cfg.RunIndex.ListRunEvents(ctx, scope, rec.WorkflowID, cursor, 200)
		if err != nil {
			return false, err
		}
		sent := false
		for _, ev := range events {
			if ev.Seq <= cursor {
				continue
			}
			if err := stream.Send(&convergev1.WatchRunEventsResponse{Event: runEventToProto(ev)}); err != nil {
				return sent, err
			}
			cursor = ev.Seq
			sent = true
		}
		return sent, nil
	}
	if _, err := sendBacklog(); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return connect.NewError(connect.CodeInternal, err)
	}
	interval := s.keepaliveInterval()
	keepalive := time.NewTicker(interval)
	defer keepalive.Stop()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-keepalive.C:
			if err := stream.Send(&convergev1.WatchRunEventsResponse{Heartbeat: true}); err != nil {
				return err
			}
		case <-ticker.C:
			sent, err := sendBacklog()
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return connect.NewError(connect.CodeInternal, err)
			}
			if sent {
				keepalive.Reset(interval)
			}
		}
	}
}

// SetControlFlags updates emergency kill switches; strictly requires WEB_INTERACTIVE + fresh auth + CSRF + flags:write.
func (s *Server) SetControlFlags(ctx context.Context, req *connect.Request[convergev1.SetControlFlagsRequest]) (*connect.Response[convergev1.SetControlFlagsResponse], error) {
	var hdr http.Header
	if req != nil {
		hdr = req.Header()
	}
	p, err := s.authenticateConnect(ctx, hdr)
	if err != nil {
		return nil, err
	}
	fail := s.authorizeStrict(ctx, p, auth.AuthzRequest{Action: auth.ActionFlagsWrite, ResourceID: "control-flags"})
	s.recordAuthzAudit(ctx, p, auth.ActionFlagsWrite, "control-flags", fail)
	if fail != nil {
		return nil, connect.NewError(fail.connectCode, fail.err)
	}
	if s.cfg.ControlFlagsWriter == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("control flags writer not configured"))
	}
	flags, err := s.cfg.ControlFlagsWriter.SetControlFlags(ctx, req.Msg.GetPaused(), req.Msg.GetAutoMergePaused(), p.ID, req.Msg.GetReason())
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&convergev1.SetControlFlagsResponse{
		Flags:     ControlFlagsToProto(flags),
		Actor:     p.ID,
		UpdatedAt: timestamppb.New(time.Now().UTC()),
	}), nil
}

// ResetCanaryCircuit resets the fleet canary breaker; strictly requires WEB_INTERACTIVE + fresh auth + CSRF + canary:reset.
func (s *Server) ResetCanaryCircuit(ctx context.Context, req *connect.Request[convergev1.ResetCanaryCircuitRequest]) (*connect.Response[convergev1.ResetCanaryCircuitResponse], error) {
	var hdr http.Header
	if req != nil {
		hdr = req.Header()
	}
	p, err := s.authenticateConnect(ctx, hdr)
	if err != nil {
		return nil, err
	}
	fail := s.authorizeStrict(ctx, p, auth.AuthzRequest{Action: auth.ActionCanaryReset, ResourceID: "canary-circuit"})
	s.recordAuthzAudit(ctx, p, auth.ActionCanaryReset, "canary-circuit", fail)
	if fail != nil {
		return nil, connect.NewError(fail.connectCode, fail.err)
	}
	if s.cfg.CanaryResetter == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("canary resetter not configured"))
	}
	if err := s.cfg.CanaryResetter.ResetCanaryCircuit(ctx, p.ID, req.Msg.GetReason()); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&convergev1.ResetCanaryCircuitResponse{
		CircuitReset: true,
		Actor:        p.ID,
		ResetAt:      timestamppb.New(time.Now().UTC()),
	}), nil
}

// VerifyAuditChain checks WORM hash-chain integrity; requires audit:verify.
func (s *Server) VerifyAuditChain(ctx context.Context, req *connect.Request[convergev1.VerifyAuditChainRequest]) (*connect.Response[convergev1.VerifyAuditChainResponse], error) {
	var hdr http.Header
	if req != nil {
		hdr = req.Header()
	}
	p, err := s.authenticateConnect(ctx, hdr)
	if err != nil {
		return nil, err
	}
	fail := s.authorizeStrict(ctx, p, auth.AuthzRequest{Action: auth.ActionAuditVerify, ResourceID: req.Msg.GetDate()})
	s.recordAuthzAudit(ctx, p, auth.ActionAuditVerify, "audit-chain:"+req.Msg.GetDate(), fail)
	if fail != nil {
		return nil, connect.NewError(fail.connectCode, fail.err)
	}
	if s.cfg.AuditVerifier == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("audit verifier not configured"))
	}
	res, err := s.cfg.AuditVerifier.VerifyAuditChain(ctx, AuditVerifyRequest{
		Date:       req.Msg.GetDate(),
		MaxRecords: int(req.Msg.GetMaxRecords()),
	})
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&convergev1.VerifyAuditChainResponse{
		Valid:            res.Valid,
		RecordsChecked:   int32(res.RecordsChecked),
		FirstError:       res.FirstError,
		LatestRecordHash: res.LatestRecordHash,
		SchemaVersion:    res.SchemaVersion,
	}), nil
}

// RedactMissionContent scrubs Class A operational content for a scoped mission/run; strictly requires WEB_INTERACTIVE + fresh auth + CSRF + mission:redact.
func (s *Server) RedactMissionContent(ctx context.Context, req *connect.Request[convergev1.RedactMissionContentRequest]) (*connect.Response[convergev1.RedactMissionContentResponse], error) {
	var hdr http.Header
	if req != nil {
		hdr = req.Header()
	}
	targetID := strings.TrimSpace(req.Msg.GetTargetId())
	if targetID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("target_id is required"))
	}
	p, err := s.authenticateConnect(ctx, hdr)
	if err != nil {
		return nil, err
	}
	if s.cfg.RunIndex == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("run index not configured"))
	}
	scope, err := s.scopedReadScope(ctx, p)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	authReq := auth.AuthzRequest{Action: auth.ActionMissionRedact, ResourceID: targetID}
	foundRunOrMission := false
	if rec, lookupErr := s.cfg.RunIndex.GetRun(ctx, scope, targetID); lookupErr == nil {
		foundRunOrMission = true
		authReq.Team = rec.Team
		authReq.TenantID = rec.TenantID
		authReq.Environment = rec.Environment
		authReq.DataRegion = rec.DataRegion
		authReq.RepoPath = rec.RepoPath
		authReq.Visibility = rec.Visibility
	} else if s.cfg.MissionIndex != nil {
		if mRec, mErr := s.cfg.MissionIndex.GetMission(ctx, scope, targetID); mErr == nil {
			foundRunOrMission = true
			authReq.Team = mRec.Team
			authReq.TenantID = mRec.TenantID
			authReq.Environment = mRec.Environment
			authReq.DataRegion = mRec.DataRegion
			authReq.Visibility = mRec.Visibility
			if len(mRec.TargetRepos) > 0 {
				authReq.RepoPath = mRec.TargetRepos[0]
			}
		}
	}
	if !foundRunOrMission {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("target not found"))
	}
	fail := s.authorizeStrict(ctx, p, authReq)
	s.recordAuthzAudit(ctx, p, auth.ActionMissionRedact, targetID, fail)
	if fail != nil {
		return nil, connect.NewError(fail.connectCode, fail.err)
	}

	res, err := s.cfg.RunIndex.RedactMissionContent(ctx, scope, targetID, p.ID, req.Msg.GetReason())
	if err != nil {
		if errors.Is(err, index.ErrNotFound) {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("target not found"))
		}
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&convergev1.RedactMissionContentResponse{
		Redacted:     res.Redacted,
		RowsAffected: res.RowsAffected,
		TargetId:     res.TargetID,
		RedactedAt:   timestamppb.New(res.RedactedAt),
	}), nil
}

func slicesContainsFoldOrWildcard(list []string, target string) bool {
	t := strings.ToLower(strings.TrimSpace(target))
	for _, item := range list {
		s := strings.ToLower(strings.TrimSpace(item))
		if s == "*" || s == t {
			return true
		}
	}
	return false
}

// CommentOnChange records a DLP-scanned diff review comment in Studio events/threads and,
// unless sovereign zero-data MR body mode forbids external text, posts it onto the VCS change.
func (s *Server) CommentOnChange(ctx context.Context, req *connect.Request[convergev1.CommentOnChangeRequest]) (*connect.Response[convergev1.CommentOnChangeResponse], error) {
	if s.cfg.RunIndex == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("run index is not configured"))
	}
	p, err := s.authenticateConnect(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	wfID := strings.TrimSpace(req.Msg.GetWorkflowId())
	if wfID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("workflow_id is required"))
	}
	filePath := strings.TrimSpace(req.Msg.GetFilePath())
	if filePath != "" {
		lowerPath := strings.ToLower(filePath)
		if strings.Contains(lowerPath, "%2e") {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("file_path must not contain encoded traversal sequences"))
		}
		for _, seg := range strings.Split(filePath, "/") {
			if seg == ".." {
				return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("file_path must not contain traversal segments"))
			}
		}
		if dlpHits, dlpErr := s.checkDLPText(ctx, filePath); dlpErr != nil || len(dlpHits) > 0 {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("file_path rejected by DLP policy (%s)", strings.Join(dlpHits, ",")))
		}
	}
	body := strings.TrimSpace(req.Msg.GetBody())
	if body == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("body is required"))
	}
	if dlpHits, dlpErr := s.checkDLPText(ctx, body); dlpErr != nil || len(dlpHits) > 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("comment rejected by DLP policy (%s)", strings.Join(dlpHits, ",")))
	}

	scope, err := s.scopedReadScope(ctx, p)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	runRec, err := s.cfg.RunIndex.GetRun(ctx, scope, wfID)
	if err != nil {
		if errors.Is(err, index.ErrNotFound) {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("run not found"))
		}
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	authReq := auth.AuthzRequest{
		Action:      auth.ActionTaskSteer,
		ResourceID:  wfID,
		Team:        runRec.Team,
		TenantID:    runRec.TenantID,
		Environment: runRec.Environment,
		DataRegion:  runRec.DataRegion,
		RepoPath:    runRec.RepoPath,
		Tier:        parseMissionTierString(runRec.Tier),
		Visibility:  runRec.Visibility,
	}
	if runRec.RepoPath != "" && s.cfg.Directory != nil {
		rs, rsErr := s.cfg.Directory.ResolveRepoScope(ctx, runRec.RepoPath)
		if rsErr != nil {
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("resolve repo scope: %w", rsErr))
		}
		if rs.Team != "" {
			authReq.Team = rs.Team
		}
		if rs.TenantID != "" {
			authReq.TenantID = rs.TenantID
		}
		if rs.Environment != "" {
			authReq.Environment = rs.Environment
		}
		if rs.DataRegion != "" {
			authReq.DataRegion = rs.DataRegion
		}
		if rs.TierFloor > authReq.Tier {
			authReq.Tier = rs.TierFloor
		}
	}
	if fail := s.authorizeStrict(ctx, p, authReq); fail != nil {
		s.recordAuthzAudit(ctx, p, auth.ActionTaskSteer, wfID, fail)
		return nil, connect.NewError(fail.connectCode, fail.err)
	}

	expectedSHA := strings.TrimSpace(req.Msg.GetExpectedHeadSha())
	if expectedSHA != "" && runRec.HeadSHA != "" && !strings.EqualFold(expectedSHA, runRec.HeadSHA) {
		return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("expected_head_sha %q does not match current head_sha %q", expectedSHA, runRec.HeadSHA))
	}

	anchorRef := filePath
	if req.Msg.GetLine() > 0 && filePath != "" {
		anchorRef = fmt.Sprintf("%s:%d", filePath, req.Msg.GetLine())
	} else if req.Msg.GetLine() > 0 {
		anchorRef = fmt.Sprintf("line:%d", req.Msg.GetLine())
	}

	var noteBuilder strings.Builder
	if req.Msg.GetRequestChanges() {
		noteBuilder.WriteString("[CHANGES REQUESTED] ")
	}
	if anchorRef != "" {
		fmt.Fprintf(&noteBuilder, "(%s) ", anchorRef)
	}
	fmt.Fprintf(&noteBuilder, "Review by %s:\n\n%s", p.ID, body)
	formattedNote := noteBuilder.String()

	zeroDataMode := s.cfg.Residency != nil && s.cfg.Residency.Mode == residency.ModeSovereignCell && s.cfg.Residency.VCS.RequireZeroDataMRBody
	postedToVCS := false
	message := "Review comment recorded in Converge Studio."
	cleanChangeID := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(runRec.ChangeID), "#"), "!")
	if zeroDataMode {
		message = "Review comment recorded in Converge Studio only (external VCS body suppressed by zero-data residency policy)."
	} else if s.cfg.ChangeCommenter != nil && runRec.RepoPath != "" && cleanChangeID != "" {
		if err := s.cfg.ChangeCommenter.PostChangeComment(ctx, runRec.RepoPath, cleanChangeID, formattedNote); err != nil {
			return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("post review comment to VCS: %w", err))
		}
		postedToVCS = true
		message = "Review comment posted to VCS and recorded in Converge Studio."
	}

	now := time.Now().UTC()
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%d", wfID, p.ID, anchorRef, now.UnixNano())))
	commentID := "cmt-" + hex.EncodeToString(sum[:8])

	payload, _ := json.Marshal(map[string]any{
		"commentId":      commentID,
		"actor":          p.ID,
		"anchorRef":      anchorRef,
		"filePath":       filePath,
		"line":           req.Msg.GetLine(),
		"requestChanges": req.Msg.GetRequestChanges(),
		"postedToVcs":    postedToVCS,
		"body":           body,
	})
	ev, evErr := s.cfg.RunIndex.AppendRunEvent(ctx, wfID, "review_comment", payload)
	if evErr != nil {
		return nil, connect.NewError(connect.CodeInternal, evErr)
	}
	if s.cfg.Stream != nil {
		_ = s.cfg.Stream.Publish(ctx, wfID, ev)
	}

	if runRec.MissionID != "" && s.cfg.MissionIndex != nil {
		th := index.ReviewThreadRecord{
			ID:          "th-" + hex.EncodeToString(sum[:8]),
			MissionID:   runRec.MissionID,
			WorkflowID:  wfID,
			AnchorKind:  "diff",
			AnchorRef:   anchorRef,
			AuthorActor: p.ID,
			Body:        body,
			Status:      "open",
			CreatedAt:   now,
		}
		if err := s.cfg.MissionIndex.UpsertReviewThread(ctx, th); err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
	}

	return connect.NewResponse(&convergev1.CommentOnChangeResponse{
		CommentId:   commentID,
		PostedToVcs: postedToVCS,
		ChangeUrl:   runRec.ChangeURL,
		Message:     message,
	}), nil
}

func (s *Server) approveAndMergeStandaloneRun(ctx context.Context, p auth.Principal, msg *convergev1.ApproveAndMergeRequest) (*connect.Response[convergev1.ApproveAndMergeResponse], error) {
	if s.cfg.RunIndex == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("run index is not configured"))
	}
	wfID := strings.TrimSpace(msg.GetWorkflowId())
	comment := strings.TrimSpace(msg.GetComment())
	if comment != "" {
		if dlpHits, dlpErr := s.checkDLPText(ctx, comment); dlpErr != nil || len(dlpHits) > 0 {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("comment rejected by DLP policy (%s)", strings.Join(dlpHits, ",")))
		}
	}
	scope, err := s.scopedReadScope(ctx, p)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	runRec, err := s.cfg.RunIndex.GetRun(ctx, scope, wfID)
	if err != nil {
		if errors.Is(err, index.ErrNotFound) {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("run not found"))
		}
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	repoPath := strings.TrimSpace(msg.GetRepoPath())
	if repoPath == "" {
		repoPath = runRec.RepoPath
	} else if runRec.RepoPath != "" && !strings.EqualFold(repoPath, runRec.RepoPath) {
		return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("repo_path %q does not match run repository %q", repoPath, runRec.RepoPath))
	}
	changeID := strings.TrimSpace(msg.GetChangeId())
	if changeID == "" {
		changeID = runRec.ChangeID
	}
	authorActor := strings.TrimSpace(runRec.Actor)
	effectiveTier := parseMissionTierString(runRec.Tier)

	authReq := auth.AuthzRequest{
		Action:        auth.ActionChangeMerge,
		ResourceID:    wfID,
		Team:          runRec.Team,
		TenantID:      runRec.TenantID,
		Environment:   runRec.Environment,
		DataRegion:    runRec.DataRegion,
		RepoPath:      repoPath,
		Tier:          effectiveTier,
		Visibility:    runRec.Visibility,
		ProposerActor: authorActor,
		AuthorActor:   authorActor,
	}
	if repoPath != "" && s.cfg.Directory != nil {
		rs, rsErr := s.cfg.Directory.ResolveRepoScope(ctx, repoPath)
		if rsErr != nil {
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("resolve repo scope: %w", rsErr))
		}
		if rs.Team != "" {
			authReq.Team = rs.Team
		}
		if rs.TenantID != "" {
			authReq.TenantID = rs.TenantID
		}
		if rs.Environment != "" {
			authReq.Environment = rs.Environment
		}
		if rs.DataRegion != "" {
			authReq.DataRegion = rs.DataRegion
		}
		if rs.TierFloor > authReq.Tier {
			authReq.Tier = rs.TierFloor
		}
	}
	if fail := s.authorizeStrict(ctx, p, authReq); fail != nil {
		s.recordAuthzAudit(ctx, p, auth.ActionChangeMerge, wfID, fail)
		return nil, connect.NewError(fail.connectCode, fail.err)
	}
	if p.MatchesActor(authorActor) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("SELF_APPROVAL_FORBIDDEN: run author cannot self-approve merge"))
	}

	expectedHeadSHA := strings.TrimSpace(msg.GetExpectedHeadSha())
	if expectedHeadSHA == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("expected_head_sha is required"))
	}
	if runRec.HeadSHA != "" && !strings.EqualFold(expectedHeadSHA, runRec.HeadSHA) {
		return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("expected_head_sha %q does not match current head_sha %q", expectedHeadSHA, runRec.HeadSHA))
	}

	var out MergeResult
	if s.cfg.MergeExecutor != nil {
		out, err = s.cfg.MergeExecutor.ApproveAndMerge(ctx, MergeRequest{
			WorkflowID:      wfID,
			RepoPath:        repoPath,
			ChangeID:        changeID,
			ExpectedHeadSHA: expectedHeadSHA,
			AuthorActor:     authorActor,
			ApproverActor:   p.ID,
			Comment:         comment,
		})
		if err != nil {
			return nil, connect.NewError(connect.CodeFailedPrecondition, err)
		}
	} else {
		out = MergeResult{
			Merged:                   false,
			RequiresManualForgeMerge: true,
			ChangeURL:                runRec.ChangeURL,
			Message:                  "Manual forge merge required: no automated Studio MergeExecutor is configured.",
		}
	}

	if out.Merged {
		runRec.State = "MERGED"
		runRec.WaitingOn = ""
		runRec.UpdatedAt = time.Now().UTC()
		if err := s.cfg.RunIndex.UpsertRun(ctx, runRec); err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
		payload, _ := json.Marshal(map[string]any{
			"approver": p.ID,
			"headSha":  expectedHeadSHA,
			"changeId": changeID,
			"comment":  comment,
		})
		if ev, evErr := s.cfg.RunIndex.AppendRunEvent(ctx, wfID, "run_merged", payload); evErr == nil && s.cfg.Stream != nil {
			_ = s.cfg.Stream.Publish(ctx, wfID, ev)
		}
	}

	changeURL := out.ChangeURL
	if changeURL == "" {
		changeURL = runRec.ChangeURL
	}
	return connect.NewResponse(&convergev1.ApproveAndMergeResponse{
		Merged:                   out.Merged,
		RequiresManualForgeMerge: out.RequiresManualForgeMerge,
		ChangeUrl:                changeURL,
		Message:                  out.Message,
	}), nil
}
