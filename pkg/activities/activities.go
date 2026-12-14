package activities

import (
	"context"
	"fmt"
	"strings"
	"time"

	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/temporal"

	"github.com/divergedev/converge/pkg/converge"
)

// ControlFlags represents emergency kill switches checked before mutations.
type ControlFlags struct {
	Paused          bool `json:"paused"`
	AutoMergePaused bool `json:"autoMergePaused"`
}

// ControlFlagsProvider reads fleet-wide circuit-breaker switches (e.g. ConfigMap/flag store).
type ControlFlagsProvider interface {
	GetControlFlags(ctx context.Context) (ControlFlags, error)
}

// DiffInspectAndPushRequest asks an out-of-band inspector to validate an untrusted patch
// and push only verified commits to a working branch.
type DiffInspectAndPushRequest struct {
	RunID           string `json:"runId"`
	RepoPath        string `json:"repoPath"`
	BaseSHA         string `json:"baseSha"`
	ExpectedHeadSHA string `json:"expectedHeadSha,omitempty"`
	WorkingBranch   string `json:"workingBranch"`
	PatchURI        string `json:"patchUri"`
	MetaURI         string `json:"metaUri"`
	CommitTitle     string `json:"commitTitle"`
}

// DiffInspectAndPushResult returns bounded verification facts (never raw patch bytes).
type DiffInspectAndPushResult struct {
	HeadSHA               string   `json:"headSha"`
	TouchedProtectedPaths bool     `json:"touchedProtectedPaths"`
	ProtectedHits         []string `json:"protectedHits,omitempty"`
	DiffRuleHits          []string `json:"diffRuleHits,omitempty"`
	ChangedFilesCount     int      `json:"changedFilesCount"`
	EmptyDiff             bool     `json:"emptyDiff"`
}

// DiffInspector performs out-of-band patch downloading, guard checks, and VCS branch pushing.
type DiffInspector interface {
	InspectAndPush(ctx context.Context, req DiffInspectAndPushRequest) (DiffInspectAndPushResult, error)
}

// ChangeStatusResult captures the current CI + review state for a draft pull/merge request.
type ChangeStatusResult struct {
	CIFinished        bool                    `json:"ciFinished"`
	CIGreen           bool                    `json:"ciGreen"`
	CIDiagnostic      string                  `json:"ciDiagnostic,omitempty"`
	CIFailureDigest   string                  `json:"ciFailureDigest,omitempty"`
	LiveMergeState    converge.MergeState     `json:"liveMergeState"`
	HasReviewDecision bool                    `json:"hasReviewDecision"`
	Review            converge.ReviewDecision `json:"review"`
}

// ChangeStatusPoller queries VCS + judge status for fallback polling when webhooks lag.
type ChangeStatusPoller interface {
	PollChangeStatus(ctx context.Context, repoPath, changeID string) (ChangeStatusResult, error)
	CloseChange(ctx context.Context, repoPath, changeID, branch, reason string) error
	CountOpenHumanReviews(ctx context.Context, team string) (int, error)
}

// WaveFailureItem summarizes a single failed repository included in a wave digest issue.
type WaveFailureItem struct {
	RepoPath string `json:"repoPath"`
	RunID    string `json:"runId"`
	Reason   string `json:"reason"`
}

// DigestRequest consolidates Tier-0 wave failures into a single tracking issue.
type DigestRequest struct {
	WaveID    string            `json:"waveId"`
	SourceRef string            `json:"sourceRef"`
	Team      string            `json:"team"`
	Failures  []WaveFailureItem `json:"failures"`
}

// DigestReporter publishes a consolidated failure digest issue.
type DigestReporter interface {
	PublishWaveDigest(ctx context.Context, req DigestRequest) (issueURL string, err error)
}

// AuditRecord stores zero-snippet provenance hashes and metadata for compliance archiving.
type AuditRecord struct {
	Timestamp time.Time            `json:"timestamp"`
	Order     converge.WorkOrder   `json:"workOrder"`
	Proof     converge.ProofBundle `json:"proofBundle"`
	Outcome   string               `json:"outcome"`
	ChangeID  string               `json:"changeId,omitempty"`
	Reason    string               `json:"reason,omitempty"`
}

// AuditArchiver writes immutable zero-snippet provenance records.
type AuditArchiver interface {
	Archive(ctx context.Context, rec AuditRecord) error
}

// LeaseEnsurer idempotently starts a repository write-lease workflow if not already running.
type LeaseEnsurer interface {
	EnsureRepoLease(ctx context.Context, repoPath, leaseWorkflowID string) error
}

// ChangeBodyUpdater updates the description body of an existing pull/merge request.
type ChangeBodyUpdater interface {
	UpdateChangeBody(ctx context.Context, repoPath, changeID, body string) error
}

// ProofCollector collects CI-backed criterion proofs for a passing change head SHA.
type ProofCollector interface {
	CollectCIProofs(ctx context.Context, repoPath, changeID, headSHA string) ([]converge.CriterionProof, error)
}

const defaultSandboxHeartbeatInterval = 30 * time.Second

// Activities hosts stateless Temporal activity implementations with injected dependencies.
type Activities struct {
	VCS                      converge.VCSProvider
	Sandbox                  converge.SandboxExecutor
	Policy                   converge.PolicyLoader
	Store                    converge.ObjectStore
	Budget                   converge.BudgetManager
	Control                  ControlFlagsProvider
	Inspector                DiffInspector
	Poller                   ChangeStatusPoller
	Digest                   DigestReporter
	Auditor                  AuditArchiver
	LeaseEnsurer             LeaseEnsurer
	BodyUpdater              ChangeBodyUpdater
	ProofCollector           ProofCollector
	TraceSink                converge.TraceSink
	Janitor                  JanitorSweeper
	OnAudit                  func(rec AuditRecord)
	OnDraftOpened            func(repoPath, changeID, workflowID string)
	SandboxHeartbeatInterval time.Duration
}

// EnsureRepoLeaseRequest identifies the repository and lease workflow to ensure running.
type EnsureRepoLeaseRequest struct {
	RepoPath        string `json:"repoPath"`
	LeaseWorkflowID string `json:"leaseWorkflowId,omitempty"`
}

// EnsureRepoLease idempotently starts the per-repository write-lease workflow before signaling.
func (a *Activities) EnsureRepoLease(ctx context.Context, req EnsureRepoLeaseRequest) error {
	if a.LeaseEnsurer == nil {
		return nil
	}
	return a.LeaseEnsurer.EnsureRepoLease(ctx, req.RepoPath, req.LeaseWorkflowID)
}

// CheckControlFlags reads the global FACTORY_PAUSED / FACTORY_AUTOMERGE_PAUSED switches.
func (a *Activities) CheckControlFlags(ctx context.Context) (ControlFlags, error) {
	if a.Control == nil {
		return ControlFlags{}, nil
	}
	return a.Control.GetControlFlags(ctx)
}

// ResolveRepoPolicyRequest identifies the repo whose automation policy should be resolved.
type ResolveRepoPolicyRequest struct {
	RepoPath string `json:"repoPath"`
}

// ResolveRepoPolicy resolves repository auto-merge and confidence policy.
func (a *Activities) ResolveRepoPolicy(ctx context.Context, req ResolveRepoPolicyRequest) (converge.RepoPolicy, error) {
	if a.Policy == nil {
		return converge.RepoPolicy{}, temporal.NewNonRetryableApplicationError("policy loader not configured", "ERR_CONFIG", nil)
	}
	return a.Policy.ResolveRepoPolicy(ctx, req.RepoPath)
}

// ResolveTeamReposRequest lists target repos owned by a team when WorkOrder.TargetRepos is empty.
type ResolveTeamReposRequest struct {
	Team string `json:"team"`
}

// ResolveTeamRepos resolves all enrolled repositories for a team.
func (a *Activities) ResolveTeamRepos(ctx context.Context, req ResolveTeamReposRequest) ([]string, error) {
	if a.Policy == nil {
		return nil, temporal.NewNonRetryableApplicationError("policy loader not configured", "ERR_CONFIG", nil)
	}
	return a.Policy.ListTargetRepos(ctx, req.Team)
}

// CountOpenHumanReviewsRequest scopes the WIP cap check by team.
type CountOpenHumanReviewsRequest struct {
	Team string `json:"team"`
}

// CountOpenHumanReviews returns the number of currently open human-review changes for a team.
func (a *Activities) CountOpenHumanReviews(ctx context.Context, req CountOpenHumanReviewsRequest) (int, error) {
	if a.Poller == nil {
		return 0, nil
	}
	return a.Poller.CountOpenHumanReviews(ctx, req.Team)
}

// PrepareWorkspaceRequest prepares signed URLs and baseline default-branch SHA before sandbox execution.
type PrepareWorkspaceRequest struct {
	RunID    string `json:"runId"`
	Attempt  int    `json:"attempt,omitempty"`
	RepoPath string `json:"repoPath"`
	BaseSHA  string `json:"baseSha,omitempty"`
}

// PrepareWorkspaceResult returns short-lived signed object URLs and live main HEAD SHA.
type PrepareWorkspaceResult struct {
	MainBaseSHA    string `json:"mainBaseSha"`
	BaseSHA        string `json:"baseSha"`
	TarballURL     string `json:"tarballUrl"`
	UploadPatchURL string `json:"uploadPatchUrl"`
	UploadMetaURL  string `json:"uploadMetaUrl"`
}

// PrepareWorkspace resolves live default-branch HEAD and mints signed tarball/artifact URLs.
func (a *Activities) PrepareWorkspace(ctx context.Context, req PrepareWorkspaceRequest) (PrepareWorkspaceResult, error) {
	if a.VCS == nil || a.Store == nil {
		return PrepareWorkspaceResult{}, temporal.NewNonRetryableApplicationError("vcs or object store not configured", "ERR_CONFIG", nil)
	}
	mainSHA, err := a.VCS.GetMainHeadSHA(ctx, req.RepoPath)
	if err != nil {
		return PrepareWorkspaceResult{}, err
	}
	baseSHA := strings.TrimSpace(req.BaseSHA)
	if baseSHA == "" {
		baseSHA = mainSHA
	}
	tarballURL, err := a.Store.MintTarballDownloadURL(ctx, req.RunID, req.RepoPath, baseSHA)
	if err != nil {
		return PrepareWorkspaceResult{}, err
	}
	artifactRunID := req.RunID
	if req.Attempt > 1 {
		artifactRunID = fmt.Sprintf("%s-a%d", req.RunID, req.Attempt)
	}
	patchURL, metaURL, err := a.Store.MintArtifactUploadURLs(ctx, artifactRunID)
	if err != nil {
		return PrepareWorkspaceResult{}, err
	}
	return PrepareWorkspaceResult{
		MainBaseSHA:    mainSHA,
		BaseSHA:        baseSHA,
		TarballURL:     tarballURL,
		UploadPatchURL: patchURL,
		UploadMetaURL:  metaURL,
	}, nil
}

// TaskBudgetRequest identifies a per-run LLM budget to create or remove.
type TaskBudgetRequest struct {
	RunID          string `json:"runId"`
	BudgetCentsUSD int    `json:"budgetCentsUsd"`
}

// CreateTaskBudget registers a fail-closed per-run LLM budget.
func (a *Activities) CreateTaskBudget(ctx context.Context, req TaskBudgetRequest) error {
	if a.Budget == nil || req.BudgetCentsUSD <= 0 {
		return nil
	}
	return a.Budget.CreateTaskBudget(ctx, req.RunID, req.BudgetCentsUSD)
}

// DeleteTaskBudget cleans up a per-run LLM budget once execution completes or aborts.
func (a *Activities) DeleteTaskBudget(ctx context.Context, req TaskBudgetRequest) error {
	if a.Budget == nil {
		return nil
	}
	return a.Budget.DeleteTaskBudget(ctx, req.RunID)
}

// ExecuteSandbox runs an isolated zero-credential builder or codemod sandbox and emits periodic heartbeats.
func (a *Activities) ExecuteSandbox(ctx context.Context, req converge.SandboxRequest) (converge.SandboxResult, error) {
	if a.Sandbox == nil {
		return converge.SandboxResult{}, temporal.NewNonRetryableApplicationError("sandbox executor not configured", "ERR_CONFIG", nil)
	}
	safeRecordHeartbeat(ctx, fmt.Sprintf("starting sandbox for %s", req.RepoPath))
	interval := a.SandboxHeartbeatInterval
	if interval <= 0 {
		interval = defaultSandboxHeartbeatInterval
	}
	stopHB := make(chan struct{})
	hbDone := make(chan struct{})
	go func() {
		defer close(hbDone)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stopHB:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				safeRecordHeartbeat(ctx, fmt.Sprintf("running sandbox for %s", req.RepoPath))
			}
		}
	}()
	res, err := a.Sandbox.Execute(ctx, req)
	close(stopHB)
	<-hbDone
	if err != nil {
		return res, err
	}
	if res.ExitCode != 0 {
		return res, fmt.Errorf("sandbox exited with code %d", res.ExitCode)
	}
	return res, nil
}

func safeRecordHeartbeat(ctx context.Context, details ...interface{}) {
	defer func() {
		_ = recover()
	}()
	activity.RecordHeartbeat(ctx, details...)
}

// InspectDiffAndPush validates the uploaded patch out-of-band and pushes the verified branch.
func (a *Activities) InspectDiffAndPush(ctx context.Context, req DiffInspectAndPushRequest) (DiffInspectAndPushResult, error) {
	if a.Inspector == nil {
		return DiffInspectAndPushResult{}, temporal.NewNonRetryableApplicationError("diff inspector not configured", "ERR_CONFIG", nil)
	}
	return a.Inspector.InspectAndPush(ctx, req)
}

// OpenDraftChangeRequest opens or updates a silent draft pull/merge request.
type OpenDraftChangeRequest struct {
	RepoPath string `json:"repoPath"`
	Branch   string `json:"branch"`
	Title    string `json:"title"`
	Body     string `json:"body"`
}

// OpenDraftChangeResult identifies the opened draft change request.
type OpenDraftChangeResult struct {
	ChangeID string `json:"changeId"`
}

// OpenDraftChange opens a silent draft pull/merge request with zero reviewer pings.
func (a *Activities) OpenDraftChange(ctx context.Context, req OpenDraftChangeRequest) (OpenDraftChangeResult, error) {
	if a.VCS == nil {
		return OpenDraftChangeResult{}, temporal.NewNonRetryableApplicationError("vcs provider not configured", "ERR_CONFIG", nil)
	}
	id, err := a.VCS.OpenDraftChange(ctx, req.RepoPath, req.Branch, req.Title, req.Body)
	if err != nil {
		return OpenDraftChangeResult{}, err
	}
	if a.OnDraftOpened != nil {
		a.OnDraftOpened(req.RepoPath, id, safeActivityWorkflowID(ctx))
	}
	return OpenDraftChangeResult{ChangeID: id}, nil
}

func safeActivityWorkflowID(ctx context.Context) (wfID string) {
	defer func() {
		if recover() != nil {
			wfID = ""
		}
	}()
	return activity.GetInfo(ctx).WorkflowExecution.ID
}

// MarkChangeReadyRequest removes draft state and assigns human reviewers.
type MarkChangeReadyRequest struct {
	RepoPath    string   `json:"repoPath"`
	ChangeID    string   `json:"changeId"`
	ReviewerIDs []string `json:"reviewerIds,omitempty"`
}

// MarkChangeReady promotes a draft pull/merge request to ready-for-review.
func (a *Activities) MarkChangeReady(ctx context.Context, req MarkChangeReadyRequest) error {
	if a.VCS == nil {
		return temporal.NewNonRetryableApplicationError("vcs provider not configured", "ERR_CONFIG", nil)
	}
	return a.VCS.MarkChangeReady(ctx, req.RepoPath, req.ChangeID, req.ReviewerIDs)
}

// PollChangeStatusRequest polls CI and review state when webhook signals are delayed.
type PollChangeStatusRequest struct {
	RepoPath string `json:"repoPath"`
	ChangeID string `json:"changeId"`
}

// PollChangeStatus fetches CI and review status from the VCS API.
func (a *Activities) PollChangeStatus(ctx context.Context, req PollChangeStatusRequest) (ChangeStatusResult, error) {
	if a.Poller == nil {
		return ChangeStatusResult{}, nil
	}
	return a.Poller.PollChangeStatus(ctx, req.RepoPath, req.ChangeID)
}

// GetLiveMergeState fetches live change head, CI source SHA, and default branch HEAD.
func (a *Activities) GetLiveMergeState(ctx context.Context, req PollChangeStatusRequest) (converge.MergeState, error) {
	if a.VCS == nil {
		return converge.MergeState{}, temporal.NewNonRetryableApplicationError("vcs provider not configured", "ERR_CONFIG", nil)
	}
	return a.VCS.GetLiveMergeState(ctx, req.RepoPath, req.ChangeID)
}

// AtomicMergeRequest executes a SHA-pinned merge immediately after EvaluateAutoMerge passes.
type AtomicMergeRequest struct {
	RepoPath        string `json:"repoPath"`
	ChangeID        string `json:"changeId"`
	ExpectedHeadSHA string `json:"expectedHeadSha"`
}

// AtomicMerge merges a change request iff its head matches ExpectedHeadSHA atomically.
func (a *Activities) AtomicMerge(ctx context.Context, req AtomicMergeRequest) error {
	if a.VCS == nil {
		return temporal.NewNonRetryableApplicationError("vcs provider not configured", "ERR_CONFIG", nil)
	}
	return a.VCS.AtomicMerge(ctx, req.RepoPath, req.ChangeID, req.ExpectedHeadSHA)
}

// CloseChangeRequest closes a draft change request and deletes its temporary branch.
type CloseChangeRequest struct {
	RepoPath string `json:"repoPath"`
	ChangeID string `json:"changeId"`
	Branch   string `json:"branch"`
	Reason   string `json:"reason"`
}

// CloseChangeAndCleanup closes an abandoned/failed draft change and removes its branch.
func (a *Activities) CloseChangeAndCleanup(ctx context.Context, req CloseChangeRequest) error {
	if a.Poller == nil {
		return temporal.NewNonRetryableApplicationError("change poller not configured", "ERR_CONFIG", nil)
	}
	return a.Poller.CloseChange(ctx, req.RepoPath, req.ChangeID, req.Branch, req.Reason)
}

// UpdateChangeBodyRequest updates the body/description of an existing change request.
type UpdateChangeBodyRequest struct {
	RepoPath string `json:"repoPath"`
	ChangeID string `json:"changeId"`
	Body     string `json:"body"`
}

// UpdateChangeBody updates the change request description when a BodyUpdater is configured.
func (a *Activities) UpdateChangeBody(ctx context.Context, req UpdateChangeBodyRequest) error {
	if a.BodyUpdater == nil {
		return nil
	}
	return a.BodyUpdater.UpdateChangeBody(ctx, req.RepoPath, req.ChangeID, req.Body)
}

// CollectCIProofsRequest requests CI-verified criterion proofs for a change head SHA.
type CollectCIProofsRequest struct {
	RepoPath string `json:"repoPath"`
	ChangeID string `json:"changeId"`
	HeadSHA  string `json:"headSha"`
}

// CollectCIProofs gathers CI-backed criterion proofs when a ProofCollector is configured.
func (a *Activities) CollectCIProofs(ctx context.Context, req CollectCIProofsRequest) ([]converge.CriterionProof, error) {
	if a.ProofCollector == nil {
		return nil, nil
	}
	return a.ProofCollector.CollectCIProofs(ctx, req.RepoPath, req.ChangeID, req.HeadSHA)
}

// PublishWaveDigest consolidates failed wave items into one tracking issue.
func (a *Activities) PublishWaveDigest(ctx context.Context, req DigestRequest) (string, error) {
	if a.Digest == nil {
		return "", nil
	}
	return a.Digest.PublishWaveDigest(ctx, req)
}

// RecordAudit persists a zero-snippet provenance audit record.
func (a *Activities) RecordAudit(ctx context.Context, rec AuditRecord) error {
	if a.Auditor != nil {
		if err := a.Auditor.Archive(ctx, rec); err != nil {
			return err
		}
	}
	if a.OnAudit != nil {
		a.OnAudit(rec)
	}
	return nil
}

// RecordTraceEvent appends an action transition event when a TraceSink is configured.
func (a *Activities) RecordTraceEvent(ctx context.Context, ev converge.TraceEvent) error {
	if a.TraceSink == nil {
		return nil
	}
	return a.TraceSink.Record(ctx, ev)
}
