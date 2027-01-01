package activities

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/temporal"

	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/dlp"
	"github.com/divergedev/converge/pkg/holdout"
	"github.com/divergedev/converge/pkg/index"
	"github.com/divergedev/converge/pkg/residency"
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
	RunID                       string `json:"runId"`
	RepoPath                    string `json:"repoPath"`
	BaseSHA                     string `json:"baseSha"`
	ExpectedHeadSHA             string `json:"expectedHeadSha,omitempty"`
	WorkingBranch               string `json:"workingBranch"`
	PatchURI                    string `json:"patchUri"`
	ExpectedPatchSHA256         string `json:"expectedPatchSha256,omitempty"`
	ParentPatchURI              string `json:"parentPatchUri,omitempty"`
	ExpectedParentPatchSHA256   string `json:"expectedParentPatchSha256,omitempty"`
	ReplaceBranch               bool   `json:"replaceBranch,omitempty"`
	MetaURI                     string   `json:"metaUri"`
	CommitTitle                 string   `json:"commitTitle"`
	HardBlockedPatterns         []string `json:"hardBlockedPatterns,omitempty"`
}

// DiffInspectAndPushResult returns bounded verification facts (never raw patch bytes).
type DiffInspectAndPushResult struct {
	HeadSHA               string   `json:"headSha"`
	TouchedProtectedPaths bool     `json:"touchedProtectedPaths"`
	ProtectedHits         []string `json:"protectedHits,omitempty"`
	DiffRuleHits          []string `json:"diffRuleHits,omitempty"`
	ChangedFilesCount     int      `json:"changedFilesCount"`
	EmptyDiff             bool     `json:"emptyDiff"`
	EffectivePatchURI     string   `json:"effectivePatchUri,omitempty"`
	EffectivePatchSHA256  string   `json:"effectivePatchSha256,omitempty"`
}

// DiffInspector performs out-of-band patch downloading, guard checks, and VCS branch pushing.
type DiffInspector interface {
	InspectAndPush(ctx context.Context, req DiffInspectAndPushRequest) (DiffInspectAndPushResult, error)
}

// DiffCritic evaluates candidate patches out-of-band prior to push.
type DiffCritic interface {
	EvaluateDiff(ctx context.Context, req EvaluateDiffCriticRequest) (EvaluateDiffCriticResult, error)
}

// PatchReader downloads candidate patch diffs out-of-band for pre-push critic evaluation.
type PatchReader interface {
	FetchPatch(ctx context.Context, uri string, maxBytes int64) ([]byte, error)
}

// EvaluateDiffCriticRequest asks the pre-push cross-family critic to review a candidate patch.
type EvaluateDiffCriticRequest struct {
	RunID            string   `json:"runId"`
	RepoPath         string   `json:"repoPath"`
	PatchURI         string   `json:"patchUri"`
	ParentPatchURI   string   `json:"parentPatchUri,omitempty"`
	BuilderModel     string   `json:"builderModel"`
	CriticModel      string   `json:"criticModel,omitempty"`
	WorkOrderSummary string   `json:"workOrderSummary,omitempty"`
	SkillRules       []string `json:"skillRules,omitempty"`
	MaxCostCents     int      `json:"maxCostCents,omitempty"`
	MaxDiffBytes     int      `json:"maxDiffBytes,omitempty"`
}

// EvaluateDiffCriticResult summarizes one pre-push critic verdict without embedding raw diff bytes.
type EvaluateDiffCriticResult struct {
	Skipped       bool   `json:"skipped,omitempty"`
	SkipReason    string `json:"skipReason,omitempty"`
	Approved      bool   `json:"approved"`
	Feedback      string `json:"feedback,omitempty"`
	CostCents     int    `json:"costCents,omitempty"`
	BlockingCount int    `json:"blockingCount,omitempty"`
	AdvisoryCount int    `json:"advisoryCount,omitempty"`
	CriticModel   string `json:"criticModel,omitempty"`
	CriticFamily  string `json:"criticFamily,omitempty"`
}

// HoldoutVerifier executes a SHA-256 pinned out-of-repo holdout oracle bundle
// against a candidate patch in an isolated environment (never mounted in the
// builder sandbox) and returns only sanitized pass/fail feedback.
type HoldoutVerifier interface {
	VerifyHoldout(ctx context.Context, req EvaluateHoldoutRequest) (EvaluateHoldoutResult, error)
}

// HoldoutProgressVerifier is an optional extension to HoldoutVerifier that accepts a
// progress callback wired to activity.RecordHeartbeat during multi-step holdout runs.
type HoldoutProgressVerifier interface {
	VerifyHoldoutWithProgress(ctx context.Context, req EvaluateHoldoutRequest, onProgress func(detail string)) (EvaluateHoldoutResult, error)
}

// PreviewProvisioner manages ephemeral preview environments for post-preview holdout
// verification and tears them down once verification finishes.
type PreviewProvisioner interface {
	EnsurePreview(ctx context.Context, req EnsurePreviewRequest) (EnsurePreviewResult, error)
	DeletePreview(ctx context.Context, name string) error
}

// EnsurePreviewRequest describes the candidate change for ephemeral preview provisioning.
type EnsurePreviewRequest struct {
	RunID     string `json:"runId"`
	Name      string `json:"name,omitempty"`
	RepoPath  string `json:"repoPath"`
	Branch    string `json:"branch"`
	CommitSHA string `json:"commitSha,omitempty"`
	ChangeID  string `json:"changeId,omitempty"`
}

// NormalizePreviewName derives a deterministic DNS-1123 preview name (<= 63 chars) from runID.
func NormalizePreviewName(runID string) string {
	raw := "factory-pg-" + strings.ToLower(strings.TrimSpace(runID))
	var b strings.Builder
	b.Grow(len(raw))
	lastDash := false
	for i := 0; i < len(raw) && b.Len() < 63; i++ {
		c := raw[i]
		isAlnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if isAlnum {
			b.WriteByte(c)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 63 {
		out = strings.TrimRight(out[:63], "-")
	}
	return out
}

// EnsurePreviewResult identifies a provisioned preview environment and its routing header.
type EnsurePreviewResult struct {
	Skipped          bool   `json:"skipped,omitempty"`
	Name             string `json:"name,omitempty"`
	TargetURL        string `json:"targetUrl,omitempty"`
	PreviewEnvHeader string `json:"previewEnvHeader,omitempty"`
}

// EvaluateHoldoutRequest asks an isolated verifier to execute a pinned holdout oracle
// bundle against a candidate patch prior to push or against a deployed preview environment.
type EvaluateHoldoutRequest struct {
	RunID               string `json:"runId"`
	RepoPath            string `json:"repoPath"`
	BaseSHA             string `json:"baseSha,omitempty"`
	PatchURI            string `json:"patchUri,omitempty"`
	ParentPatchURI      string `json:"parentPatchUri,omitempty"`
	HoldoutBundleRef    string `json:"holdoutBundleRef"`
	HoldoutBundleSHA256 string `json:"holdoutBundleSha256"`
	Stage               string `json:"stage,omitempty"`
	TargetURL           string `json:"targetUrl,omitempty"`
	PreviewEnvHeader    string `json:"previewEnvHeader,omitempty"`
	MaxFeedbackBytes    int    `json:"maxFeedbackBytes,omitempty"`
}

// EvaluateHoldoutResult summarizes one isolated holdout oracle execution without leaking
// holdout test source or secrets.
type EvaluateHoldoutResult struct {
	Skipped      bool   `json:"skipped,omitempty"`
	Passed       bool   `json:"passed"`
	Executed     int    `json:"executed,omitempty"`
	Failed       int    `json:"failed,omitempty"`
	Feedback     string `json:"feedback,omitempty"`
	CostCents    int    `json:"costCents,omitempty"`
	BundleSHA256 string `json:"bundleSha256,omitempty"`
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

// TransientCIRetrier detects transient CI runner/clone failures and retries failed jobs once.
type TransientCIRetrier interface {
	RetryTransientCI(ctx context.Context, repoPath, changeID, headSHA string) (bool, error)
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
	Timestamp           time.Time            `json:"timestamp"`
	Order               converge.WorkOrder   `json:"workOrder"`
	Proof               converge.ProofBundle `json:"proofBundle"`
	Outcome             string               `json:"outcome"`
	ChangeID            string               `json:"changeId,omitempty"`
	Reason              string               `json:"reason,omitempty"`
	IntentSummarySHA256 string               `json:"intentSummarySha256,omitempty"`
	ReasonCode          string               `json:"reasonCode,omitempty"`
	DataRegion          string               `json:"dataRegion,omitempty"`
	AuthMode            string               `json:"authMode,omitempty"`
	Actor               string               `json:"actor,omitempty"`
	ExpectedHeadSHA     string               `json:"expectedHeadSha,omitempty"`
	InstructionsSHA256  string               `json:"instructionsSha256,omitempty"`
	GraphSHA256         string               `json:"graphSha256,omitempty"`
	GraphGeneratedAt    time.Time            `json:"graphGeneratedAt,omitempty"`
	GraphStale          bool                 `json:"graphStale,omitempty"`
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
	DiffCritic               DiffCritic
	HoldoutVerifier          HoldoutVerifier
	PreviewProvisioner       PreviewProvisioner
	FlakeDetector            FlakeDetector
	GardenerMRCounter        GardenerMRCounter
	GardenerStatsProvider    GardenerStatsProvider
	SkillRules               converge.SkillRulesProvider
	CheckpointValidator      CheckpointValidator
	Poller                   ChangeStatusPoller
	CIRetrier                TransientCIRetrier
	Rebaser                  converge.BranchRebaser
	Digest                   DigestReporter
	Auditor                  AuditArchiver
	LeaseEnsurer             LeaseEnsurer
	BodyUpdater              ChangeBodyUpdater
	ProofCollector           ProofCollector
	BranchReplacer           converge.BranchReplacer
	TraceSink                converge.TraceSink
	CodeGraph                converge.CodeGraph
	Janitor                  JanitorSweeper
	AuditManifestEmitter     AuditManifestEmitter
	Residency                *residency.Config
	RunIndex                 index.RunIndex
	Stream                   index.StreamBroker
	MissionIndex             index.MissionIndex
	MissionStream            index.MissionStreamBroker
	FailureMemory            index.FailureMemoryStore
	Milestones               MilestoneNotifier
	EscalationDigest         EscalationDigestRunner
	ImmediateEscalation      ImmediateEscalationSender
	AlertResolver            AlertResolver
	SandboxPoolSelector      converge.SandboxPoolSelector
	TeamWIPCapResolver       converge.TeamWIPCapResolver
	TrainLifecycleHook       converge.TrainLifecycleHook
	Verifiers                []converge.ProofVerifier
	ScopeExceptions          []converge.ScopeExceptionEvaluator
	SoakVerifiers            []converge.SoakVerifier
	ShadowOutcomeResolver    func(ctx context.Context, rec index.RunRecord) (humanPositive bool, ok bool, err error)
	OnAudit                  func(rec AuditRecord)
	OnAutoMergeDenial        func(reason string)
	OnSandboxComplete        func(res converge.SandboxResult, err error)
	OnJanitorSweep           func(sweep string, res JanitorSweepResult, err error)
	OnDraftOpened            func(repoPath, changeID, workflowID string)
	OnShadowDecision         func(outcome string)
	OnShadowCalibration      func(classification string)
	OnVerifierOutcome        func(verifier, outcome string, durSec float64)
	OnExternalRunOutcome     func(outcome, reason string)
	OnExternalTriageComplete func(scanned, started, deferred int)
	OnEscalatedReposSnapshot func(counts map[string]int)
	OnDigestDelivery         func(sink, outcome string)
	OnAlertResolution        func(sink, outcome string)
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
	RunID             string `json:"runId"`
	Attempt           int    `json:"attempt,omitempty"`
	DispatchSeq       int    `json:"dispatchSeq,omitempty"`
	RepoPath          string `json:"repoPath"`
	BaseSHA           string `json:"baseSha,omitempty"`
	ParentPatchURI    string `json:"parentPatchUri,omitempty"`
	ParentPatchSHA256 string `json:"parentPatchSha256,omitempty"`
}

// PrepareWorkspaceResult returns short-lived signed object URLs and live main HEAD SHA.
type PrepareWorkspaceResult struct {
	MainBaseSHA      string    `json:"mainBaseSha"`
	BaseSHA          string    `json:"baseSha"`
	TarballURL          string    `json:"tarballUrl"`
	UploadPatchURL      string    `json:"uploadPatchUrl"`
	UploadMetaURL       string    `json:"uploadMetaUrl"`
	UploadCheckpointURL string    `json:"uploadCheckpointUrl,omitempty"`
	UploadPatchRef      string    `json:"uploadPatchRef,omitempty"`
	UploadMetaRef       string    `json:"uploadMetaRef,omitempty"`
	UploadCheckpointRef string    `json:"uploadCheckpointRef,omitempty"`
	GraphSHA256         string    `json:"graphSha256,omitempty"`
	GraphGeneratedAt time.Time `json:"graphGeneratedAt,omitempty"`
	GraphStale       bool      `json:"graphStale,omitempty"`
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
	var tarballURL string
	if parentURI := strings.TrimSpace(req.ParentPatchURI); parentURI != "" {
		stager, ok := a.Store.(converge.ParentPatchStager)
		if !ok {
			return PrepareWorkspaceResult{}, temporal.NewNonRetryableApplicationError("object store does not implement ParentPatchStager", "ERR_UNSUPPORTED", nil)
		}
		tarballURL, err = stager.MintPatchedTarballDownloadURL(ctx, req.RunID, req.RepoPath, baseSHA, parentURI, req.ParentPatchSHA256)
	} else {
		tarballURL, err = a.Store.MintTarballDownloadURL(ctx, req.RunID, req.RepoPath, baseSHA)
	}
	if err != nil {
		return PrepareWorkspaceResult{}, err
	}
	artifactRunID := req.RunID
	if req.Attempt > 1 {
		artifactRunID = fmt.Sprintf("%s-a%d", req.RunID, req.Attempt)
	}
	if req.DispatchSeq > 1 {
		artifactRunID = fmt.Sprintf("%s-g%d", artifactRunID, req.DispatchSeq)
	}
	patchURL, metaURL, err := a.Store.MintArtifactUploadURLs(ctx, artifactRunID)
	if err != nil {
		return PrepareWorkspaceResult{}, err
	}
	res := PrepareWorkspaceResult{
		MainBaseSHA:    mainSHA,
		BaseSHA:        baseSHA,
		TarballURL:     tarballURL,
		UploadPatchURL: patchURL,
		UploadMetaURL:  metaURL,
	}
	if resolver, ok := a.Store.(converge.ArtifactReferenceResolver); ok {
		patchRef, refErr := resolver.ArtifactObjectRef(artifactRunID, "patch.diff")
		if refErr != nil {
			return PrepareWorkspaceResult{}, refErr
		}
		metaRef, refErr := resolver.ArtifactObjectRef(artifactRunID, "meta.json")
		if refErr != nil {
			return PrepareWorkspaceResult{}, refErr
		}
		res.UploadPatchRef = patchRef
		res.UploadMetaRef = metaRef
	}
	if minter, ok := a.Store.(converge.CheckpointURLMinter); ok {
		if chkURL, chkErr := minter.MintCheckpointUploadURL(ctx, artifactRunID); chkErr == nil {
			if resolver, ok := a.Store.(converge.ArtifactReferenceResolver); ok {
				if chkRef, refErr := resolver.ArtifactObjectRef(artifactRunID, "wip.patch"); refErr == nil {
					res.UploadCheckpointURL = chkURL
					res.UploadCheckpointRef = chkRef
				}
			} else {
				res.UploadCheckpointURL = chkURL
			}
		}
	}
	if a.CodeGraph != nil {
		if qRes, qErr := a.CodeGraph.Query(ctx, converge.GraphQuery{
			Kind:  converge.GraphQuerySummary,
			Repo:  req.RepoPath,
			Limit: 1,
		}); qErr == nil && len(qRes.Provenance) > 0 {
			res.GraphSHA256 = strings.TrimSpace(qRes.Provenance["sha256"])
			if rawTS := strings.TrimSpace(qRes.Provenance["generated_at"]); rawTS != "" {
				if parsed, parseErr := time.Parse(time.RFC3339, rawTS); parseErr == nil {
					res.GraphGeneratedAt = parsed.UTC()
				}
			}
			res.GraphStale = strings.EqualFold(strings.TrimSpace(qRes.Provenance["stale"]), "true")
		}
	}
	return res, nil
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

// RefreshTaskBudget rotates the per-run egress nonce and refreshes budget TTL while
// preserving cumulative spend when supported by Budget.
func (a *Activities) RefreshTaskBudget(ctx context.Context, req TaskBudgetRequest) error {
	if a.Budget == nil || req.BudgetCentsUSD <= 0 {
		return nil
	}
	if refresher, ok := a.Budget.(converge.BudgetRefresher); ok {
		return refresher.RefreshTaskBudget(ctx, req.RunID, req.BudgetCentsUSD)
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
	var lastPhase atomic.Value
	execCtx := converge.WithSandboxHeartbeat(ctx, func(phase string) {
		lastPhase.Store(phase)
		safeRecordHeartbeat(ctx, fmt.Sprintf("running sandbox for %s (%s)", req.RepoPath, phase))
	})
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
				phase, _ := lastPhase.Load().(string)
				if phase != "" {
					safeRecordHeartbeat(ctx, fmt.Sprintf("running sandbox for %s (%s)", req.RepoPath, phase))
				} else {
					safeRecordHeartbeat(ctx, fmt.Sprintf("running sandbox for %s", req.RepoPath))
				}
			}
		}
	}()
	res, err := a.Sandbox.Execute(execCtx, req)
	close(stopHB)
	<-hbDone
	finalErr := err
	if finalErr == nil && res.ExitCode != 0 && !res.Checkpointed {
		finalErr = temporal.NewApplicationError(fmt.Sprintf("sandbox exited with code %d", res.ExitCode), "ERR_SANDBOX_EXIT", nil)
	}
	if a.OnSandboxComplete != nil {
		a.OnSandboxComplete(res, finalErr)
	}
	if finalErr != nil {
		return res, finalErr
	}
	return res, nil
}

func safeRecordHeartbeat(ctx context.Context, details ...interface{}) {
	defer func() {
		_ = recover()
	}()
	activity.RecordHeartbeat(ctx, details...)
}

// InterruptSandboxRequest asks an executor supporting SandboxInterrupter to interrupt an active dispatch.
type InterruptSandboxRequest struct {
	RunID       string `json:"runId"`
	Attempt     int    `json:"attempt,omitempty"`
	DispatchSeq int    `json:"dispatchSeq,omitempty"`
	Mode        string `json:"mode"` // checkpoint | terminate
}

// InterruptSandbox sends a declarative interrupt to the active sandbox when supported.
// Returns (false, nil) when the configured SandboxExecutor does not implement SandboxInterrupter.
func (a *Activities) InterruptSandbox(ctx context.Context, req InterruptSandboxRequest) (bool, error) {
	if a.Sandbox == nil {
		return false, nil
	}
	interrupter, ok := a.Sandbox.(converge.SandboxInterrupter)
	if !ok {
		return false, nil
	}
	if err := interrupter.Interrupt(ctx, req.RunID, req.Attempt, req.DispatchSeq, req.Mode); err != nil {
		return true, err
	}
	return true, nil
}

// ValidateCheckpointRequest asks the out-of-band validator to verify a captured wip.patch checkpoint
// before staging it onto a resumed sandbox (never passing raw diff bytes through Temporal history).
type ValidateCheckpointRequest struct {
	RepoPath       string `json:"repoPath"`
	CheckpointURI  string `json:"checkpointUri"`
	ExpectedSHA256 string `json:"expectedSha256"`
}

// ValidateCheckpointResult reports out-of-band validation metadata for a wip.patch checkpoint.
type ValidateCheckpointResult struct {
	Valid        bool     `json:"valid"`
	DiffBytes    int      `json:"diffBytes,omitempty"`
	FilesChanged []string `json:"filesChanged,omitempty"`
	RejectReason string   `json:"rejectReason,omitempty"`
}

// CheckpointValidator fetches and validates a wip.patch checkpoint out-of-band.
type CheckpointValidator interface {
	ValidateCheckpoint(ctx context.Context, req ValidateCheckpointRequest) (ValidateCheckpointResult, error)
}

// ValidateCheckpoint validates a wip.patch artifact out-of-band using CheckpointValidator
// (or Inspector if it also implements CheckpointValidator). Fails closed when unconfigured.
func (a *Activities) ValidateCheckpoint(ctx context.Context, req ValidateCheckpointRequest) (ValidateCheckpointResult, error) {
	v := a.CheckpointValidator
	if v == nil && a.Inspector != nil {
		if iv, ok := a.Inspector.(CheckpointValidator); ok {
			v = iv
		}
	}
	if v == nil {
		return ValidateCheckpointResult{Valid: false, RejectReason: "checkpoint validator not configured"}, nil
	}
	return v.ValidateCheckpoint(ctx, req)
}

// InspectDiffAndPush validates the uploaded patch out-of-band and pushes the verified branch.
func (a *Activities) InspectDiffAndPush(ctx context.Context, req DiffInspectAndPushRequest) (DiffInspectAndPushResult, error) {
	if a.Inspector == nil {
		return DiffInspectAndPushResult{}, temporal.NewNonRetryableApplicationError("diff inspector not configured", "ERR_CONFIG", nil)
	}
	return a.Inspector.InspectAndPush(ctx, req)
}

// EvaluateDiffCritic merges DLP-checked SkillRules and delegates pre-push evaluation
// to the configured DiffCritic. Returns Skipped=true, Approved=true when no DiffCritic
// or patch URI is configured.
func (a *Activities) EvaluateDiffCritic(ctx context.Context, req EvaluateDiffCriticRequest) (EvaluateDiffCriticResult, error) {
	if a == nil || a.DiffCritic == nil || strings.TrimSpace(req.PatchURI) == "" {
		return EvaluateDiffCriticResult{Skipped: true, Approved: true}, nil
	}

	mergedRules := make([]string, 0, len(req.SkillRules))
	seen := make(map[string]struct{}, len(req.SkillRules))
	appendRule := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || len(dlp.CheckText(trimmed)) > 0 {
			return
		}
		if _, dup := seen[trimmed]; dup {
			return
		}
		seen[trimmed] = struct{}{}
		mergedRules = append(mergedRules, trimmed)
	}
	for _, r := range req.SkillRules {
		appendRule(r)
	}
	if a.SkillRules != nil {
		if resolved, resolveErr := a.SkillRules.ResolveSkillRules(ctx, req.RepoPath); resolveErr == nil {
			for _, r := range resolved {
				appendRule(r)
			}
		}
	}
	req.SkillRules = mergedRules
	return a.DiffCritic.EvaluateDiff(ctx, req)
}

// EvaluateHoldout executes a SHA-256 pinned out-of-repo holdout oracle bundle against a
// candidate patch before push or against a deployed preview environment. Fails closed on
// invalid/empty/mismatched bundle digests or when a pinned bundle is requested without a
// configured HoldoutVerifier.
func (a *Activities) EvaluateHoldout(ctx context.Context, req EvaluateHoldoutRequest) (EvaluateHoldoutResult, error) {
	isPostPreview := strings.EqualFold(strings.TrimSpace(req.Stage), "post_preview")
	if strings.TrimSpace(req.HoldoutBundleRef) == "" || (!isPostPreview && strings.TrimSpace(req.PatchURI) == "") {
		return EvaluateHoldoutResult{Skipped: true, Passed: true}, nil
	}
	if err := holdout.ValidateBundleSHA256(req.HoldoutBundleSHA256); err != nil {
		return EvaluateHoldoutResult{}, temporal.NewNonRetryableApplicationError(err.Error(), "HoldoutBundleSHA256Invalid", err)
	}
	if a == nil || a.HoldoutVerifier == nil {
		return EvaluateHoldoutResult{}, temporal.NewNonRetryableApplicationError("holdout verifier is not configured", "HoldoutVerifierUnconfigured", nil)
	}
	if req.MaxFeedbackBytes <= 0 || req.MaxFeedbackBytes > holdout.DefaultMaxSanitizedFeedbackBytes {
		req.MaxFeedbackBytes = holdout.DefaultMaxSanitizedFeedbackBytes
	}

	var (
		res EvaluateHoldoutResult
		err error
	)
	if pv, ok := a.HoldoutVerifier.(HoldoutProgressVerifier); ok {
		res, err = pv.VerifyHoldoutWithProgress(ctx, req, func(detail string) {
			if activity.IsActivity(ctx) {
				activity.RecordHeartbeat(ctx, detail)
			}
		})
	} else {
		res, err = a.HoldoutVerifier.VerifyHoldout(ctx, req)
	}
	if err != nil {
		return EvaluateHoldoutResult{}, err
	}
	if !res.Skipped {
		returnedSHA := strings.TrimSpace(res.BundleSHA256)
		if returnedSHA == "" || !strings.EqualFold(returnedSHA, strings.TrimSpace(req.HoldoutBundleSHA256)) {
			return EvaluateHoldoutResult{}, temporal.NewNonRetryableApplicationError(holdout.ErrBundleSHA256Mismatch.Error(), "HoldoutBundleSHA256Mismatch", holdout.ErrBundleSHA256Mismatch)
		}
	}
	if res.Feedback != "" {
		if len(dlp.CheckText(res.Feedback)) > 0 {
			res.Feedback = "holdout: FAIL feedback_redacted_by_dlp"
		} else {
			res.Feedback = truncateUTF8Bytes(res.Feedback, req.MaxFeedbackBytes)
		}
	}
	return res, nil
}

// EnsurePreview provisions an ephemeral preview environment for post-preview holdout
// verification when a PreviewProvisioner is configured; otherwise returns Skipped.
func (a *Activities) EnsurePreview(ctx context.Context, req EnsurePreviewRequest) (EnsurePreviewResult, error) {
	if a == nil || a.PreviewProvisioner == nil {
		return EnsurePreviewResult{Skipped: true}, nil
	}
	return a.PreviewProvisioner.EnsurePreview(ctx, req)
}

// DeletePreview tears down an ephemeral preview environment provisioned by EnsurePreview.
func (a *Activities) DeletePreview(ctx context.Context, name string) error {
	trimmed := strings.TrimSpace(name)
	if a == nil || a.PreviewProvisioner == nil || trimmed == "" {
		return nil
	}
	return a.PreviewProvisioner.DeletePreview(ctx, trimmed)
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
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

// RetryTransientCIRequest identifies a change whose failed pipeline should be checked
// for transient infrastructure/clone failures.
type RetryTransientCIRequest struct {
	RepoPath string `json:"repoPath"`
	ChangeID string `json:"changeId"`
	HeadSHA  string `json:"headSha,omitempty"`
}

// TryRetryTransientCI retries a failed CI pipeline in place when all failed non-optional
// jobs match known transient infrastructure or remote-clone failures and have not already
// been retried in that pipeline.
func (a *Activities) TryRetryTransientCI(ctx context.Context, req RetryTransientCIRequest) (bool, error) {
	retrier := a.CIRetrier
	if retrier == nil && a.Poller != nil {
		if r, ok := a.Poller.(TransientCIRetrier); ok {
			retrier = r
		}
	}
	if retrier == nil && a.VCS != nil {
		if r, ok := a.VCS.(TransientCIRetrier); ok {
			retrier = r
		}
	}
	if retrier == nil {
		return false, nil
	}
	return retrier.RetryTransientCI(ctx, req.RepoPath, req.ChangeID, req.HeadSHA)
}

// TryCleanRebaseRequest asks a BranchRebaser to rebase a drifted working branch onto main.
type TryCleanRebaseRequest struct {
	RepoPath        string `json:"repoPath"`
	Branch          string `json:"branch"`
	ExpectedHeadSHA string `json:"expectedHeadSha,omitempty"`
	TargetMainSHA   string `json:"targetMainSha,omitempty"`
}

// TryCleanRebase performs a zero-LLM clean rebase against the default branch when Rebaser is configured.
func (a *Activities) TryCleanRebase(ctx context.Context, req TryCleanRebaseRequest) (converge.RebaseResult, error) {
	if a.Rebaser == nil {
		return converge.RebaseResult{Rebased: false, Reason: "rebaser_not_configured"}, nil
	}
	return a.Rebaser.TryCleanRebase(ctx, req.RepoPath, req.Branch, req.ExpectedHeadSHA, req.TargetMainSHA)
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
	if a.OnAutoMergeDenial != nil && rec.Outcome == "ESCALATED" {
		if reason, ok := converge.NormalizeAutoMergeDenialReason(rec.Reason); ok {
			a.OnAutoMergeDenial(reason)
		}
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

// ValidateRepoRegionRequest identifies a repository and its data_region for cell residency enforcement.
type ValidateRepoRegionRequest struct {
	RepoPath   string `json:"repoPath,omitempty"`
	DataRegion string `json:"dataRegion,omitempty"`
}

// ValidateRepoRegion enforces configured cell residency on repository data_region when present.
func (a *Activities) ValidateRepoRegion(_ context.Context, req ValidateRepoRegionRequest) error {
	if a.Residency == nil {
		return nil
	}
	if err := residency.CheckRepoRegion(a.Residency, req.DataRegion); err != nil {
		return temporal.NewNonRetryableApplicationError(err.Error(), "ERR_RESIDENCY", err)
	}
	return nil
}

// UpsertRunSnapshot idempotently projects workflow state into RunIndex (no-op when RunIndex is nil).
func (a *Activities) UpsertRunSnapshot(ctx context.Context, rec index.RunRecord) error {
	if a.RunIndex == nil {
		return nil
	}
	if rec.IntentSummarySHA256 == "" && len(rec.SnapshotJSON) > 0 {
		sum := sha256.Sum256(rec.SnapshotJSON)
		rec.IntentSummarySHA256 = hex.EncodeToString(sum[:])
	}
	return a.RunIndex.UpsertRun(ctx, rec)
}

// AppendRunEventRequest appends a workflow timeline event into RunIndex and notifies StreamBroker.
type AppendRunEventRequest struct {
	WorkflowID  string          `json:"workflowId"`
	EventType   string          `json:"eventType"`
	PayloadJSON json.RawMessage `json:"payloadJson,omitempty"`
}

// AppendRunEvent persists an execution event to RunIndex and publishes to StreamBroker (no-op when RunIndex is nil).
func (a *Activities) AppendRunEvent(ctx context.Context, req AppendRunEventRequest) error {
	if a.RunIndex == nil {
		return nil
	}
	ev, err := a.RunIndex.AppendRunEvent(ctx, req.WorkflowID, req.EventType, req.PayloadJSON)
	if err != nil {
		return err
	}
	if a.Stream != nil {
		_ = a.Stream.Publish(ctx, req.WorkflowID, ev)
	}
	return nil
}

// UpsertMissionSnapshot idempotently projects mission state into MissionIndex (no-op when MissionIndex is nil).
func (a *Activities) UpsertMissionSnapshot(ctx context.Context, rec index.MissionRecord) error {
	if a.MissionIndex == nil {
		return nil
	}
	return a.MissionIndex.UpsertMission(ctx, rec)
}

// AppendMissionEventRequest appends a timeline message to MissionIndex and notifies MissionStreamBroker.
type AppendMissionEventRequest struct {
	MissionID          string          `json:"missionId"`
	Role               string          `json:"role"` // human | planner | system
	Actor              string          `json:"actor"`
	BodyMarkdown       string          `json:"bodyMarkdown"`
	StructuredCardJSON json.RawMessage `json:"structuredCardJson,omitempty"`
}

// AppendMissionEvent persists a mission timeline message and publishes to MissionStreamBroker (no-op when nil).
func (a *Activities) AppendMissionEvent(ctx context.Context, req AppendMissionEventRequest) error {
	if a.MissionIndex == nil {
		return nil
	}
	msg, err := a.MissionIndex.AppendMissionMessage(ctx, index.MissionMessageRecord{
		MissionID:          req.MissionID,
		Role:               req.Role,
		Actor:              req.Actor,
		BodyMarkdown:       req.BodyMarkdown,
		StructuredCardJSON: req.StructuredCardJSON,
	})
	if err != nil {
		return err
	}
	if a.MissionStream != nil {
		_ = a.MissionStream.PublishMission(ctx, req.MissionID, msg)
	}
	return nil
}

// MilestoneStage bounds the lifecycle stages emitted by the 1-way zero-PII MilestoneNotifier.
type MilestoneStage string

const (
	MilestoneStagePlanReady MilestoneStage = "PLAN_READY"
	MilestoneStageEscalated MilestoneStage = "ESCALATED"
	MilestoneStageMerged    MilestoneStage = "MERGED"
	MilestoneStageConverged MilestoneStage = "CONVERGED"
)

// MilestoneEvent is a strict Class B notification payload containing zero free-text PII/PHI.
type MilestoneEvent struct {
	EventID    string         `json:"eventId"`
	MissionID  string         `json:"missionId,omitempty"`
	WorkflowID string         `json:"workflowId,omitempty"`
	RepoPath   string         `json:"repoPath,omitempty"`
	Stage      MilestoneStage `json:"stage"`
	Outcome    string         `json:"outcome,omitempty"`
	DataRegion string         `json:"dataRegion,omitempty"`
	StudioURL  string         `json:"studioUrl,omitempty"`
	ChangeURL  string         `json:"changeUrl,omitempty"`
	OccurredAt time.Time      `json:"occurredAt"`
}

// MilestoneNotifier delivers 1-way zero-PII lifecycle events to external notification sinks.
type MilestoneNotifier interface {
	NotifyMilestone(ctx context.Context, ev MilestoneEvent) error
}

// NotifyMilestone emits a validated zero-PII milestone notification (no-op when Milestones == nil).
func (a *Activities) NotifyMilestone(ctx context.Context, ev MilestoneEvent) error {
	switch ev.Stage {
	case MilestoneStagePlanReady, MilestoneStageEscalated, MilestoneStageMerged, MilestoneStageConverged:
	default:
		return temporal.NewNonRetryableApplicationError(
			fmt.Sprintf("invalid milestone stage %q", ev.Stage),
			"ERR_MILESTONE_INVALID",
			nil,
		)
	}
	if strings.TrimSpace(ev.WorkflowID) == "" && strings.TrimSpace(ev.MissionID) == "" {
		return temporal.NewNonRetryableApplicationError(
			"milestone event requires workflowId or missionId",
			"ERR_MILESTONE_INVALID",
			nil,
		)
	}
	ev.StudioURL = sanitizeMilestoneURL(ev.StudioURL)
	ev.ChangeURL = sanitizeMilestoneURL(ev.ChangeURL)
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = time.Now().UTC()
	}
	if a.Milestones == nil {
		return nil
	}
	return a.Milestones.NotifyMilestone(ctx, ev)
}

func sanitizeMilestoneURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

// ReplaceBranchWithLeaseRequest asks a BranchReplacer to atomically replace a bot-owned
// branch tip under an exclusive PUBLISHING lease when promoting an archived candidate cell.
type ReplaceBranchWithLeaseRequest struct {
	RepoPath        string `json:"repoPath"`
	Branch          string `json:"branch"`
	ExpectedHeadSHA string `json:"expectedHeadSha"`
	BaseSHA         string `json:"baseSha"`
	PatchURI        string `json:"patchUri"`
	PatchSHA256     string `json:"patchSha256"`
}

// ReplaceBranchWithLease delegates to a.BranchReplacer or a.VCS.(converge.BranchReplacer),
// failing closed with non-retryable ERR_UNSUPPORTED if neither is configured.
func (a *Activities) ReplaceBranchWithLease(ctx context.Context, req ReplaceBranchWithLeaseRequest) (string, error) {
	replacer := a.BranchReplacer
	if replacer == nil {
		if r, ok := a.VCS.(converge.BranchReplacer); ok {
			replacer = r
		}
	}
	if replacer == nil {
		return "", temporal.NewNonRetryableApplicationError("branch replacer not configured", "ERR_UNSUPPORTED", nil)
	}
	return replacer.ReplaceBranchWithLease(ctx, req.RepoPath, req.Branch, req.ExpectedHeadSHA, req.BaseSHA, req.PatchURI, req.PatchSHA256)
}

// SelectSandboxPoolRequest identifies the repository and optional base SHA for pool selection.
type SelectSandboxPoolRequest struct {
	RepoPath string `json:"repoPath"`
	BaseSHA  string `json:"baseSha,omitempty"`
}

// SelectSandboxPool resolves an optional sandbox pool reference (returns "" when unconfigured).
func (a *Activities) SelectSandboxPool(ctx context.Context, req SelectSandboxPoolRequest) (string, error) {
	if a.SandboxPoolSelector == nil {
		return "", nil
	}
	return a.SandboxPoolSelector.SelectPool(ctx, req.RepoPath, req.BaseSHA)
}

// ResolveTeamWIPCapRequest scopes dynamic WIP cap resolution by team.
type ResolveTeamWIPCapRequest struct {
	Team string `json:"team"`
}

// ResolveTeamWIPCap resolves an optional team-specific human review WIP cap (returns 0 when unconfigured).
func (a *Activities) ResolveTeamWIPCap(ctx context.Context, req ResolveTeamWIPCapRequest) (int, error) {
	if a.TeamWIPCapResolver == nil {
		return 0, nil
	}
	return a.TeamWIPCapResolver.ResolveWIPCap(ctx, req.Team)
}

// TrainBeforeStep invokes TrainLifecycleHook.BeforeStep (no-op when unconfigured).
func (a *Activities) TrainBeforeStep(ctx context.Context, req converge.TrainStepHookRequest) (converge.TrainStepHookResult, error) {
	if a.TrainLifecycleHook == nil {
		return converge.TrainStepHookResult{}, nil
	}
	return a.TrainLifecycleHook.BeforeStep(ctx, req)
}

// TrainAfterStep invokes TrainLifecycleHook.AfterStep (no-op when unconfigured).
func (a *Activities) TrainAfterStep(ctx context.Context, req converge.TrainStepHookRequest) (converge.TrainStepHookResult, error) {
	if a.TrainLifecycleHook == nil {
		return converge.TrainStepHookResult{}, nil
	}
	return a.TrainLifecycleHook.AfterStep(ctx, req)
}

// TrainOnPause invokes TrainLifecycleHook.OnPause (no-op when unconfigured).
func (a *Activities) TrainOnPause(ctx context.Context, req converge.TrainStepHookRequest) error {
	if a.TrainLifecycleHook == nil {
		return nil
	}
	return a.TrainLifecycleHook.OnPause(ctx, req)
}

// TrainOnComplete invokes TrainLifecycleHook.OnComplete (no-op when unconfigured).
func (a *Activities) TrainOnComplete(ctx context.Context, req converge.TrainStepHookRequest) error {
	if a.TrainLifecycleHook == nil {
		return nil
	}
	return a.TrainLifecycleHook.OnComplete(ctx, req)
}
