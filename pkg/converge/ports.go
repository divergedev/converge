package converge

import (
	"context"
	"errors"
	"time"
)

// VCSProvider abstracts Git hosting mutations, live SHA reads, and atomic SHA-pinned merges
// across pull-request and merge-request platforms (GitHub, GitLab, Gitea/Forgejo, etc.).
type VCSProvider interface {
	GetMainHeadSHA(ctx context.Context, repoPath string) (string, error)
	GetLiveMergeState(ctx context.Context, repoPath string, changeID string) (MergeState, error)
	OpenDraftChange(ctx context.Context, repoPath, branch, title, body string) (changeID string, err error)
	MarkChangeReady(ctx context.Context, repoPath string, changeID string, reviewerIDs []string) error
	AtomicMerge(ctx context.Context, repoPath string, changeID string, expectedHeadSHA string) error
}

// SandboxRequest describes an isolated zero-credential builder or codemod run.
type SandboxRequest struct {
	RunID                   string
	Attempt                 int `json:"attempt,omitempty"`
	DispatchSeq             int `json:"dispatchSeq,omitempty"`
	RepoPath                string
	BaseSHA                 string
	TarballURL              string
	UploadPatchURL          string
	UploadMetaURL           string
	UploadCheckpointURL     string `json:"uploadCheckpointUrl,omitempty"`
	UploadPatchRef          string `json:"uploadPatchRef,omitempty"`
	UploadMetaRef           string `json:"uploadMetaRef,omitempty"`
	UploadCheckpointRef     string `json:"uploadCheckpointRef,omitempty"`
	ProgressSinkURL         string `json:"progressSinkUrl,omitempty"`
	CodemodOnly             bool
	Driver                  string
	Model                   string
	Command                 string
	PoolRef                 string
	PreverifyCmd            string   `json:"preverifyCmd,omitempty"`
	PreverifyMaxIterations  int      `json:"preverifyMaxIterations,omitempty"`
	PreverifyTimeoutSeconds int      `json:"preverifyTimeoutSeconds,omitempty"`
	Priority                Priority `json:"priority,omitempty"`
}

// RebaseResult reports the outcome of a zero-LLM clean rebase against the default branch.
type RebaseResult struct {
	Rebased     bool   `json:"rebased"`
	HasConflict bool   `json:"hasConflict,omitempty"`
	NewHeadSHA  string `json:"newHeadSha,omitempty"`
	NewMainSHA  string `json:"newMainSha,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

// BranchRebaser attempts a conflict-free rebase of a working branch onto the default branch.
type BranchRebaser interface {
	TryCleanRebase(ctx context.Context, repoPath, branch, expectedHeadSHA, targetMainSHA string) (RebaseResult, error)
}

// BranchReplacer atomically replaces an existing bot-owned branch tip guarded by
// expectedHeadSHA when promoting an alternate archived cell under the exclusive
// "PUBLISHING" repo write lease. Implementations running in distroless containers
// should use forge REST APIs (no git CLI required) and must fail closed if
// liveHeadSHA != expectedHeadSHA or if human commits exist.
type BranchReplacer interface {
	ReplaceBranchWithLease(
		ctx context.Context,
		repoPath, branch, expectedHeadSHA, baseSHA string,
		patchURI, patchSHA256 string,
	) (newHeadSHA string, err error)
}

// SandboxResult captures the sandbox execution outcome prior to out-of-band diff inspection.
type SandboxResult struct {
	ExitCode          int
	TerminationReason string
	PatchSHA256       string
	PreviewURL        string
	PatchURI          string
	MetaURI           string
	Checkpointed      bool   `json:"checkpointed,omitempty"`
	CheckpointURI     string `json:"checkpointUri,omitempty"`
	CheckpointSHA256  string `json:"checkpointSha256,omitempty"`
	DurationMS        int64
}

// SandboxExecutor launches isolated sandboxes (e.g. Diverge AgentTask or Kubernetes agent-sandbox).
type SandboxExecutor interface {
	Execute(ctx context.Context, req SandboxRequest) (SandboxResult, error)
}

// SandboxInterrupter is an optional extension to SandboxExecutor that declaratively
// interrupts an active sandbox (e.g. "checkpoint" for graceful wip.patch capture or "terminate").
type SandboxInterrupter interface {
	Interrupt(ctx context.Context, runID string, attempt, dispatchSeq int, mode string) error
}

// BuilderDriver formats CLI invocations and parses structured turn/cache telemetry.
type BuilderDriver interface {
	Name() string
	BuildInvocation(model string, prompt string) []string
}

// PolicyLoader resolves team/repository automation policies and dependency freshness rules.
type PolicyLoader interface {
	ResolveRepoPolicy(ctx context.Context, repoPath string) (RepoPolicy, error)
	ListTargetRepos(ctx context.Context, team string) ([]string, error)
}

// ObjectStore mints short-lived signed URLs for sanitized source tarballs and patch uploads.
type ObjectStore interface {
	MintTarballDownloadURL(ctx context.Context, runID, repoPath, baseSHA string) (string, error)
	MintArtifactUploadURLs(ctx context.Context, runID string) (patchURL, metaURL string, err error)
}

// CheckpointURLMinter is an optional extension to ObjectStore that mints a short-lived
// signed PUT URL for graceful wip.patch checkpoint uploads on sandbox interruption.
type CheckpointURLMinter interface {
	MintCheckpointUploadURL(ctx context.Context, runID string) (checkpointURL string, err error)
}

// ArtifactReferenceResolver is an optional extension to ObjectStore that returns
// canonical, credential-free object keys (e.g. "<prefix>/runs/<runID>/<artifact>")
// independently of temporary upload URLs such as staging proxy routes.
type ArtifactReferenceResolver interface {
	ArtifactObjectRef(runID, artifact string) (string, error)
}

// ParentPatchStager is an optional extension to ObjectStore that prepares a baseline
// workspace tarball at baseSHA with a verified, cumulative parent patch pre-applied
// (re-verifying SHA-256 and PatchInspector guards before staging) without advancing HEAD.
type ParentPatchStager interface {
	MintPatchedTarballDownloadURL(
		ctx context.Context,
		runID, repoPath, baseSHA string,
		parentPatchURI, parentPatchSHA256 string,
	) (tarballURL string, err error)
}

// BudgetManager provisions and cleans up per-run LLM spend budgets and egress nonces.
type BudgetManager interface {
	CreateTaskBudget(ctx context.Context, runID string, cents int) error
	DeleteTaskBudget(ctx context.Context, runID string) error
}

// BudgetRefresher is an optional extension to BudgetManager that rotates egress nonces
// and refreshes budget TTLs while preserving cumulative spend across pause/resume or preempt-steer.
type BudgetRefresher interface {
	RefreshTaskBudget(ctx context.Context, runID string, totalLimitCents int) error
}

// BudgetPauser is an optional extension to BudgetManager that instantaneously pauses
// or resumes outbound LLM egress for a run (HTTP 429 Retry-After: 5).
type BudgetPauser interface {
	SetRunPaused(ctx context.Context, runID string, paused bool) error
}

// VerificationContext supplies bounded metadata and Git SHA references to composable
// proof verifiers without passing raw diffs through Temporal event histories.
type VerificationContext struct {
	RepoPath      string            `json:"repoPath"`
	ChangeID      string            `json:"changeId"`
	Origin        ChangeOrigin      `json:"origin"`
	BaseSHA       string            `json:"baseSha"`
	HeadSHA       string            `json:"headSha"`
	TargetBranch  string            `json:"targetBranch,omitempty"`
	Author        string            `json:"author,omitempty"`
	CommitAuthors []string          `json:"commitAuthors,omitempty"`
	ChangedFiles  []string          `json:"changedFiles,omitempty"`
	Labels        []string          `json:"labels,omitempty"`
	Metadata      map[string]string `json:"metadata,omitempty"`
}

// ProofVerifier evaluates deterministic or supply-chain acceptance criteria for a change head.
type ProofVerifier interface {
	Name() string
	Verify(ctx context.Context, vc VerificationContext) ([]CriterionProof, error)
}

// ScopeExceptionEvaluator permits narrowly scoped, AST-verified exceptions for
// specific protected files without disabling global protected-path enforcement.
type ScopeExceptionEvaluator interface {
	Name() string
	AllowProtectedFile(ctx context.Context, vc VerificationContext, filePath string) (bool, *CriterionProof, error)
}

// SoakVerifier verifies post-merge health in a target environment for a merged commit SHA.
type SoakVerifier interface {
	Name() string
	VerifySoak(ctx context.Context, repoPath, mergedSHA, environment string) (CriterionProof, error)
}

// StickyCommenter updates an existing bot-authored comment containing marker or creates a new one.
type StickyCommenter interface {
	UpsertStickyComment(ctx context.Context, repoPath, changeID, marker, body string) error
}

// LabelAdder appends labels onto an existing pull/merge request without removing existing labels.
type LabelAdder interface {
	AddLabels(ctx context.Context, repoPath, changeID string, labels []string) error
}

// LabelRemover removes specific labels from an existing pull/merge request.
type LabelRemover interface {
	RemoveLabels(ctx context.Context, repoPath, changeID string, labels []string) error
}

// IssueUpserter updates an open issue whose body contains marker or creates a new one.
type IssueUpserter interface {
	UpsertIssue(ctx context.Context, repoPath, marker, title, body string, labels []string) (issueURL string, err error)
}

// ChangeApprover submits an approval bound to headSHA on a pull/merge request.
type ChangeApprover interface {
	ApproveChange(ctx context.Context, repoPath, changeID, headSHA string) error
}

// MergeReadinessPoller waits until a change request reports mergeable state or timeout elapses.
type MergeReadinessPoller interface {
	WaitMergeable(ctx context.Context, repoPath, changeID, expectedHeadSHA string, timeout time.Duration) (bool, string, error)
}

// CASRebaser triggers a server-side rebase guarded by expectedHeadSHA.
type CASRebaser interface {
	RebaseChangeWithCAS(ctx context.Context, repoPath, changeID, expectedHeadSHA string) (RebaseResult, error)
}

// ErrBlobNotFound indicates that the requested file does not exist at the specified Git ref.
var ErrBlobNotFound = errors.New("blob not found")

// BlobReader reads raw file contents at a specific Git ref from the VCS forge.
// Implementations must wrap or return ErrBlobNotFound when the requested file does
// not exist at the ref so callers can distinguish absent files from transient,
// authentication, or server failures.
type BlobReader interface {
	GetFileAtRef(ctx context.Context, repoPath, ref, filePath string) ([]byte, error)
}

// RevertCreator opens a revert merge/pull request targeting targetBranch.
type RevertCreator interface {
	CreateRevertChange(ctx context.Context, repoPath, commitSHA, targetBranch, reason string) (string, error)
}

// ExternalChange describes an open external pull/merge request discovered via forge polling.
type ExternalChange struct {
	RepoPath      string   `json:"repoPath"`
	ChangeID      string   `json:"changeId"`
	Title         string   `json:"title"`
	Description   string   `json:"description,omitempty"`
	SourceBranch  string   `json:"sourceBranch"`
	TargetBranch  string   `json:"targetBranch"`
	HeadSHA       string   `json:"headSha"`
	BaseSHA       string   `json:"baseSha,omitempty"`
	Author        string   `json:"author"`
	CommitAuthors []string `json:"commitAuthors,omitempty"`
	Labels        []string `json:"labels,omitempty"`
	WebURL        string   `json:"webUrl,omitempty"`
	Draft         bool     `json:"draft,omitempty"`
	UpdatedAt     string   `json:"updatedAt,omitempty"`
}

// ExternalChangeEnumerator discovers open external pull/merge requests authored by allowed accounts.
type ExternalChangeEnumerator interface {
	ListOpenExternalChanges(ctx context.Context, groups []string, authors []string) ([]ExternalChange, error)
}

// ExternalChangeDetails carries hydrated metadata for a single external PR/MR without raw diff bytes.
type ExternalChangeDetails struct {
	HeadSHA       string   `json:"headSha,omitempty"`
	BaseSHA       string   `json:"baseSha,omitempty"`
	CommitAuthors []string `json:"commitAuthors,omitempty"`
	ChangedFiles  []string `json:"changedFiles,omitempty"`
}

// ExternalChangeHydrator fetches SHAs, commit authors, and changed file paths for one external PR/MR.
type ExternalChangeHydrator interface {
	HydrateExternalChange(ctx context.Context, repoPath, changeID string) (ExternalChangeDetails, error)
}

// ChangeStateChecker inspects whether a specific PR/MR is still open, merged, or closed.
type ChangeStateChecker interface {
	GetChangeState(ctx context.Context, repoPath, changeID string) (string, error)
}

// ChildTaskRouter overrides the child workflow type name and optional ID prefix
// used when orchestrators dispatch per-repository tasks.
//
// Callers configuring WorkflowType must ensure the replacement workflow accepts
// the same input/result schema and honors the orchestrator's live-control
// signal contract (pause, resume, and abort external signals sent to the
// routed child workflow ID).
type ChildTaskRouter struct {
	WorkflowType string `json:"workflowType,omitempty"`
	IDPrefix     string `json:"idPrefix,omitempty"`
}

// SandboxPoolSelector selects an isolated sandbox pool reference for a repository and base commit.
type SandboxPoolSelector interface {
	SelectPool(ctx context.Context, repoPath, baseSHA string) (string, error)
}

// TeamWIPCapResolver resolves a team-specific maximum open human review WIP cap.
type TeamWIPCapResolver interface {
	ResolveWIPCap(ctx context.Context, team string) (int, error)
}

// TrainStepHookRequest supplies bounded metadata to TrainLifecycleHook callbacks.
type TrainStepHookRequest struct {
	RunID         string   `json:"runId"`
	Team          string   `json:"team,omitempty"`
	RepoPath      string   `json:"repoPath,omitempty"`
	TrainMode     string   `json:"trainMode,omitempty"`
	DependsOn     []string `json:"dependsOn,omitempty"`
	Outcome       string   `json:"outcome,omitempty"`
	ChangeID      string   `json:"changeId,omitempty"`
	HeadSHA       string   `json:"headSha,omitempty"`
	Reason        string   `json:"reason,omitempty"`
	PromptContext string   `json:"promptContext,omitempty"`
	Completed     int      `json:"completed,omitempty"`
	Failed        int      `json:"failed,omitempty"`
	Cancelled     int      `json:"cancelled,omitempty"`
	TotalRepos    int      `json:"totalRepos,omitempty"`
}

// TrainStepHookResult carries optional overrides and context propagation returned by train hooks.
type TrainStepHookResult struct {
	SandboxPoolRef          string `json:"sandboxPoolRef,omitempty"`
	ExtraPromptContext      string `json:"extraPromptContext,omitempty"`
	DownstreamPromptContext string `json:"downstreamPromptContext,omitempty"`
}

// TrainLifecycleHook receives optional lifecycle callbacks during multi-repo train execution.
type TrainLifecycleHook interface {
	BeforeStep(ctx context.Context, req TrainStepHookRequest) (TrainStepHookResult, error)
	AfterStep(ctx context.Context, req TrainStepHookRequest) (TrainStepHookResult, error)
	OnPause(ctx context.Context, req TrainStepHookRequest) error
	OnComplete(ctx context.Context, req TrainStepHookRequest) error
}
