package converge

import "context"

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
	DurationMS        int64
}

// SandboxExecutor launches isolated sandboxes (e.g. Diverge AgentTask or Kubernetes agent-sandbox).
type SandboxExecutor interface {
	Execute(ctx context.Context, req SandboxRequest) (SandboxResult, error)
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
