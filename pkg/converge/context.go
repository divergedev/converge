package converge

import "context"

// DefaultContextDir is the default read-only directory injected into staged repository tarballs.
const DefaultContextDir = ".converge-context"

// ContextFile represents a single read-only repository context artifact injected into a sandbox.
type ContextFile struct {
	RelPath string `json:"relPath"`
	Data    []byte `json:"data"`
}

// ContextManifestEntry records byte, token, and integrity metadata for one staged context file.
type ContextManifestEntry struct {
	Path         string `json:"path"`
	Bytes        int    `json:"bytes"`
	ApproxTokens int    `json:"approxTokens"`
	SHA256       string `json:"sha256"`
	Source       string `json:"source,omitempty"`
}

// RepoContextRequest identifies the repository snapshot for which context should be built.
type RepoContextRequest struct {
	RunID         string   `json:"runId,omitempty"`
	RepoPath      string   `json:"repoPath"`
	BaseSHA       string   `json:"baseSha,omitempty"`
	DataRegion    string   `json:"dataRegion,omitempty"`
	Team          string   `json:"team,omitempty"`
	TenantID      string   `json:"tenantId,omitempty"`
	IntentSummary string   `json:"intentSummary,omitempty"`
	SeedPaths     []string `json:"seedPaths,omitempty"`
	MaxBytes      int      `json:"maxBytes,omitempty"`
}

// RepoContextBundle holds staged context files, planner summaries, and provenance metadata.
type RepoContextBundle struct {
	ContextDir     string            `json:"contextDir,omitempty"`
	Files          []ContextFile     `json:"files,omitempty"`
	SkillRules     []string          `json:"skillRules,omitempty"`
	PlannerSummary string            `json:"plannerSummary,omitempty"`
	PromptPreamble string            `json:"promptPreamble,omitempty"`
	Provenance     map[string]string `json:"provenance,omitempty"`
}

// RepoContextProvider supplies prebuilt repository context for sandbox staging and planning.
type RepoContextProvider interface {
	BuildRepoContext(ctx context.Context, req RepoContextRequest) (RepoContextBundle, error)
}

// SkillRulesProvider resolves repository-scoped governance or skill rules for pre-push evaluation.
type SkillRulesProvider interface {
	ResolveSkillRules(ctx context.Context, repoPath string) ([]string, error)
}
