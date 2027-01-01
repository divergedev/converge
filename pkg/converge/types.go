package converge

import (
	"fmt"
	"strings"
)

// AutonomyTier classifies the blast radius and autonomy fence for a WorkOrder.
type AutonomyTier int

const (
	AutonomyTierUnspecified AutonomyTier = iota
	AutonomyTier0Automated
	AutonomyTier1Scoped
	AutonomyTier2MultiRepo
	AutonomyTier3HighAssurance
)

// Priority sets preemption order for short-lived RepoWriteLease queues.
type Priority int

const (
	PriorityUnspecified Priority = iota
	PriorityP0Security
	PriorityP1Fleet
	PriorityP2Product
	PriorityP3Backlog
)

// ProofStatus captures the outcome of a single acceptance criterion verification.
type ProofStatus string

const (
	ProofProven    ProofStatus = "PROVEN"
	ProofNotProven ProofStatus = "NOT_PROVEN"
	ProofFailed    ProofStatus = "FAILED"
)

// ReviewVerdict represents an independent judge decision for a change request head SHA.
type ReviewVerdict string

const (
	VerdictNone             ReviewVerdict = "NONE"
	VerdictApproved         ReviewVerdict = "APPROVED"
	VerdictChangesRequested ReviewVerdict = "CHANGES_REQUESTED"
	VerdictNeedsHuman       ReviewVerdict = "NEEDS_HUMAN"
	VerdictIncomplete       ReviewVerdict = "INCOMPLETE"
)

// VerificationHint is the closed enum of additional verification actions an
// independent reviewer may request on a change.
type VerificationHint string

const (
	VerificationHintNone            VerificationHint = ""
	VerificationHintNoneExplicit    VerificationHint = "none"
	VerificationHintUnitTest        VerificationHint = "unit_test"
	VerificationHintIntegrationTest VerificationHint = "integration_test"
	VerificationHintManualReview    VerificationHint = "manual_review"
)

// ChangeOrigin identifies whether a change request was created by Converge or adopted externally.
type ChangeOrigin string

const (
	OriginFactory  ChangeOrigin = "factory"
	OriginExternal ChangeOrigin = "external"
)

// ExternalAuthorRule classifies an allowed external automation author and whether
// its edits are treated as deterministic (vs. requiring Policy.AllowLLMAutoMerge).
type ExternalAuthorRule struct {
	Username         string   `json:"username"`
	CommitEmails     []string `json:"commitEmails,omitempty" yaml:"commit_emails,omitempty"`
	DeterministicBot bool     `json:"deterministicBot"`
}

// RepoPolicy defines per-repository automation and merge thresholds resolved via PolicyLoader.
type RepoPolicy struct {
	RepoPath                      string
	Team                          string
	HighAssuranceExcluded         bool
	AllowAutoMerge                bool
	AllowLLMAutoMerge             bool
	MinConfidence                 int
	SandboxPreverifyCmd           string
	AutoEscalateOnStuck           bool
	ArchiveMode                   string // "" | "linear" | "explore_then_refine" | "criterion_repair"
	MaxParallelBuilders           int
	AllowExternalAutoMerge        bool
	AllowExternalVerifyOnly       bool
	ExternalShadowMode            bool
	AllowedExternalAuthors        []ExternalAuthorRule
	RequiredCriteria              []string
	ExternalRequiredCriteria      []string
	ExternalManagedLabel          string
	ExternalEscalationLabelPrefix string
}

// NormalizedReasonHumanMergeReady is the low-cardinality escalation reason emitted when
// all proofs, CI checks, and review gates passed and only a human approval/merge remains.
const NormalizedReasonHumanMergeReady = "human_merge_ready"

// NormalizeEscalationReason maps arbitrary reason codes into a bounded low-cardinality
// token safe for Prometheus metric labels and routing rules.
func NormalizeEscalationReason(reasonCode string) string {
	r := strings.ToLower(strings.TrimSpace(reasonCode))
	switch {
	case r == NormalizedReasonHumanMergeReady || strings.HasPrefix(r, NormalizedReasonHumanMergeReady+":"):
		return NormalizedReasonHumanMergeReady
	case r == "ci_failed" || r == "ci_failed_human_takeover":
		return "ci_failed"
	case r == "ci_timeout":
		return "ci_timeout"
	case r == "not_mergeable:not_approved" || strings.HasPrefix(r, "approve_failed"):
		return "not_approved"
	case strings.HasPrefix(r, "not_mergeable:"):
		return "not_mergeable"
	case r == "touched_protected_paths":
		return "protected_path"
	case r == "rebase_conflict":
		return "rebase_conflict"
	case r == "unproven_criterion:ci_monotonic":
		return "ci_monotonic"
	case r == "unproven_criterion:supply_chain_cooldown":
		return "cooldown"
	case strings.HasPrefix(r, "unproven_criterion:"):
		return "unproven"
	case strings.HasPrefix(r, "confidence_below_threshold"):
		return "low_confidence"
	case r == "human_review_required":
		return "human_review"
	case r == "auto_merge_paused" || r == "factory_paused":
		return "paused"
	case r == "prerequisite_mr_pending":
		return "prerequisite_pending"
	default:
		return "other"
	}
}

// EscalationReasonLabel returns the forge label for an escalation reason under prefix
// (for example, "converge::ci-failed"). An empty prefix disables labeling.
func EscalationReasonLabel(prefix, reasonCode string) string {
	p := strings.TrimSpace(prefix)
	if p == "" {
		return ""
	}
	switch NormalizeEscalationReason(reasonCode) {
	case NormalizedReasonHumanMergeReady:
		return p + "human-merge-ready"
	case "ci_failed":
		return p + "ci-failed"
	case "ci_timeout":
		return p + "ci-timeout"
	case "not_approved":
		return p + "needs-approval"
	case "not_mergeable":
		return p + "not-mergeable"
	case "protected_path":
		return p + "protected-path"
	case "rebase_conflict":
		return p + "rebase-conflict"
	case "ci_monotonic":
		return p + "ci-monotonic"
	case "cooldown":
		return p + "cooldown"
	case "unproven":
		return p + "unproven"
	case "low_confidence":
		return p + "low-confidence"
	case "human_review":
		return p + "human-review"
	case "paused":
		return p + "paused"
	case "prerequisite_pending":
		return p + "deferred"
	default:
		return p + "escalated"
	}
}

// IsHumanGateReason reports whether reasonCode represents a policy or forge human-approval
// gate rather than a CI, proof, or rebase failure. Returns false when proofsVerified is false.
func IsHumanGateReason(reasonCode string, proofsVerified bool) bool {
	if !proofsVerified {
		return false
	}
	r := strings.ToLower(strings.TrimSpace(reasonCode))
	if r == NormalizedReasonHumanMergeReady || strings.HasPrefix(r, NormalizedReasonHumanMergeReady+":") {
		return true
	}
	switch r {
	case "not_mergeable:not_approved",
		"human_review_required",
		"high_assurance_excluded",
		"touched_protected_paths",
		"auto_merge_disabled_by_policy",
		"effective_tier_not_tier0",
		"verify_only_policy",
		"shadow_would_auto_merge":
		return true
	default:
		return false
	}
}

// ValidateSandboxPreverifyCmd enforces that an optional in-sandbox pre-verify command
// contains only simple hermetic unit/static checks from a strict allowlist with zero
// network, shell redirection, subshell, backgrounding, or path-qualified binaries.
func ValidateSandboxPreverifyCmd(cmd string) error {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return nil
	}
	for _, tok := range []string{";", "|", "$(", "`", "\n", "\r", ">", "<"} {
		if strings.Contains(trimmed, tok) {
			return fmt.Errorf("sandbox preverify command contains forbidden token %q", tok)
		}
	}
	segments := strings.Split(trimmed, "&&")
	for _, seg := range segments {
		s := strings.TrimSpace(seg)
		if s == "" {
			return fmt.Errorf("sandbox preverify command contains empty segment in %q", cmd)
		}
		if strings.Contains(s, "&") {
			return fmt.Errorf("sandbox preverify command contains forbidden token %q", "&")
		}
		fields := strings.Fields(s)
		bin := fields[0]
		if strings.ContainsAny(bin, `/\`) {
			return fmt.Errorf("sandbox preverify command binary %q must be a bare allowlisted command name", bin)
		}
		switch bin {
		case "go":
			if len(fields) < 2 {
				return fmt.Errorf("sandbox preverify command %q requires an allowlisted subcommand", bin)
			}
			switch fields[1] {
			case "test", "vet", "build":
			default:
				return fmt.Errorf("sandbox preverify command %q subcommand %q is not allowlisted", bin, fields[1])
			}
			if err := validateGoPreverifyFlags(fields[2:]); err != nil {
				return err
			}
		case "golangci-lint", "govulncheck", "gosec", "staticcheck", "workflowcheck",
			"tsc", "eslint", "prettier", "vitest", "jest", "pytest", "ruff", "mypy":
		case "buf":
			if len(fields) < 2 {
				return fmt.Errorf("sandbox preverify command %q requires an allowlisted subcommand", bin)
			}
			switch fields[1] {
			case "lint", "build", "breaking", "format":
			default:
				return fmt.Errorf("sandbox preverify command %q subcommand %q is not allowlisted", bin, fields[1])
			}
		case "pnpm", "npm", "yarn":
			if len(fields) < 2 {
				return fmt.Errorf("sandbox preverify command %q requires an allowlisted subcommand", bin)
			}
			sub := fields[1]
			if sub == "run" {
				if len(fields) < 3 {
					return fmt.Errorf("sandbox preverify command %q run requires an allowlisted script", bin)
				}
				sub = fields[2]
			}
			switch sub {
			case "test", "lint", "typecheck", "build", "check":
			default:
				return fmt.Errorf("sandbox preverify command %q target %q is not allowlisted", bin, sub)
			}
		case "cargo":
			if len(fields) < 2 {
				return fmt.Errorf("sandbox preverify command %q requires an allowlisted subcommand", bin)
			}
			switch fields[1] {
			case "test", "check", "clippy", "fmt":
			default:
				return fmt.Errorf("sandbox preverify command %q subcommand %q is not allowlisted", bin, fields[1])
			}
		default:
			return fmt.Errorf("sandbox preverify command %q is not allowlisted", bin)
		}
	}
	return nil
}

func validateGoPreverifyFlags(args []string) error {
	forbidden := map[string]struct{}{
		"exec":       {},
		"toolexec":   {},
		"vettool":    {},
		"ldflags":    {},
		"gccgoflags": {},
		"extld":      {},
		"extldflags": {},
		"overlay":    {},
		"modfile":    {},
		"pkgdir":     {},
	}
	for _, raw := range args {
		tok := strings.Trim(strings.TrimSpace(raw), `"'`)
		if tok == "" {
			continue
		}
		lower := strings.ToLower(tok)
		if !strings.HasPrefix(lower, "-") {
			continue
		}
		name := strings.TrimLeft(lower, "-")
		if eq := strings.IndexByte(name, '='); eq >= 0 {
			name = name[:eq]
		}
		if _, banned := forbidden[name]; banned {
			return fmt.Errorf("sandbox preverify go flag %q is forbidden", raw)
		}
	}
	return nil
}

// WorkOrderKind classifies the intent category of a WorkOrder.
type WorkOrderKind string

const (
	WorkOrderKindUnspecified         WorkOrderKind = ""
	WorkOrderKindCVEFix              WorkOrderKind = "cve_fix"
	WorkOrderKindDependencyFix       WorkOrderKind = "dependency_fix"
	WorkOrderKindFleetBump           WorkOrderKind = "fleet_bump"
	WorkOrderKindTicket              WorkOrderKind = "ticket"
	WorkOrderKindContractPropagation WorkOrderKind = "contract_propagation"
	WorkOrderKindAlertRepro          WorkOrderKind = "alert_repro"
	WorkOrderKindReviewFixup         WorkOrderKind = "review_fixup"
	WorkOrderKindFlakeQuarantine     WorkOrderKind = "flake_quarantine"
)

// IsValid reports whether k is unspecified or one of the defined WorkOrderKind values.
func (k WorkOrderKind) IsValid() bool {
	switch k {
	case WorkOrderKindUnspecified,
		WorkOrderKindCVEFix,
		WorkOrderKindDependencyFix,
		WorkOrderKindFleetBump,
		WorkOrderKindTicket,
		WorkOrderKindContractPropagation,
		WorkOrderKindAlertRepro,
		WorkOrderKindReviewFixup,
		WorkOrderKindFlakeQuarantine:
		return true
	default:
		return false
	}
}

// AllowsAutoMerge reports whether work orders of kind k are eligible for auto-merge.
// Alert reproductions, review fixups, flake quarantines, and unknown kinds require human review.
func (k WorkOrderKind) AllowsAutoMerge() bool {
	switch k {
	case WorkOrderKindUnspecified,
		WorkOrderKindCVEFix,
		WorkOrderKindDependencyFix,
		WorkOrderKindFleetBump,
		WorkOrderKindTicket,
		WorkOrderKindContractPropagation:
		return true
	default:
		return false
	}
}

// WorkOrder describes a bounded, scrubbed unit of autonomous engineering work.
type WorkOrder struct {
	RunID             string
	Kind              WorkOrderKind
	Tier              AutonomyTier
	Priority          Priority
	Team              string
	Driver            string
	SourceRef         string
	TargetRepos       []string
	IntentSummary     string
	BudgetCentsUSD    int
	MaxRepairAttempts int
	AllowAutoMerge    bool
	DataRegion        string
	Environment       string
	TenantID          string
	MissionID         string
}

// CriterionProof records evidence for one acceptance criterion.
type CriterionProof struct {
	CriterionID string
	ProofKind   string
	Status      ProofStatus
	Summary     string
	Command     string
	ArtifactURI string
	SHA256      string
}

// ProofBundle binds verified execution evidence to exact Git commit SHAs.
type ProofBundle struct {
	RepoPath              string
	Origin                ChangeOrigin
	BaseSHA               string
	MainBaseSHA           string
	HeadSHA               string
	CISourceSHA           string
	CodemodOnly           bool
	TouchedProtectedPaths bool
	CommitAuthors         []string
	Results               []CriterionProof
	SpendCentsUSD         int
	DataRegion            string
	ExternalLLMRepaired   bool
}

// ReviewDecision captures the independent judge outcome for a change request head.
type ReviewDecision struct {
	Verdict          ReviewVerdict
	ApprovedSHA      string
	AuthorActor      string
	ApproverActor    string
	MergeConfidence  int
	TruncatedDiff    bool
	VerificationHint VerificationHint
	VerdictSeq       int64
	IdempotencyKey   string
}

// MergeState reflects a live VCS API read performed immediately before atomic merge.
type MergeState struct {
	ChangeHeadSHA   string
	CISourceSHA     string
	LiveMainHeadSHA string
}

// AutoMergeInput supplies all verified facts required by EvaluateAutoMerge.
type AutoMergeInput struct {
	EffectiveTier AutonomyTier
	Policy        RepoPolicy
	Order         WorkOrder
	Proof         ProofBundle
	Review        ReviewDecision
	LiveChange    MergeState
}

// MergeDecision is the deterministic result of EvaluateAutoMerge.
type MergeDecision struct {
	Allowed bool
	Reason  string
}

// EvaluateProofsVerified checks whether all deterministic proof, review, confidence,
// and SHA-alignment preconditions pass independently of merge-policy gates (such as
// HighAssuranceExcluded, AllowExternalAutoMerge, or main branch drift).
func EvaluateProofsVerified(in AutoMergeInput) bool {
	if in.Policy.MinConfidence <= 0 {
		return false
	}
	if len(in.Proof.Results) == 0 {
		return false
	}
	proven := make(map[string]struct{}, len(in.Proof.Results))
	for _, r := range in.Proof.Results {
		if r.Status != ProofProven {
			return false
		}
		proven[strings.TrimSpace(r.CriterionID)] = struct{}{}
	}
	if !hasAllRequiredCriteria(proven, in.Policy.RequiredCriteria) {
		return false
	}
	if in.Proof.Origin == OriginExternal && !hasAllRequiredCriteria(proven, in.Policy.ExternalRequiredCriteria) {
		return false
	}
	if in.Review.Verdict != VerdictApproved {
		return false
	}
	if in.Review.AuthorActor != "" && in.Review.AuthorActor == in.Review.ApproverActor {
		return false
	}
	if in.Review.TruncatedDiff {
		return false
	}
	if in.Review.MergeConfidence < in.Policy.MinConfidence {
		return false
	}
	if in.Proof.HeadSHA == "" ||
		in.Proof.HeadSHA != in.LiveChange.ChangeHeadSHA ||
		in.Proof.HeadSHA != in.LiveChange.CISourceSHA ||
		in.Proof.HeadSHA != in.Proof.CISourceSHA ||
		in.Proof.HeadSHA != in.Review.ApprovedSHA {
		return false
	}
	return true
}

// EvaluateAutoMerge enforces the formal auto-merge safety fence proven in
// specs/tla/FactoryControlPlane.tla. Every check must pass on live VCS state
// immediately prior to an atomic SHA-pinned merge.
func EvaluateAutoMerge(in AutoMergeInput) MergeDecision {
	if in.EffectiveTier != AutonomyTier0Automated {
		return MergeDecision{Reason: "effective_tier_not_tier0"}
	}
	if in.Policy.HighAssuranceExcluded {
		return MergeDecision{Reason: "high_assurance_excluded"}
	}
	if in.Order.Kind != WorkOrderKindUnspecified {
		if !in.Order.Kind.IsValid() {
			return MergeDecision{Reason: "invalid_work_order_kind"}
		}
		if !in.Order.Kind.AllowsAutoMerge() {
			return MergeDecision{Reason: "work_order_kind_disallows_automerge"}
		}
	}
	if !in.Order.AllowAutoMerge {
		return MergeDecision{Reason: "auto_merge_disabled_by_policy"}
	}
	if in.Proof.Origin != OriginExternal && !in.Policy.AllowAutoMerge {
		return MergeDecision{Reason: "auto_merge_disabled_by_policy"}
	}
	if in.Policy.MinConfidence <= 0 {
		return MergeDecision{Reason: "min_confidence_unconfigured"}
	}
	if in.Proof.Origin == OriginExternal {
		if in.Proof.ExternalLLMRepaired {
			return MergeDecision{Reason: "external_llm_repaired_requires_human_review"}
		}
		if !in.Policy.AllowExternalAutoMerge {
			if in.Policy.AllowExternalVerifyOnly {
				return MergeDecision{Reason: "verify_only_policy"}
			}
			return MergeDecision{Reason: "external_auto_merge_disabled"}
		}
		if in.Policy.ExternalShadowMode {
			return MergeDecision{Reason: "shadow_mode"}
		}
		if len(in.Proof.CommitAuthors) == 0 {
			return MergeDecision{Reason: "missing_commit_authors"}
		}
		allDeterministic := true
		for _, rawAuthor := range in.Proof.CommitAuthors {
			author := strings.TrimSpace(rawAuthor)
			rule, ok := matchExternalAuthor(author, in.Policy.AllowedExternalAuthors)
			if !ok {
				return MergeDecision{Reason: "disallowed_external_author"}
			}
			if !rule.DeterministicBot {
				allDeterministic = false
			}
		}
		if !allDeterministic && !in.Proof.CodemodOnly && !in.Policy.AllowLLMAutoMerge {
			return MergeDecision{Reason: "llm_edits_require_human_review"}
		}
	} else if !in.Proof.CodemodOnly && !in.Policy.AllowLLMAutoMerge {
		return MergeDecision{Reason: "llm_edits_require_human_review"}
	}
	if in.Proof.TouchedProtectedPaths {
		return MergeDecision{Reason: "touched_protected_paths"}
	}
	if len(in.Proof.Results) == 0 {
		return MergeDecision{Reason: "missing_proof_results"}
	}
	proven := make(map[string]struct{}, len(in.Proof.Results))
	for _, r := range in.Proof.Results {
		if r.Status != ProofProven {
			return MergeDecision{Reason: fmt.Sprintf("unproven_criterion:%s", r.CriterionID)}
		}
		proven[strings.TrimSpace(r.CriterionID)] = struct{}{}
	}
	if !hasAllRequiredCriteria(proven, in.Policy.RequiredCriteria) {
		return MergeDecision{Reason: "missing_required_criterion"}
	}
	if in.Proof.Origin == OriginExternal && !hasAllRequiredCriteria(proven, in.Policy.ExternalRequiredCriteria) {
		return MergeDecision{Reason: "missing_required_criterion"}
	}
	if in.Review.Verdict != VerdictApproved {
		return MergeDecision{Reason: "review_not_approved"}
	}
	if in.Review.AuthorActor != "" && in.Review.AuthorActor == in.Review.ApproverActor {
		return MergeDecision{Reason: "self_approval_forbidden"}
	}
	if in.Review.TruncatedDiff {
		return MergeDecision{Reason: "review_diff_truncated"}
	}
	if in.Review.MergeConfidence < in.Policy.MinConfidence {
		return MergeDecision{Reason: fmt.Sprintf("confidence_below_threshold:%d<%d", in.Review.MergeConfidence, in.Policy.MinConfidence)}
	}
	if in.Proof.HeadSHA == "" ||
		in.Proof.HeadSHA != in.LiveChange.ChangeHeadSHA ||
		in.Proof.HeadSHA != in.LiveChange.CISourceSHA ||
		in.Proof.HeadSHA != in.Proof.CISourceSHA ||
		in.Proof.HeadSHA != in.Review.ApprovedSHA {
		return MergeDecision{Reason: "sha_mismatch_across_change_ci_or_review"}
	}
	if in.Proof.MainBaseSHA == "" || in.Proof.MainBaseSHA != in.LiveChange.LiveMainHeadSHA {
		return MergeDecision{Reason: "main_branch_drifted"}
	}
	return MergeDecision{Allowed: true, Reason: "allowed"}
}

func matchExternalAuthor(author string, rules []ExternalAuthorRule) (ExternalAuthorRule, bool) {
	if author == "" {
		return ExternalAuthorRule{}, false
	}
	for _, rule := range rules {
		u := strings.TrimSpace(rule.Username)
		if u != "" && strings.EqualFold(u, author) {
			return rule, true
		}
		for _, rawEmail := range rule.CommitEmails {
			email := strings.TrimSpace(rawEmail)
			if email != "" && strings.EqualFold(email, author) {
				return rule, true
			}
		}
	}
	return ExternalAuthorRule{}, false
}

func hasAllRequiredCriteria(proven map[string]struct{}, required []string) bool {
	for _, raw := range required {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, ok := proven[id]; !ok {
			return false
		}
	}
	return true
}

// NormalizeAutoMergeDenialReason validates and normalizes EvaluateAutoMerge denial reasons
// into bounded-cardinality metric labels.
func NormalizeAutoMergeDenialReason(reason string) (string, bool) {
	r := strings.TrimSpace(reason)
	switch r {
	case "effective_tier_not_tier0",
		"high_assurance_excluded",
		"invalid_work_order_kind",
		"work_order_kind_disallows_automerge",
		"auto_merge_disabled_by_policy",
		"min_confidence_unconfigured",
		"llm_edits_require_human_review",
		"touched_protected_paths",
		"missing_proof_results",
		"review_not_approved",
		"self_approval_forbidden",
		"review_diff_truncated",
		"sha_mismatch_across_change_ci_or_review",
		"main_branch_drifted",
		"external_auto_merge_disabled",
		"verify_only_policy",
		"shadow_mode",
		"missing_commit_authors",
		"disallowed_external_author",
		"missing_required_criterion",
		"prerequisite_mr_pending",
		"version_downgrade_detected",
		"external_llm_repaired_requires_human_review":
		return r, true
	}
	switch {
	case strings.HasPrefix(r, "unproven_criterion:"):
		return "unproven_criterion", true
	case strings.HasPrefix(r, "confidence_below_threshold:"):
		return "confidence_below_threshold", true
	case strings.HasPrefix(r, "atomic_merge_failed:"):
		return "atomic_merge_failed", true
	default:
		return "", false
	}
}
