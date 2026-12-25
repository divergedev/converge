package judge

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/divergedev/converge/pkg/dlp"
)

const (
	// DefaultCriticMaxCostCents bounds the default per-evaluation critic budget in cents.
	DefaultCriticMaxCostCents = 5
	// DefaultCriticMaxDiffBytes bounds the default unified diff size sent to a critic evaluator (64 KiB).
	DefaultCriticMaxDiffBytes = 64 * 1024
	// DefaultMaxCriticFeedbackBytes bounds the default formatted advisory feedback block (2 KiB).
	DefaultMaxCriticFeedbackBytes = 2048

	criticFeedbackOpenTag  = "<critic_feedback>"
	criticFeedbackCloseTag = "</critic_feedback>"
	criticRedactedToken    = "[REDACTED_BY_DLP]"
	criticTruncationSuffix = "\n... (truncated)"
)

var (
	// ErrCriticNilEvaluator is returned when CrossFamilyCritic is invoked without an underlying evaluator.
	ErrCriticNilEvaluator = errors.New("critic: evaluator must not be nil")
	// ErrCriticInvalidBudget is returned when a requested or reported critic budget is negative.
	ErrCriticInvalidBudget = errors.New("critic: max cost and reported cost must be non-negative")
	// ErrCriticBudgetExceeded is returned when an evaluator reports cost exceeding MaxCostCents.
	ErrCriticBudgetExceeded = errors.New("critic: reported cost exceeded budget cap")
	// ErrCriticSameModelFamily is returned when builder and critic share the same model family.
	ErrCriticSameModelFamily = errors.New("critic: builder and critic must belong to different model families")
	// ErrCriticUnknownModelFamily is returned when builder or critic model family cannot be determined.
	ErrCriticUnknownModelFamily = errors.New("critic: builder and critic model families must be known")
	// ErrCriticDiffTooLarge is returned when the input diff exceeds the configured byte limit.
	ErrCriticDiffTooLarge = errors.New("critic: diff exceeds maximum allowed bytes")

	criticDelimiterTagRe = regexp.MustCompile(`(?i)<\s*/?\s*critic_feedback\s*>`)
)

// ModelFamily identifies the vendor model family used for builder/critic independence checks.
type ModelFamily string

const (
	ModelFamilyAnthropic ModelFamily = "anthropic"
	ModelFamilyGoogle    ModelFamily = "google"
	ModelFamilyOpenAI    ModelFamily = "openai"
	ModelFamilyMeta      ModelFamily = "meta"
	ModelFamilyDeepSeek  ModelFamily = "deepseek"
	ModelFamilyUnknown   ModelFamily = "unknown"
)

// FamilyOfModel classifies a model identifier into a vendor-neutral ModelFamily.
// Matching is case-insensitive and handles optional provider prefixes (e.g. "anthropic/", "openai/").
// Unrecognized or empty identifiers return ModelFamilyUnknown.
func FamilyOfModel(model string) ModelFamily {
	normalized := strings.ToLower(strings.TrimSpace(model))
	if normalized == "" {
		return ModelFamilyUnknown
	}

	segments := strings.Split(normalized, "/")
	// Check segments from right (model name) to left (provider prefix), matching specific model names first.
	for i := len(segments) - 1; i >= 0; i-- {
		seg := strings.TrimSpace(segments[i])
		if seg == "" {
			continue
		}
		if fam := classifyModelSegment(seg); fam != ModelFamilyUnknown {
			return fam
		}
	}
	return ModelFamilyUnknown
}

func classifyModelSegment(seg string) ModelFamily {
	// Check provider colon prefixes such as "anthropic:claude-..." and model version suffixes like ":0".
	if idx := strings.IndexByte(seg, ':'); idx > 0 {
		prefix := seg[:idx]
		suffix := seg[idx+1:]
		if fam := classifyVendorPrefix(prefix); fam != ModelFamilyUnknown {
			return fam
		}
		if fam := classifyModelBase(prefix); fam != ModelFamilyUnknown {
			return fam
		}
		seg = suffix
	}
	return classifyModelBase(seg)
}

func classifyModelBase(seg string) ModelFamily {
	// Check dot-delimited vendor namespaces such as "anthropic.claude-3-5-sonnet-...".
	if idx := strings.IndexByte(seg, '.'); idx > 0 {
		prefix := seg[:idx]
		if fam := classifyVendorPrefix(prefix); fam != ModelFamilyUnknown {
			return fam
		}
	}
	if fam := classifyVendorPrefix(seg); fam != ModelFamilyUnknown {
		return fam
	}
	switch {
	case strings.HasPrefix(seg, "claude"):
		return ModelFamilyAnthropic
	case strings.HasPrefix(seg, "gemini"), strings.HasPrefix(seg, "gemma"), strings.HasPrefix(seg, "palm"):
		return ModelFamilyGoogle
	case strings.HasPrefix(seg, "gpt"), strings.HasPrefix(seg, "chatgpt"), strings.HasPrefix(seg, "codex"):
		return ModelFamilyOpenAI
	case matchesReasoningSeries(seg, "o1"), matchesReasoningSeries(seg, "o3"), matchesReasoningSeries(seg, "o4"):
		return ModelFamilyOpenAI
	case strings.HasPrefix(seg, "llama"):
		return ModelFamilyMeta
	case strings.HasPrefix(seg, "deepseek"):
		return ModelFamilyDeepSeek
	default:
		return ModelFamilyUnknown
	}
}

func classifyVendorPrefix(prefix string) ModelFamily {
	switch prefix {
	case "anthropic":
		return ModelFamilyAnthropic
	case "google":
		return ModelFamilyGoogle
	case "openai":
		return ModelFamilyOpenAI
	case "meta", "meta-llama":
		return ModelFamilyMeta
	case "deepseek":
		return ModelFamilyDeepSeek
	default:
		return ModelFamilyUnknown
	}
}

func matchesReasoningSeries(seg, series string) bool {
	if seg == series {
		return true
	}
	if !strings.HasPrefix(seg, series) || len(seg) <= len(series) {
		return false
	}
	next := seg[len(series)]
	return next == '-' || next == '.' || next == ':' || next == '_'
}

// CriticFinding captures a single blocking or advisory issue raised by a pre-push adversarial critic.
type CriticFinding struct {
	Severity string `json:"severity"`
	RuleID   string `json:"ruleId,omitempty"`
	File     string `json:"file,omitempty"`
	Line     int    `json:"line,omitempty"`
	Message  string `json:"message"`
}

// CriticRequest supplies diff, model pair, and budget bounds to a CriticEvaluator.
type CriticRequest struct {
	RepoPath         string   `json:"repoPath"`
	BuilderModel     string   `json:"builderModel"`
	CriticModel      string   `json:"criticModel"`
	Diff             []byte   `json:"-"`
	WorkOrderSummary string   `json:"workOrderSummary,omitempty"`
	SkillRules       []string `json:"skillRules,omitempty"`
	MaxCostCents     int      `json:"maxCostCents,omitempty"`
}

// CriticVerdict reports the outcome and cost of one pre-push adversarial critic evaluation.
type CriticVerdict struct {
	Approved         bool            `json:"approved"`
	BlockingFindings []CriticFinding `json:"blockingFindings,omitempty"`
	AdvisoryFindings []CriticFinding `json:"advisoryFindings,omitempty"`
	CostCents        int             `json:"costCents"`
	BuilderFamily    ModelFamily     `json:"builderFamily"`
	CriticFamily     ModelFamily     `json:"criticFamily"`
	CriticModel      string          `json:"criticModel"`
}

// CriticEvaluator evaluates a candidate diff prior to push.
type CriticEvaluator interface {
	Evaluate(ctx context.Context, req CriticRequest) (CriticVerdict, error)
}

// CrossFamilyCriticConfig configures a CrossFamilyCritic wrapper.
type CrossFamilyCriticConfig struct {
	Evaluator              CriticEvaluator
	RequireDifferentFamily *bool
	DLPInspector           dlp.Inspector
	MaxCostCents           int
	MaxDiffBytes           int
}

// CrossFamilyCritic wraps a CriticEvaluator and enforces cross-family independence,
// budget/diff bounds, and fail-closed DLP scrubbing of findings.
// Its zero value fails closed.
type CrossFamilyCritic struct {
	evaluator       CriticEvaluator
	allowSameFamily bool
	dlpInspector    dlp.Inspector
	maxCostCents    int
	maxDiffBytes    int
}

// NewCrossFamilyCritic validates cfg and returns a CrossFamilyCritic.
// RequireDifferentFamily defaults to true when nil, MaxCostCents defaults to 5 cents when 0,
// and MaxDiffBytes defaults to 64 KiB when 0.
func NewCrossFamilyCritic(cfg CrossFamilyCriticConfig) (*CrossFamilyCritic, error) {
	if cfg.Evaluator == nil {
		return nil, ErrCriticNilEvaluator
	}
	if cfg.MaxCostCents < 0 {
		return nil, ErrCriticInvalidBudget
	}
	if cfg.MaxDiffBytes < 0 {
		return nil, errors.New("critic: max diff bytes must be non-negative")
	}

	requireDifferent := true
	if cfg.RequireDifferentFamily != nil {
		requireDifferent = *cfg.RequireDifferentFamily
	}
	maxCost := cfg.MaxCostCents
	if maxCost == 0 {
		maxCost = DefaultCriticMaxCostCents
	}
	maxDiff := cfg.MaxDiffBytes
	if maxDiff == 0 {
		maxDiff = DefaultCriticMaxDiffBytes
	}

	return &CrossFamilyCritic{
		evaluator:       cfg.Evaluator,
		allowSameFamily: !requireDifferent,
		dlpInspector:    cfg.DLPInspector,
		maxCostCents:    maxCost,
		maxDiffBytes:    maxDiff,
	}, nil
}

// RequireDifferentFamily reports whether builder and critic must come from distinct known families.
func (c *CrossFamilyCritic) RequireDifferentFamily() bool {
	if c == nil {
		return true
	}
	return !c.allowSameFamily
}

// Evaluate validates model-family independence, budget, and diff bounds before invoking the
// wrapped evaluator, then enforces verdict budget bounds and fail-closed DLP scrubbing.
func (c *CrossFamilyCritic) Evaluate(ctx context.Context, req CriticRequest) (CriticVerdict, error) {
	if c == nil || c.evaluator == nil {
		return CriticVerdict{}, ErrCriticNilEvaluator
	}
	if req.MaxCostCents < 0 {
		return CriticVerdict{}, ErrCriticInvalidBudget
	}

	maxCost := req.MaxCostCents
	if maxCost == 0 {
		maxCost = c.maxCostCents
		if maxCost <= 0 {
			maxCost = DefaultCriticMaxCostCents
		}
	}
	maxDiff := c.maxDiffBytes
	if maxDiff <= 0 {
		maxDiff = DefaultCriticMaxDiffBytes
	}

	builderFamily := FamilyOfModel(req.BuilderModel)
	criticFamily := FamilyOfModel(req.CriticModel)
	if !c.allowSameFamily {
		if builderFamily == ModelFamilyUnknown || criticFamily == ModelFamilyUnknown {
			return CriticVerdict{}, fmt.Errorf("%w (builder=%s critic=%s)", ErrCriticUnknownModelFamily, builderFamily, criticFamily)
		}
		if builderFamily == criticFamily {
			return CriticVerdict{}, fmt.Errorf("%w (family=%s)", ErrCriticSameModelFamily, builderFamily)
		}
	}

	if len(req.Diff) > maxDiff {
		return CriticVerdict{}, fmt.Errorf("%w (%d > %d)", ErrCriticDiffTooLarge, len(req.Diff), maxDiff)
	}

	forwardReq := req
	forwardReq.MaxCostCents = maxCost

	verdict, err := c.evaluator.Evaluate(ctx, forwardReq)
	if err != nil {
		return CriticVerdict{}, err
	}
	if verdict.CostCents < 0 {
		return CriticVerdict{}, ErrCriticInvalidBudget
	}
	if verdict.CostCents > maxCost {
		return CriticVerdict{}, fmt.Errorf("%w (%d > %d)", ErrCriticBudgetExceeded, verdict.CostCents, maxCost)
	}

	// Pin provenance fields from the validated request rather than trusting evaluator output.
	verdict.BuilderFamily = builderFamily
	verdict.CriticFamily = criticFamily
	verdict.CriticModel = strings.TrimSpace(req.CriticModel)

	// Any blocking finding forces approval false regardless of the evaluator's boolean.
	if len(verdict.BlockingFindings) > 0 {
		verdict.Approved = false
	}

	scrubbedBlocking, err := scrubFindings(ctx, c.dlpInspector, verdict.BlockingFindings)
	if err != nil {
		return CriticVerdict{}, err
	}
	scrubbedAdvisory, err := scrubFindings(ctx, c.dlpInspector, verdict.AdvisoryFindings)
	if err != nil {
		return CriticVerdict{}, err
	}
	verdict.BlockingFindings = scrubbedBlocking
	verdict.AdvisoryFindings = scrubbedAdvisory
	return verdict, nil
}

func scrubFindings(ctx context.Context, extra dlp.Inspector, in []CriticFinding) ([]CriticFinding, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make([]CriticFinding, len(in))
	for i, f := range in {
		sev, err := scrubCriticField(ctx, extra, f.Severity)
		if err != nil {
			return nil, err
		}
		ruleID, err := scrubCriticField(ctx, extra, f.RuleID)
		if err != nil {
			return nil, err
		}
		file, err := scrubCriticField(ctx, extra, f.File)
		if err != nil {
			return nil, err
		}
		msg, err := scrubCriticField(ctx, extra, f.Message)
		if err != nil {
			return nil, err
		}
		out[i] = CriticFinding{
			Severity: sev,
			RuleID:   ruleID,
			File:     file,
			Line:     f.Line,
			Message:  msg,
		}
	}
	return out, nil
}

func scrubCriticField(ctx context.Context, extra dlp.Inspector, raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", nil
	}
	hits, err := dlp.CheckTextWith(ctx, extra, raw)
	if err != nil {
		return "", err
	}
	if len(hits) > 0 {
		return criticRedactedToken, nil
	}
	return raw, nil
}

// FormatCriticFeedback formats a CriticVerdict inside explicit <critic_feedback>...</critic_feedback>
// advisory delimiters, applying fail-closed DLP checks and strictly bounding output to maxBytes
// (defaulting to 2048 bytes when maxBytes <= 0).
func FormatCriticFeedback(verdict CriticVerdict, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxCriticFeedbackBytes
	}

	status := "changes_requested"
	if verdict.Approved && len(verdict.BlockingFindings) == 0 {
		status = "approved"
	}

	builderFam := verdict.BuilderFamily
	if builderFam == "" {
		builderFam = ModelFamilyUnknown
	}
	criticFam := verdict.CriticFamily
	if criticFam == "" {
		criticFam = ModelFamilyUnknown
	}

	lines := make([]string, 0, len(verdict.BlockingFindings)+len(verdict.AdvisoryFindings)+4)
	lines = append(lines, fmt.Sprintf(
		"verdict: %s (builder=%s critic=%s model=%s cost_cents=%d blocking=%d advisory=%d)",
		status,
		sanitizeCriticHeaderToken(string(builderFam)),
		sanitizeCriticHeaderToken(string(criticFam)),
		sanitizeCriticHeaderToken(verdict.CriticModel),
		verdict.CostCents,
		len(verdict.BlockingFindings),
		len(verdict.AdvisoryFindings),
	))

	if len(verdict.BlockingFindings) > 0 {
		lines = append(lines, "blocking:")
		for _, f := range verdict.BlockingFindings {
			lines = append(lines, formatCriticFindingLine(f))
		}
	}
	if len(verdict.AdvisoryFindings) > 0 {
		lines = append(lines, "advisory:")
		for _, f := range verdict.AdvisoryFindings {
			lines = append(lines, formatCriticFindingLine(f))
		}
	}

	body := strings.Join(lines, "\n")
	if hits := dlp.CheckText(body); len(hits) > 0 {
		body = criticRedactedToken
	}

	full := criticFeedbackOpenTag + "\n" + body + "\n" + criticFeedbackCloseTag
	if len(full) <= maxBytes {
		return full
	}

	wrapper := criticFeedbackOpenTag + "\n" + "\n" + criticFeedbackCloseTag
	if maxBytes < len(wrapper) {
		return truncateCriticUTF8(full, maxBytes)
	}
	bodyBudget := maxBytes - len(wrapper)
	cappedBody := capCriticBodyUTF8(body, bodyBudget)
	return criticFeedbackOpenTag + "\n" + cappedBody + "\n" + criticFeedbackCloseTag
}

func formatCriticFindingLine(f CriticFinding) string {
	sev := sanitizeCriticInline(f.Severity)
	if sev == "" {
		sev = "info"
	}
	parts := []string{"- [" + sev + "]"}
	if rule := sanitizeCriticInline(f.RuleID); rule != "" {
		parts = append(parts, "rule="+rule)
	}
	if file := sanitizeCriticInline(f.File); file != "" {
		if f.Line > 0 {
			parts = append(parts, fmt.Sprintf("file=%s:%d", file, f.Line))
		} else {
			parts = append(parts, "file="+file)
		}
	}
	if msg := sanitizeCriticInline(f.Message); msg != "" {
		parts = append(parts, "msg="+msg)
	}
	return strings.Join(parts, " ")
}

func sanitizeCriticHeaderToken(raw string) string {
	cleaned := sanitizeCriticInline(raw)
	if cleaned == "" {
		return "unknown"
	}
	return cleaned
}

func sanitizeCriticInline(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if hits := dlp.CheckText(trimmed); len(hits) > 0 {
		return criticRedactedToken
	}
	noTags := criticDelimiterTagRe.ReplaceAllString(trimmed, "[critic_feedback_tag]")
	var b strings.Builder
	b.Grow(len(noTags))
	for _, r := range noTags {
		if unicode.IsControl(r) {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func capCriticBodyUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= len(criticTruncationSuffix) {
		return truncateCriticUTF8(s, maxBytes)
	}
	head := truncateCriticUTF8(s, maxBytes-len(criticTruncationSuffix))
	if idx := strings.LastIndexByte(head, '\n'); idx > 0 {
		head = head[:idx]
	}
	return head + criticTruncationSuffix
}

func truncateCriticUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
