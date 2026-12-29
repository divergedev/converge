package judge

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/inspector"
	"github.com/divergedev/converge/pkg/workflows"
)

const (
	// DefaultMaxDiffBytes bounds the inspected diff size before fail-closed truncation clamping triggers.
	DefaultMaxDiffBytes = 256 * 1024
	// DefaultApproverActor identifies verdicts emitted when Request.ApproverActor is omitted.
	DefaultApproverActor = "converge-judge"
)

// Request supplies the immutable diff and metadata evaluated by an independent judge.
type Request struct {
	RepoPath               string   `json:"repoPath"`
	ChangeID               string   `json:"changeId,omitempty"`
	HeadSHA                string   `json:"headSha"`
	AuthorActor            string   `json:"authorActor"`
	ApproverActor          string   `json:"approverActor"`
	IntentSummary          string   `json:"intentSummary,omitempty"`
	Diff                   []byte   `json:"-"`
	ExtraProtectedPatterns []string `json:"extraProtectedPatterns,omitempty"`
	MaxDiffBytes           int      `json:"maxDiffBytes,omitempty"`
}

// EvaluationResult captures both the structured ReviewDecision and human-readable audit findings.
type EvaluationResult struct {
	Decision       converge.ReviewDecision `json:"decision"`
	ChangedFiles   []string                `json:"changedFiles,omitempty"`
	ProtectedHits  []string                `json:"protectedHits,omitempty"`
	DiffRuleHits   []string                `json:"diffRuleHits,omitempty"`
	Reasons        []string                `json:"reasons,omitempty"`
	TruncatedBytes int                     `json:"truncatedBytes,omitempty"`
}

// Evaluator evaluates an immutable change diff into a deterministic ReviewDecision.
type Evaluator interface {
	Evaluate(ctx context.Context, req Request) (EvaluationResult, error)
}

// RuleBasedEvaluator performs deterministic out-of-band evaluation (non-self-approval,
// non-empty diff, truncation clamping, protected paths, and suppression-comment rules).
type RuleBasedEvaluator struct {
	DiffRules           []converge.DiffContentRule
	DefaultMaxDiffBytes int
}

// Evaluate deterministically scores req without trusting in-sandbox metadata or LLM outputs.
func (e *RuleBasedEvaluator) Evaluate(_ context.Context, req Request) (EvaluationResult, error) {
	headSHA := strings.TrimSpace(req.HeadSHA)
	if headSHA == "" {
		return EvaluationResult{}, errors.New("head SHA must not be empty")
	}

	approver := strings.TrimSpace(req.ApproverActor)
	if approver == "" {
		approver = DefaultApproverActor
	}
	author := strings.TrimSpace(req.AuthorActor)

	maxBytes := req.MaxDiffBytes
	if maxBytes <= 0 && e != nil {
		maxBytes = e.DefaultMaxDiffBytes
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxDiffBytes
	}

	res := EvaluationResult{
		Decision: converge.ReviewDecision{
			Verdict:         converge.VerdictApproved,
			ApprovedSHA:     headSHA,
			AuthorActor:     author,
			ApproverActor:   approver,
			MergeConfidence: 5,
		},
	}

	if author != "" && strings.EqualFold(author, approver) {
		res.Decision.Verdict = converge.VerdictChangesRequested
		res.Decision.MergeConfidence = 1
		res.Reasons = append(res.Reasons, "self_approval_blocked")
	}

	if len(bytes.TrimSpace(req.Diff)) == 0 {
		res.Decision.Verdict = converge.VerdictChangesRequested
		res.Decision.MergeConfidence = 1
		res.Reasons = append(res.Reasons, "empty_diff")
		return res, nil
	}

	if len(req.Diff) > maxBytes {
		res.Decision.TruncatedDiff = true
		res.TruncatedBytes = len(req.Diff) - maxBytes
		if res.Decision.MergeConfidence > 2 {
			res.Decision.MergeConfidence = 2
		}
		res.Decision.Verdict = converge.VerdictChangesRequested
		res.Reasons = append(res.Reasons, "diff_truncated")
	}

	changedFiles, err := inspector.ExtractChangedFilesStrict(req.Diff)
	if err != nil {
		res.Decision.Verdict = converge.VerdictChangesRequested
		res.Decision.MergeConfidence = 1
		res.Reasons = append(res.Reasons, "malformed_diff")
		return res, nil
	}
	res.ChangedFiles = changedFiles
	res.ProtectedHits = converge.CheckProtectedPaths(res.ChangedFiles, req.ExtraProtectedPatterns)
	if len(res.ProtectedHits) > 0 {
		res.Decision.Verdict = converge.VerdictChangesRequested
		res.Decision.MergeConfidence = 1
		res.Reasons = append(res.Reasons, "touched_protected_paths")
	}

	rules := inspector.DefaultDiffContentRules()
	if e != nil && len(e.DiffRules) > 0 {
		rules = e.DiffRules
	}
	contentHits := converge.CheckDiffContent(req.Diff, rules)
	if len(contentHits) > 0 {
		seen := make(map[string]struct{}, len(contentHits))
		for _, h := range contentHits {
			label := h.Rule + ":" + h.File
			if _, ok := seen[label]; ok {
				continue
			}
			seen[label] = struct{}{}
			res.DiffRuleHits = append(res.DiffRuleHits, label)
		}
		res.Decision.Verdict = converge.VerdictChangesRequested
		res.Decision.MergeConfidence = 1
		res.Reasons = append(res.Reasons, "diff_content_rule_violation")
	}

	return res, nil
}

// HTTPModelConfig configures an OpenAI-compatible HTTP independent judge model evaluator.
type HTTPModelConfig struct {
	Endpoint   string
	Model      string
	APIKey     string
	HTTPClient *http.Client
	PreFilter  *RuleBasedEvaluator
}

// HTTPModelEvaluator evaluates diffs first via RuleBasedEvaluator pre-filters and then
// delegates remaining diffs to an external LLM endpoint, failing closed on invalid outputs.
type HTTPModelEvaluator struct {
	endpoint  string
	model     string
	apiKey    string
	client    *http.Client
	preFilter *RuleBasedEvaluator
}

// NewHTTPModelEvaluator validates cfg and returns an HTTPModelEvaluator.
func NewHTTPModelEvaluator(cfg HTTPModelConfig) (*HTTPModelEvaluator, error) {
	endpoint, err := validateHTTPURL(cfg.Endpoint, "model endpoint")
	if err != nil {
		return nil, err
	}
	model := strings.TrimSpace(cfg.Model)
	if model == "" {
		return nil, errors.New("model name must not be empty")
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	pre := cfg.PreFilter
	if pre == nil {
		pre = &RuleBasedEvaluator{}
	}
	return &HTTPModelEvaluator{
		endpoint:  endpoint,
		model:     model,
		apiKey:    strings.TrimSpace(cfg.APIKey),
		client:    hc,
		preFilter: pre,
	}, nil
}

type chatCompletionReq struct {
	Model          string            `json:"model"`
	Temperature    float64           `json:"temperature"`
	ResponseFormat map[string]string `json:"response_format,omitempty"`
	Messages       []chatMessage     `json:"messages"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatCompletionResp struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
}

type modelVerdictPayload struct {
	Verdict         string   `json:"verdict"`
	MergeConfidence int      `json:"mergeConfidence"`
	Reasons         []string `json:"reasons"`
}

// Evaluate runs deterministic pre-filters before querying the configured LLM judge.
func (m *HTTPModelEvaluator) Evaluate(ctx context.Context, req Request) (EvaluationResult, error) {
	pre, err := m.preFilter.Evaluate(ctx, req)
	if err != nil {
		return EvaluationResult{}, err
	}
	if pre.Decision.Verdict != converge.VerdictApproved || pre.Decision.TruncatedDiff {
		return pre, nil
	}

	userPrompt := fmt.Sprintf(
		"Repository: %s\nHeadSHA: %s\nIntent: %s\nChangedFiles: %s\n\nUnifiedDiff:\n%s",
		req.RepoPath,
		pre.Decision.ApprovedSHA,
		req.IntentSummary,
		strings.Join(pre.ChangedFiles, ", "),
		string(req.Diff),
	)
	bodyBytes, err := json.Marshal(chatCompletionReq{
		Model:          m.model,
		Temperature:    0,
		ResponseFormat: map[string]string{"type": "json_object"},
		Messages: []chatMessage{
			{
				Role:    "system",
				Content: `You are an independent software safety reviewer. Respond strictly with JSON: {"verdict":"APPROVED"|"CHANGES_REQUESTED","mergeConfidence":1..5,"reasons":["..."]}.`,
			},
			{
				Role:    "user",
				Content: userPrompt,
			},
		},
	})
	if err != nil {
		return EvaluationResult{}, fmt.Errorf("marshal judge prompt: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, m.endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return EvaluationResult{}, fmt.Errorf("create judge request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if m.apiKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+m.apiKey)
	}

	resp, err := m.client.Do(httpReq)
	if err != nil {
		return EvaluationResult{}, fmt.Errorf("call judge model: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return EvaluationResult{}, fmt.Errorf("read judge response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return EvaluationResult{}, fmt.Errorf("judge model HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}

	var completion chatCompletionResp
	if err := json.Unmarshal(respBytes, &completion); err != nil {
		return EvaluationResult{}, fmt.Errorf("decode judge completion: %w", err)
	}
	if len(completion.Choices) == 0 {
		return EvaluationResult{}, errors.New("judge model returned no choices")
	}

	rawContent := stripJSONFences(completion.Choices[0].Message.Content)
	var verdictPayload modelVerdictPayload
	if err := json.Unmarshal([]byte(rawContent), &verdictPayload); err != nil {
		return EvaluationResult{}, fmt.Errorf("decode judge JSON verdict: %w", err)
	}

	var parsedVerdict converge.ReviewVerdict
	switch strings.ToUpper(strings.TrimSpace(verdictPayload.Verdict)) {
	case string(converge.VerdictApproved):
		parsedVerdict = converge.VerdictApproved
	case string(converge.VerdictChangesRequested):
		parsedVerdict = converge.VerdictChangesRequested
	default:
		return EvaluationResult{}, fmt.Errorf("invalid model verdict %q", verdictPayload.Verdict)
	}
	if verdictPayload.MergeConfidence < 1 || verdictPayload.MergeConfidence > 5 {
		return EvaluationResult{}, fmt.Errorf("invalid model mergeConfidence %d (expected 1..5)", verdictPayload.MergeConfidence)
	}

	pre.Decision.Verdict = parsedVerdict
	pre.Decision.MergeConfidence = verdictPayload.MergeConfidence
	pre.Reasons = append([]string(nil), verdictPayload.Reasons...)
	return pre, nil
}

// PostVerdict delivers an HMAC-SHA256 signed review verdict to /webhooks/converge.
func PostVerdict(ctx context.Context, client *http.Client, webhookURL, secret, workflowID string, decision converge.ReviewDecision) error {
	targetURL, err := validateHTTPURL(webhookURL, "webhook URL")
	if err != nil {
		return err
	}
	if strings.TrimSpace(secret) == "" {
		return errors.New("webhook secret must not be empty")
	}
	if strings.TrimSpace(workflowID) == "" {
		return errors.New("workflowID must not be empty")
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}

	bodyBytes, err := json.Marshal(struct {
		WorkflowID    string                        `json:"workflowId"`
		SignalType    string                        `json:"signalType"`
		ReviewVerdict workflows.ReviewVerdictSignal `json:"reviewVerdict"`
	}{
		WorkflowID:    strings.TrimSpace(workflowID),
		SignalType:    workflows.SignalReviewVerdict,
		ReviewVerdict: workflows.ReviewVerdictSignal{Decision: decision},
	})
	if err != nil {
		return fmt.Errorf("marshal webhook verdict: %w", err)
	}

	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(bodyBytes)
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return fmt.Errorf("create verdict request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Converge-Signature-256", sig)

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("post verdict webhook: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("webhook verdict HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
	}
	return nil
}

func validateHTTPURL(raw, field string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("%s must be a valid HTTP(S) URL", field)
	}
	return trimmed, nil
}

func stripJSONFences(s string) string {
	trimmed := strings.TrimSpace(s)
	if !strings.HasPrefix(trimmed, "```") {
		return trimmed
	}
	if idx := strings.IndexByte(trimmed, '\n'); idx >= 0 {
		trimmed = trimmed[idx+1:]
	}
	trimmed = strings.TrimSuffix(strings.TrimSpace(trimmed), "```")
	return strings.TrimSpace(trimmed)
}
