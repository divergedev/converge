package vcs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/divergedev/converge/pkg/converge"
)

const (
	defaultCodeownersCacheTTL = 5 * time.Minute
	defaultWIPCap             = 5
)

// CodeownersAuditResult describes whether a repository's GitLab CODEOWNERS and MR approval
// rules allow unattended bot auto-merge without human approval deadlocks.
type CodeownersAuditResult struct {
	RepoPath             string `json:"repoPath"`
	CodeownersPresent    bool   `json:"codeownersPresent"`
	CodeOwnerApprovalReq bool   `json:"codeOwnerApprovalRequired"`
	ApprovalRulesCount   int    `json:"approvalRulesCount"`
	EligibleForAutoMerge bool   `json:"eligibleForAutoMerge"`
	Reason               string `json:"reason,omitempty"`
}

// GitLabCodeownersConfig configures a GitLab CODEOWNERS/approval-rules auditor.
type GitLabCodeownersConfig struct {
	BaseURL       string
	Token         string
	DefaultBranch string
	HTTPClient    *http.Client
}

// GitLabCodeownersAuditor inspects GitLab CODEOWNERS, protected branches, and approval rules.
type GitLabCodeownersAuditor struct {
	baseURL       string
	token         string
	defaultBranch string
	client        *http.Client
}

// NewGitLabCodeownersAuditor constructs a validated GitLabCodeownersAuditor.
func NewGitLabCodeownersAuditor(cfg GitLabCodeownersConfig) (*GitLabCodeownersAuditor, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("auditor BaseURL must be a valid HTTP(S) URL")
	}
	if strings.TrimSpace(cfg.Token) == "" {
		return nil, errors.New("auditor Token is required")
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	branch := strings.TrimSpace(cfg.DefaultBranch)
	if branch == "" {
		branch = "main"
	}
	return &GitLabCodeownersAuditor{
		baseURL:       base,
		token:         strings.TrimSpace(cfg.Token),
		defaultBranch: branch,
		client:        hc,
	}, nil
}

// AuditRepo inspects CODEOWNERS, protected branches, and approval rules on repoPath.
func (a *GitLabCodeownersAuditor) AuditRepo(ctx context.Context, repoPath string) (CodeownersAuditResult, error) {
	trimmed := strings.Trim(strings.TrimSpace(repoPath), "/")
	if trimmed == "" {
		return CodeownersAuditResult{}, errors.New("repoPath is required")
	}
	res := CodeownersAuditResult{RepoPath: trimmed, EligibleForAutoMerge: true}

	for _, coPath := range []string{"CODEOWNERS", ".gitlab/CODEOWNERS", "docs/CODEOWNERS"} {
		exists, err := a.fileExists(ctx, trimmed, coPath, a.defaultBranch)
		if err != nil {
			return CodeownersAuditResult{}, err
		}
		if exists {
			res.CodeownersPresent = true
			res.EligibleForAutoMerge = false
			res.Reason = "codeowners_file_present:" + coPath
			break
		}
	}

	pbURL := fmt.Sprintf("%s/api/v4/projects/%s/protected_branches?per_page=100", a.baseURL, url.PathEscape(trimmed))
	var branches []struct {
		Name                      string `json:"name"`
		CodeOwnerApprovalRequired bool   `json:"code_owner_approval_required"`
	}
	if err := a.getJSON(ctx, pbURL, &branches); err != nil {
		return CodeownersAuditResult{}, err
	}
	for _, b := range branches {
		if b.Name == a.defaultBranch && b.CodeOwnerApprovalRequired {
			res.CodeOwnerApprovalReq = true
			res.EligibleForAutoMerge = false
			if res.Reason == "" {
				res.Reason = "protected_branch_requires_codeowner_approval"
			}
		}
	}

	arURL := fmt.Sprintf("%s/api/v4/projects/%s/approval_rules?per_page=100", a.baseURL, url.PathEscape(trimmed))
	var rules []struct {
		Name              string `json:"name"`
		ApprovalsRequired int    `json:"approvals_required"`
	}
	if err := a.getJSON(ctx, arURL, &rules); err != nil {
		return CodeownersAuditResult{}, err
	}
	for _, rule := range rules {
		if rule.ApprovalsRequired > 0 {
			res.ApprovalRulesCount++
			res.EligibleForAutoMerge = false
			if res.Reason == "" {
				res.Reason = fmt.Sprintf("approval_rule_requires_%d:%s", rule.ApprovalsRequired, rule.Name)
			}
		}
	}
	return res, nil
}

func (a *GitLabCodeownersAuditor) fileExists(ctx context.Context, repoPath, filePath, ref string) (bool, error) {
	endpoint := fmt.Sprintf("%s/api/v4/projects/%s/repository/files/%s?ref=%s",
		a.baseURL,
		url.PathEscape(repoPath),
		url.PathEscape(filePath),
		url.QueryEscape(ref),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, endpoint, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("PRIVATE-TOKEN", a.token)
	resp, err := a.client.Do(req)
	if err != nil {
		return false, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return false, nil
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return true, nil
	}
	return false, fmt.Errorf("HEAD %s HTTP %d", filePath, resp.StatusCode)
}

func (a *GitLabCodeownersAuditor) getJSON(ctx context.Context, endpoint string, out interface{}) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("PRIVATE-TOKEN", a.token)
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("gitlab API HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return json.Unmarshal(data, out)
}

type cachedCodeownersAudit struct {
	res       CodeownersAuditResult
	fetchedAt time.Time
}

// AuditingPolicyLoader wraps a converge.PolicyLoader and downgrades AllowAutoMerge/AllowLLMAutoMerge
// to false whenever GitLab CODEOWNERS or MR approval rules require human approval (or on audit error).
type AuditingPolicyLoader struct {
	Inner   converge.PolicyLoader
	Auditor *GitLabCodeownersAuditor
	TTL     time.Duration
	Now     func() time.Time

	mu    sync.RWMutex
	cache map[string]cachedCodeownersAudit
}

var _ converge.PolicyLoader = (*AuditingPolicyLoader)(nil)

// ResolveRepoPolicy resolves the underlying policy and applies fail-closed CODEOWNERS/approval auditing.
func (l *AuditingPolicyLoader) ResolveRepoPolicy(ctx context.Context, repoPath string) (converge.RepoPolicy, error) {
	if l.Inner == nil {
		return converge.RepoPolicy{RepoPath: repoPath}, errors.New("inner policy loader not configured")
	}
	pol, err := l.Inner.ResolveRepoPolicy(ctx, repoPath)
	if err != nil {
		return pol, err
	}
	if !pol.AllowAutoMerge || pol.HighAssuranceExcluded || l.Auditor == nil {
		return pol, nil
	}

	auditRes, auditErr := l.cachedAuditRepo(ctx, pol.RepoPath)
	if auditErr != nil || !auditRes.EligibleForAutoMerge {
		pol.AllowAutoMerge = false
		pol.AllowLLMAutoMerge = false
	}
	return pol, nil
}

// ListTargetRepos delegates repository enumeration to the inner PolicyLoader.
func (l *AuditingPolicyLoader) ListTargetRepos(ctx context.Context, team string) ([]string, error) {
	if l.Inner == nil {
		return nil, errors.New("inner policy loader not configured")
	}
	return l.Inner.ListTargetRepos(ctx, team)
}

// MaxOpenHumanReviews forwards per-team WIP cap lookups if supported by Inner.
func (l *AuditingPolicyLoader) MaxOpenHumanReviews(ctx context.Context, team string) int {
	type wipCapProvider interface {
		MaxOpenHumanReviews(ctx context.Context, team string) int
	}
	if p, ok := l.Inner.(wipCapProvider); ok {
		return p.MaxOpenHumanReviews(ctx, team)
	}
	return defaultWIPCap
}

func (l *AuditingPolicyLoader) cachedAuditRepo(ctx context.Context, repoPath string) (CodeownersAuditResult, error) {
	nowFn := l.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	ttl := l.TTL
	if ttl <= 0 {
		ttl = defaultCodeownersCacheTTL
	}
	now := nowFn().UTC()
	key := strings.ToLower(strings.TrimSpace(repoPath))

	l.mu.RLock()
	if l.cache != nil {
		if entry, ok := l.cache[key]; ok && now.Sub(entry.fetchedAt) < ttl {
			l.mu.RUnlock()
			return entry.res, nil
		}
	}
	l.mu.RUnlock()

	res, err := l.Auditor.AuditRepo(ctx, repoPath)
	if err != nil {
		return CodeownersAuditResult{}, err
	}

	l.mu.Lock()
	if l.cache == nil {
		l.cache = make(map[string]cachedCodeownersAudit)
	}
	l.cache[key] = cachedCodeownersAudit{res: res, fetchedAt: now}
	l.mu.Unlock()
	return res, nil
}
