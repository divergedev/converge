package vcs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
)

var aiReviewVerdictRe = regexp.MustCompile(`(?s)<!--\s*ai-review-verdict\s+(\{.*?\})\s*-->`)

// GitLabConfig configures a REST v4 GitLab VCS adapter.
type GitLabConfig struct {
	BaseURL          string
	Token            string
	DefaultBranch    string
	DigestProject    string
	BotLabel         string
	VerifyingLabel   string
	AuthorName       string
	AuthorEmail      string
	BranchNormalizer func(string) string
	Groups           []string
	IsRunActive      func(ctx context.Context, runID string) (bool, error)
	Now              func() time.Time
	HTTPClient       *http.Client
}

// GitLabProvider implements converge.VCSProvider, activities.ChangeStatusPoller,
// activities.DigestReporter, and janitor sweep/health-audit hooks against GitLab's REST v4 API.
type GitLabProvider struct {
	baseURL          string
	token            string
	defaultBranch    string
	digestProject    string
	botLabel         string
	verifyingLabel   string
	branchNormalizer func(string) string
	groups           []string
	isRunActive      func(ctx context.Context, runID string) (bool, error)
	now              func() time.Time
	client           *http.Client
}

// NewGitLabProvider constructs a validated GitLabProvider.
func NewGitLabProvider(cfg GitLabConfig) (*GitLabProvider, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		return nil, errors.New("gitlab BaseURL is required")
	}
	if strings.TrimSpace(cfg.Token) == "" {
		return nil, errors.New("gitlab Token is required")
	}
	branch := strings.TrimSpace(cfg.DefaultBranch)
	if branch == "" {
		branch = "main"
	}
	label := strings.TrimSpace(cfg.BotLabel)
	if label == "" {
		label = "converge-review"
	}
	verifyingLabel := strings.TrimSpace(cfg.VerifyingLabel)
	if verifyingLabel == "" {
		verifyingLabel = "factory-verifying"
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	var groups []string
	for _, grp := range cfg.Groups {
		if trimmed := strings.Trim(strings.TrimSpace(grp), "/"); trimmed != "" {
			groups = append(groups, trimmed)
		}
	}
	return &GitLabProvider{
		baseURL:          base,
		token:            cfg.Token,
		defaultBranch:    branch,
		digestProject:    strings.TrimSpace(cfg.DigestProject),
		botLabel:         label,
		verifyingLabel:   verifyingLabel,
		branchNormalizer: cfg.BranchNormalizer,
		groups:           groups,
		isRunActive:      cfg.IsRunActive,
		now:              nowFn,
		client:           hc,
	}, nil
}

func (g *GitLabProvider) headers() map[string]string {
	return map[string]string{
		"PRIVATE-TOKEN": g.token,
	}
}

func (g *GitLabProvider) projectAPI(repoPath, suffix string) string {
	return fmt.Sprintf("%s/api/v4/projects/%s%s", g.baseURL, url.PathEscape(repoPath), suffix)
}

type gitlabBranchResp struct {
	Commit struct {
		ID string `json:"id"`
	} `json:"commit"`
}

// GetMainHeadSHA returns the current HEAD commit SHA of the repository's default branch.
func (g *GitLabProvider) GetMainHeadSHA(ctx context.Context, repoPath string) (string, error) {
	endpoint := g.projectAPI(repoPath, "/repository/branches/"+url.PathEscape(g.defaultBranch))
	var out gitlabBranchResp
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, endpoint, g.headers(), nil, &out); err != nil {
		return "", err
	}
	return out.Commit.ID, nil
}

type gitlabMRResp struct {
	IID            int64  `json:"iid"`
	Title          string `json:"title"`
	SHA            string `json:"sha"`
	SourceBranch   string `json:"source_branch"`
	CreatedAt      string `json:"created_at"`
	UpdatedAt      string `json:"updated_at"`
	DetailedStatus string `json:"detailed_merge_status"`
	WebURL         string `json:"web_url"`
	References     *struct {
		Full string `json:"full"`
	} `json:"references"`
	Author struct {
		Username string `json:"username"`
	} `json:"author"`
	HeadPipeline *struct {
		ID        int64  `json:"id"`
		Status    string `json:"status"`
		SHA       string `json:"sha"`
		SourceSHA string `json:"source_sha"`
	} `json:"head_pipeline"`
}

// GetLiveMergeState reads current MR head SHA, Merged-Results-safe CI source SHA, and default branch HEAD SHA.
func (g *GitLabProvider) GetLiveMergeState(ctx context.Context, repoPath, changeID string) (converge.MergeState, error) {
	endpoint := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(changeID))
	var mr gitlabMRResp
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, endpoint, g.headers(), nil, &mr); err != nil {
		return converge.MergeState{}, err
	}
	mainSHA, err := g.GetMainHeadSHA(ctx, repoPath)
	if err != nil {
		return converge.MergeState{}, err
	}
	var ciSHA string
	if mr.HeadPipeline != nil {
		ciSHA = strings.TrimSpace(mr.HeadPipeline.SourceSHA)
		if ciSHA == "" {
			ciSHA = strings.TrimSpace(mr.HeadPipeline.SHA)
		}
	}
	return converge.MergeState{
		ChangeHeadSHA:   mr.SHA,
		CISourceSHA:     ciSHA,
		LiveMainHeadSHA: mainSHA,
	}, nil
}

// OpenDraftChange opens a silent draft merge request with a Draft: title prefix,
// the verifying janitor label, and empty reviewer/assignee lists.
func (g *GitLabProvider) OpenDraftChange(ctx context.Context, repoPath, branch, title, body string) (string, error) {
	draftTitle := strings.TrimSpace(title)
	if !strings.HasPrefix(draftTitle, "Draft:") {
		draftTitle = "Draft: " + draftTitle
	}
	payload := map[string]interface{}{
		"source_branch": branch,
		"target_branch": g.defaultBranch,
		"title":         draftTitle,
		"description":   body,
		"labels":        g.verifyingLabel,
		"reviewer_ids":  []int64{},
		"assignee_ids":  []int64{},
	}
	endpoint := g.projectAPI(repoPath, "/merge_requests")
	var out gitlabMRResp
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodPost, endpoint, g.headers(), payload, &out); err != nil {
		return "", err
	}
	return strconv.FormatInt(out.IID, 10), nil
}

// MarkChangeReady strips Draft:/WIP: prefixes, removes the verifying janitor marker,
// applies the review label, and assigns numeric reviewer IDs.
func (g *GitLabProvider) MarkChangeReady(ctx context.Context, repoPath, changeID string, reviewerIDs []string) error {
	endpoint := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(changeID))
	var mr gitlabMRResp
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, endpoint, g.headers(), nil, &mr); err != nil {
		return err
	}

	readyTitle := strings.TrimSpace(mr.Title)
	for _, prefix := range []string{"Draft:", "WIP:"} {
		if strings.HasPrefix(readyTitle, prefix) {
			readyTitle = strings.TrimSpace(strings.TrimPrefix(readyTitle, prefix))
		}
	}

	payload := map[string]interface{}{
		"title":         readyTitle,
		"remove_labels": g.verifyingLabel,
		"add_labels":    g.botLabel,
	}
	var numericReviewers []int64
	for _, raw := range reviewerIDs {
		if id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); err == nil {
			numericReviewers = append(numericReviewers, id)
		}
	}
	if len(numericReviewers) > 0 {
		payload["reviewer_ids"] = numericReviewers
	}
	return doJSONRequest(ctx, g.client, "gitlab", http.MethodPut, endpoint, g.headers(), payload, nil)
}

// UpdateChangeBody updates the merge request description body.
func (g *GitLabProvider) UpdateChangeBody(ctx context.Context, repoPath, changeID, body string) error {
	trimmedID := strings.TrimSpace(changeID)
	if trimmedID == "" {
		return errors.New("gitlab changeID is required")
	}
	endpoint := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(trimmedID))
	return doJSONRequest(ctx, g.client, "gitlab", http.MethodPut, endpoint, g.headers(), map[string]interface{}{
		"description": body,
	}, nil)
}

// AtomicMerge merges an MR iff remote HEAD matches expectedHeadSHA, deleting its source branch.
func (g *GitLabProvider) AtomicMerge(ctx context.Context, repoPath, changeID, expectedHeadSHA string) error {
	endpoint := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(changeID)+"/merge")
	payload := map[string]interface{}{
		"sha":                         expectedHeadSHA,
		"should_remove_source_branch": true,
	}
	err := doJSONRequest(ctx, g.client, "gitlab", http.MethodPut, endpoint, g.headers(), payload, nil)
	if err == nil {
		return nil
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusConflict {
		return fmt.Errorf("%w: %s", ErrSHAMismatch, apiErr.Message)
	}
	return err
}

// PollChangeStatus queries live MR pipeline and approval status for fallback polling.
func (g *GitLabProvider) PollChangeStatus(ctx context.Context, repoPath, changeID string) (activities.ChangeStatusResult, error) {
	mrEndpoint := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(changeID))
	var mr gitlabMRResp
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, mrEndpoint, g.headers(), nil, &mr); err != nil {
		return activities.ChangeStatusResult{}, err
	}
	mainSHA, err := g.GetMainHeadSHA(ctx, repoPath)
	if err != nil {
		return activities.ChangeStatusResult{}, err
	}

	res := activities.ChangeStatusResult{
		LiveMergeState: converge.MergeState{
			ChangeHeadSHA:   mr.SHA,
			LiveMainHeadSHA: mainSHA,
		},
	}
	if mr.HeadPipeline != nil {
		ciSHA := strings.TrimSpace(mr.HeadPipeline.SourceSHA)
		if ciSHA == "" {
			ciSHA = strings.TrimSpace(mr.HeadPipeline.SHA)
		}
		res.LiveMergeState.CISourceSHA = ciSHA
		switch strings.ToLower(mr.HeadPipeline.Status) {
		case "success":
			res.CIFinished = true
			res.CIGreen = true
			res.CIDiagnostic = "success"
		case "failed", "canceled":
			res.CIFinished = true
			res.CIGreen = false
			res.CIDiagnostic, res.CIFailureDigest = g.collectFailureDiagnostics(
				ctx, repoPath, changeID, mr.SHA, mr.HeadPipeline.ID, mr.HeadPipeline.Status,
			)
		}
	}

	appEndpoint := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(changeID)+"/approvals")
	var approvals struct {
		Approved   bool `json:"approved"`
		ApprovedBy []struct {
			User struct {
				Username string `json:"username"`
			} `json:"user"`
		} `json:"approved_by"`
	}
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, appEndpoint, g.headers(), nil, &approvals); err == nil {
		independentApprover := ""
		author := strings.TrimSpace(mr.Author.Username)
		for _, entry := range approvals.ApprovedBy {
			username := strings.TrimSpace(entry.User.Username)
			if username != "" && !strings.EqualFold(username, author) {
				independentApprover = username
				break
			}
		}
		if approvals.Approved {
			approver := independentApprover
			if approver == "" && len(approvals.ApprovedBy) > 0 {
				approver = approvals.ApprovedBy[0].User.Username
			}
			res.HasReviewDecision = true
			res.Review = converge.ReviewDecision{
				Verdict:         converge.VerdictApproved,
				ApprovedSHA:     mr.SHA,
				AuthorActor:     mr.Author.Username,
				ApproverActor:   approver,
				MergeConfidence: 4,
			}
		} else if independentApprover != "" && strings.TrimSpace(mr.SHA) != "" {
			if g.hasSuccessfulCodeReviewStatus(ctx, repoPath, mr.SHA) {
				res.HasReviewDecision = true
				res.Review = converge.ReviewDecision{
					Verdict:         converge.VerdictApproved,
					ApprovedSHA:     mr.SHA,
					AuthorActor:     mr.Author.Username,
					ApproverActor:   independentApprover,
					MergeConfidence: g.latestAIReviewConfidence(ctx, repoPath, changeID),
				}
			}
		}
	}
	return res, nil
}

func (g *GitLabProvider) hasSuccessfulCodeReviewStatus(ctx context.Context, repoPath, sha string) bool {
	endpoint := g.projectAPI(repoPath, "/repository/commits/"+url.PathEscape(sha)+"/statuses?per_page=100")
	var statuses []struct {
		Name   string `json:"name"`
		Status string `json:"status"`
	}
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, endpoint, g.headers(), nil, &statuses); err != nil {
		return false
	}
	for _, st := range statuses {
		name := strings.TrimSpace(st.Name)
		if isCodeReviewCheckName(name) && strings.EqualFold(strings.TrimSpace(st.Status), "success") {
			return true
		}
	}
	return false
}

func isCodeReviewCheckName(name string) bool {
	return strings.EqualFold(name, "temporal/ai-code-review") || strings.Contains(strings.ToLower(name), "code-review")
}

func (g *GitLabProvider) collectFailureDiagnostics(ctx context.Context, repoPath, changeID, sha string, pipelineID int64, pipelineStatus string) (string, string) {
	seen := make(map[string]struct{})
	aiReviewFailed := false

	if pipelineID > 0 {
		jobsEndpoint := g.projectAPI(repoPath, fmt.Sprintf("/pipelines/%d/jobs?per_page=100", pipelineID))
		var jobs []struct {
			Name         string `json:"name"`
			Status       string `json:"status"`
			AllowFailure bool   `json:"allow_failure"`
		}
		if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, jobsEndpoint, g.headers(), nil, &jobs); err == nil {
			for _, job := range jobs {
				if job.AllowFailure {
					continue
				}
				st := strings.ToLower(strings.TrimSpace(job.Status))
				name := strings.TrimSpace(job.Name)
				if name != "" && (st == "failed" || st == "canceled") {
					seen[fmt.Sprintf("%s (%s)", name, st)] = struct{}{}
					if isCodeReviewCheckName(name) {
						aiReviewFailed = true
					}
				}
			}
		}
	}

	if trimmedSHA := strings.TrimSpace(sha); trimmedSHA != "" {
		statusEndpoint := g.projectAPI(repoPath, "/repository/commits/"+url.PathEscape(trimmedSHA)+"/statuses?per_page=100")
		var statuses []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
		}
		if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, statusEndpoint, g.headers(), nil, &statuses); err == nil {
			for _, st := range statuses {
				status := strings.ToLower(strings.TrimSpace(st.Status))
				name := strings.TrimSpace(st.Name)
				if name != "" && (status == "failed" || status == "canceled") {
					seen[fmt.Sprintf("%s (%s)", name, status)] = struct{}{}
					if isCodeReviewCheckName(name) {
						aiReviewFailed = true
					}
				}
			}
		}
	}

	if len(seen) == 0 {
		return pipelineStatus, ""
	}

	checks := make([]string, 0, len(seen))
	for check := range seen {
		checks = append(checks, check)
	}
	sort.Strings(checks)

	sum := sha256.Sum256([]byte(strings.Join(checks, "\n")))
	digest := hex.EncodeToString(sum[:])

	diag := "failed checks: " + strings.Join(checks, ", ")
	if aiReviewFailed {
		if ruleIDs := g.latestAIReviewBlockingRules(ctx, repoPath, changeID); len(ruleIDs) > 0 {
			diag += "; blocking rules: " + strings.Join(ruleIDs, ", ")
		}
	}
	const maxDiagLen = 500
	if len(diag) > maxDiagLen {
		diag = diag[:maxDiagLen-3] + "..."
	}
	return diag, digest
}

func (g *GitLabProvider) latestAIReviewBlockingRules(ctx context.Context, repoPath, changeID string) []string {
	endpoint := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(changeID)+"/notes?per_page=20&sort=desc")
	var notes []struct {
		Body string `json:"body"`
	}
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, endpoint, g.headers(), nil, &notes); err != nil {
		return nil
	}
	for _, note := range notes {
		matches := aiReviewVerdictRe.FindAllStringSubmatch(note.Body, -1)
		for i := len(matches) - 1; i >= 0; i-- {
			var parsed struct {
				BlockingRuleIDs []string `json:"blocking_rule_ids"`
				Findings        []struct {
					RuleID   string `json:"rule_id"`
					Blocking bool   `json:"blocking"`
					Severity string `json:"severity"`
				} `json:"findings"`
			}
			if err := json.Unmarshal([]byte(matches[i][1]), &parsed); err != nil {
				continue
			}
			ruleSet := make(map[string]struct{})
			for _, id := range parsed.BlockingRuleIDs {
				if trimmed := strings.TrimSpace(id); trimmed != "" {
					ruleSet[trimmed] = struct{}{}
				}
			}
			for _, f := range parsed.Findings {
				id := strings.TrimSpace(f.RuleID)
				if id == "" {
					continue
				}
				if f.Blocking || strings.EqualFold(strings.TrimSpace(f.Severity), "blocking") || strings.EqualFold(strings.TrimSpace(f.Severity), "error") {
					ruleSet[id] = struct{}{}
				}
			}
			if len(ruleSet) > 0 {
				out := make([]string, 0, len(ruleSet))
				for id := range ruleSet {
					out = append(out, id)
				}
				sort.Strings(out)
				return out
			}
		}
	}
	return nil
}

func (g *GitLabProvider) latestAIReviewConfidence(ctx context.Context, repoPath, changeID string) int {
	endpoint := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(changeID)+"/notes?per_page=20&sort=desc")
	var notes []struct {
		Body string `json:"body"`
	}
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, endpoint, g.headers(), nil, &notes); err != nil {
		return 0
	}
	for _, note := range notes {
		matches := aiReviewVerdictRe.FindAllStringSubmatch(note.Body, -1)
		for i := len(matches) - 1; i >= 0; i-- {
			var parsed struct {
				MergeConfidence struct {
					Score int `json:"score"`
				} `json:"merge_confidence"`
			}
			if err := json.Unmarshal([]byte(matches[i][1]), &parsed); err == nil {
				if parsed.MergeConfidence.Score > 0 {
					return parsed.MergeConfidence.Score
				}
				return 0
			}
		}
	}
	return 0
}

// CloseChange closes an abandoned MR and attempts to clean up its temporary branch.
func (g *GitLabProvider) CloseChange(ctx context.Context, repoPath, changeID, branch, reason string) error {
	if strings.TrimSpace(changeID) != "" {
		mrEndpoint := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(changeID))
		if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodPut, mrEndpoint, g.headers(), map[string]interface{}{
			"state_event": "close",
		}, nil); err != nil {
			return err
		}
	}
	if strings.TrimSpace(branch) != "" {
		if g.branchNormalizer != nil {
			branch = strings.TrimSpace(g.branchNormalizer(branch))
		}
		if strings.TrimSpace(branch) != "" {
			branchEndpoint := g.projectAPI(repoPath, "/repository/branches/"+url.PathEscape(branch))
			if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodDelete, branchEndpoint, g.headers(), nil, nil); err != nil {
				var apiErr *APIError
				if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
					return err
				}
			}
		}
	}
	return nil
}

// CountOpenHumanReviews counts open merge requests tagged for human review within the team group.
func (g *GitLabProvider) CountOpenHumanReviews(ctx context.Context, team string) (int, error) {
	endpoint := fmt.Sprintf(
		"%s/api/v4/groups/%s/merge_requests?state=opened&labels=%s&per_page=100",
		g.baseURL,
		url.PathEscape(team),
		url.QueryEscape(g.botLabel),
	)
	var mrs []gitlabMRResp
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, endpoint, g.headers(), nil, &mrs); err != nil {
		return 0, err
	}
	return len(mrs), nil
}

// PublishWaveDigest opens a single tracking issue consolidating failed repos from a rollout wave.
func (g *GitLabProvider) PublishWaveDigest(ctx context.Context, req activities.DigestRequest) (string, error) {
	targetProject := g.digestProject
	if targetProject == "" && len(req.Failures) > 0 {
		targetProject = req.Failures[0].RepoPath
	}
	if targetProject == "" {
		return "", errors.New("gitlab digest project not configured and no failure repos supplied")
	}

	var desc strings.Builder
	fmt.Fprintf(&desc, "Consolidated wave failure digest for `%s` (source: `%s`, team: `%s`):\n\n", req.WaveID, req.SourceRef, req.Team)
	for _, f := range req.Failures {
		fmt.Fprintf(&desc, "- `%s` (run `%s`): %s\n", f.RepoPath, f.RunID, f.Reason)
	}

	endpoint := g.projectAPI(targetProject, "/issues")
	var issueResp struct {
		WebURL string `json:"web_url"`
	}
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodPost, endpoint, g.headers(), map[string]interface{}{
		"title":       fmt.Sprintf("Converge wave digest: %s (%d failures)", req.WaveID, len(req.Failures)),
		"description": desc.String(),
		"labels":      "converge-digest",
	}, &issueResp); err != nil {
		return "", err
	}
	return issueResp.WebURL, nil
}
