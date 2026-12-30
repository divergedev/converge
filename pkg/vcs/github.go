package vcs

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
)

// GitHubConfig configures a GitHub REST API VCS adapter.
type GitHubConfig struct {
	BaseURL       string
	Token         string
	DefaultBranch string
	MergeMethod   string
	BotLabel      string
	DigestRepo    string
	SelfUsername  string
	IsRunActive   func(ctx context.Context, runID string) (bool, error)
	HTTPClient    *http.Client
}

// GitHubProvider implements converge.VCSProvider, activities.ChangeStatusPoller,
// and activities.DigestReporter against GitHub's REST v3 API.
type GitHubProvider struct {
	baseURL       string
	token         string
	defaultBranch string
	mergeMethod   string
	botLabel      string
	digestRepo    string
	selfUserMu    sync.Mutex
	selfUsername  string
	isRunActive   func(ctx context.Context, runID string) (bool, error)
	client        *http.Client
}

var (
	_ converge.VCSProvider          = (*GitHubProvider)(nil)
	_ activities.ChangeStatusPoller = (*GitHubProvider)(nil)
	_ activities.DigestReporter     = (*GitHubProvider)(nil)
	_ ChangeCommenter               = (*GitHubProvider)(nil)
	_ StickyCommenter               = (*GitHubProvider)(nil)
	_ LabelAdder                    = (*GitHubProvider)(nil)
	_ ChangeApprover                = (*GitHubProvider)(nil)
	_ MergeReadinessPoller          = (*GitHubProvider)(nil)
	_ CASRebaser                    = (*GitHubProvider)(nil)
	_ BlobReader                    = (*GitHubProvider)(nil)
	_ RevertCreator                 = (*GitHubProvider)(nil)
	_ ExternalChangeLister        = (*GitHubProvider)(nil)
	_ ExternalChangeHydrator      = (*GitHubProvider)(nil)
	_ converge.ChangeStateChecker = (*GitHubProvider)(nil)
)

// NewGitHubProvider constructs a validated GitHubProvider.
func NewGitHubProvider(cfg GitHubConfig) (*GitHubProvider, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = "https://api.github.com"
	}
	if strings.TrimSpace(cfg.Token) == "" {
		return nil, errors.New("github Token is required")
	}
	branch := strings.TrimSpace(cfg.DefaultBranch)
	if branch == "" {
		branch = "main"
	}
	method := strings.TrimSpace(cfg.MergeMethod)
	if method == "" {
		method = "squash"
	}
	botLabel := strings.TrimSpace(cfg.BotLabel)
	if botLabel == "" {
		botLabel = "converge-review"
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	return &GitHubProvider{
		baseURL:       base,
		token:         cfg.Token,
		defaultBranch: branch,
		mergeMethod:   method,
		botLabel:      botLabel,
		digestRepo:    strings.Trim(strings.TrimSpace(cfg.DigestRepo), "/"),
		selfUsername:  strings.TrimSpace(cfg.SelfUsername),
		isRunActive:   cfg.IsRunActive,
		client:        hc,
	}, nil
}

func (g *GitHubProvider) resolveSelfUsername(ctx context.Context) (string, error) {
	g.selfUserMu.Lock()
	cached := g.selfUsername
	g.selfUserMu.Unlock()
	if cached != "" {
		return cached, nil
	}
	var user struct {
		Login string `json:"login"`
	}
	endpoint := g.baseURL + "/user"
	if err := doJSONRequest(ctx, g.client, "github", http.MethodGet, endpoint, g.headers(), nil, &user); err != nil {
		return "", err
	}
	login := strings.TrimSpace(user.Login)
	if login != "" {
		g.selfUserMu.Lock()
		g.selfUsername = login
		g.selfUserMu.Unlock()
	}
	return login, nil
}

func (g *GitHubProvider) headers() map[string]string {
	return map[string]string{
		"Authorization": "Bearer " + g.token,
		"Accept":        "application/vnd.github+json",
	}
}

func (g *GitHubProvider) repoAPI(repoPath, suffix string) string {
	if validateVCSRepoPath(repoPath) != nil {
		return ""
	}
	norm := stripHostPrefix(repoPath, g.baseURL, "github.com")
	if validateVCSRepoPath(norm) != nil {
		return ""
	}
	return fmt.Sprintf("%s/repos/%s%s", g.baseURL, escapeRepoPathSegments(norm), suffix)
}

// GetMainHeadSHA returns the current HEAD commit SHA of the repository's default branch.
func (g *GitHubProvider) GetMainHeadSHA(ctx context.Context, repoPath string) (string, error) {
	endpoint := g.repoAPI(repoPath, "/git/ref/heads/"+url.PathEscape(g.defaultBranch))
	var out struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	if err := doJSONRequest(ctx, g.client, "github", http.MethodGet, endpoint, g.headers(), nil, &out); err != nil {
		return "", err
	}
	return out.Object.SHA, nil
}

type githubPRResp struct {
	State  string `json:"state"`
	Merged bool   `json:"merged"`
	Head   struct {
		SHA string `json:"sha"`
	} `json:"head"`
	User struct {
		Login string `json:"login"`
	} `json:"user"`
}

// GetChangeState returns "open", "merged", or "closed" for a GitHub pull request.
func (g *GitHubProvider) GetChangeState(ctx context.Context, repoPath, changeID string) (string, error) {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return "", err
	}
	if err := validateVCSChangeID(changeID); err != nil {
		return "", err
	}
	endpoint := g.repoAPI(repoPath, "/pulls/"+url.PathEscape(changeID))
	var pr githubPRResp
	if err := doJSONRequest(ctx, g.client, "github", http.MethodGet, endpoint, g.headers(), nil, &pr); err != nil {
		return "", err
	}
	switch strings.ToLower(strings.TrimSpace(pr.State)) {
	case "open":
		return "open", nil
	case "closed":
		if pr.Merged {
			return "merged", nil
		}
		return "closed", nil
	default:
		return "", fmt.Errorf("vcs/github: unexpected pull request state %q", pr.State)
	}
}

type githubCheckSuitesResp struct {
	CheckSuites []struct {
		HeadSHA    string `json:"head_sha"`
		Status     string `json:"status"`
		Conclusion string `json:"conclusion"`
	} `json:"check_suites"`
}

func (g *GitHubProvider) fetchPRAndSuites(ctx context.Context, repoPath, changeID string) (githubPRResp, githubCheckSuitesResp, string, error) {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return githubPRResp{}, githubCheckSuitesResp{}, "", err
	}
	if err := validateVCSChangeID(changeID); err != nil {
		return githubPRResp{}, githubCheckSuitesResp{}, "", err
	}
	prEndpoint := g.repoAPI(repoPath, "/pulls/"+url.PathEscape(changeID))
	var pr githubPRResp
	if err := doJSONRequest(ctx, g.client, "github", http.MethodGet, prEndpoint, g.headers(), nil, &pr); err != nil {
		return githubPRResp{}, githubCheckSuitesResp{}, "", err
	}

	checksEndpoint := g.repoAPI(repoPath, "/commits/"+url.PathEscape(pr.Head.SHA)+"/check-suites")
	var suites githubCheckSuitesResp
	if err := doJSONRequest(ctx, g.client, "github", http.MethodGet, checksEndpoint, g.headers(), nil, &suites); err != nil {
		return githubPRResp{}, githubCheckSuitesResp{}, "", err
	}

	mainSHA, err := g.GetMainHeadSHA(ctx, repoPath)
	if err != nil {
		return githubPRResp{}, githubCheckSuitesResp{}, "", err
	}
	return pr, suites, mainSHA, nil
}

// GetLiveMergeState reads current PR head SHA, check-suite head SHA, and default branch HEAD SHA.
func (g *GitHubProvider) GetLiveMergeState(ctx context.Context, repoPath, changeID string) (converge.MergeState, error) {
	pr, suites, mainSHA, err := g.fetchPRAndSuites(ctx, repoPath, changeID)
	if err != nil {
		return converge.MergeState{}, err
	}

	ciSHA := ""
	for _, s := range suites.CheckSuites {
		if s.Conclusion == "success" || s.Status == "completed" {
			ciSHA = s.HeadSHA
			if s.Conclusion == "success" {
				break
			}
		}
	}
	return converge.MergeState{
		ChangeHeadSHA:   pr.Head.SHA,
		CISourceSHA:     ciSHA,
		LiveMainHeadSHA: mainSHA,
	}, nil
}

// OpenDraftChange opens a silent draft pull request.
func (g *GitHubProvider) OpenDraftChange(ctx context.Context, repoPath, branch, title, body string) (string, error) {
	endpoint := g.repoAPI(repoPath, "/pulls")
	var out struct {
		Number int64 `json:"number"`
	}
	err := doJSONRequest(ctx, g.client, "github", http.MethodPost, endpoint, g.headers(), map[string]interface{}{
		"head":  branch,
		"base":  g.defaultBranch,
		"title": title,
		"body":  body,
		"draft": true,
	}, &out)
	if err != nil {
		return "", err
	}
	return strconv.FormatInt(out.Number, 10), nil
}

// MarkChangeReady requests reviews on a pull request when reviewerIDs are provided.
func (g *GitHubProvider) MarkChangeReady(ctx context.Context, repoPath, changeID string, reviewerIDs []string) error {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return err
	}
	if err := validateVCSChangeID(changeID); err != nil {
		return err
	}
	if len(reviewerIDs) == 0 {
		return nil
	}
	endpoint := g.repoAPI(repoPath, "/pulls/"+url.PathEscape(changeID)+"/requested_reviewers")
	return doJSONRequest(ctx, g.client, "github", http.MethodPost, endpoint, g.headers(), map[string]interface{}{
		"reviewers": reviewerIDs,
	}, nil)
}

// AtomicMerge merges a PR iff remote head matches expectedHeadSHA.
func (g *GitHubProvider) AtomicMerge(ctx context.Context, repoPath, changeID, expectedHeadSHA string) error {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return err
	}
	if err := validateVCSChangeID(changeID); err != nil {
		return err
	}
	endpoint := g.repoAPI(repoPath, "/pulls/"+url.PathEscape(changeID)+"/merge")
	err := doJSONRequest(ctx, g.client, "github", http.MethodPut, endpoint, g.headers(), map[string]interface{}{
		"sha":          expectedHeadSHA,
		"merge_method": g.mergeMethod,
	}, nil)
	if err == nil {
		return nil
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusConflict {
		return fmt.Errorf("%w: %s", ErrSHAMismatch, apiErr.Message)
	}
	return err
}

// PollChangeStatus queries GitHub PR metadata, check-suites, and reviews as webhook fallback.
func (g *GitHubProvider) PollChangeStatus(ctx context.Context, repoPath, changeID string) (activities.ChangeStatusResult, error) {
	pr, suites, mainSHA, err := g.fetchPRAndSuites(ctx, repoPath, changeID)
	if err != nil {
		return activities.ChangeStatusResult{}, err
	}

	ciSHA := ""
	anyRunning := false
	anyFailed := false
	failDiagnostic := ""
	for _, s := range suites.CheckSuites {
		if s.Status != "completed" {
			anyRunning = true
		}
		if s.Conclusion == "success" || s.Status == "completed" {
			if ciSHA == "" || s.Conclusion == "success" {
				ciSHA = s.HeadSHA
			}
		}
		switch s.Conclusion {
		case "failure", "cancelled", "timed_out", "action_required", "startup_failure":
			anyFailed = true
			if failDiagnostic == "" {
				failDiagnostic = s.Conclusion
			}
		}
	}

	res := activities.ChangeStatusResult{
		LiveMergeState: converge.MergeState{
			ChangeHeadSHA:   pr.Head.SHA,
			CISourceSHA:     ciSHA,
			LiveMainHeadSHA: mainSHA,
		},
	}
	if len(suites.CheckSuites) > 0 && !anyRunning {
		res.CIFinished = true
		res.CIGreen = !anyFailed
		if anyFailed {
			res.CIDiagnostic = failDiagnostic
		} else {
			res.CIDiagnostic = "success"
		}
	}

	reviewsEndpoint := g.repoAPI(repoPath, "/pulls/"+url.PathEscape(changeID)+"/reviews")
	var reviews []struct {
		User struct {
			Login string `json:"login"`
		} `json:"user"`
		State    string `json:"state"`
		CommitID string `json:"commit_id"`
	}
	if err := doJSONRequest(ctx, g.client, "github", http.MethodGet, reviewsEndpoint, g.headers(), nil, &reviews); err == nil {
		type matchedReview struct {
			verdict  converge.ReviewVerdict
			approver string
			exactSHA bool
		}
		var best *matchedReview
		for _, r := range reviews {
			var verdict converge.ReviewVerdict
			switch r.State {
			case "APPROVED":
				verdict = converge.VerdictApproved
			case "CHANGES_REQUESTED":
				verdict = converge.VerdictChangesRequested
			default:
				continue
			}
			exact := r.CommitID == pr.Head.SHA
			if !exact && r.CommitID != "" {
				continue
			}
			if best == nil || exact || !best.exactSHA {
				best = &matchedReview{
					verdict:  verdict,
					approver: r.User.Login,
					exactSHA: exact,
				}
			}
		}
		if best != nil {
			res.HasReviewDecision = true
			res.Review = converge.ReviewDecision{
				Verdict:       best.verdict,
				ApprovedSHA:   pr.Head.SHA,
				AuthorActor:   pr.User.Login,
				ApproverActor: best.approver,
			}
			if best.verdict == converge.VerdictApproved {
				res.Review.MergeConfidence = 4
			}
		}
	}

	return res, nil
}

// CloseChange closes an abandoned PR and attempts to clean up its temporary branch.
func (g *GitHubProvider) CloseChange(ctx context.Context, repoPath, changeID, branch, _ string) error {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return err
	}
	if strings.TrimSpace(changeID) != "" {
		if err := validateVCSChangeID(changeID); err != nil {
			return err
		}
		prEndpoint := g.repoAPI(repoPath, "/pulls/"+url.PathEscape(changeID))
		if err := doJSONRequest(ctx, g.client, "github", http.MethodPatch, prEndpoint, g.headers(), map[string]interface{}{
			"state": "closed",
		}, nil); err != nil {
			return err
		}
	}
	trimmedBranch := strings.TrimLeft(strings.TrimSpace(branch), "/")
	if trimmedBranch != "" {
		parts := strings.Split(trimmedBranch, "/")
		for i, p := range parts {
			parts[i] = url.PathEscape(p)
		}
		refEndpoint := g.repoAPI(repoPath, "/git/refs/heads/"+strings.Join(parts, "/"))
		if err := doJSONRequest(ctx, g.client, "github", http.MethodDelete, refEndpoint, g.headers(), nil, nil); err != nil {
			var apiErr *APIError
			if !errors.As(err, &apiErr) || (apiErr.StatusCode != http.StatusNotFound && apiErr.StatusCode != http.StatusUnprocessableEntity) {
				return err
			}
		}
	}
	return nil
}

// CountOpenHumanReviews counts open pull requests tagged for human review within the GitHub org.
func (g *GitHubProvider) CountOpenHumanReviews(ctx context.Context, team string) (int, error) {
	query := fmt.Sprintf("is:pr is:open org:%s label:%s", strings.TrimSpace(team), g.botLabel)
	endpoint := fmt.Sprintf("%s/search/issues?q=%s&per_page=1", g.baseURL, url.QueryEscape(query))
	var out struct {
		TotalCount int `json:"total_count"`
	}
	if err := doJSONRequest(ctx, g.client, "github", http.MethodGet, endpoint, g.headers(), nil, &out); err != nil {
		return 0, err
	}
	return out.TotalCount, nil
}

// PublishWaveDigest opens a single tracking issue consolidating failed repos from a rollout wave.
func (g *GitHubProvider) PublishWaveDigest(ctx context.Context, req activities.DigestRequest) (string, error) {
	targetRepo := g.digestRepo
	if targetRepo == "" && len(req.Failures) > 0 {
		targetRepo = req.Failures[0].RepoPath
	}
	if targetRepo == "" {
		return "", errors.New("github digest repo not configured and no failure repos supplied")
	}

	var desc strings.Builder
	fmt.Fprintf(&desc, "Consolidated wave failure digest for `%s` (source: `%s`, team: `%s`):\n\n", req.WaveID, req.SourceRef, req.Team)
	for _, f := range req.Failures {
		fmt.Fprintf(&desc, "- `%s` (run `%s`): %s\n", f.RepoPath, f.RunID, f.Reason)
	}

	endpoint := g.repoAPI(targetRepo, "/issues")
	var issueResp struct {
		HTMLURL string `json:"html_url"`
	}
	if err := doJSONRequest(ctx, g.client, "github", http.MethodPost, endpoint, g.headers(), map[string]interface{}{
		"title": fmt.Sprintf("Converge wave digest: %s (%d failures)", req.WaveID, len(req.Failures)),
		"body":  desc.String(),
	}, &issueResp); err != nil {
		return "", err
	}
	return issueResp.HTMLURL, nil
}
