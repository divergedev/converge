package vcs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
)

var aiReviewVerdictRe = regexp.MustCompile(`(?s)<!--\s*ai-review-verdict\s+(\{.*?\})\s*-->`)

// GitLabConfig configures a REST v4 GitLab VCS adapter.
type GitLabConfig struct {
	BaseURL               string
	Token                 string
	DefaultBranch         string
	DigestProject         string
	BotLabel              string
	VerifyingLabel        string
	ExternalManagedLabel  string
	SkipAuthors           []string
	ReviewBotUsernames    []string
	RequireVerdictHeadSHA bool
	SelfUsername          string
	AuthorName            string
	AuthorEmail           string
	BranchNormalizer      func(string) string
	Groups                []string
	IsRunActive           func(ctx context.Context, runID string) (bool, error)
	Now                   func() time.Time
	HTTPClient            *http.Client
	RebasePollInterval    time.Duration
	RebaseMaxPolls        int
}

// GitLabProvider implements converge.VCSProvider, converge.BranchRebaser,
// activities.ChangeStatusPoller, activities.DigestReporter, and janitor sweep/health-audit
// hooks against GitLab's REST v4 API.
type GitLabProvider struct {
	baseURL               string
	token                 string
	defaultBranch         string
	digestProject         string
	botLabel              string
	verifyingLabel        string
	externalManagedLabel  string
	skipAuthors           map[string]struct{}
	reviewBotUsernames    map[string]struct{}
	requireVerdictHeadSHA bool
	selfUserMu            sync.Mutex
	selfUsername          string
	branchNormalizer      func(string) string
	groups                []string
	isRunActive           func(ctx context.Context, runID string) (bool, error)
	now                   func() time.Time
	client                *http.Client
	rebasePollInterval    time.Duration
	rebaseMaxPolls        int
}

var (
	_ converge.VCSProvider   = (*GitLabProvider)(nil)
	_ converge.BranchRebaser = (*GitLabProvider)(nil)
	_ ChangeCommenter        = (*GitLabProvider)(nil)
	_ StickyCommenter        = (*GitLabProvider)(nil)
	_ LabelAdder             = (*GitLabProvider)(nil)
	_ ChangeApprover         = (*GitLabProvider)(nil)
	_ MergeReadinessPoller   = (*GitLabProvider)(nil)
	_ CASRebaser             = (*GitLabProvider)(nil)
	_ BlobReader             = (*GitLabProvider)(nil)
	_ RevertCreator          = (*GitLabProvider)(nil)
	_ ExternalChangeLister     = (*GitLabProvider)(nil)
	_ ExternalChangeHydrator   = (*GitLabProvider)(nil)
	_ converge.ChangeStateChecker = (*GitLabProvider)(nil)
)

const (
	defaultGitLabRebasePollInterval   = 2 * time.Second
	defaultGitLabRebaseMaxPolls       = 30
	defaultGitLabExternalManagedLabel = "converge-managed"
)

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
	externalLabel := strings.TrimSpace(cfg.ExternalManagedLabel)
	if externalLabel == "" {
		externalLabel = defaultGitLabExternalManagedLabel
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
	skipAuthors := toLowerSet(cfg.SkipAuthors)
	reviewBotUsernames := toLowerSet(cfg.ReviewBotUsernames)
	pollInterval := cfg.RebasePollInterval
	if pollInterval <= 0 {
		pollInterval = defaultGitLabRebasePollInterval
	}
	maxPolls := cfg.RebaseMaxPolls
	if maxPolls <= 0 {
		maxPolls = defaultGitLabRebaseMaxPolls
	}
	return &GitLabProvider{
		baseURL:               base,
		token:                 cfg.Token,
		defaultBranch:         branch,
		digestProject:         strings.TrimSpace(cfg.DigestProject),
		botLabel:              label,
		verifyingLabel:        verifyingLabel,
		externalManagedLabel:  externalLabel,
		skipAuthors:           skipAuthors,
		reviewBotUsernames:    reviewBotUsernames,
		requireVerdictHeadSHA: cfg.RequireVerdictHeadSHA,
		selfUsername:          strings.TrimSpace(cfg.SelfUsername),
		branchNormalizer:      cfg.BranchNormalizer,
		groups:                groups,
		isRunActive:           cfg.IsRunActive,
		now:                   nowFn,
		client:                hc,
		rebasePollInterval:    pollInterval,
		rebaseMaxPolls:        maxPolls,
	}, nil
}

func toLowerSet(items []string) map[string]struct{} {
	if len(items) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(items))
	for _, item := range items {
		if trimmed := strings.ToLower(strings.TrimSpace(item)); trimmed != "" {
			out[trimmed] = struct{}{}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (g *GitLabProvider) resolveSelfUsername(ctx context.Context) (string, error) {
	g.selfUserMu.Lock()
	cached := g.selfUsername
	g.selfUserMu.Unlock()
	if cached != "" {
		return cached, nil
	}
	var user struct {
		Username string `json:"username"`
	}
	endpoint := g.baseURL + "/api/v4/user"
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, endpoint, g.headers(), nil, &user); err != nil {
		return "", err
	}
	username := strings.TrimSpace(user.Username)
	if username != "" {
		g.selfUserMu.Lock()
		g.selfUsername = username
		g.selfUserMu.Unlock()
	}
	return username, nil
}

func (g *GitLabProvider) headers() map[string]string {
	return map[string]string{
		"PRIVATE-TOKEN": g.token,
	}
}

func (g *GitLabProvider) projectAPI(repoPath, suffix string) string {
	if validateVCSRepoPath(repoPath) != nil {
		return ""
	}
	norm := stripHostPrefix(repoPath, g.baseURL, "gitlab.com")
	if validateVCSRepoPath(norm) != nil {
		return ""
	}
	return fmt.Sprintf("%s/api/v4/projects/%s%s", g.baseURL, url.PathEscape(norm), suffix)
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

// GetChangeState returns "open", "merged", or "closed" for a GitLab merge request.
func (g *GitLabProvider) GetChangeState(ctx context.Context, repoPath, changeID string) (string, error) {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return "", err
	}
	if err := validateVCSChangeID(changeID); err != nil {
		return "", err
	}
	endpoint := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(changeID))
	var mr gitlabMRResp
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, endpoint, g.headers(), nil, &mr); err != nil {
		return "", err
	}
	switch strings.ToLower(strings.TrimSpace(mr.State)) {
	case "opened", "open":
		return "open", nil
	case "merged":
		return "merged", nil
	case "closed":
		return "closed", nil
	default:
		return "", fmt.Errorf("vcs/gitlab: unexpected merge request state %q", mr.State)
	}
}

type gitlabMRResp struct {
	IID              int64    `json:"iid"`
	State            string   `json:"state"`
	Title            string   `json:"title"`
	Description      string   `json:"description"`
	SHA              string   `json:"sha"`
	SourceBranch     string   `json:"source_branch"`
	TargetBranch     string   `json:"target_branch"`
	Draft            bool     `json:"draft"`
	Labels           []string `json:"labels"`
	CreatedAt        string   `json:"created_at"`
	UpdatedAt        string   `json:"updated_at"`
	DetailedStatus   string   `json:"detailed_merge_status"`
	WebURL           string   `json:"web_url"`
	RebaseInProgress bool     `json:"rebase_in_progress"`
	MergeError       string   `json:"merge_error"`
	HasConflicts     bool     `json:"has_conflicts"`
	DiffRefs         *struct {
		BaseSHA  string `json:"base_sha"`
		HeadSHA  string `json:"head_sha"`
		StartSHA string `json:"start_sha"`
	} `json:"diff_refs"`
	References *struct {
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
	if err := validateVCSRepoPath(repoPath); err != nil {
		return converge.MergeState{}, err
	}
	if err := validateVCSChangeID(changeID); err != nil {
		return converge.MergeState{}, err
	}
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
	if err := validateVCSRepoPath(repoPath); err != nil {
		return err
	}
	if err := validateVCSChangeID(changeID); err != nil {
		return err
	}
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
	if err := validateVCSRepoPath(repoPath); err != nil {
		return err
	}
	if err := validateVCSChangeID(changeID); err != nil {
		return err
	}
	trimmedID := strings.TrimSpace(changeID)
	endpoint := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(trimmedID))
	return doJSONRequest(ctx, g.client, "gitlab", http.MethodPut, endpoint, g.headers(), map[string]interface{}{
		"description": body,
	}, nil)
}

// AtomicMerge merges an MR iff remote HEAD matches expectedHeadSHA, deleting its source branch.
func (g *GitLabProvider) AtomicMerge(ctx context.Context, repoPath, changeID, expectedHeadSHA string) error {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return err
	}
	if err := validateVCSChangeID(changeID); err != nil {
		return err
	}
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

// TryCleanRebase triggers a GitLab server-side merge request rebase and polls until completion.
// It fails closed on protected branches, missing open MRs, concurrent head SHA drift, and conflicts.
func (g *GitLabProvider) TryCleanRebase(ctx context.Context, repoPath, branch, expectedHeadSHA, targetMainSHA string) (converge.RebaseResult, error) {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return converge.RebaseResult{}, err
	}
	br := strings.TrimSpace(branch)
	if g.branchNormalizer != nil && br != "" {
		br = strings.TrimSpace(g.branchNormalizer(br))
	}
	if br == "" {
		return converge.RebaseResult{}, errors.New("gitlab: branch is required")
	}
	if strings.EqualFold(br, "main") || strings.EqualFold(br, "master") || strings.EqualFold(br, g.defaultBranch) {
		return converge.RebaseResult{}, fmt.Errorf("gitlab: refusing to rebase protected branch %q", br)
	}

	_ = targetMainSHA

	listEndpoint := g.projectAPI(repoPath, "/merge_requests?state=opened&source_branch="+url.QueryEscape(br))
	var mrs []gitlabMRResp
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, listEndpoint, g.headers(), nil, &mrs); err != nil {
		return converge.RebaseResult{}, err
	}
	if len(mrs) == 0 {
		return converge.RebaseResult{
			Rebased: false,
			Reason:  "merge_request_not_found",
		}, nil
	}
	mr := mrs[0]

	expHead := strings.TrimSpace(expectedHeadSHA)
	if expHead != "" && !strings.EqualFold(strings.TrimSpace(mr.SHA), expHead) {
		return converge.RebaseResult{
			Rebased: false,
			Reason:  "head_sha_mismatch",
		}, nil
	}

	iidStr := strconv.FormatInt(mr.IID, 10)
	return g.rebaseMRByIID(ctx, repoPath, iidStr, true)
}

func (g *GitLabProvider) rebaseMRByIID(ctx context.Context, repoPath, iidStr string, resolveMainSHA bool) (converge.RebaseResult, error) {
	rebaseEndpoint := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(iidStr)+"/rebase")
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodPut, rebaseEndpoint, g.headers(), nil, nil); err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && (apiErr.StatusCode == http.StatusConflict || apiErr.StatusCode == http.StatusUnprocessableEntity) {
			return converge.RebaseResult{
				HasConflict: true,
				Reason:      "rebase_conflict",
			}, nil
		}
		return converge.RebaseResult{}, err
	}

	pollInterval := g.rebasePollInterval
	if pollInterval <= 0 {
		pollInterval = defaultGitLabRebasePollInterval
	}
	maxPolls := g.rebaseMaxPolls
	if maxPolls <= 0 {
		maxPolls = defaultGitLabRebaseMaxPolls
	}

	pollEndpoint := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(iidStr)+"?include_rebase_in_progress=true")
	var latest gitlabMRResp
	for attempt := 0; attempt < maxPolls; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(pollInterval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return converge.RebaseResult{}, ctx.Err()
			case <-timer.C:
			}
		}
		if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, pollEndpoint, g.headers(), nil, &latest); err != nil {
			return converge.RebaseResult{}, err
		}
		if !latest.RebaseInProgress {
			break
		}
	}

	if strings.TrimSpace(latest.MergeError) != "" || latest.HasConflicts {
		return converge.RebaseResult{
			HasConflict: true,
			NewHeadSHA:  strings.TrimSpace(latest.SHA),
			Reason:      "rebase_conflict",
		}, nil
	}
	if latest.RebaseInProgress {
		return converge.RebaseResult{
			Rebased: false,
			Reason:  "rebase_timeout",
		}, nil
	}

	var newMain string
	if latest.DiffRefs != nil {
		newMain = strings.TrimSpace(latest.DiffRefs.BaseSHA)
	}
	if resolveMainSHA && newMain == "" {
		mainSHA, err := g.GetMainHeadSHA(ctx, repoPath)
		if err != nil {
			return converge.RebaseResult{}, err
		}
		newMain = mainSHA
	}

	return converge.RebaseResult{
		Rebased:    true,
		NewHeadSHA: strings.TrimSpace(latest.SHA),
		NewMainSHA: newMain,
		Reason:     "clean_rebase",
	}, nil
}

// PollChangeStatus queries live MR pipeline and approval status for fallback polling.
func (g *GitLabProvider) PollChangeStatus(ctx context.Context, repoPath, changeID string) (activities.ChangeStatusResult, error) {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return activities.ChangeStatusResult{}, err
	}
	if err := validateVCSChangeID(changeID); err != nil {
		return activities.ChangeStatusResult{}, err
	}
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
			score, truncated := g.latestAIReviewConfidence(ctx, repoPath, changeID, mr.SHA)
			if score <= 0 && !g.requireVerdictHeadSHA && len(g.reviewBotUsernames) == 0 {
				score = 4
			}
			if truncated && score > 3 {
				score = 3
			}
			res.HasReviewDecision = true
			res.Review = converge.ReviewDecision{
				Verdict:         converge.VerdictApproved,
				ApprovedSHA:     mr.SHA,
				AuthorActor:     mr.Author.Username,
				ApproverActor:   approver,
				MergeConfidence: score,
				TruncatedDiff:   truncated,
			}
		} else if independentApprover != "" && strings.TrimSpace(mr.SHA) != "" {
			if g.hasSuccessfulCodeReviewStatus(ctx, repoPath, mr.SHA) {
				score, truncated := g.latestAIReviewConfidence(ctx, repoPath, changeID, mr.SHA)
				if truncated && score > 3 {
					score = 3
				}
				res.HasReviewDecision = true
				res.Review = converge.ReviewDecision{
					Verdict:         converge.VerdictApproved,
					ApprovedSHA:     mr.SHA,
					AuthorActor:     mr.Author.Username,
					ApproverActor:   independentApprover,
					MergeConfidence: score,
					TruncatedDiff:   truncated,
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

const (
	maxJobTraceFetchBytes   = 1 << 20
	tailJobTraceInspectSize = 16 << 10
)

type gitlabPipelineJob struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	Status        string `json:"status"`
	AllowFailure  bool   `json:"allow_failure"`
	FailureReason string `json:"failure_reason"`
}

// RetryTransientCI retries failed jobs in the MR's latest failed pipeline once when all
// non-optional failures match transient runner or git-clone errors and no external review
// commit status failed.
func (g *GitLabProvider) RetryTransientCI(ctx context.Context, repoPath, changeID, headSHA string) (bool, error) {
	trimmedRepo := strings.TrimSpace(repoPath)
	trimmedChange := strings.TrimSpace(changeID)
	if trimmedRepo == "" || trimmedChange == "" {
		return false, nil
	}

	mrEndpoint := g.projectAPI(trimmedRepo, "/merge_requests/"+url.PathEscape(trimmedChange))
	var mr gitlabMRResp
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, mrEndpoint, g.headers(), nil, &mr); err != nil {
		return false, err
	}
	if mr.HeadPipeline == nil || strings.ToLower(strings.TrimSpace(mr.HeadPipeline.Status)) != "failed" {
		return false, nil
	}
	trimmedHead := strings.TrimSpace(headSHA)
	if trimmedHead != "" && strings.TrimSpace(mr.SHA) != "" && strings.TrimSpace(mr.SHA) != trimmedHead {
		return false, nil
	}

	jobsEndpoint := g.projectAPI(trimmedRepo, fmt.Sprintf("/pipelines/%d/jobs?per_page=100&include_retried=true", mr.HeadPipeline.ID))
	var allJobs []gitlabPipelineJob
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, jobsEndpoint, g.headers(), nil, &allJobs); err != nil {
		return false, err
	}

	jobNames := make(map[string]struct{}, len(allJobs))
	jobAttempts := make(map[string]int, len(allJobs))
	latestByName := make(map[string]gitlabPipelineJob, len(allJobs))
	for _, job := range allJobs {
		name := strings.TrimSpace(job.Name)
		if name == "" {
			continue
		}
		jobNames[name] = struct{}{}
		jobAttempts[name]++
		if prev, ok := latestByName[name]; !ok || job.ID > prev.ID {
			latestByName[name] = job
		}
	}

	if trimmedSHA := strings.TrimSpace(mr.SHA); trimmedSHA != "" {
		statusEndpoint := g.projectAPI(trimmedRepo, "/repository/commits/"+url.PathEscape(trimmedSHA)+"/statuses?per_page=100")
		var statuses []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
		}
		if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, statusEndpoint, g.headers(), nil, &statuses); err == nil {
			for _, st := range statuses {
				name := strings.TrimSpace(st.Name)
				if _, isPipelineJob := jobNames[name]; isPipelineJob {
					continue
				}
				lowerStatus := strings.ToLower(strings.TrimSpace(st.Status))
				if lowerStatus == "failed" || lowerStatus == "canceled" {
					return false, nil
				}
			}
		}
	}

	var toRetry []gitlabPipelineJob
	for _, job := range latestByName {
		if job.AllowFailure || strings.ToLower(strings.TrimSpace(job.Status)) != "failed" {
			continue
		}
		if jobAttempts[strings.TrimSpace(job.Name)] > 1 {
			return false, nil
		}
		if isTransientGitLabFailureReason(job.FailureReason) {
			toRetry = append(toRetry, job)
			continue
		}
		trace, err := g.fetchJobTraceTail(ctx, trimmedRepo, job.ID)
		if err != nil || !isTransientJobTrace(trace) {
			return false, nil
		}
		toRetry = append(toRetry, job)
	}
	if len(toRetry) == 0 {
		return false, nil
	}

	sort.Slice(toRetry, func(i, j int) bool {
		return toRetry[i].ID < toRetry[j].ID
	})
	for _, job := range toRetry {
		retryEndpoint := g.projectAPI(trimmedRepo, fmt.Sprintf("/jobs/%d/retry", job.ID))
		if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodPost, retryEndpoint, g.headers(), nil, nil); err != nil {
			return false, err
		}
	}
	return true, nil
}

func (g *GitLabProvider) fetchJobTraceTail(ctx context.Context, repoPath string, jobID int64) (string, error) {
	endpoint := g.projectAPI(repoPath, fmt.Sprintf("/jobs/%d/trace", jobID))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	for k, v := range g.headers() {
		req.Header.Set(k, v)
	}
	resp, err := g.client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxJobTraceFetchBytes))
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", &APIError{Provider: "gitlab", StatusCode: resp.StatusCode, Message: strings.TrimSpace(string(raw))}
	}
	if len(raw) > tailJobTraceInspectSize {
		raw = raw[len(raw)-tailJobTraceInspectSize:]
	}
	return string(raw), nil
}

func isTransientGitLabFailureReason(reason string) bool {
	switch strings.ToLower(strings.TrimSpace(reason)) {
	case "runner_system_failure",
		"stuck_or_timeout_failure",
		"api_failure",
		"scheduler_failure",
		"data_integrity_failure",
		"stale_schedule":
		return true
	default:
		return false
	}
}

func isTransientJobTrace(trace string) bool {
	lower := strings.ToLower(trace)
	for _, needle := range []string{
		"fatal: reference is not a tree:",
		"could not clone ",
		"could not read from remote repository",
		"tls handshake timeout",
		"i/o timeout",
		"connection reset by peer",
		"temporary failure in name resolution",
		"502 bad gateway",
		"503 service unavailable",
		"504 gateway timeout",
		"eai_again",
		"etimedout",
		"econnreset",
	} {
		if strings.Contains(lower, needle) {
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
		if ruleIDs := g.latestAIReviewBlockingRules(ctx, repoPath, changeID, sha); len(ruleIDs) > 0 {
			diag += "; blocking rules: " + strings.Join(ruleIDs, ", ")
		}
	}
	const maxDiagLen = 500
	if len(diag) > maxDiagLen {
		diag = diag[:maxDiagLen-3] + "..."
	}
	return diag, digest
}

func (g *GitLabProvider) latestAIReviewBlockingRules(ctx context.Context, repoPath, changeID, expectedHeadSHA string) []string {
	endpoint := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(changeID)+"/notes?per_page=20&sort=desc")
	var notes []struct {
		Body   string `json:"body"`
		Author struct {
			Username string `json:"username"`
		} `json:"author"`
	}
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, endpoint, g.headers(), nil, &notes); err != nil {
		return nil
	}
	wantHead := strings.TrimSpace(expectedHeadSHA)
	for _, note := range notes {
		if len(g.reviewBotUsernames) == 0 {
			return nil
		}
		author := strings.ToLower(strings.TrimSpace(note.Author.Username))
		if _, allowed := g.reviewBotUsernames[author]; !allowed {
			continue
		}
		matches := aiReviewVerdictRe.FindAllStringSubmatch(note.Body, -1)
		for i := len(matches) - 1; i >= 0; i-- {
			var parsed struct {
				HeadSHA         string   `json:"head_sha"`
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
			noteHead := strings.TrimSpace(parsed.HeadSHA)
			if g.requireVerdictHeadSHA && noteHead == "" {
				continue
			}
			if noteHead != "" && wantHead != "" && !strings.EqualFold(noteHead, wantHead) {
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

func (g *GitLabProvider) latestAIReviewConfidence(ctx context.Context, repoPath, changeID, expectedHeadSHA string) (int, bool) {
	endpoint := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(changeID)+"/notes?per_page=20&sort=desc")
	var notes []struct {
		Body   string `json:"body"`
		Author struct {
			Username string `json:"username"`
		} `json:"author"`
	}
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, endpoint, g.headers(), nil, &notes); err != nil {
		return 0, false
	}
	wantHead := strings.TrimSpace(expectedHeadSHA)
	for _, note := range notes {
		if len(g.reviewBotUsernames) > 0 {
			author := strings.ToLower(strings.TrimSpace(note.Author.Username))
			if _, allowed := g.reviewBotUsernames[author]; !allowed {
				continue
			}
		}
		matches := aiReviewVerdictRe.FindAllStringSubmatch(note.Body, -1)
		for i := len(matches) - 1; i >= 0; i-- {
			var parsed struct {
				HeadSHA         string `json:"head_sha"`
				ReviewTruncated bool   `json:"review_truncated"`
				MergeConfidence struct {
					Score int `json:"score"`
				} `json:"merge_confidence"`
			}
			if err := json.Unmarshal([]byte(matches[i][1]), &parsed); err != nil {
				continue
			}
			noteHead := strings.TrimSpace(parsed.HeadSHA)
			if g.requireVerdictHeadSHA && noteHead == "" {
				continue
			}
			if noteHead != "" && wantHead != "" && !strings.EqualFold(noteHead, wantHead) {
				continue
			}
			score := parsed.MergeConfidence.Score
			if score < 0 {
				score = 0
			}
			if parsed.ReviewTruncated {
				if score > 3 {
					score = 3
				}
				return score, true
			}
			if score > 0 {
				return score, false
			}
			return 0, false
		}
	}
	return 0, false
}

// CloseChange closes an abandoned MR and attempts to clean up its temporary branch.
func (g *GitLabProvider) CloseChange(ctx context.Context, repoPath, changeID, branch, reason string) error {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return err
	}
	if strings.TrimSpace(changeID) != "" {
		if err := validateVCSChangeID(changeID); err != nil {
			return err
		}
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

// CountOpenGardenerMRs counts open merge requests stamped with both the configured bot label
// and activities.GardenerLabel within the team group.
func (g *GitLabProvider) CountOpenGardenerMRs(ctx context.Context, team string) (int, error) {
	labels := g.botLabel
	if labels != activities.GardenerLabel {
		labels = labels + "," + activities.GardenerLabel
	}
	endpoint := fmt.Sprintf(
		"%s/api/v4/groups/%s/merge_requests?state=opened&labels=%s&per_page=100",
		g.baseURL,
		url.PathEscape(team),
		url.QueryEscape(labels),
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
