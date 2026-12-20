package vcs

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/activities"
)

type githubJanitorPRResp struct {
	Number    int64  `json:"number"`
	Draft     bool   `json:"draft"`
	CreatedAt string `json:"created_at"`
	Head      struct {
		Ref string `json:"ref"`
		SHA string `json:"sha"`
	} `json:"head"`
	Labels []struct {
		Name string `json:"name"`
	} `json:"labels"`
}

type githubSearchIssuesResp struct {
	Items []struct {
		Number        int64  `json:"number"`
		HTMLURL       string `json:"html_url"`
		RepositoryURL string `json:"repository_url"`
		CreatedAt     string `json:"created_at"`
		PullRequest   *struct {
			URL string `json:"url"`
		} `json:"pull_request,omitempty"`
	} `json:"items"`
}

func repoPathFromGitHubRepositoryURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if idx := strings.Index(trimmed, "/repos/"); idx >= 0 {
		return strings.Trim(trimmed[idx+len("/repos/"):], "/")
	}
	return ""
}

// SweepOrphanDrafts closes open draft pull requests whose age exceeds req.MaxAge (default 24h)
// and whose associated workflow is no longer active.
func (g *GitHubProvider) SweepOrphanDrafts(ctx context.Context, req activities.JanitorSweepRequest) (activities.JanitorSweepResult, error) {
	maxAge := req.MaxAge
	if maxAge <= 0 {
		maxAge = defaultOrphanDraftMaxAge
	}
	cutoff := time.Now().UTC().Add(-maxAge)
	label := strings.TrimSpace(g.botLabel)
	if label == "" {
		label = "converge-verifying"
	}

	var out activities.JanitorSweepResult
	prefixes := req.RepoPrefixes
	if len(prefixes) == 0 {
		prefixes = []string{""}
	}

	seen := make(map[string]struct{})
	for _, prefix := range prefixes {
		p := stripHostPrefix(prefix, g.baseURL, "github.com")
		if p != "" {
			if err := validateVCSRepoPath(p); err != nil {
				return out, err
			}
		}
		// If prefix looks like a full owner/repo (2 segments without wildcard), scan its open PRs directly.
		if p != "" && strings.Count(p, "/") == 1 {
			var prs []githubJanitorPRResp
			endpoint := g.repoAPI(p, "/pulls?state=open&per_page=100")
			if err := doJSONRequest(ctx, g.client, "github", http.MethodGet, endpoint, g.headers(), nil, &prs); err != nil {
				return out, err
			}
			for _, pr := range prs {
				key := fmt.Sprintf("%s#%d", p, pr.Number)
				if _, dup := seen[key]; dup {
					continue
				}
				seen[key] = struct{}{}
				out.Scanned++
				if !hasGitHubLabel(pr.Labels, label) || !pr.Draft {
					out.Skipped++
					continue
				}
				createdAt, err := time.Parse(time.RFC3339, pr.CreatedAt)
				if err != nil || !createdAt.Before(cutoff) {
					out.Skipped++
					continue
				}
				if g.isRunActive != nil {
					if runID := runIDFromBranch(pr.Head.Ref); runID != "" {
						active, err := g.isRunActive(ctx, runID)
						if err != nil || active {
							out.Skipped++
							continue
						}
					}
				}
				changeID := strconv.FormatInt(pr.Number, 10)
				if !req.DryRun {
					if err := g.CloseChange(ctx, p, changeID, pr.Head.Ref, "orphan_verifying_draft"); err != nil {
						return out, err
					}
				}
				out.Cleaned++
				out.Targets = append(out.Targets, key)
			}
			continue
		}

		q := fmt.Sprintf("is:pr is:open draft:true label:%q", label)
		if p != "" && !strings.Contains(p, "/") {
			q += " user:" + p
		}
		endpoint := g.baseURL + "/search/issues?per_page=100&q=" + url.QueryEscape(q)
		var resp githubSearchIssuesResp
		if err := doJSONRequest(ctx, g.client, "github", http.MethodGet, endpoint, g.headers(), nil, &resp); err != nil {
			return out, err
		}
		for _, item := range resp.Items {
			repoPath := repoPathFromGitHubRepositoryURL(item.RepositoryURL)
			if repoPath == "" {
				out.Scanned++
				out.Skipped++
				continue
			}
			if p != "" {
				normP := strings.TrimPrefix(p, "github.com/")
				if repoPath != normP && !strings.HasPrefix(repoPath, normP+"/") {
					continue
				}
			}
			key := fmt.Sprintf("%s#%d", repoPath, item.Number)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			out.Scanned++

			createdAt, err := time.Parse(time.RFC3339, item.CreatedAt)
			if err != nil || !createdAt.Before(cutoff) {
				out.Skipped++
				continue
			}
			changeID := strconv.FormatInt(item.Number, 10)
			var pr githubJanitorPRResp
			needPRFetch := !req.DryRun || g.isRunActive != nil
			if needPRFetch {
				if err := doJSONRequest(ctx, g.client, "github", http.MethodGet, g.repoAPI(repoPath, "/pulls/"+url.PathEscape(changeID)), g.headers(), nil, &pr); err != nil {
					return out, err
				}
				if g.isRunActive != nil {
					if runID := runIDFromBranch(pr.Head.Ref); runID != "" {
						active, err := g.isRunActive(ctx, runID)
						if err != nil || active {
							out.Skipped++
							continue
						}
					}
				}
			}
			if !req.DryRun {
				if err := g.CloseChange(ctx, repoPath, changeID, pr.Head.Ref, "orphan_verifying_draft"); err != nil {
					return out, err
				}
			}
			out.Cleaned++
			out.Targets = append(out.Targets, key)
		}
	}
	return out, nil
}

func hasGitHubLabel(labels []struct {
	Name string `json:"name"`
}, want string) bool {
	for _, l := range labels {
		if strings.EqualFold(strings.TrimSpace(l.Name), want) {
			return true
		}
	}
	return false
}
