package vcs

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/activities"
)

const (
	defaultOrphanDraftMaxAge     = 24 * time.Hour
	defaultAbandonedReminderAge  = 14 * 24 * time.Hour
	defaultAbandonedCloseAge     = 21 * 24 * time.Hour
	defaultDigestMaxAge          = 30 * 24 * time.Hour
	defaultTokenExpiryWarningAge = 14 * 24 * time.Hour
	abandonedReminderMarker      = "<!-- converge-abandoned-reminder -->"
	digestIssueLabel             = "converge-digest"
)

var digestRepoLineRe = regexp.MustCompile("(?m)^- `([^`]+)`")

func (g *GitLabProvider) effectiveGroups(prefixes []string) []string {
	if len(prefixes) > 0 {
		var out []string
		for _, p := range prefixes {
			if trimmed := strings.Trim(strings.TrimSpace(p), "/"); trimmed != "" {
				out = append(out, trimmed)
			}
		}
		return out
	}
	return append([]string(nil), g.groups...)
}

func mrRepoPath(mr gitlabMRResp) string {
	if mr.References != nil && mr.References.Full != "" {
		if idx := strings.Index(mr.References.Full, "!"); idx > 0 {
			return strings.Trim(mr.References.Full[:idx], "/")
		}
	}
	if mr.WebURL != "" {
		if u, err := url.Parse(mr.WebURL); err == nil {
			if idx := strings.Index(u.Path, "/-/merge_requests/"); idx > 0 {
				return strings.Trim(u.Path[:idx], "/")
			}
		}
	}
	return ""
}

func runIDFromBranch(branch string) string {
	b := strings.TrimSpace(branch)
	if strings.HasPrefix(b, "factory/factory-") {
		return strings.TrimPrefix(b, "factory/factory-")
	}
	if strings.HasPrefix(b, "converge/") {
		return strings.TrimPrefix(b, "converge/")
	}
	return ""
}

func (g *GitLabProvider) isExternalManagedMR(mr gitlabMRResp) bool {
	if author := strings.TrimSpace(mr.Author.Username); author != "" {
		if _, skip := g.skipAuthors[strings.ToLower(author)]; skip {
			return true
		}
	}
	if g.externalManagedLabel != "" {
		for _, lbl := range mr.Labels {
			if strings.EqualFold(strings.TrimSpace(lbl), g.externalManagedLabel) {
				return true
			}
		}
	}
	return false
}

// SweepOrphanDrafts closes opened merge requests carrying the verifying janitor marker whose
// age exceeds MaxAge (default 24h) and whose associated workflow is no longer active.
func (g *GitLabProvider) SweepOrphanDrafts(ctx context.Context, req activities.JanitorSweepRequest) (activities.JanitorSweepResult, error) {
	maxAge := req.MaxAge
	if maxAge <= 0 {
		maxAge = defaultOrphanDraftMaxAge
	}
	cutoff := g.now().UTC().Add(-maxAge)

	var out activities.JanitorSweepResult
	for _, grp := range g.effectiveGroups(req.RepoPrefixes) {
		endpoint := fmt.Sprintf(
			"%s/api/v4/groups/%s/merge_requests?state=opened&labels=%s&per_page=100",
			g.baseURL,
			url.PathEscape(grp),
			url.QueryEscape(g.verifyingLabel),
		)
		var mrs []gitlabMRResp
		if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, endpoint, g.headers(), nil, &mrs); err != nil {
			return out, err
		}
		for _, mr := range mrs {
			out.Scanned++
			if g.isExternalManagedMR(mr) {
				out.Skipped++
				continue
			}
			createdAt, err := time.Parse(time.RFC3339, mr.CreatedAt)
			if err != nil || !createdAt.Before(cutoff) {
				out.Skipped++
				continue
			}
			if g.isRunActive != nil {
				if runID := runIDFromBranch(mr.SourceBranch); runID != "" {
					active, err := g.isRunActive(ctx, runID)
					if err != nil || active {
						out.Skipped++
						continue
					}
				}
			}
			repoPath := mrRepoPath(mr)
			if repoPath == "" {
				out.Skipped++
				continue
			}
			changeID := strconv.FormatInt(mr.IID, 10)
			target := fmt.Sprintf("%s!%s", repoPath, changeID)
			if !req.DryRun {
				if err := g.CloseChange(ctx, repoPath, changeID, mr.SourceBranch, "orphan_verifying_draft"); err != nil {
					return out, err
				}
			}
			out.Cleaned++
			out.Targets = append(out.Targets, target)
		}
	}
	return out, nil
}

// SweepAbandonedChanges posts an idempotent 14d inactivity reminder on escalated bot MRs
// and closes + deletes source branches for MRs idle >= 21d.
func (g *GitLabProvider) SweepAbandonedChanges(ctx context.Context, req activities.JanitorSweepRequest) (activities.JanitorSweepResult, error) {
	now := g.now().UTC()
	reminderCutoff := now.Add(-defaultAbandonedReminderAge)
	closeCutoff := now.Add(-defaultAbandonedCloseAge)

	var out activities.JanitorSweepResult
	for _, grp := range g.effectiveGroups(req.RepoPrefixes) {
		endpoint := fmt.Sprintf(
			"%s/api/v4/groups/%s/merge_requests?state=opened&labels=%s&per_page=100",
			g.baseURL,
			url.PathEscape(grp),
			url.QueryEscape(g.botLabel),
		)
		var mrs []gitlabMRResp
		if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, endpoint, g.headers(), nil, &mrs); err != nil {
			return out, err
		}
		for _, mr := range mrs {
			out.Scanned++
			if g.isExternalManagedMR(mr) {
				out.Skipped++
				continue
			}
			updatedAt, err := time.Parse(time.RFC3339, mr.UpdatedAt)
			if err != nil {
				out.Skipped++
				continue
			}
			repoPath := mrRepoPath(mr)
			if repoPath == "" {
				out.Skipped++
				continue
			}
			changeID := strconv.FormatInt(mr.IID, 10)
			if g.isRunActive != nil {
				if runID := runIDFromBranch(mr.SourceBranch); runID != "" {
					active, err := g.isRunActive(ctx, runID)
					if err != nil || active {
						out.Skipped++
						continue
					}
				}
			}
			if updatedAt.Before(closeCutoff) {
				if !req.DryRun {
					if err := g.CloseChange(ctx, repoPath, changeID, mr.SourceBranch, "abandoned_21d"); err != nil {
						return out, err
					}
				}
				out.Cleaned++
				out.Targets = append(out.Targets, fmt.Sprintf("closed:%s!%s", repoPath, changeID))
				continue
			}
			if updatedAt.Before(reminderCutoff) {
				alreadyReminded, err := g.hasMRNoteMarker(ctx, repoPath, changeID, abandonedReminderMarker)
				if err != nil {
					return out, err
				}
				if alreadyReminded {
					out.Skipped++
					continue
				}
				if !req.DryRun {
					noteURL := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(changeID)+"/notes")
					body := abandonedReminderMarker + "\nThis automated MR has been inactive for 14 days and will be closed after 21 days of inactivity."
					if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodPost, noteURL, g.headers(), map[string]string{
						"body": body,
					}, nil); err != nil {
						return out, err
					}
				}
				out.Cleaned++
				out.Targets = append(out.Targets, fmt.Sprintf("reminded:%s!%s", repoPath, changeID))
				continue
			}
			out.Skipped++
		}
	}
	return out, nil
}

func (g *GitLabProvider) hasMRNoteMarker(ctx context.Context, repoPath, changeID, marker string) (bool, error) {
	endpoint := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(changeID)+"/notes?per_page=100")
	var notes []struct {
		Body string `json:"body"`
	}
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, endpoint, g.headers(), nil, &notes); err != nil {
		return false, err
	}
	for _, n := range notes {
		if strings.Contains(n.Body, marker) {
			return true, nil
		}
	}
	return false, nil
}

// SweepResolvedDigests closes open digest issues once they exceed 30d or every listed failed
// repository no longer has an open factory MR.
func (g *GitLabProvider) SweepResolvedDigests(ctx context.Context, req activities.JanitorSweepRequest) (activities.JanitorSweepResult, error) {
	if g.digestProject == "" {
		return activities.JanitorSweepResult{}, nil
	}
	cutoff := g.now().UTC().Add(-defaultDigestMaxAge)
	endpoint := g.projectAPI(g.digestProject, "/issues?state=opened&labels="+url.QueryEscape(digestIssueLabel)+"&per_page=100")
	var issues []struct {
		IID         int64  `json:"iid"`
		CreatedAt   string `json:"created_at"`
		Description string `json:"description"`
	}
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, endpoint, g.headers(), nil, &issues); err != nil {
		return activities.JanitorSweepResult{}, err
	}

	var out activities.JanitorSweepResult
	for _, iss := range issues {
		out.Scanned++
		createdAt, err := time.Parse(time.RFC3339, iss.CreatedAt)
		stale := err == nil && createdAt.Before(cutoff)
		resolved := false
		if !stale {
			repos := extractDigestRepos(iss.Description)
			if len(repos) > 0 {
				allClear := true
				for _, repo := range repos {
					openCount, err := g.countOpenFactoryMRsForRepo(ctx, repo)
					if err != nil || openCount > 0 {
						allClear = false
						break
					}
				}
				resolved = allClear
			}
		}
		if !stale && !resolved {
			out.Skipped++
			continue
		}
		iidStr := strconv.FormatInt(iss.IID, 10)
		if !req.DryRun {
			closeURL := g.projectAPI(g.digestProject, "/issues/"+url.PathEscape(iidStr))
			if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodPut, closeURL, g.headers(), map[string]string{
				"state_event": "close",
			}, nil); err != nil {
				return out, err
			}
		}
		out.Cleaned++
		out.Targets = append(out.Targets, fmt.Sprintf("%s#%s", g.digestProject, iidStr))
	}
	return out, nil
}

func extractDigestRepos(desc string) []string {
	matches := digestRepoLineRe.FindAllStringSubmatch(desc, -1)
	if len(matches) == 0 {
		return nil
	}
	var repos []string
	seen := make(map[string]bool)
	for _, m := range matches {
		if len(m) > 1 && m[1] != "" && !seen[m[1]] {
			seen[m[1]] = true
			repos = append(repos, m[1])
		}
	}
	return repos
}

func (g *GitLabProvider) countOpenFactoryMRsForRepo(ctx context.Context, repoPath string) (int, error) {
	total := 0
	for _, lbl := range []string{g.verifyingLabel, g.botLabel} {
		endpoint := g.projectAPI(repoPath, "/merge_requests?state=opened&labels="+url.QueryEscape(lbl)+"&per_page=20")
		var mrs []gitlabMRResp
		if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, endpoint, g.headers(), nil, &mrs); err != nil {
			return 0, err
		}
		total += len(mrs)
	}
	return total, nil
}

// AuditHealth verifies that enrolled group webhooks remain active and that the GitLab bot
// token is not within 14 days of expiration.
func (g *GitLabProvider) AuditHealth(ctx context.Context, req activities.JanitorSweepRequest) (activities.JanitorSweepResult, error) {
	var out activities.JanitorSweepResult
	for _, grp := range g.effectiveGroups(req.RepoPrefixes) {
		endpoint := fmt.Sprintf("%s/api/v4/groups/%s/hooks?per_page=100", g.baseURL, url.PathEscape(grp))
		var hooks []struct {
			ID          int64  `json:"id"`
			URL         string `json:"url"`
			AlertStatus string `json:"alert_status"`
		}
		if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, endpoint, g.headers(), nil, &hooks); err != nil {
			var apiErr *APIError
			if errors.As(err, &apiErr) && (apiErr.StatusCode == http.StatusForbidden || apiErr.StatusCode == http.StatusNotFound) {
				out.Skipped++
				continue
			}
			return out, err
		}
		for _, h := range hooks {
			out.Scanned++
			status := strings.ToLower(strings.TrimSpace(h.AlertStatus))
			if status == "disabled" || status == "temporarily_disabled" {
				out.Cleaned++
				out.Targets = append(out.Targets, fmt.Sprintf("webhook:%s:%d:%s", grp, h.ID, status))
			} else {
				out.Skipped++
			}
		}
	}

	tokEndpoint := fmt.Sprintf("%s/api/v4/personal_access_tokens/self", g.baseURL)
	var tokInfo struct {
		ID        int64  `json:"id"`
		Name      string `json:"name"`
		Revoked   bool   `json:"revoked"`
		Active    bool   `json:"active"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, tokEndpoint, g.headers(), nil, &tokInfo); err != nil {
		return out, err
	}
	out.Scanned++
	if tokInfo.Revoked || (tokInfo.ExpiresAt != "" && isExpiringWithin(tokInfo.ExpiresAt, g.now().UTC(), defaultTokenExpiryWarningAge)) {
		out.Cleaned++
		out.Targets = append(out.Targets, fmt.Sprintf("token:%s:%s", tokInfo.Name, tokInfo.ExpiresAt))
	} else {
		out.Skipped++
	}
	return out, nil
}

func isExpiringWithin(expiresAt string, now time.Time, window time.Duration) bool {
	trimmed := strings.TrimSpace(expiresAt)
	if trimmed == "" {
		return false
	}
	t, err := time.Parse("2006-01-02", trimmed)
	if err != nil {
		t, err = time.Parse(time.RFC3339, trimmed)
		if err != nil {
			return false
		}
	}
	return !t.After(now.Add(window))
}
