package vcs

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/activities"
)

// DefaultReceiptMarker embeds a stable HTML comment key for sticky MR/PR receipt upserts.
const DefaultReceiptMarker = "<!-- converge-receipt -->"

// RebaseResult reports the outcome of a VCS server-side branch rebase/update attempt.
type RebaseResult struct {
	Rebased    bool   `json:"rebased"`
	Conflict   bool   `json:"conflict"`
	NewHeadSHA string `json:"newHeadSha,omitempty"`
}

// ProofReceiptInput describes zero-snippet provenance details rendered on a change request.
type ProofReceiptInput struct {
	RunID       string
	Outcome     string
	HeadSHA     string
	Intent      string
	CodemodOnly bool
	Proven      []string
	NotProven   []string
	Reason      string
	Marker      string
}

// FormatProofReceipt renders an Intent / Proven / Not proven markdown receipt containing
// zero source snippets or prompts.
func FormatProofReceipt(in ProofReceiptInput) string {
	marker := strings.TrimSpace(in.Marker)
	if marker == "" {
		marker = DefaultReceiptMarker
	}
	outcome := strings.ToUpper(strings.TrimSpace(in.Outcome))
	if outcome == "" {
		outcome = "PENDING"
	}
	headSHA := sanitizeInline(in.HeadSHA)
	intent := sanitizeInline(in.Intent)
	reason := sanitizeInline(in.Reason)

	var b strings.Builder
	fmt.Fprintf(&b, "%s\n## Converge Proof Receipt — `%s`\n\n", marker, outcome)
	fmt.Fprintf(&b, "- **Intent:** %s\n", intent)
	fmt.Fprintf(&b, "- **Run ID:** `%s` (`%s`, codemod-only: `%t`)\n", sanitizeInline(in.RunID), headSHA, in.CodemodOnly)
	if reason != "n/a" {
		fmt.Fprintf(&b, "- **Reason:** `%s`\n", reason)
	}
	b.WriteString("\n### Proven\n")
	if len(in.Proven) == 0 {
		b.WriteString("- None recorded\n")
	} else {
		for _, item := range in.Proven {
			fmt.Fprintf(&b, "- %s\n", sanitizeInline(item))
		}
	}
	b.WriteString("\n### Not proven\n")
	if len(in.NotProven) == 0 {
		b.WriteString("- None recorded\n")
	} else {
		for _, item := range in.NotProven {
			fmt.Fprintf(&b, "- %s\n", sanitizeInline(item))
		}
	}
	return b.String()
}

func sanitizeInline(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "`", "'")
	if s == "" {
		return "n/a"
	}
	return s
}

// RebaseChange triggers a server-side rebase of the MR onto its target branch and detects conflicts.
func (g *GitLabProvider) RebaseChange(ctx context.Context, repoPath, changeID string) (RebaseResult, error) {
	endpoint := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(changeID)+"/rebase")
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodPut, endpoint, g.headers(), nil, nil); err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && (apiErr.StatusCode == http.StatusConflict || apiErr.StatusCode == http.StatusUnprocessableEntity) {
			return RebaseResult{Conflict: true}, nil
		}
		return RebaseResult{}, err
	}
	var mr struct {
		SHA          string `json:"sha"`
		HasConflicts bool   `json:"has_conflicts"`
		MergeError   string `json:"merge_error"`
	}
	mrURL := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(changeID))
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, mrURL, g.headers(), nil, &mr); err != nil {
		return RebaseResult{}, err
	}
	if mr.HasConflicts || strings.TrimSpace(mr.MergeError) != "" {
		return RebaseResult{Conflict: true, NewHeadSHA: mr.SHA}, nil
	}
	return RebaseResult{Rebased: true, NewHeadSHA: mr.SHA}, nil
}

// CreateRevertChange creates a revert branch off targetBranch, reverts commitSHA on it,
// and opens an MR targeting targetBranch, returning the new MR IID.
func (g *GitLabProvider) CreateRevertChange(ctx context.Context, repoPath, commitSHA, targetBranch, reason string) (string, error) {
	target := strings.TrimSpace(targetBranch)
	if target == "" {
		target = g.defaultBranch
	}
	shortSHA := strings.TrimSpace(commitSHA)
	if len(shortSHA) > 10 {
		shortSHA = shortSHA[:10]
	}
	revertBranch := fmt.Sprintf("converge/revert-%s", shortSHA)

	branchEndpoint := g.projectAPI(repoPath, fmt.Sprintf("/repository/branches?branch=%s&ref=%s",
		url.QueryEscape(revertBranch),
		url.QueryEscape(target),
	))
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodPost, branchEndpoint, g.headers(), nil, nil); err != nil {
		return "", fmt.Errorf("create revert branch: %w", err)
	}

	revertEndpoint := g.projectAPI(repoPath, "/repository/commits/"+url.PathEscape(commitSHA)+"/revert")
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodPost, revertEndpoint, g.headers(), map[string]interface{}{
		"branch": revertBranch,
	}, nil); err != nil {
		return "", fmt.Errorf("revert commit %s: %w", commitSHA, err)
	}

	title := fmt.Sprintf("Revert %s: %s", shortSHA, sanitizeInline(reason))
	var mrResp gitlabMRResp
	mrEndpoint := g.projectAPI(repoPath, "/merge_requests")
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodPost, mrEndpoint, g.headers(), map[string]interface{}{
		"source_branch": revertBranch,
		"target_branch": target,
		"title":         title,
		"description":   fmt.Sprintf("Automated canary revert for commit `%s`.\n\nReason: %s", commitSHA, sanitizeInline(reason)),
	}, &mrResp); err != nil {
		return "", fmt.Errorf("open revert MR: %w", err)
	}
	return strconv.FormatInt(mrResp.IID, 10), nil
}

// UpsertStickyComment updates an existing MR note containing marker or creates a new note.
func (g *GitLabProvider) UpsertStickyComment(ctx context.Context, repoPath, changeID, marker, body string) error {
	cleanMarker := strings.TrimSpace(marker)
	if cleanMarker == "" {
		cleanMarker = DefaultReceiptMarker
	}
	notesEndpoint := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(changeID)+"/notes?per_page=100")
	var notes []struct {
		ID   int64  `json:"id"`
		Body string `json:"body"`
	}
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, notesEndpoint, g.headers(), nil, &notes); err != nil {
		return err
	}
	for _, n := range notes {
		if strings.Contains(n.Body, cleanMarker) {
			updateURL := g.projectAPI(repoPath, fmt.Sprintf("/merge_requests/%s/notes/%d", url.PathEscape(changeID), n.ID))
			return doJSONRequest(ctx, g.client, "gitlab", http.MethodPut, updateURL, g.headers(), map[string]string{
				"body": body,
			}, nil)
		}
	}
	createURL := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(changeID)+"/notes")
	return doJSONRequest(ctx, g.client, "gitlab", http.MethodPost, createURL, g.headers(), map[string]string{
		"body": body,
	}, nil)
}

// SweepStaleChanges finds open MRs authored by botAuthor across repos whose updated_at
// is older than now - req.MaxAge, posts an expiry note, and closes them (unless DryRun).
func (g *GitLabProvider) SweepStaleChanges(ctx context.Context, botAuthor string, repos []string, now time.Time, req activities.JanitorSweepRequest) (activities.JanitorSweepResult, error) {
	if req.MaxAge <= 0 {
		return activities.JanitorSweepResult{}, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cutoff := now.UTC().Add(-req.MaxAge)
	var out activities.JanitorSweepResult

	for _, repoPath := range repos {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		endpoint := g.projectAPI(repoPath, fmt.Sprintf("/merge_requests?state=opened&author_username=%s&per_page=100", url.QueryEscape(botAuthor)))
		var mrs []struct {
			IID          int64  `json:"iid"`
			SourceBranch string `json:"source_branch"`
			UpdatedAt    string `json:"updated_at"`
		}
		if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, endpoint, g.headers(), nil, &mrs); err != nil {
			return out, err
		}
		for _, mr := range mrs {
			out.Scanned++
			updatedAt, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(mr.UpdatedAt))
			if err != nil {
				return out, fmt.Errorf("parse updated_at %q on %s!%d: %w", mr.UpdatedAt, repoPath, mr.IID, err)
			}
			if !updatedAt.Before(cutoff) {
				out.Skipped++
				continue
			}
			changeID := strconv.FormatInt(mr.IID, 10)
			out.Cleaned++
			out.Targets = append(out.Targets, fmt.Sprintf("%s!%s", repoPath, changeID))
			if req.DryRun {
				continue
			}
			_ = g.UpsertStickyComment(ctx, repoPath, changeID, DefaultReceiptMarker,
				fmt.Sprintf("%s\nClosing stale automated MR after %s without merge.", DefaultReceiptMarker, req.MaxAge))
			if err := g.CloseChange(ctx, repoPath, changeID, mr.SourceBranch, "stale_bot_mr_timeout"); err != nil {
				return out, err
			}
		}
	}
	return out, nil
}

// RebaseChange triggers GitHub's update-branch API for PR changeID and detects merge conflicts.
func (g *GitHubProvider) RebaseChange(ctx context.Context, repoPath, changeID string) (RebaseResult, error) {
	endpoint := g.repoAPI(repoPath, "/pulls/"+url.PathEscape(changeID)+"/update-branch")
	if err := doJSONRequest(ctx, g.client, "github", http.MethodPut, endpoint, g.headers(), map[string]interface{}{}, nil); err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && (apiErr.StatusCode == http.StatusConflict || apiErr.StatusCode == http.StatusUnprocessableEntity) {
			return RebaseResult{Conflict: true}, nil
		}
		return RebaseResult{}, err
	}
	var pr githubPRResp
	if err := doJSONRequest(ctx, g.client, "github", http.MethodGet, g.repoAPI(repoPath, "/pulls/"+url.PathEscape(changeID)), g.headers(), nil, &pr); err != nil {
		return RebaseResult{}, err
	}
	return RebaseResult{Rebased: true, NewHeadSHA: pr.Head.SHA}, nil
}

// CreateRevertChange creates a revert commit against commitSHA's parent tree onto a new
// revert branch off targetBranch and opens a revert PR.
func (g *GitHubProvider) CreateRevertChange(ctx context.Context, repoPath, commitSHA, targetBranch, reason string) (string, error) {
	target := strings.TrimSpace(targetBranch)
	if target == "" {
		target = g.defaultBranch
	}
	var commitInfo struct {
		Parents []struct {
			SHA string `json:"sha"`
		} `json:"parents"`
	}
	if err := doJSONRequest(ctx, g.client, "github", http.MethodGet, g.repoAPI(repoPath, "/git/commits/"+url.PathEscape(commitSHA)), g.headers(), nil, &commitInfo); err != nil {
		return "", err
	}
	if len(commitInfo.Parents) == 0 {
		return "", fmt.Errorf("cannot revert root commit %s", commitSHA)
	}
	var parentCommit struct {
		Tree struct {
			SHA string `json:"sha"`
		} `json:"tree"`
	}
	if err := doJSONRequest(ctx, g.client, "github", http.MethodGet, g.repoAPI(repoPath, "/git/commits/"+url.PathEscape(commitInfo.Parents[0].SHA)), g.headers(), nil, &parentCommit); err != nil {
		return "", err
	}
	targetHeadSHA, err := g.GetMainHeadSHA(ctx, repoPath)
	if err != nil {
		return "", err
	}

	shortSHA := strings.TrimSpace(commitSHA)
	if len(shortSHA) > 10 {
		shortSHA = shortSHA[:10]
	}
	revertBranch := fmt.Sprintf("converge/revert-%s", shortSHA)

	var revCommit struct {
		SHA string `json:"sha"`
	}
	if err := doJSONRequest(ctx, g.client, "github", http.MethodPost, g.repoAPI(repoPath, "/git/commits"), g.headers(), map[string]interface{}{
		"message": fmt.Sprintf("Revert %s: %s", shortSHA, sanitizeInline(reason)),
		"tree":    parentCommit.Tree.SHA,
		"parents": []string{targetHeadSHA},
	}, &revCommit); err != nil {
		return "", err
	}
	if err := doJSONRequest(ctx, g.client, "github", http.MethodPost, g.repoAPI(repoPath, "/git/refs"), g.headers(), map[string]interface{}{
		"ref": "refs/heads/" + revertBranch,
		"sha": revCommit.SHA,
	}, nil); err != nil {
		return "", err
	}

	var prResp struct {
		Number int64 `json:"number"`
	}
	if err := doJSONRequest(ctx, g.client, "github", http.MethodPost, g.repoAPI(repoPath, "/pulls"), g.headers(), map[string]interface{}{
		"head":  revertBranch,
		"base":  target,
		"title": fmt.Sprintf("Revert %s: %s", shortSHA, sanitizeInline(reason)),
		"body":  fmt.Sprintf("Automated canary revert for `%s`.\n\nReason: %s", commitSHA, sanitizeInline(reason)),
	}, &prResp); err != nil {
		return "", err
	}
	return strconv.FormatInt(prResp.Number, 10), nil
}

// UpsertStickyComment updates an existing PR issue comment containing marker or creates one.
func (g *GitHubProvider) UpsertStickyComment(ctx context.Context, repoPath, changeID, marker, body string) error {
	cleanMarker := strings.TrimSpace(marker)
	if cleanMarker == "" {
		cleanMarker = DefaultReceiptMarker
	}
	commentsURL := g.repoAPI(repoPath, "/issues/"+url.PathEscape(changeID)+"/comments?per_page=100")
	var comments []struct {
		ID   int64  `json:"id"`
		Body string `json:"body"`
	}
	if err := doJSONRequest(ctx, g.client, "github", http.MethodGet, commentsURL, g.headers(), nil, &comments); err != nil {
		return err
	}
	for _, c := range comments {
		if strings.Contains(c.Body, cleanMarker) {
			patchURL := g.repoAPI(repoPath, fmt.Sprintf("/issues/comments/%d", c.ID))
			return doJSONRequest(ctx, g.client, "github", http.MethodPatch, patchURL, g.headers(), map[string]string{
				"body": body,
			}, nil)
		}
	}
	createURL := g.repoAPI(repoPath, "/issues/"+url.PathEscape(changeID)+"/comments")
	return doJSONRequest(ctx, g.client, "github", http.MethodPost, createURL, g.headers(), map[string]string{
		"body": body,
	}, nil)
}

// SweepStaleChanges closes open PRs authored by botAuthor older than now - req.MaxAge.
func (g *GitHubProvider) SweepStaleChanges(ctx context.Context, botAuthor string, repos []string, now time.Time, req activities.JanitorSweepRequest) (activities.JanitorSweepResult, error) {
	if req.MaxAge <= 0 {
		return activities.JanitorSweepResult{}, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cutoff := now.UTC().Add(-req.MaxAge)
	var out activities.JanitorSweepResult

	for _, repoPath := range repos {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		prsURL := g.repoAPI(repoPath, "/pulls?state=open&per_page=100")
		var prs []struct {
			Number int64 `json:"number"`
			User   struct {
				Login string `json:"login"`
			} `json:"user"`
			Head struct {
				Ref string `json:"ref"`
			} `json:"head"`
			UpdatedAt string `json:"updated_at"`
		}
		if err := doJSONRequest(ctx, g.client, "github", http.MethodGet, prsURL, g.headers(), nil, &prs); err != nil {
			return out, err
		}
		for _, pr := range prs {
			if !strings.EqualFold(strings.TrimSpace(pr.User.Login), strings.TrimSpace(botAuthor)) {
				continue
			}
			out.Scanned++
			updatedAt, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(pr.UpdatedAt))
			if err != nil {
				return out, fmt.Errorf("parse updated_at %q on %s#%d: %w", pr.UpdatedAt, repoPath, pr.Number, err)
			}
			if !updatedAt.Before(cutoff) {
				out.Skipped++
				continue
			}
			changeID := strconv.FormatInt(pr.Number, 10)
			out.Cleaned++
			out.Targets = append(out.Targets, fmt.Sprintf("%s#%s", repoPath, changeID))
			if req.DryRun {
				continue
			}
			_ = g.UpsertStickyComment(ctx, repoPath, changeID, DefaultReceiptMarker,
				fmt.Sprintf("%s\nClosing stale automated PR after %s without merge.", DefaultReceiptMarker, req.MaxAge))
			if err := g.CloseChange(ctx, repoPath, changeID, pr.Head.Ref, "stale_bot_pr_timeout"); err != nil {
				return out, err
			}
		}
	}
	return out, nil
}
