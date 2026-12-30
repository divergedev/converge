package vcs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
)

// DefaultReceiptMarker embeds a stable HTML comment key for sticky MR/PR receipt upserts.
const DefaultReceiptMarker = "<!-- converge-receipt -->"

const (
	defaultMaxBlobReadBytes     int64 = 4 << 20
	defaultWaitMergeableWindow        = 60 * time.Second
	defaultWaitMergeablePoll          = 2 * time.Second
	maxExternalDescriptionBytes       = 4096
)

// ChangeCommenter posts a review comment onto a pull/merge request on a VCS forge.
type ChangeCommenter interface {
	PostChangeComment(ctx context.Context, repoPath, changeID, body string) error
}

// StickyCommenter updates an existing bot-authored comment containing marker or creates a new one.
type StickyCommenter = converge.StickyCommenter

// LabelAdder appends labels onto an existing pull/merge request without removing existing labels.
type LabelAdder = converge.LabelAdder

// LabelRemover removes specific labels from an existing pull/merge request.
type LabelRemover = converge.LabelRemover

// IssueUpserter updates an open issue whose body contains marker or creates a new one.
type IssueUpserter = converge.IssueUpserter

// ChangeApprover submits an approval bound to headSHA on a pull/merge request.
type ChangeApprover = converge.ChangeApprover

// MergeReadinessPoller waits until a change request reports mergeable state or timeout elapses.
type MergeReadinessPoller = converge.MergeReadinessPoller

// CASRebaser triggers a server-side rebase guarded by expectedHeadSHA.
type CASRebaser = converge.CASRebaser

// BlobReader reads raw file contents at a specific Git ref from the VCS forge.
type BlobReader = converge.BlobReader

// RevertCreator opens a revert merge/pull request targeting targetBranch.
type RevertCreator = converge.RevertCreator

// ExternalChange describes an open external pull/merge request discovered via forge polling.
type ExternalChange = converge.ExternalChange

// ExternalChangeLister discovers open external pull/merge requests authored by allowed accounts.
type ExternalChangeLister = converge.ExternalChangeEnumerator

// ExternalChangeDetails carries hydrated metadata for a single external PR/MR without raw diff bytes.
type ExternalChangeDetails = converge.ExternalChangeDetails

// ExternalChangeHydrator fetches SHAs, commit authors, and changed file paths for one external PR/MR.
type ExternalChangeHydrator = converge.ExternalChangeHydrator

// PostChangeComment posts a review note on a GitLab merge request.
func (g *GitLabProvider) PostChangeComment(ctx context.Context, repoPath, changeID, body string) error {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return err
	}
	if err := validateVCSChangeID(changeID); err != nil {
		return err
	}
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return errors.New("comment body is required")
	}
	createURL := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(changeID)+"/notes")
	return doJSONRequest(ctx, g.client, "gitlab", http.MethodPost, createURL, g.headers(), map[string]string{
		"body": trimmed,
	}, nil)
}

// PostChangeComment posts a review comment on a GitHub pull request.
func (g *GitHubProvider) PostChangeComment(ctx context.Context, repoPath, changeID, body string) error {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return err
	}
	if err := validateVCSChangeID(changeID); err != nil {
		return err
	}
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return errors.New("comment body is required")
	}
	createURL := g.repoAPI(repoPath, "/issues/"+url.PathEscape(changeID)+"/comments")
	return doJSONRequest(ctx, g.client, "github", http.MethodPost, createURL, g.headers(), map[string]string{
		"body": trimmed,
	}, nil)
}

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

// RebaseChange triggers a server-side rebase of the MR onto its target branch and polls to completion.
func (g *GitLabProvider) RebaseChange(ctx context.Context, repoPath, changeID string) (RebaseResult, error) {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return RebaseResult{}, err
	}
	if err := validateVCSChangeID(changeID); err != nil {
		return RebaseResult{}, err
	}
	res, err := g.rebaseMRByIID(ctx, repoPath, changeID, false)
	if err != nil {
		return RebaseResult{}, err
	}
	return RebaseResult{
		Rebased:    res.Rebased,
		Conflict:   res.HasConflict,
		NewHeadSHA: res.NewHeadSHA,
	}, nil
}

// RebaseChangeWithCAS verifies the MR head matches expectedHeadSHA (when non-empty), triggers a
// server-side rebase, polls until completion, and returns the unified converge.RebaseResult.
func (g *GitLabProvider) RebaseChangeWithCAS(ctx context.Context, repoPath, changeID, expectedHeadSHA string) (converge.RebaseResult, error) {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return converge.RebaseResult{}, err
	}
	if err := validateVCSChangeID(changeID); err != nil {
		return converge.RebaseResult{}, err
	}
	if expHead := strings.TrimSpace(expectedHeadSHA); expHead != "" {
		mrURL := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(changeID))
		var mr gitlabMRResp
		if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, mrURL, g.headers(), nil, &mr); err != nil {
			return converge.RebaseResult{}, err
		}
		if !strings.EqualFold(strings.TrimSpace(mr.SHA), expHead) {
			return converge.RebaseResult{
				Rebased: false,
				Reason:  "head_sha_mismatch",
			}, nil
		}
	}
	return g.rebaseMRByIID(ctx, repoPath, changeID, true)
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
	if g.branchNormalizer != nil {
		if normalized := strings.TrimSpace(g.branchNormalizer(revertBranch)); normalized != "" {
			revertBranch = normalized
		}
	}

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

// UpsertStickyComment updates an existing bot-authored MR note containing marker or creates a new note.
func (g *GitLabProvider) UpsertStickyComment(ctx context.Context, repoPath, changeID, marker, body string) error {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return err
	}
	if err := validateVCSChangeID(changeID); err != nil {
		return err
	}
	cleanMarker := strings.TrimSpace(marker)
	if cleanMarker == "" {
		cleanMarker = DefaultReceiptMarker
	}
	selfUser, _ := g.resolveSelfUsername(ctx)
	notesEndpoint := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(changeID)+"/notes?per_page=100&sort=desc")
	var notes []struct {
		ID     int64  `json:"id"`
		Body   string `json:"body"`
		Author struct {
			Username string `json:"username"`
		} `json:"author"`
	}
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, notesEndpoint, g.headers(), nil, &notes); err != nil {
		return err
	}
	for _, n := range notes {
		if !strings.Contains(n.Body, cleanMarker) {
			continue
		}
		noteAuthor := strings.TrimSpace(n.Author.Username)
		if selfUser != "" {
			if !strings.EqualFold(noteAuthor, selfUser) {
				continue
			}
		} else if noteAuthor != "" {
			continue
		}
		updateURL := g.projectAPI(repoPath, fmt.Sprintf("/merge_requests/%s/notes/%d", url.PathEscape(changeID), n.ID))
		return doJSONRequest(ctx, g.client, "gitlab", http.MethodPut, updateURL, g.headers(), map[string]string{
			"body": body,
		}, nil)
	}
	createURL := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(changeID)+"/notes")
	return doJSONRequest(ctx, g.client, "gitlab", http.MethodPost, createURL, g.headers(), map[string]string{
		"body": body,
	}, nil)
}

// GetFileAtRef retrieves raw file contents from a GitLab repository at ref.
func (g *GitLabProvider) GetFileAtRef(ctx context.Context, repoPath, ref, filePath string) ([]byte, error) {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return nil, err
	}
	cleanRef := strings.TrimSpace(ref)
	if cleanRef == "" {
		return nil, errors.New("vcs: ref is required")
	}
	cleanPath, err := validateVCSFilePath(filePath)
	if err != nil {
		return nil, err
	}
	endpoint := g.projectAPI(repoPath, "/repository/files/"+url.PathEscape(cleanPath)+"/raw?ref="+url.QueryEscape(cleanRef))
	data, err := doRawRequest(ctx, g.client, "gitlab", endpoint, g.headers(), defaultMaxBlobReadBytes)
	if err != nil {
		return nil, wrapBlobNotFound(err)
	}
	return data, nil
}

// ApproveChange approves a GitLab merge request pinned to headSHA when provided.
func (g *GitLabProvider) ApproveChange(ctx context.Context, repoPath, changeID, headSHA string) error {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return err
	}
	if err := validateVCSChangeID(changeID); err != nil {
		return err
	}
	endpoint := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(changeID)+"/approve")
	var payload map[string]string
	if sha := strings.TrimSpace(headSHA); sha != "" {
		payload = map[string]string{"sha": sha}
	}
	return doJSONRequest(ctx, g.client, "gitlab", http.MethodPost, endpoint, g.headers(), payload, nil)
}

// WaitMergeable polls a GitLab merge request until detailed_merge_status == "mergeable",
// head SHA advances, conflict is detected, or timeout elapses.
func (g *GitLabProvider) WaitMergeable(ctx context.Context, repoPath, changeID, expectedHeadSHA string, timeout time.Duration) (bool, string, error) {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return false, "", err
	}
	if err := validateVCSChangeID(changeID); err != nil {
		return false, "", err
	}
	if timeout <= 0 {
		timeout = defaultWaitMergeableWindow
	}
	pollInterval := g.rebasePollInterval
	if pollInterval <= 0 {
		pollInterval = defaultWaitMergeablePoll
	}
	deadline := time.Now().Add(timeout)
	wantHead := strings.TrimSpace(expectedHeadSHA)
	endpoint := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(changeID))
	lastStatus := ""

	for attempt := 0; ; attempt++ {
		if attempt > 0 {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				if lastStatus == "" {
					lastStatus = "timeout"
				}
				return false, lastStatus, nil
			}
			sleepFor := pollInterval
			if sleepFor > remaining {
				sleepFor = remaining
			}
			timer := time.NewTimer(sleepFor)
			select {
			case <-ctx.Done():
				timer.Stop()
				return false, lastStatus, ctx.Err()
			case <-timer.C:
			}
		}

		var mr gitlabMRResp
		if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, endpoint, g.headers(), nil, &mr); err != nil {
			return false, lastStatus, err
		}
		if wantHead != "" && strings.TrimSpace(mr.SHA) != "" && !strings.EqualFold(strings.TrimSpace(mr.SHA), wantHead) {
			return false, "head_advanced", nil
		}
		lastStatus = strings.ToLower(strings.TrimSpace(mr.DetailedStatus))
		if lastStatus == "mergeable" {
			return true, "mergeable", nil
		}
		if mr.HasConflicts || lastStatus == "conflict" {
			return false, "conflict", nil
		}
		if !time.Now().Before(deadline) {
			if lastStatus == "" {
				lastStatus = "timeout"
			}
			return false, lastStatus, nil
		}
	}
}

// AddLabels appends labels to a GitLab merge request without overwriting existing labels.
func (g *GitLabProvider) AddLabels(ctx context.Context, repoPath, changeID string, labels []string) error {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return err
	}
	if err := validateVCSChangeID(changeID); err != nil {
		return err
	}
	clean := cleanLabels(labels)
	if len(clean) == 0 {
		return nil
	}
	endpoint := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(changeID))
	return doJSONRequest(ctx, g.client, "gitlab", http.MethodPut, endpoint, g.headers(), map[string]string{
		"add_labels": strings.Join(clean, ","),
	}, nil)
}

// RemoveLabels removes specific labels from a GitLab merge request without disturbing other labels.
func (g *GitLabProvider) RemoveLabels(ctx context.Context, repoPath, changeID string, labels []string) error {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return err
	}
	if err := validateVCSChangeID(changeID); err != nil {
		return err
	}
	clean := cleanLabels(labels)
	if len(clean) == 0 {
		return nil
	}
	endpoint := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(changeID))
	return doJSONRequest(ctx, g.client, "gitlab", http.MethodPut, endpoint, g.headers(), map[string]string{
		"remove_labels": strings.Join(clean, ","),
	}, nil)
}

// UpsertIssue updates an open GitLab issue whose description contains marker or creates a new one.
func (g *GitLabProvider) UpsertIssue(ctx context.Context, repoPath, marker, title, body string, labels []string) (string, error) {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return "", err
	}
	mk := strings.TrimSpace(marker)
	if mk == "" {
		return "", errors.New("issue marker is required")
	}
	t := strings.TrimSpace(title)
	if t == "" {
		return "", errors.New("issue title is required")
	}
	b := strings.TrimSpace(body)
	if !strings.Contains(b, mk) {
		b = mk + "\n" + b
	}
	clean := cleanLabels(labels)
	q := url.Values{}
	q.Set("state", "opened")
	q.Set("per_page", "100")
	if len(clean) > 0 {
		q.Set("labels", strings.Join(clean, ","))
	}
	listURL := g.projectAPI(repoPath, "/issues?"+q.Encode())
	var existing []struct {
		IID         int    `json:"iid"`
		Description string `json:"description"`
		WebURL      string `json:"web_url"`
	}
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, listURL, g.headers(), nil, &existing); err != nil {
		return "", err
	}
	for _, iss := range existing {
		if strings.Contains(iss.Description, mk) {
			payload := map[string]any{
				"title":       t,
				"description": b,
			}
			if len(clean) > 0 {
				payload["labels"] = strings.Join(clean, ",")
			}
			var updated struct {
				WebURL string `json:"web_url"`
			}
			updURL := g.projectAPI(repoPath, "/issues/"+strconv.Itoa(iss.IID))
			if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodPut, updURL, g.headers(), payload, &updated); err != nil {
				return "", err
			}
			if updated.WebURL != "" {
				return updated.WebURL, nil
			}
			return iss.WebURL, nil
		}
	}
	payload := map[string]any{
		"title":       t,
		"description": b,
	}
	if len(clean) > 0 {
		payload["labels"] = strings.Join(clean, ",")
	}
	var created struct {
		WebURL string `json:"web_url"`
	}
	createURL := g.projectAPI(repoPath, "/issues")
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodPost, createURL, g.headers(), payload, &created); err != nil {
		return "", err
	}
	return created.WebURL, nil
}

// GetChangeCommits returns deduplicated canonical commit author identifiers for a GitLab MR.
func (g *GitLabProvider) GetChangeCommits(ctx context.Context, repoPath, changeID string) ([]string, error) {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return nil, err
	}
	if err := validateVCSChangeID(changeID); err != nil {
		return nil, err
	}
	endpoint := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(changeID)+"/commits?per_page=100")
	var commits []struct {
		AuthorEmail string `json:"author_email"`
		AuthorName  string `json:"author_name"`
	}
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, endpoint, g.headers(), nil, &commits); err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(commits))
	var out []string
	for _, c := range commits {
		author := strings.TrimSpace(c.AuthorEmail)
		if author == "" {
			author = strings.TrimSpace(c.AuthorName)
		}
		if author == "" {
			continue
		}
		key := strings.ToLower(author)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, author)
	}
	return out, nil
}

const maxGitLabExternalChangesPages = 10

// ListOpenExternalChanges lists open GitLab merge requests authored by authors across groups
// without per-MR detail or commit API calls, capping descriptions to avoid Temporal payload overflow.
func (g *GitLabProvider) ListOpenExternalChanges(ctx context.Context, groups []string, authors []string) ([]ExternalChange, error) {
	cleanAuthors := cleanLabels(authors)
	if len(cleanAuthors) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{})
	var out []ExternalChange

	for _, grp := range g.effectiveGroups(groups) {
		for _, author := range cleanAuthors {
			for page := 1; page <= maxGitLabExternalChangesPages; page++ {
				endpoint := fmt.Sprintf(
					"%s/api/v4/groups/%s/merge_requests?state=opened&author_username=%s&per_page=100&page=%d",
					g.baseURL,
					url.PathEscape(grp),
					url.QueryEscape(author),
					page,
				)
				var mrs []gitlabMRResp
				respHeaders, err := doJSONRequestWithHeaders(ctx, g.client, "gitlab", http.MethodGet, endpoint, g.headers(), nil, &mrs)
				if err != nil {
					return out, err
				}
				for _, mr := range mrs {
					repoPath := mrRepoPath(mr)
					if repoPath == "" {
						continue
					}
					changeID := strconv.FormatInt(mr.IID, 10)
					key := repoPath + "!" + changeID
					if _, dup := seen[key]; dup {
						continue
					}
					seen[key] = struct{}{}

					baseSHA := ""
					if mr.DiffRefs != nil {
						baseSHA = strings.TrimSpace(mr.DiffRefs.BaseSHA)
					}
					headSHA := strings.TrimSpace(mr.SHA)
					isDraft := mr.Draft || strings.HasPrefix(strings.TrimSpace(mr.Title), "Draft:") || strings.HasPrefix(strings.TrimSpace(mr.Title), "WIP:")
					out = append(out, ExternalChange{
						RepoPath:     repoPath,
						ChangeID:     changeID,
						Title:        mr.Title,
						Description:  truncateUTF8(mr.Description, maxExternalDescriptionBytes),
						SourceBranch: mr.SourceBranch,
						TargetBranch: mr.TargetBranch,
						HeadSHA:      headSHA,
						BaseSHA:      baseSHA,
						Author:       mr.Author.Username,
						Labels:       mr.Labels,
						WebURL:       mr.WebURL,
						Draft:        isDraft,
						UpdatedAt:    mr.UpdatedAt,
					})
				}
				nextPage := strings.TrimSpace(respHeaders.Get("X-Next-Page"))
				if nextPage == "" || nextPage == "0" {
					break
				}
			}
		}
	}
	return out, nil
}

// HydrateExternalChange fetches SHAs, changed file paths (without raw diffs), and commit authors
// for a single GitLab merge request.
func (g *GitLabProvider) HydrateExternalChange(ctx context.Context, repoPath, changeID string) (ExternalChangeDetails, error) {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return ExternalChangeDetails{}, err
	}
	if err := validateVCSChangeID(changeID); err != nil {
		return ExternalChangeDetails{}, err
	}
	endpoint := g.projectAPI(repoPath, "/merge_requests/"+url.PathEscape(changeID)+"/changes")
	var resp struct {
		SHA      string `json:"sha"`
		DiffRefs *struct {
			BaseSHA string `json:"base_sha"`
		} `json:"diff_refs"`
		Changes []struct {
			OldPath string `json:"old_path"`
			NewPath string `json:"new_path"`
		} `json:"changes"`
	}
	if err := doJSONRequest(ctx, g.client, "gitlab", http.MethodGet, endpoint, g.headers(), nil, &resp); err != nil {
		return ExternalChangeDetails{}, err
	}
	var out ExternalChangeDetails
	out.HeadSHA = strings.TrimSpace(resp.SHA)
	if resp.DiffRefs != nil {
		out.BaseSHA = strings.TrimSpace(resp.DiffRefs.BaseSHA)
	}
	seenFiles := make(map[string]struct{}, len(resp.Changes))
	for _, ch := range resp.Changes {
		p := strings.TrimSpace(ch.NewPath)
		if p == "" {
			p = strings.TrimSpace(ch.OldPath)
		}
		if p == "" {
			continue
		}
		if _, dup := seenFiles[p]; dup {
			continue
		}
		seenFiles[p] = struct{}{}
		out.ChangedFiles = append(out.ChangedFiles, p)
	}
	authors, err := g.GetChangeCommits(ctx, repoPath, changeID)
	if err != nil {
		return ExternalChangeDetails{}, err
	}
	out.CommitAuthors = authors
	return out, nil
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
	if err := validateVCSRepoPath(repoPath); err != nil {
		return RebaseResult{}, err
	}
	if err := validateVCSChangeID(changeID); err != nil {
		return RebaseResult{}, err
	}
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

// RebaseChangeWithCAS verifies the PR head matches expectedHeadSHA (when non-empty), calls
// GitHub's update-branch API, and returns the unified converge.RebaseResult.
func (g *GitHubProvider) RebaseChangeWithCAS(ctx context.Context, repoPath, changeID, expectedHeadSHA string) (converge.RebaseResult, error) {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return converge.RebaseResult{}, err
	}
	if err := validateVCSChangeID(changeID); err != nil {
		return converge.RebaseResult{}, err
	}
	expHead := strings.TrimSpace(expectedHeadSHA)
	if expHead != "" {
		var cur githubPRResp
		if err := doJSONRequest(ctx, g.client, "github", http.MethodGet, g.repoAPI(repoPath, "/pulls/"+url.PathEscape(changeID)), g.headers(), nil, &cur); err != nil {
			return converge.RebaseResult{}, err
		}
		if !strings.EqualFold(strings.TrimSpace(cur.Head.SHA), expHead) {
			return converge.RebaseResult{
				Rebased: false,
				Reason:  "head_sha_mismatch",
			}, nil
		}
	}
	payload := map[string]interface{}{}
	if expHead != "" {
		payload["expected_head_sha"] = expHead
	}
	endpoint := g.repoAPI(repoPath, "/pulls/"+url.PathEscape(changeID)+"/update-branch")
	if err := doJSONRequest(ctx, g.client, "github", http.MethodPut, endpoint, g.headers(), payload, nil); err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && (apiErr.StatusCode == http.StatusConflict || apiErr.StatusCode == http.StatusUnprocessableEntity) {
			return converge.RebaseResult{
				HasConflict: true,
				Reason:      "rebase_conflict",
			}, nil
		}
		return converge.RebaseResult{}, err
	}
	var pr githubPRResp
	if err := doJSONRequest(ctx, g.client, "github", http.MethodGet, g.repoAPI(repoPath, "/pulls/"+url.PathEscape(changeID)), g.headers(), nil, &pr); err != nil {
		return converge.RebaseResult{}, err
	}
	mainSHA, err := g.GetMainHeadSHA(ctx, repoPath)
	if err != nil {
		return converge.RebaseResult{}, err
	}
	return converge.RebaseResult{
		Rebased:    true,
		NewHeadSHA: strings.TrimSpace(pr.Head.SHA),
		NewMainSHA: mainSHA,
		Reason:     "clean_rebase",
	}, nil
}

// UpsertStickyComment updates an existing bot-authored PR issue comment containing marker or creates one.
func (g *GitHubProvider) UpsertStickyComment(ctx context.Context, repoPath, changeID, marker, body string) error {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return err
	}
	if err := validateVCSChangeID(changeID); err != nil {
		return err
	}
	cleanMarker := strings.TrimSpace(marker)
	if cleanMarker == "" {
		cleanMarker = DefaultReceiptMarker
	}
	selfUser, _ := g.resolveSelfUsername(ctx)
	commentsURL := g.repoAPI(repoPath, "/issues/"+url.PathEscape(changeID)+"/comments?per_page=100")
	var comments []struct {
		ID   int64  `json:"id"`
		Body string `json:"body"`
		User struct {
			Login string `json:"login"`
		} `json:"user"`
	}
	if err := doJSONRequest(ctx, g.client, "github", http.MethodGet, commentsURL, g.headers(), nil, &comments); err != nil {
		return err
	}
	for _, c := range comments {
		if !strings.Contains(c.Body, cleanMarker) {
			continue
		}
		commentAuthor := strings.TrimSpace(c.User.Login)
		if selfUser != "" {
			if !strings.EqualFold(commentAuthor, selfUser) {
				continue
			}
		} else if commentAuthor != "" {
			continue
		}
		patchURL := g.repoAPI(repoPath, fmt.Sprintf("/issues/comments/%d", c.ID))
		return doJSONRequest(ctx, g.client, "github", http.MethodPatch, patchURL, g.headers(), map[string]string{
			"body": body,
		}, nil)
	}
	createURL := g.repoAPI(repoPath, "/issues/"+url.PathEscape(changeID)+"/comments")
	return doJSONRequest(ctx, g.client, "github", http.MethodPost, createURL, g.headers(), map[string]string{
		"body": body,
	}, nil)
}

// GetFileAtRef retrieves raw file contents from a GitHub repository at ref.
func (g *GitHubProvider) GetFileAtRef(ctx context.Context, repoPath, ref, filePath string) ([]byte, error) {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return nil, err
	}
	cleanRef := strings.TrimSpace(ref)
	if cleanRef == "" {
		return nil, errors.New("vcs: ref is required")
	}
	cleanPath, err := validateVCSFilePath(filePath)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(cleanPath, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	endpoint := g.repoAPI(repoPath, "/contents/"+strings.Join(parts, "/")+"?ref="+url.QueryEscape(cleanRef))
	hdrs := g.headers()
	hdrs["Accept"] = "application/vnd.github.raw+json"
	data, err := doRawRequest(ctx, g.client, "github", endpoint, hdrs, defaultMaxBlobReadBytes)
	if err != nil {
		return nil, wrapBlobNotFound(err)
	}
	return data, nil
}

func wrapBlobNotFound(err error) error {
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%w: %w", converge.ErrBlobNotFound, err)
	}
	return err
}

// ApproveChange submits an APPROVE review on a GitHub pull request pinned to headSHA when provided.
func (g *GitHubProvider) ApproveChange(ctx context.Context, repoPath, changeID, headSHA string) error {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return err
	}
	if err := validateVCSChangeID(changeID); err != nil {
		return err
	}
	payload := map[string]string{"event": "APPROVE"}
	if sha := strings.TrimSpace(headSHA); sha != "" {
		payload["commit_id"] = sha
	}
	endpoint := g.repoAPI(repoPath, "/pulls/"+url.PathEscape(changeID)+"/reviews")
	return doJSONRequest(ctx, g.client, "github", http.MethodPost, endpoint, g.headers(), payload, nil)
}

// WaitMergeable polls a GitHub pull request until mergeable is computed as true,
// head SHA advances, conflict is reported, or timeout elapses.
func (g *GitHubProvider) WaitMergeable(ctx context.Context, repoPath, changeID, expectedHeadSHA string, timeout time.Duration) (bool, string, error) {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return false, "", err
	}
	if err := validateVCSChangeID(changeID); err != nil {
		return false, "", err
	}
	if timeout <= 0 {
		timeout = defaultWaitMergeableWindow
	}
	deadline := time.Now().Add(timeout)
	wantHead := strings.TrimSpace(expectedHeadSHA)
	endpoint := g.repoAPI(repoPath, "/pulls/"+url.PathEscape(changeID))
	lastStatus := ""

	for attempt := 0; ; attempt++ {
		if attempt > 0 {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				if lastStatus == "" {
					lastStatus = "timeout"
				}
				return false, lastStatus, nil
			}
			sleepFor := defaultWaitMergeablePoll
			if sleepFor > remaining {
				sleepFor = remaining
			}
			timer := time.NewTimer(sleepFor)
			select {
			case <-ctx.Done():
				timer.Stop()
				return false, lastStatus, ctx.Err()
			case <-timer.C:
			}
		}

		var pr struct {
			Head struct {
				SHA string `json:"sha"`
			} `json:"head"`
			Mergeable      *bool  `json:"mergeable"`
			MergeableState string `json:"mergeable_state"`
		}
		if err := doJSONRequest(ctx, g.client, "github", http.MethodGet, endpoint, g.headers(), nil, &pr); err != nil {
			return false, lastStatus, err
		}
		if wantHead != "" && strings.TrimSpace(pr.Head.SHA) != "" && !strings.EqualFold(strings.TrimSpace(pr.Head.SHA), wantHead) {
			return false, "head_advanced", nil
		}
		lastStatus = strings.ToLower(strings.TrimSpace(pr.MergeableState))
		if pr.Mergeable != nil {
			if *pr.Mergeable {
				if lastStatus == "" {
					lastStatus = "mergeable"
				}
				return true, lastStatus, nil
			}
			if lastStatus == "" {
				lastStatus = "conflict"
			}
			return false, lastStatus, nil
		}
		if !time.Now().Before(deadline) {
			if lastStatus == "" {
				lastStatus = "timeout"
			}
			return false, lastStatus, nil
		}
	}
}

// AddLabels appends labels to a GitHub pull request.
func (g *GitHubProvider) AddLabels(ctx context.Context, repoPath, changeID string, labels []string) error {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return err
	}
	if err := validateVCSChangeID(changeID); err != nil {
		return err
	}
	clean := cleanLabels(labels)
	if len(clean) == 0 {
		return nil
	}
	endpoint := g.repoAPI(repoPath, "/issues/"+url.PathEscape(changeID)+"/labels")
	return doJSONRequest(ctx, g.client, "github", http.MethodPost, endpoint, g.headers(), map[string][]string{
		"labels": clean,
	}, nil)
}

// RemoveLabels removes specific labels from a GitHub pull request, ignoring labels that are already absent (404).
func (g *GitHubProvider) RemoveLabels(ctx context.Context, repoPath, changeID string, labels []string) error {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return err
	}
	if err := validateVCSChangeID(changeID); err != nil {
		return err
	}
	for _, label := range cleanLabels(labels) {
		endpoint := g.repoAPI(repoPath, "/issues/"+url.PathEscape(changeID)+"/labels/"+url.PathEscape(label))
		if err := doJSONRequest(ctx, g.client, "github", http.MethodDelete, endpoint, g.headers(), nil, nil); err != nil {
			if isHTTPStatus(err, http.StatusNotFound) {
				continue
			}
			return err
		}
	}
	return nil
}

// UpsertIssue updates an open GitHub issue whose body contains marker or creates a new one.
func (g *GitHubProvider) UpsertIssue(ctx context.Context, repoPath, marker, title, body string, labels []string) (string, error) {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return "", err
	}
	mk := strings.TrimSpace(marker)
	if mk == "" {
		return "", errors.New("issue marker is required")
	}
	t := strings.TrimSpace(title)
	if t == "" {
		return "", errors.New("issue title is required")
	}
	b := strings.TrimSpace(body)
	if !strings.Contains(b, mk) {
		b = mk + "\n" + b
	}
	clean := cleanLabels(labels)
	q := url.Values{}
	q.Set("state", "open")
	q.Set("per_page", "100")
	if len(clean) > 0 {
		q.Set("labels", strings.Join(clean, ","))
	}
	listURL := g.repoAPI(repoPath, "/issues?"+q.Encode())
	var existing []struct {
		Number      int       `json:"number"`
		Body        string    `json:"body"`
		HTMLURL     string    `json:"html_url"`
		PullRequest *struct{} `json:"pull_request,omitempty"`
	}
	if err := doJSONRequest(ctx, g.client, "github", http.MethodGet, listURL, g.headers(), nil, &existing); err != nil {
		return "", err
	}
	for _, iss := range existing {
		if iss.PullRequest != nil {
			continue
		}
		if strings.Contains(iss.Body, mk) {
			payload := map[string]any{
				"title": t,
				"body":  b,
			}
			if len(clean) > 0 {
				payload["labels"] = clean
			}
			var updated struct {
				HTMLURL string `json:"html_url"`
			}
			patchURL := g.repoAPI(repoPath, "/issues/"+strconv.Itoa(iss.Number))
			if err := doJSONRequest(ctx, g.client, "github", http.MethodPatch, patchURL, g.headers(), payload, &updated); err != nil {
				return "", err
			}
			if updated.HTMLURL != "" {
				return updated.HTMLURL, nil
			}
			return iss.HTMLURL, nil
		}
	}
	payload := map[string]any{
		"title": t,
		"body":  b,
	}
	if len(clean) > 0 {
		payload["labels"] = clean
	}
	var created struct {
		HTMLURL string `json:"html_url"`
	}
	createURL := g.repoAPI(repoPath, "/issues")
	if err := doJSONRequest(ctx, g.client, "github", http.MethodPost, createURL, g.headers(), payload, &created); err != nil {
		return "", err
	}
	return created.HTMLURL, nil
}

// GetChangeCommits returns deduplicated canonical commit author identifiers for a GitHub PR.
func (g *GitHubProvider) GetChangeCommits(ctx context.Context, repoPath, changeID string) ([]string, error) {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return nil, err
	}
	if err := validateVCSChangeID(changeID); err != nil {
		return nil, err
	}
	endpoint := g.repoAPI(repoPath, "/pulls/"+url.PathEscape(changeID)+"/commits?per_page=100")
	var commits []struct {
		Author *struct {
			Login string `json:"login"`
		} `json:"author"`
		Commit struct {
			Author struct {
				Email string `json:"email"`
				Name  string `json:"name"`
			} `json:"author"`
		} `json:"commit"`
	}
	if err := doJSONRequest(ctx, g.client, "github", http.MethodGet, endpoint, g.headers(), nil, &commits); err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(commits))
	var out []string
	for _, c := range commits {
		author := ""
		if c.Author != nil {
			author = strings.TrimSpace(c.Author.Login)
		}
		if author == "" {
			author = strings.TrimSpace(c.Commit.Author.Email)
		}
		if author == "" {
			author = strings.TrimSpace(c.Commit.Author.Name)
		}
		if author == "" {
			continue
		}
		key := strings.ToLower(author)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, author)
	}
	return out, nil
}

const maxGitHubExternalChangesPages = 10

// ListOpenExternalChanges lists open GitHub pull requests authored by authors across orgs/groups.
func (g *GitHubProvider) ListOpenExternalChanges(ctx context.Context, groups []string, authors []string) ([]ExternalChange, error) {
	cleanAuthors := cleanLabels(authors)
	if len(cleanAuthors) == 0 {
		return nil, nil
	}
	cleanGroups := cleanLabels(groups)
	if len(cleanGroups) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{})
	var out []ExternalChange

	for _, org := range cleanGroups {
		for _, author := range cleanAuthors {
			q := fmt.Sprintf("is:pr is:open org:%s author:%s", org, author)
			for page := 1; page <= maxGitHubExternalChangesPages; page++ {
				endpoint := fmt.Sprintf("%s/search/issues?q=%s&per_page=100&page=%d", g.baseURL, url.QueryEscape(q), page)
				var resp struct {
					Items []struct {
						Number        int64  `json:"number"`
						Title         string `json:"title"`
						Body          string `json:"body"`
						HTMLURL       string `json:"html_url"`
						RepositoryURL string `json:"repository_url"`
						UpdatedAt     string `json:"updated_at"`
						User          struct {
							Login string `json:"login"`
						} `json:"user"`
						Labels []struct {
							Name string `json:"name"`
						} `json:"labels"`
					} `json:"items"`
				}
				respHeaders, err := doJSONRequestWithHeaders(ctx, g.client, "github", http.MethodGet, endpoint, g.headers(), nil, &resp)
				if err != nil {
					return out, err
				}
				for _, item := range resp.Items {
					repoPath := repoPathFromGitHubRepositoryURL(item.RepositoryURL)
					if repoPath == "" {
						continue
					}
					changeID := strconv.FormatInt(item.Number, 10)
					key := repoPath + "#" + changeID
					if _, dup := seen[key]; dup {
						continue
					}
					seen[key] = struct{}{}

					var detail struct {
						Draft bool `json:"draft"`
						Head  struct {
							Ref string `json:"ref"`
							SHA string `json:"sha"`
						} `json:"head"`
						Base struct {
							Ref string `json:"ref"`
							SHA string `json:"sha"`
						} `json:"base"`
					}
					if err := doJSONRequest(ctx, g.client, "github", http.MethodGet, g.repoAPI(repoPath, "/pulls/"+url.PathEscape(changeID)), g.headers(), nil, &detail); err != nil {
						return out, err
					}
					commitAuthors, err := g.GetChangeCommits(ctx, repoPath, changeID)
					if err != nil {
						return out, err
					}
					var labels []string
					for _, l := range item.Labels {
						if name := strings.TrimSpace(l.Name); name != "" {
							labels = append(labels, name)
						}
					}
					out = append(out, ExternalChange{
						RepoPath:      repoPath,
						ChangeID:      changeID,
						Title:         item.Title,
						Description:   item.Body,
						SourceBranch:  detail.Head.Ref,
						TargetBranch:  detail.Base.Ref,
						HeadSHA:       detail.Head.SHA,
						BaseSHA:       detail.Base.SHA,
						Author:        item.User.Login,
						CommitAuthors: commitAuthors,
						Labels:        labels,
						WebURL:        item.HTMLURL,
						Draft:         detail.Draft,
						UpdatedAt:     item.UpdatedAt,
					})
				}
				if len(resp.Items) < 100 && !hasGitHubNextLink(respHeaders.Get("Link")) {
					break
				}
				if link := respHeaders.Get("Link"); link != "" && !hasGitHubNextLink(link) {
					break
				}
			}
		}
	}
	return out, nil
}

func hasGitHubNextLink(linkHeader string) bool {
	return strings.Contains(linkHeader, `rel="next"`)
}

// HydrateExternalChange fetches SHAs, changed file paths, and commit authors for a single GitHub PR.
func (g *GitHubProvider) HydrateExternalChange(ctx context.Context, repoPath, changeID string) (ExternalChangeDetails, error) {
	if err := validateVCSRepoPath(repoPath); err != nil {
		return ExternalChangeDetails{}, err
	}
	if err := validateVCSChangeID(changeID); err != nil {
		return ExternalChangeDetails{}, err
	}
	var detail struct {
		Head struct {
			SHA string `json:"sha"`
		} `json:"head"`
		Base struct {
			SHA string `json:"sha"`
		} `json:"base"`
	}
	if err := doJSONRequest(ctx, g.client, "github", http.MethodGet, g.repoAPI(repoPath, "/pulls/"+url.PathEscape(changeID)), g.headers(), nil, &detail); err != nil {
		return ExternalChangeDetails{}, err
	}
	var files []struct {
		Filename string `json:"filename"`
	}
	if err := doJSONRequest(ctx, g.client, "github", http.MethodGet, g.repoAPI(repoPath, "/pulls/"+url.PathEscape(changeID)+"/files?per_page=100"), g.headers(), nil, &files); err != nil {
		return ExternalChangeDetails{}, err
	}
	authors, err := g.GetChangeCommits(ctx, repoPath, changeID)
	if err != nil {
		return ExternalChangeDetails{}, err
	}
	out := ExternalChangeDetails{
		HeadSHA:       strings.TrimSpace(detail.Head.SHA),
		BaseSHA:       strings.TrimSpace(detail.Base.SHA),
		CommitAuthors: authors,
	}
	seenFiles := make(map[string]struct{}, len(files))
	for _, f := range files {
		name := strings.TrimSpace(f.Filename)
		if name == "" {
			continue
		}
		if _, dup := seenFiles[name]; dup {
			continue
		}
		seenFiles[name] = struct{}{}
		out.ChangedFiles = append(out.ChangedFiles, name)
	}
	return out, nil
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

func cleanLabels(items []string) []string {
	var out []string
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			continue
		}
		key := strings.ToLower(trimmed)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

func validateVCSFilePath(filePath string) (string, error) {
	clean := strings.TrimSpace(filePath)
	if clean == "" {
		return "", errors.New("vcs: filePath is required")
	}
	if strings.HasPrefix(clean, "/") || strings.ContainsAny(clean, "?#\\") || hasControlOrDel(clean) {
		return "", errors.New("vcs: filePath contains forbidden characters")
	}
	if strings.Contains(strings.ToLower(clean), "%2e") {
		return "", errors.New("vcs: filePath contains encoded traversal sequence")
	}
	for _, seg := range strings.Split(clean, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", errors.New("vcs: filePath contains invalid path segment")
		}
	}
	return clean, nil
}

func doRawRequest(ctx context.Context, client *http.Client, provider, endpoint string, headers map[string]string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("build %s request: %w", provider, err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s request failed: %w", provider, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	if err != nil {
		return nil, fmt.Errorf("read %s response: %w", provider, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &APIError{
			Provider:   provider,
			StatusCode: resp.StatusCode,
			Message:    strings.TrimSpace(string(raw)),
		}
	}
	return raw, nil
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

// RebaseBranch triggers GitHub's update-branch API for PR changeID (alias of RebaseChange).
func (g *GitHubProvider) RebaseBranch(ctx context.Context, repoPath, changeID string) (RebaseResult, error) {
	return g.RebaseChange(ctx, repoPath, changeID)
}

// RetryTransientCI retries failed GitHub Actions workflow runs once via rerun-failed-jobs when
// all failed jobs belong to first-attempt Actions runs on headSHA and no external status failed.
func (g *GitHubProvider) RetryTransientCI(ctx context.Context, repoPath, changeID, headSHA string) (bool, error) {
	trimmedRepo := strings.TrimSpace(repoPath)
	trimmedChange := strings.TrimSpace(changeID)
	if trimmedRepo == "" || trimmedChange == "" {
		return false, nil
	}
	if err := validateVCSRepoPath(trimmedRepo); err != nil {
		return false, err
	}
	if err := validateVCSChangeID(trimmedChange); err != nil {
		return false, err
	}

	var pr githubPRResp
	if err := doJSONRequest(ctx, g.client, "github", http.MethodGet, g.repoAPI(trimmedRepo, "/pulls/"+url.PathEscape(trimmedChange)), g.headers(), nil, &pr); err != nil {
		return false, err
	}
	sha := strings.TrimSpace(pr.Head.SHA)
	if trimmedHead := strings.TrimSpace(headSHA); trimmedHead != "" && sha != "" && sha != trimmedHead {
		return false, nil
	}
	if sha == "" {
		return false, nil
	}

	var statusResp struct {
		State    string `json:"state"`
		Statuses []struct {
			State string `json:"state"`
		} `json:"statuses"`
	}
	statusEndpoint := g.repoAPI(trimmedRepo, "/commits/"+url.PathEscape(sha)+"/status")
	if statusErr := doJSONRequest(ctx, g.client, "github", http.MethodGet, statusEndpoint, g.headers(), nil, &statusResp); statusErr != nil {
		var apiErr *APIError
		if !errors.As(statusErr, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
			return false, statusErr
		}
	} else {
		for _, st := range statusResp.Statuses {
			s := strings.ToLower(strings.TrimSpace(st.State))
			if s == "failure" || s == "error" {
				return false, nil
			}
		}
	}

	var runsResp struct {
		WorkflowRuns []struct {
			ID         int64  `json:"id"`
			Status     string `json:"status"`
			Conclusion string `json:"conclusion"`
			RunAttempt int    `json:"run_attempt"`
		} `json:"workflow_runs"`
	}
	runsEndpoint := g.repoAPI(trimmedRepo, "/actions/runs?head_sha="+url.QueryEscape(sha)+"&per_page=20")
	if err := doJSONRequest(ctx, g.client, "github", http.MethodGet, runsEndpoint, g.headers(), nil, &runsResp); err != nil {
		return false, err
	}

	var retryRunIDs []int64
	for _, wr := range runsResp.WorkflowRuns {
		if strings.EqualFold(strings.TrimSpace(wr.Status), "completed") &&
			strings.EqualFold(strings.TrimSpace(wr.Conclusion), "failure") {
			if wr.RunAttempt > 1 {
				return false, nil
			}
			retryRunIDs = append(retryRunIDs, wr.ID)
		}
	}
	if len(retryRunIDs) == 0 {
		return false, nil
	}

	for _, runID := range retryRunIDs {
		rerunEndpoint := g.repoAPI(trimmedRepo, fmt.Sprintf("/actions/runs/%d/rerun-failed-jobs", runID))
		if err := doJSONRequest(ctx, g.client, "github", http.MethodPost, rerunEndpoint, g.headers(), map[string]interface{}{}, nil); err != nil {
			return false, err
		}
	}
	return true, nil
}
