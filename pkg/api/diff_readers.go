package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/divergedev/converge/pkg/index"
)

const (
	defaultGitHubDiffBaseURL = "https://api.github.com"
	defaultGitLabDiffBaseURL = "https://gitlab.com"
	defaultDiffMaxBytes      = 512 * 1024
	defaultDiffMaxFiles      = 100
	defaultDiffTimeout       = 30 * time.Second
	maxChangeMetaJSONBytes   = 1 << 20
	maxChangeDiffJSONBytes   = 4 << 20
)

// GitHubDiffReaderConfig configures GitHubDiffReader.
type GitHubDiffReaderConfig struct {
	BaseURL    string
	Token      string
	HTTPClient *http.Client
	MaxBytes   int
	MaxFiles   int
}

// GitHubDiffReader fetches bounded pull request diffs from GitHub's REST v3 API
// while refusing redirects and honoring Class A content redaction.
type GitHubDiffReader struct {
	baseURL  string
	baseHost string
	token    string
	client   *http.Client
	maxBytes int
	maxFiles int
}

var _ DiffReader = (*GitHubDiffReader)(nil)

// NewGitHubDiffReader validates cfg and builds a GitHubDiffReader.
func NewGitHubDiffReader(cfg GitHubDiffReaderConfig) (*GitHubDiffReader, error) {
	base, host, err := parseDiffBaseURL(cfg.BaseURL, defaultGitHubDiffBaseURL, "GitHub")
	if err != nil {
		return nil, err
	}
	token := strings.TrimSpace(cfg.Token)
	if token == "" {
		return nil, errors.New("github diff reader token is required")
	}
	maxBytes, maxFiles := normalizeDiffLimits(cfg.MaxBytes, cfg.MaxFiles)
	return &GitHubDiffReader{
		baseURL:  base,
		baseHost: host,
		token:    token,
		client:   cloneNoRedirectClient(cfg.HTTPClient),
		maxBytes: maxBytes,
		maxFiles: maxFiles,
	}, nil
}

type githubPRMeta struct {
	Head struct {
		SHA string `json:"sha"`
	} `json:"head"`
	Base struct {
		SHA string `json:"sha"`
	} `json:"base"`
}

type githubPRFile struct {
	Filename         string `json:"filename"`
	PreviousFilename string `json:"previous_filename"`
	Status           string `json:"status"`
	Additions        int    `json:"additions"`
	Deletions        int    `json:"deletions"`
	Patch            string `json:"patch"`
}

// ReadRunDiff retrieves bounded diff files for a workflow run from GitHub.
func (d *GitHubDiffReader) ReadRunDiff(ctx context.Context, rec index.RunRecord, pathFilter string, maxBytes int) (RunDiff, error) {
	if d == nil {
		return RunDiff{}, errors.New("github diff reader is nil")
	}
	changeID := strings.TrimPrefix(strings.TrimSpace(rec.ChangeID), "#")
	if rec.ContentRedacted {
		return RunDiff{
			WorkflowID: rec.WorkflowID,
			RepoPath:   rec.RepoPath,
			HeadSHA:    rec.HeadSHA,
			ChangeID:   changeID,
			TotalFiles: 0,
		}, nil
	}

	repoPath := normalizeDiffRepoPath(rec.RepoPath, d.baseHost, "github.com")
	if repoPath == "" || changeID == "" {
		return RunDiff{}, index.ErrNotFound
	}
	owner, repo, err := splitGitHubOwnerRepo(repoPath)
	if err != nil {
		return RunDiff{}, err
	}
	if !isDiffASCIIDigits(changeID) {
		return RunDiff{}, fmt.Errorf("invalid change_id %q: must be numeric", changeID)
	}

	budget := effectiveDiffBudget(d.maxBytes, maxBytes)
	headers := map[string]string{
		"Authorization":        "Bearer " + d.token,
		"Accept":               "application/vnd.github+json",
		"X-GitHub-Api-Version": "2022-11-28",
	}

	prEndpoint := fmt.Sprintf("%s/repos/%s/%s/pulls/%s", d.baseURL, url.PathEscape(owner), url.PathEscape(repo), changeID)
	var meta githubPRMeta
	if err := getDiffJSON(ctx, d.client, "github", prEndpoint, headers, maxChangeMetaJSONBytes, &meta); err != nil {
		if errors.Is(err, index.ErrNotFound) {
			return RunDiff{}, index.ErrNotFound
		}
		return RunDiff{}, fmt.Errorf("fetch pull request metadata %s#%s: %w", repoPath, changeID, err)
	}

	filesEndpoint := fmt.Sprintf("%s/repos/%s/%s/pulls/%s/files?per_page=100", d.baseURL, url.PathEscape(owner), url.PathEscape(repo), changeID)
	var items []githubPRFile
	if err := getDiffJSON(ctx, d.client, "github", filesEndpoint, headers, maxChangeDiffJSONBytes, &items); err != nil {
		if errors.Is(err, index.ErrNotFound) {
			return RunDiff{}, index.ErrNotFound
		}
		return RunDiff{}, fmt.Errorf("fetch pull request files %s#%s: %w", repoPath, changeID, err)
	}

	filter := strings.TrimSpace(pathFilter)
	out := RunDiff{
		WorkflowID: rec.WorkflowID,
		RepoPath:   rec.RepoPath,
		BaseSHA:    strings.TrimSpace(meta.Base.SHA),
		HeadSHA:    firstNonEmptyDiff(meta.Head.SHA, rec.HeadSHA),
		ChangeID:   changeID,
		Files:      make([]DiffFile, 0, min(len(items), d.maxFiles)),
	}

	remaining := budget
	for _, item := range items {
		filePath := firstNonEmptyDiff(item.Filename, item.PreviousFilename)
		if filter != "" && filePath != filter && strings.TrimSpace(item.PreviousFilename) != filter {
			continue
		}
		out.TotalFiles++
		if len(out.Files) >= d.maxFiles {
			out.Truncated = true
			continue
		}
		patch := item.Patch
		fileTruncated := false
		if len(patch) > remaining {
			patch = truncateDiffValidUTF8(patch, remaining)
			fileTruncated = true
			out.Truncated = true
			remaining = 0
		} else {
			remaining -= len(patch)
		}
		out.Files = append(out.Files, DiffFile{
			Path:      filePath,
			Status:    classifyGitHubDiffStatus(item.Status),
			Additions: item.Additions,
			Deletions: item.Deletions,
			Patch:     patch,
			Truncated: fileTruncated,
		})
	}
	return out, nil
}

// GitLabDiffReaderConfig configures GitLabDiffReader.
type GitLabDiffReaderConfig struct {
	BaseURL    string
	Token      string
	HTTPClient *http.Client
	MaxBytes   int
	MaxFiles   int
}

// GitLabDiffReader fetches bounded merge request diffs from GitLab REST v4 API
// while refusing redirects and honoring Class A content redaction.
type GitLabDiffReader struct {
	baseURL  string
	baseHost string
	token    string
	client   *http.Client
	maxBytes int
	maxFiles int
}

var _ DiffReader = (*GitLabDiffReader)(nil)

// NewGitLabDiffReader validates cfg and builds a GitLabDiffReader.
func NewGitLabDiffReader(cfg GitLabDiffReaderConfig) (*GitLabDiffReader, error) {
	base, host, err := parseDiffBaseURL(cfg.BaseURL, defaultGitLabDiffBaseURL, "GitLab")
	if err != nil {
		return nil, err
	}
	token := strings.TrimSpace(cfg.Token)
	if token == "" {
		return nil, errors.New("gitlab diff reader token is required")
	}
	maxBytes, maxFiles := normalizeDiffLimits(cfg.MaxBytes, cfg.MaxFiles)
	return &GitLabDiffReader{
		baseURL:  base,
		baseHost: host,
		token:    token,
		client:   cloneNoRedirectClient(cfg.HTTPClient),
		maxBytes: maxBytes,
		maxFiles: maxFiles,
	}, nil
}

type gitlabMRMeta struct {
	SHA      string `json:"sha"`
	DiffRefs struct {
		BaseSHA string `json:"base_sha"`
		HeadSHA string `json:"head_sha"`
	} `json:"diff_refs"`
}

type gitlabMRDiffItem struct {
	OldPath     string `json:"old_path"`
	NewPath     string `json:"new_path"`
	Diff        string `json:"diff"`
	NewFile     bool   `json:"new_file"`
	RenamedFile bool   `json:"renamed_file"`
	DeletedFile bool   `json:"deleted_file"`
}

// ReadRunDiff retrieves bounded diff files for a workflow run from GitLab.
func (d *GitLabDiffReader) ReadRunDiff(ctx context.Context, rec index.RunRecord, pathFilter string, maxBytes int) (RunDiff, error) {
	if d == nil {
		return RunDiff{}, errors.New("gitlab diff reader is nil")
	}
	changeID := strings.TrimPrefix(strings.TrimSpace(rec.ChangeID), "!")
	if rec.ContentRedacted {
		return RunDiff{
			WorkflowID: rec.WorkflowID,
			RepoPath:   rec.RepoPath,
			HeadSHA:    rec.HeadSHA,
			ChangeID:   changeID,
			TotalFiles: 0,
		}, nil
	}

	repoPath := normalizeDiffRepoPath(rec.RepoPath, d.baseHost, "gitlab.com")
	if repoPath == "" || changeID == "" {
		return RunDiff{}, index.ErrNotFound
	}
	if err := validateDiffRepoPath(repoPath); err != nil {
		return RunDiff{}, err
	}
	if !isDiffASCIIDigits(changeID) {
		return RunDiff{}, fmt.Errorf("invalid change_id %q: must be numeric", changeID)
	}

	budget := effectiveDiffBudget(d.maxBytes, maxBytes)
	headers := map[string]string{
		"PRIVATE-TOKEN": d.token,
		"Accept":        "application/json",
	}

	escapedRepo := url.PathEscape(repoPath)
	mrEndpoint := fmt.Sprintf("%s/api/v4/projects/%s/merge_requests/%s", d.baseURL, escapedRepo, changeID)
	var meta gitlabMRMeta
	if err := getDiffJSON(ctx, d.client, "gitlab", mrEndpoint, headers, maxChangeMetaJSONBytes, &meta); err != nil {
		if errors.Is(err, index.ErrNotFound) {
			return RunDiff{}, index.ErrNotFound
		}
		return RunDiff{}, fmt.Errorf("fetch merge request metadata %s!%s: %w", repoPath, changeID, err)
	}

	diffsEndpoint := fmt.Sprintf("%s/api/v4/projects/%s/merge_requests/%s/diffs?per_page=100", d.baseURL, escapedRepo, changeID)
	var items []gitlabMRDiffItem
	if err := getDiffJSON(ctx, d.client, "gitlab", diffsEndpoint, headers, maxChangeDiffJSONBytes, &items); err != nil {
		if errors.Is(err, index.ErrNotFound) {
			return RunDiff{}, index.ErrNotFound
		}
		return RunDiff{}, fmt.Errorf("fetch merge request diffs %s!%s: %w", repoPath, changeID, err)
	}

	filter := strings.TrimSpace(pathFilter)
	out := RunDiff{
		WorkflowID: rec.WorkflowID,
		RepoPath:   rec.RepoPath,
		BaseSHA:    strings.TrimSpace(meta.DiffRefs.BaseSHA),
		HeadSHA:    firstNonEmptyDiff(meta.DiffRefs.HeadSHA, meta.SHA, rec.HeadSHA),
		ChangeID:   changeID,
		Files:      make([]DiffFile, 0, min(len(items), d.maxFiles)),
	}

	remaining := budget
	for _, item := range items {
		filePath := firstNonEmptyDiff(item.NewPath, item.OldPath)
		if filter != "" && filePath != filter {
			continue
		}
		out.TotalFiles++
		if len(out.Files) >= d.maxFiles {
			out.Truncated = true
			continue
		}

		additions, deletions := countDiffPatchLines(item.Diff)
		patch := item.Diff
		fileTruncated := false
		if len(patch) > remaining {
			patch = truncateDiffValidUTF8(patch, remaining)
			fileTruncated = true
			out.Truncated = true
			remaining = 0
		} else {
			remaining -= len(patch)
		}

		out.Files = append(out.Files, DiffFile{
			Path:      filePath,
			Status:    classifyGitLabDiffStatus(item),
			Additions: additions,
			Deletions: deletions,
			Patch:     patch,
			Truncated: fileTruncated,
		})
	}
	return out, nil
}

// DiffRoute binds a normalized repository path prefix (e.g., "github.com/org/") to a DiffReader.
type DiffRoute struct {
	Prefix string
	Reader DiffReader
}

// RoutingDiffReader dispatches ReadRunDiff calls across multiple VCS forges by longest-matching prefix.
type RoutingDiffReader struct {
	routes   []DiffRoute
	fallback DiffReader
}

var _ DiffReader = (*RoutingDiffReader)(nil)

// NewRoutingDiffReader constructs a RoutingDiffReader with prefix routes and an optional default fallback.
func NewRoutingDiffReader(routes []DiffRoute, fallback DiffReader) *RoutingDiffReader {
	cp := make([]DiffRoute, len(routes))
	copy(cp, routes)
	return &RoutingDiffReader{routes: cp, fallback: fallback}
}

// ReadRunDiff selects the longest-matching DiffReader for rec.RepoPath and delegates the diff read.
func (r *RoutingDiffReader) ReadRunDiff(ctx context.Context, rec index.RunRecord, pathFilter string, maxBytes int) (RunDiff, error) {
	if r == nil {
		return RunDiff{}, errors.New("routing diff reader is nil")
	}
	normRepo := strings.ToLower(strings.Trim(strings.TrimSpace(rec.RepoPath), "/"))
	bestLen := -1
	var best DiffReader
	for _, rt := range r.routes {
		p := strings.ToLower(strings.Trim(strings.TrimSpace(rt.Prefix), "/"))
		if p == "" || rt.Reader == nil {
			continue
		}
		if normRepo == p || strings.HasPrefix(normRepo, p+"/") {
			if len(p) > bestLen {
				bestLen = len(p)
				best = rt.Reader
			}
		}
	}
	if best == nil {
		best = r.fallback
	}
	if best == nil {
		return RunDiff{}, fmt.Errorf("api/diff: no diff reader configured for repository %q", rec.RepoPath)
	}
	return best.ReadRunDiff(ctx, rec, pathFilter, maxBytes)
}

func parseDiffBaseURL(raw, fallback, label string) (string, string, error) {
	base := strings.TrimRight(strings.TrimSpace(raw), "/")
	if base == "" {
		base = fallback
	}
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", "", fmt.Errorf("invalid %s base URL %q", label, raw)
	}
	return base, strings.ToLower(u.Host), nil
}

func normalizeDiffLimits(maxBytes, maxFiles int) (int, int) {
	if maxBytes <= 0 {
		maxBytes = defaultDiffMaxBytes
	}
	if maxFiles <= 0 {
		maxFiles = defaultDiffMaxFiles
	}
	return maxBytes, maxFiles
}

func effectiveDiffBudget(configured, requested int) int {
	if requested > 0 && requested < configured {
		return requested
	}
	return configured
}

func cloneNoRedirectClient(src *http.Client) *http.Client {
	var hc http.Client
	if src != nil {
		hc = *src
	}
	if hc.Timeout <= 0 {
		hc.Timeout = defaultDiffTimeout
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &hc
}

func normalizeDiffRepoPath(raw, baseHost, canonicalHost string) string {
	trimmed := strings.Trim(strings.TrimSpace(raw), "/")
	for _, host := range []string{baseHost, canonicalHost} {
		if host == "" {
			continue
		}
		prefix := strings.ToLower(host) + "/"
		if strings.HasPrefix(strings.ToLower(trimmed), prefix) {
			trimmed = trimmed[len(prefix):]
			break
		}
	}
	return strings.Trim(trimmed, "/")
}

func validateDiffRepoPath(repoPath string) error {
	if strings.Contains(repoPath, "..") || strings.ContainsAny(repoPath, "?#") {
		return fmt.Errorf("invalid repo_path %q", repoPath)
	}
	for _, r := range repoPath {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("invalid repo_path %q", repoPath)
		}
	}
	return nil
}

func splitGitHubOwnerRepo(repoPath string) (string, string, error) {
	if err := validateDiffRepoPath(repoPath); err != nil {
		return "", "", err
	}
	parts := strings.Split(repoPath, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", fmt.Errorf("invalid github repo_path %q: expected owner/repo", repoPath)
	}
	return parts[0], parts[1], nil
}

func getDiffJSON(ctx context.Context, client *http.Client, provider, endpoint string, headers map[string]string, maxRead int64, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return index.ErrNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s api returned HTTP %d", provider, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRead+1))
	if err != nil {
		return err
	}
	if int64(len(raw)) > maxRead {
		return fmt.Errorf("%s api response exceeded %d bytes", provider, maxRead)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("decode %s api response: %w", provider, err)
	}
	return nil
}

func isDiffASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func classifyGitHubDiffStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "added":
		return "added"
	case "removed", "deleted":
		return "deleted"
	case "renamed":
		return "renamed"
	default:
		return "modified"
	}
}

func classifyGitLabDiffStatus(item gitlabMRDiffItem) string {
	switch {
	case item.NewFile:
		return "added"
	case item.DeletedFile:
		return "deleted"
	case item.RenamedFile:
		return "renamed"
	default:
		return "modified"
	}
}

func countDiffPatchLines(patch string) (additions, deletions int) {
	if patch == "" {
		return 0, 0
	}
	for _, line := range strings.Split(patch, "\n") {
		switch {
		case strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++"):
			additions++
		case strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "---"):
			deletions++
		}
	}
	return additions, deletions
}

func truncateDiffValidUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := s[:maxBytes]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut
}

func firstNonEmptyDiff(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}
