package vcs

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/dlp"
	"github.com/divergedev/converge/pkg/inspector"
	"github.com/divergedev/converge/pkg/storage"
)

// ErrHumanCommitDetected indicates a remote branch moved beyond ExpectedHeadSHA.
var ErrHumanCommitDetected = errors.New("branch head moved since last bot commit")

const (
	defaultMaxArchiveBytes      int64 = 128 << 20
	defaultMaxUncompressedBytes int64 = 256 << 20
	noNewlineMarker                   = "\\ No newline at end of file"
	defaultBotAuthorName              = "converge-bot"
	defaultBotAuthorEmail             = "converge-bot@localhost"
)

// NewGitLabArchiveStager downloads a repository archive via GitLab REST v4, validates bounded
// sizes and safe relative symlinks, and strips the outer archive directory.
func NewGitLabArchiveStager(cfg GitLabConfig) (storage.TarballStager, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		return nil, errors.New("gitlab BaseURL is required")
	}
	tok := strings.TrimSpace(cfg.Token)
	if tok == "" {
		return nil, errors.New("gitlab Token is required")
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	return func(ctx context.Context, _ string, repoPath, baseSHA string) ([]byte, error) {
		trimmedRepo := strings.Trim(strings.TrimSpace(repoPath), "/")
		trimmedSHA := strings.TrimSpace(baseSHA)
		if trimmedRepo == "" || trimmedSHA == "" {
			return nil, errors.New("repoPath and baseSHA are required for archive staging")
		}
		endpoint := fmt.Sprintf("%s/api/v4/projects/%s/repository/archive.tar.gz?sha=%s",
			base,
			url.PathEscape(trimmedRepo),
			url.QueryEscape(trimmedSHA),
		)
		return fetchAndStripArchive(ctx, hc, endpoint, map[string]string{
			"PRIVATE-TOKEN": tok,
		}, defaultMaxArchiveBytes, defaultMaxUncompressedBytes)
	}, nil
}

// NewGitHubArchiveStager downloads a repository tarball via GitHub REST v3, validates
// bounded sizes and safe relative symlinks, and strips the outer directory prefix.
func NewGitHubArchiveStager(cfg GitHubConfig) (storage.TarballStager, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = "https://api.github.com"
	}
	tok := strings.TrimSpace(cfg.Token)
	if tok == "" {
		return nil, errors.New("github Token is required")
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	return func(ctx context.Context, _ string, repoPath, baseSHA string) ([]byte, error) {
		trimmedRepo := strings.Trim(strings.TrimSpace(repoPath), "/")
		trimmedSHA := strings.TrimSpace(baseSHA)
		if trimmedRepo == "" || trimmedSHA == "" {
			return nil, errors.New("repoPath and baseSHA are required for archive staging")
		}
		endpoint := fmt.Sprintf("%s/repos/%s/tarball/%s",
			base,
			trimmedRepo,
			url.PathEscape(trimmedSHA),
		)
		return fetchAndStripArchive(ctx, hc, endpoint, map[string]string{
			"Authorization": "Bearer " + tok,
			"Accept":        "application/vnd.github+json",
		}, defaultMaxArchiveBytes, defaultMaxUncompressedBytes)
	}, nil
}

func fetchAndStripArchive(ctx context.Context, hc *http.Client, endpoint string, headers map[string]string, maxCompressed, maxUncompressed int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("create archive request: %w", err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch archive: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("fetch archive HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
	}
	rawGz, err := io.ReadAll(io.LimitReader(resp.Body, maxCompressed+1))
	if err != nil {
		return nil, fmt.Errorf("read archive: %w", err)
	}
	if int64(len(rawGz)) > maxCompressed {
		return nil, fmt.Errorf("archive exceeds maximum size of %d bytes", maxCompressed)
	}
	return stripTopLevelTarDir(rawGz, maxUncompressed)
}

func stripTopLevelTarDir(rawGz []byte, maxUncompressed int64) ([]byte, error) {
	gr, err := gzip.NewReader(bytes.NewReader(rawGz))
	if err != nil {
		return nil, fmt.Errorf("open archive gzip: %w", err)
	}
	defer func() { _ = gr.Close() }()

	tr := tar.NewReader(gr)
	var outBuf bytes.Buffer
	gw := gzip.NewWriter(&outBuf)
	tw := tar.NewWriter(gw)
	var totalUncompressed int64

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read archive tar entry: %w", err)
		}
		if hdr.Typeflag == tar.TypeLink {
			return nil, fmt.Errorf("unsupported hard link entry in archive: %q", hdr.Name)
		}

		cleanName := path.Clean(strings.TrimLeft(hdr.Name, "/"))
		parts := strings.SplitN(cleanName, "/", 2)
		if len(parts) < 2 || parts[1] == "" || parts[1] == "." {
			continue
		}
		rel := path.Clean(parts[1])
		if rel == "." || strings.HasPrefix(rel, "..") || path.IsAbs(rel) {
			return nil, fmt.Errorf("invalid archive path: %q", hdr.Name)
		}
		if hdr.Typeflag == tar.TypeSymlink && !isSafeRelativeSymlink(rel, hdr.Linkname) {
			return nil, fmt.Errorf("unsafe symlink in archive: %q -> %q", rel, hdr.Linkname)
		}
		if hdr.Size > 0 && maxUncompressed > 0 && totalUncompressed+hdr.Size > maxUncompressed {
			return nil, fmt.Errorf("uncompressed archive exceeds maximum size of %d bytes", maxUncompressed)
		}

		newHdr := *hdr
		newHdr.Name = rel
		if err := tw.WriteHeader(&newHdr); err != nil {
			return nil, err
		}
		if hdr.Size > 0 {
			remaining := hdr.Size
			if maxUncompressed > 0 {
				remaining = maxUncompressed - totalUncompressed + 1
			}
			n, err := io.CopyN(tw, io.LimitReader(tr, remaining), hdr.Size)
			if err != nil {
				return nil, err
			}
			totalUncompressed += n
			if maxUncompressed > 0 && totalUncompressed > maxUncompressed {
				return nil, fmt.Errorf("uncompressed archive exceeds maximum size of %d bytes", maxUncompressed)
			}
		}
	}

	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return outBuf.Bytes(), nil
}

func isSafeRelativeSymlink(relPath, linkTarget string) bool {
	if strings.TrimSpace(linkTarget) == "" || path.IsAbs(linkTarget) {
		return false
	}
	resolved := path.Clean(path.Join(path.Dir(relPath), linkTarget))
	return resolved != ".." && !strings.HasPrefix(resolved, "../")
}

// GitLabCommitPusher implements inspector.BranchPusher using GitLab REST commits API
// with zero local git binary required.
type GitLabCommitPusher struct {
	provider          *GitLabProvider
	authorName        string
	authorEmail       string
	branchNormalizer  func(string) string
	patchFetcher      inspector.PatchFetcher
	extraProtected    []string
	immutablePrefixes []string
	diffRules         []converge.DiffContentRule
	dlpInspector      dlp.Inspector
}

var (
	_ inspector.BranchPusher   = (*GitLabCommitPusher)(nil)
	_ converge.BranchReplacer = (*GitLabCommitPusher)(nil)
)

// WithPatchFetcher attaches an out-of-band PatchFetcher used by ReplaceBranchWithLease.
func (p *GitLabCommitPusher) WithPatchFetcher(f inspector.PatchFetcher) *GitLabCommitPusher {
	if p != nil {
		p.patchFetcher = f
	}
	return p
}

// WithPatchPolicy configures protected paths, immutable prefixes, diff content rules,
// and DLP inspection for ReplaceBranchWithLease.
func (p *GitLabCommitPusher) WithPatchPolicy(extraProtected, immutablePrefixes []string, diffRules []converge.DiffContentRule, dlpInspector dlp.Inspector) *GitLabCommitPusher {
	if p != nil {
		p.extraProtected = append([]string(nil), extraProtected...)
		p.immutablePrefixes = append([]string(nil), immutablePrefixes...)
		p.diffRules = append([]converge.DiffContentRule(nil), diffRules...)
		p.dlpInspector = dlpInspector
	}
	return p
}

// NewGitLabCommitPusher constructs a pure-HTTP GitLab BranchPusher.
func NewGitLabCommitPusher(cfg GitLabConfig) (*GitLabCommitPusher, error) {
	prov, err := NewGitLabProvider(cfg)
	if err != nil {
		return nil, err
	}
	authorName := strings.TrimSpace(cfg.AuthorName)
	if authorName == "" {
		authorName = defaultBotAuthorName
	}
	authorEmail := strings.TrimSpace(cfg.AuthorEmail)
	if authorEmail == "" {
		authorEmail = defaultBotAuthorEmail
	}
	return &GitLabCommitPusher{
		provider:         prov,
		authorName:       authorName,
		authorEmail:      authorEmail,
		branchNormalizer: cfg.BranchNormalizer,
	}, nil
}

type gitlabCommitAction struct {
	Action          string `json:"action"`
	FilePath        string `json:"file_path"`
	PreviousPath    string `json:"previous_path,omitempty"`
	Content         string `json:"content,omitempty"`
	ExecuteFileMode *bool  `json:"execute_filemode,omitempty"`
}

// ApplyAndPush parses req.Patch, fetches affected files at req.BaseSHA, and creates or
// appends onto req.WorkingBranch via POST /api/v4/projects/:id/repository/commits.
func (p *GitLabCommitPusher) ApplyAndPush(ctx context.Context, req inspector.ApplyAndPushRequest) (string, error) {
	sha, _, err := p.applyAndPush(ctx, req)
	return sha, err
}

// ApplyAndPushCumulative applies req.ParentPatch + req.Patch onto req.BaseSHA, pushes to
// req.WorkingBranch, and returns the synthesized cumulative unified diff relative to req.BaseSHA.
func (p *GitLabCommitPusher) ApplyAndPushCumulative(ctx context.Context, req inspector.ApplyAndPushRequest) (string, []byte, error) {
	return p.applyAndPush(ctx, req)
}

func (p *GitLabCommitPusher) applyAndPush(ctx context.Context, req inspector.ApplyAndPushRequest) (string, []byte, error) {
	repo := strings.Trim(strings.TrimSpace(req.RepoPath), "/")
	rawBranch := req.WorkingBranch
	if p.branchNormalizer != nil {
		rawBranch = p.branchNormalizer(rawBranch)
	}
	branch := strings.TrimPrefix(strings.TrimSpace(rawBranch), "refs/heads/")
	if repo == "" || branch == "" {
		return "", nil, errors.New("repoPath and workingBranch are required")
	}

	exists, branchHeadSHA, err := p.branchExists(ctx, repo, branch)
	if err != nil {
		return "", nil, fmt.Errorf("check branch %s: %w", branch, err)
	}
	if exists && req.ReplaceBranch {
		if strings.TrimSpace(req.ExpectedHeadSHA) == "" {
			return "", nil, errors.New("expectedHeadSHA is required when ReplaceBranch is true")
		}
		if !strings.HasPrefix(branch, "converge/") && !strings.HasPrefix(branch, "factory/") {
			return "", nil, fmt.Errorf("refusing to replace non-bot branch %q", branch)
		}
	}
	if exists && strings.TrimSpace(req.ExpectedHeadSHA) != "" && branchHeadSHA != strings.TrimSpace(req.ExpectedHeadSHA) {
		return "", nil, fmt.Errorf("%w: %w: got %s, expected %s", ErrHumanCommitDetected, inspector.ErrHumanPushConflict, branchHeadSHA, req.ExpectedHeadSHA)
	}
	baseRef := strings.TrimSpace(req.BaseSHA)
	if !exists && baseRef == "" {
		return "", nil, errors.New("baseSHA is required when creating a new working branch")
	}
	if baseRef == "" && exists {
		baseRef = branchHeadSHA
	}

	var (
		actions    []gitlabCommitAction
		cumulative []byte
		err2       error
	)
	if len(bytes.TrimSpace(req.ParentPatch)) > 0 {
		actions, cumulative, err2 = buildComposedGitLabActions(ctx, p.fetchRawFile, repo, baseRef, req.ParentPatch, req.Patch)
		if err2 != nil {
			return "", nil, err2
		}
	} else {
		filePatches, err := parseUnifiedDiff(req.Patch)
		if err != nil {
			return "", nil, fmt.Errorf("parse unified diff: %w", err)
		}
		if len(filePatches) == 0 {
			return "", nil, errors.New("patch produced zero file actions")
		}
		actions = make([]gitlabCommitAction, 0, len(filePatches))
		for _, fp := range filePatches {
			switch {
			case fp.oldPath == "" && fp.newPath != "":
				content, err := applyHunks("", fp.hunks)
				if err != nil {
					return "", nil, fmt.Errorf("create %s: %w", fp.newPath, err)
				}
				actions = append(actions, gitlabCommitAction{
					Action:          "create",
					FilePath:        fp.newPath,
					Content:         content,
					ExecuteFileMode: fp.executeFileMode,
				})
			case fp.newPath == "" && fp.oldPath != "":
				actions = append(actions, gitlabCommitAction{
					Action:   "delete",
					FilePath: fp.oldPath,
				})
			case fp.oldPath != "" && fp.newPath != "" && fp.oldPath != fp.newPath && len(fp.hunks) == 0:
				actions = append(actions, gitlabCommitAction{
					Action:          "move",
					PreviousPath:    fp.oldPath,
					FilePath:        fp.newPath,
					ExecuteFileMode: fp.executeFileMode,
				})
			case fp.oldPath != "" && fp.newPath != "":
				raw, err := p.fetchRawFile(ctx, repo, fp.oldPath, baseRef)
				if err != nil {
					return "", nil, fmt.Errorf("fetch base file %s@%s: %w", fp.oldPath, baseRef, err)
				}
				content, err := applyHunks(raw, fp.hunks)
				if err != nil {
					return "", nil, fmt.Errorf("apply patch to %s: %w", fp.newPath, err)
				}
				if fp.oldPath != fp.newPath {
					actions = append(actions, gitlabCommitAction{
						Action:          "move",
						PreviousPath:    fp.oldPath,
						FilePath:        fp.newPath,
						Content:         content,
						ExecuteFileMode: fp.executeFileMode,
					})
				} else {
					actions = append(actions, gitlabCommitAction{
						Action:          "update",
						FilePath:        fp.newPath,
						Content:         content,
						ExecuteFileMode: fp.executeFileMode,
					})
				}
			}
		}
	}

	payload := map[string]interface{}{
		"branch":         branch,
		"commit_message": req.CommitTitle,
		"author_name":    p.authorName,
		"author_email":   p.authorEmail,
		"actions":        actions,
	}
	if !exists {
		payload["start_sha"] = baseRef
	} else if req.ReplaceBranch {
		payload["start_sha"] = baseRef
		payload["force"] = true
	}

	endpoint := p.provider.projectAPI(repo, "/repository/commits")
	var out struct {
		ID string `json:"id"`
	}
	if err := doJSONRequest(ctx, p.provider.client, "gitlab", http.MethodPost, endpoint, p.provider.headers(), payload, &out); err != nil {
		return "", nil, err
	}
	if strings.TrimSpace(out.ID) == "" {
		return "", nil, errors.New("gitlab commit response missing id")
	}
	return out.ID, cumulative, nil
}

// ReplaceBranchWithLease replaces an existing bot-owned branch tip via GitLab REST API
// (zero git CLI, distroless-safe) guarded by expectedHeadSHA, SHA-256 verification, and
// PatchInspector safety rules.
func (p *GitLabCommitPusher) ReplaceBranchWithLease(
	ctx context.Context,
	repoPath, branch, expectedHeadSHA, baseSHA string,
	patchURI, patchSHA256 string,
) (string, error) {
	if p == nil || p.patchFetcher == nil {
		return "", errors.New("gitlab commit pusher requires PatchFetcher for ReplaceBranchWithLease")
	}
	repo := strings.Trim(strings.TrimSpace(repoPath), "/")
	rawBranch := branch
	if p.branchNormalizer != nil {
		rawBranch = p.branchNormalizer(rawBranch)
	}
	normBranch := strings.TrimPrefix(strings.TrimSpace(rawBranch), "refs/heads/")
	expected := strings.TrimSpace(expectedHeadSHA)
	baseRef := strings.TrimSpace(baseSHA)
	if repo == "" || normBranch == "" || expected == "" || baseRef == "" {
		return "", errors.New("repoPath, branch, expectedHeadSHA, and baseSHA are required")
	}
	if !strings.HasPrefix(normBranch, "converge/") && !strings.HasPrefix(normBranch, "factory/") {
		return "", fmt.Errorf("refusing to replace non-bot branch %q", normBranch)
	}
	if strings.TrimSpace(patchURI) == "" {
		return "", errors.New("patchURI is required")
	}

	exists, liveHeadSHA, err := p.branchExists(ctx, repo, normBranch)
	if err != nil {
		return "", fmt.Errorf("check branch %s: %w", normBranch, err)
	}
	if !exists {
		return "", fmt.Errorf("bot branch %q does not exist", normBranch)
	}
	if liveHeadSHA != expected {
		return "", fmt.Errorf("%w: got %s, expected %s", ErrHumanCommitDetected, liveHeadSHA, expected)
	}

	patch, err := p.patchFetcher.FetchPatch(ctx, strings.TrimSpace(patchURI), 10*1024*1024)
	if err != nil {
		return "", fmt.Errorf("fetch replacement patch: %w", err)
	}
	if err := inspector.VerifyPatchSHA256(patch, patchSHA256, true); err != nil {
		return "", err
	}
	if err := inspector.ValidateUntrustedUnifiedDiff(patch); err != nil {
		return "", fmt.Errorf("replacement patch rejected: %w", err)
	}
	files, err := inspector.ExtractChangedFilesStrict(patch)
	if err != nil {
		return "", fmt.Errorf("replacement patch rejected: %w", err)
	}
	extra := append([]string(nil), p.extraProtected...)
	for _, raw := range p.immutablePrefixes {
		pref := strings.TrimLeft(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/"), "/")
		if pref == "" {
			continue
		}
		if !strings.HasSuffix(pref, "/") {
			pref += "/"
		}
		extra = append(extra, pref)
	}
	if hits := converge.CheckProtectedPaths(files, extra); len(hits) > 0 {
		return "", fmt.Errorf("replacement patch touches protected paths: %s", strings.Join(hits, ", "))
	}
	rules := p.diffRules
	if len(rules) == 0 {
		rules = inspector.DefaultDiffContentRules()
	}
	if hits := converge.CheckDiffContent(patch, rules); len(hits) > 0 {
		return "", fmt.Errorf("replacement patch violates diff guard rules: %d hit(s)", len(hits))
	}
	if dlpHits, dlpErr := dlp.CheckUnifiedDiff(ctx, p.dlpInspector, patch); dlpErr != nil || len(dlpHits) > 0 {
		return "", fmt.Errorf("replacement patch blocked by DLP policy: %d file(s)", len(dlpHits))
	}

	filePatches, err := parseUnifiedDiff(patch)
	if err != nil {
		return "", fmt.Errorf("parse replacement diff: %w", err)
	}
	if len(filePatches) == 0 {
		return "", errors.New("replacement patch produced zero file actions")
	}
	actions := make([]gitlabCommitAction, 0, len(filePatches))
	for _, fp := range filePatches {
		switch {
		case fp.oldPath == "" && fp.newPath != "":
			content, err := applyHunks("", fp.hunks)
			if err != nil {
				return "", fmt.Errorf("create %s: %w", fp.newPath, err)
			}
			actions = append(actions, gitlabCommitAction{
				Action:          "create",
				FilePath:        fp.newPath,
				Content:         content,
				ExecuteFileMode: fp.executeFileMode,
			})
		case fp.newPath == "" && fp.oldPath != "":
			actions = append(actions, gitlabCommitAction{Action: "delete", FilePath: fp.oldPath})
		case fp.oldPath != "" && fp.newPath != "":
			raw, err := p.fetchRawFile(ctx, repo, fp.oldPath, baseRef)
			if err != nil {
				return "", fmt.Errorf("fetch base file %s@%s: %w", fp.oldPath, baseRef, err)
			}
			content, err := applyHunks(raw, fp.hunks)
			if err != nil {
				return "", fmt.Errorf("apply replacement patch to %s: %w", fp.newPath, err)
			}
			action := "update"
			prev := ""
			if fp.oldPath != fp.newPath {
				action = "move"
				prev = fp.oldPath
			}
			actions = append(actions, gitlabCommitAction{
				Action:          action,
				FilePath:        fp.newPath,
				PreviousPath:    prev,
				Content:         content,
				ExecuteFileMode: fp.executeFileMode,
			})
		}
	}

	payload := map[string]interface{}{
		"branch":         normBranch,
		"start_sha":      baseRef,
		"force":          true,
		"commit_message": "Promote archived candidate cell",
		"author_name":    p.authorName,
		"author_email":   p.authorEmail,
		"actions":        actions,
	}
	endpoint := p.provider.projectAPI(repo, "/repository/commits")
	var out struct {
		ID string `json:"id"`
	}
	if err := doJSONRequest(ctx, p.provider.client, "gitlab", http.MethodPost, endpoint, p.provider.headers(), payload, &out); err != nil {
		return "", err
	}
	if strings.TrimSpace(out.ID) == "" {
		return "", errors.New("gitlab commit response missing id")
	}
	return out.ID, nil
}

func (p *GitLabCommitPusher) branchExists(ctx context.Context, repo, branch string) (bool, string, error) {
	endpoint := p.provider.projectAPI(repo, "/repository/branches/"+url.PathEscape(branch))
	var out gitlabBranchResp
	err := doJSONRequest(ctx, p.provider.client, "gitlab", http.MethodGet, endpoint, p.provider.headers(), nil, &out)
	if err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
			return false, "", nil
		}
		return false, "", err
	}
	return true, strings.TrimSpace(out.Commit.ID), nil
}

func (p *GitLabCommitPusher) fetchRawFile(ctx context.Context, repo, filePath, ref string) (string, error) {
	endpoint := fmt.Sprintf("%s/api/v4/projects/%s/repository/files/%s/raw?ref=%s",
		p.provider.baseURL,
		url.PathEscape(repo),
		url.PathEscape(filePath),
		url.QueryEscape(ref),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	for k, v := range p.provider.headers() {
		req.Header.Set(k, v)
	}
	resp, err := p.provider.client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()

	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", &APIError{Provider: "gitlab", StatusCode: resp.StatusCode, Message: strings.TrimSpace(string(data))}
	}
	return string(data), nil
}

// GitHubCommitPusher implements inspector.BranchPusher via GitHub's Git Data REST v3 API
// (blobs, trees, commits, refs) with zero local git binary required.
type GitHubCommitPusher struct {
	provider *GitHubProvider
}

var _ inspector.BranchPusher = (*GitHubCommitPusher)(nil)

// NewGitHubCommitPusher constructs a pure-HTTP GitHub BranchPusher.
func NewGitHubCommitPusher(cfg GitHubConfig) (*GitHubCommitPusher, error) {
	prov, err := NewGitHubProvider(cfg)
	if err != nil {
		return nil, err
	}
	return &GitHubCommitPusher{provider: prov}, nil
}

type githubTreeEntry struct {
	Path string  `json:"path"`
	Mode string  `json:"mode"`
	Type string  `json:"type"`
	SHA  *string `json:"sha"`
}

// ApplyAndPush applies req.Patch via GitHub's Git Data API and creates or updates req.WorkingBranch.
func (p *GitHubCommitPusher) ApplyAndPush(ctx context.Context, req inspector.ApplyAndPushRequest) (string, error) {
	sha, _, err := p.applyAndPush(ctx, req)
	return sha, err
}

// ApplyAndPushCumulative applies req.ParentPatch + req.Patch via GitHub's Git Data API
// and returns the synthesized cumulative unified diff relative to req.BaseSHA.
func (p *GitHubCommitPusher) ApplyAndPushCumulative(ctx context.Context, req inspector.ApplyAndPushRequest) (string, []byte, error) {
	return p.applyAndPush(ctx, req)
}

func (p *GitHubCommitPusher) applyAndPush(ctx context.Context, req inspector.ApplyAndPushRequest) (string, []byte, error) {
	repo := strings.Trim(strings.TrimSpace(req.RepoPath), "/")
	branch := strings.TrimPrefix(strings.TrimSpace(req.WorkingBranch), "refs/heads/")
	if repo == "" || branch == "" {
		return "", nil, errors.New("repoPath and workingBranch are required")
	}

	exists, branchHeadSHA, err := p.branchExists(ctx, repo, branch)
	if err != nil {
		return "", nil, fmt.Errorf("check branch %s: %w", branch, err)
	}
	if exists && req.ReplaceBranch {
		if strings.TrimSpace(req.ExpectedHeadSHA) == "" {
			return "", nil, errors.New("expectedHeadSHA is required when ReplaceBranch is true")
		}
		if !strings.HasPrefix(branch, "converge/") && !strings.HasPrefix(branch, "factory/") {
			return "", nil, fmt.Errorf("refusing to replace non-bot branch %q", branch)
		}
		if branchHeadSHA != strings.TrimSpace(req.ExpectedHeadSHA) {
			return "", nil, fmt.Errorf("%w: got %s, expected %s", ErrHumanCommitDetected, branchHeadSHA, req.ExpectedHeadSHA)
		}
	}
	parentSHA := strings.TrimSpace(req.BaseSHA)
	if exists && branchHeadSHA != "" && !req.ReplaceBranch {
		parentSHA = branchHeadSHA
	}
	if parentSHA == "" {
		return "", nil, errors.New("baseSHA is required when creating a new working branch")
	}

	var parentCommit struct {
		Tree struct {
			SHA string `json:"sha"`
		} `json:"tree"`
	}
	commitURL := p.provider.repoAPI(repo, "/git/commits/"+url.PathEscape(parentSHA))
	if err := doJSONRequest(ctx, p.provider.client, "github", http.MethodGet, commitURL, p.provider.headers(), nil, &parentCommit); err != nil {
		return "", nil, fmt.Errorf("get parent commit %s: %w", parentSHA, err)
	}

	var cumulative []byte
	entries := make([]githubTreeEntry, 0)
	if len(bytes.TrimSpace(req.ParentPatch)) > 0 {
		composed, err := composeFileStates(ctx, p.fetchRawFile, repo, parentSHA, req.ParentPatch, req.Patch)
		if err != nil {
			return "", nil, err
		}
		cumulative = synthesizeCumulativeDiff(composed)
		for _, pathKey := range composed.sortedPaths() {
			state := composed.final[pathKey]
			if !state.exists {
				entries = append(entries, githubTreeEntry{Path: pathKey, Mode: "100644", Type: "blob", SHA: nil})
				continue
			}
			mode := "100644"
			if state.exec != nil && *state.exec {
				mode = "100755"
			}
			blobSHA, err := p.createBlob(ctx, repo, state.content)
			if err != nil {
				return "", nil, err
			}
			entries = append(entries, githubTreeEntry{Path: pathKey, Mode: mode, Type: "blob", SHA: &blobSHA})
		}
	} else {
		filePatches, err := parseUnifiedDiff(req.Patch)
		if err != nil {
			return "", nil, fmt.Errorf("parse unified diff: %w", err)
		}
		if len(filePatches) == 0 {
			return "", nil, errors.New("patch produced zero file actions")
		}

		for _, fp := range filePatches {
			mode := "100644"
			if fp.executeFileMode != nil && *fp.executeFileMode {
				mode = "100755"
			}

			switch {
			case fp.oldPath == "" && fp.newPath != "":
				content, err := applyHunks("", fp.hunks)
				if err != nil {
					return "", nil, fmt.Errorf("create %s: %w", fp.newPath, err)
				}
				blobSHA, err := p.createBlob(ctx, repo, content)
				if err != nil {
					return "", nil, err
				}
				entries = append(entries, githubTreeEntry{Path: fp.newPath, Mode: mode, Type: "blob", SHA: &blobSHA})
			case fp.newPath == "" && fp.oldPath != "":
				entries = append(entries, githubTreeEntry{Path: fp.oldPath, Mode: "100644", Type: "blob", SHA: nil})
			case fp.oldPath != "" && fp.newPath != "":
				raw, err := p.fetchRawFile(ctx, repo, fp.oldPath, parentSHA)
				if err != nil {
					return "", nil, fmt.Errorf("fetch base file %s@%s: %w", fp.oldPath, parentSHA, err)
				}
				content := raw
				if len(fp.hunks) > 0 {
					content, err = applyHunks(raw, fp.hunks)
					if err != nil {
						return "", nil, fmt.Errorf("apply patch to %s: %w", fp.newPath, err)
					}
				}
				blobSHA, err := p.createBlob(ctx, repo, content)
				if err != nil {
					return "", nil, err
				}
				entries = append(entries, githubTreeEntry{Path: fp.newPath, Mode: mode, Type: "blob", SHA: &blobSHA})
				if fp.oldPath != fp.newPath {
					entries = append(entries, githubTreeEntry{Path: fp.oldPath, Mode: "100644", Type: "blob", SHA: nil})
				}
			}
		}
	}

	var treeResp struct {
		SHA string `json:"sha"`
	}
	if err := doJSONRequest(ctx, p.provider.client, "github", http.MethodPost, p.provider.repoAPI(repo, "/git/trees"), p.provider.headers(), map[string]interface{}{
		"base_tree": parentCommit.Tree.SHA,
		"tree":      entries,
	}, &treeResp); err != nil {
		return "", nil, fmt.Errorf("create git tree: %w", err)
	}

	var newCommit struct {
		SHA string `json:"sha"`
	}
	if err := doJSONRequest(ctx, p.provider.client, "github", http.MethodPost, p.provider.repoAPI(repo, "/git/commits"), p.provider.headers(), map[string]interface{}{
		"message": req.CommitTitle,
		"tree":    treeResp.SHA,
		"parents": []string{parentSHA},
	}, &newCommit); err != nil {
		return "", nil, fmt.Errorf("create git commit: %w", err)
	}

	if exists {
		refURL := p.provider.repoAPI(repo, "/git/refs/heads/"+escapeRefPath(branch))
		if err := doJSONRequest(ctx, p.provider.client, "github", http.MethodPatch, refURL, p.provider.headers(), map[string]interface{}{
			"sha":   newCommit.SHA,
			"force": req.ReplaceBranch,
		}, nil); err != nil {
			return "", nil, fmt.Errorf("update git ref %s: %w", branch, err)
		}
	} else {
		if err := doJSONRequest(ctx, p.provider.client, "github", http.MethodPost, p.provider.repoAPI(repo, "/git/refs"), p.provider.headers(), map[string]interface{}{
			"ref": "refs/heads/" + branch,
			"sha": newCommit.SHA,
		}, nil); err != nil {
			return "", nil, fmt.Errorf("create git ref %s: %w", branch, err)
		}
	}

	return newCommit.SHA, cumulative, nil
}

func (p *GitHubCommitPusher) branchExists(ctx context.Context, repo, branch string) (bool, string, error) {
	endpoint := p.provider.repoAPI(repo, "/git/ref/heads/"+escapeRefPath(branch))
	var out struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	err := doJSONRequest(ctx, p.provider.client, "github", http.MethodGet, endpoint, p.provider.headers(), nil, &out)
	if err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
			return false, "", nil
		}
		return false, "", err
	}
	return true, strings.TrimSpace(out.Object.SHA), nil
}

func (p *GitHubCommitPusher) createBlob(ctx context.Context, repo, content string) (string, error) {
	var out struct {
		SHA string `json:"sha"`
	}
	if err := doJSONRequest(ctx, p.provider.client, "github", http.MethodPost, p.provider.repoAPI(repo, "/git/blobs"), p.provider.headers(), map[string]interface{}{
		"content":  content,
		"encoding": "utf-8",
	}, &out); err != nil {
		return "", fmt.Errorf("create blob: %w", err)
	}
	return out.SHA, nil
}

func (p *GitHubCommitPusher) fetchRawFile(ctx context.Context, repo, filePath, ref string) (string, error) {
	endpoint := fmt.Sprintf("%s/repos/%s/contents/%s?ref=%s",
		p.provider.baseURL,
		repo,
		escapeRefPath(filePath),
		url.QueryEscape(ref),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+p.provider.token)
	req.Header.Set("Accept", "application/vnd.github.raw")
	resp, err := p.provider.client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()

	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", &APIError{Provider: "github", StatusCode: resp.StatusCode, Message: strings.TrimSpace(string(data))}
	}
	return string(data), nil
}

func escapeRefPath(ref string) string {
	parts := strings.Split(strings.TrimLeft(strings.TrimSpace(ref), "/"), "/")
	for i, seg := range parts {
		parts[i] = url.PathEscape(seg)
	}
	return strings.Join(parts, "/")
}

type filePatch struct {
	oldPath         string
	newPath         string
	renameFrom      string
	renameTo        string
	executeFileMode *bool
	hunks           []diffHunk
}

type diffHunk struct {
	oldStart int
	lines    []string
}

func parseUnifiedDiff(diffBytes []byte) ([]filePatch, error) {
	if err := inspector.ValidateUntrustedUnifiedDiff(diffBytes); err != nil {
		return nil, err
	}
	rawLines := strings.Split(strings.TrimSuffix(string(diffBytes), "\n"), "\n")
	var (
		patches []filePatch
		cur     *filePatch
		curHunk *diffHunk
		oldRem  int
		newRem  int
	)

	flushHunk := func() {
		if cur != nil && curHunk != nil {
			cur.hunks = append(cur.hunks, *curHunk)
			curHunk = nil
			oldRem = 0
			newRem = 0
		}
	}
	flushFile := func() {
		flushHunk()
		if cur != nil {
			if cur.oldPath == "" && cur.renameFrom != "" {
				cur.oldPath = cur.renameFrom
			}
			if cur.newPath == "" && cur.renameTo != "" {
				cur.newPath = cur.renameTo
			}
			if cur.oldPath != "" || cur.newPath != "" {
				patches = append(patches, *cur)
			}
			cur = nil
		}
	}

	for _, line := range rawLines {
		line = strings.TrimRight(line, "\r")
		if curHunk != nil && (oldRem > 0 || newRem > 0) {
			switch {
			case line == "":
				return nil, errors.New("bare empty line inside diff hunk rejected")
			case strings.HasPrefix(line, noNewlineMarker):
				curHunk.lines = append(curHunk.lines, line)
			case strings.HasPrefix(line, " "):
				oldRem--
				newRem--
				if oldRem < 0 || newRem < 0 {
					return nil, errors.New("hunk body exceeds header counts")
				}
				curHunk.lines = append(curHunk.lines, line)
			case strings.HasPrefix(line, "-"):
				oldRem--
				if oldRem < 0 {
					return nil, errors.New("hunk body exceeds header counts")
				}
				curHunk.lines = append(curHunk.lines, line)
			case strings.HasPrefix(line, "+"):
				newRem--
				if newRem < 0 {
					return nil, errors.New("hunk body exceeds header counts")
				}
				curHunk.lines = append(curHunk.lines, line)
			default:
				return nil, errors.New("unexpected line inside unfinished diff hunk")
			}
			continue
		}
		if curHunk != nil && strings.HasPrefix(line, noNewlineMarker) {
			curHunk.lines = append(curHunk.lines, line)
			continue
		}
		switch {
		case strings.HasPrefix(line, "diff --git "):
			flushFile()
			cur = &filePatch{}
		case (curHunk == nil || (oldRem == 0 && newRem == 0)) && (strings.HasPrefix(line, "new file mode ") || strings.HasPrefix(line, "new mode ")):
			flushHunk()
			if cur == nil {
				cur = &filePatch{}
			}
			if strings.HasSuffix(strings.TrimSpace(line), "100755") {
				v := true
				cur.executeFileMode = &v
			} else if strings.HasSuffix(strings.TrimSpace(line), "100644") {
				v := false
				cur.executeFileMode = &v
			}
		case (curHunk == nil || (oldRem == 0 && newRem == 0)) && strings.HasPrefix(line, "rename from "):
			flushHunk()
			if cur == nil {
				cur = &filePatch{}
			}
			cur.renameFrom = normalizeRawRepoPath(strings.TrimPrefix(line, "rename from "))
		case (curHunk == nil || (oldRem == 0 && newRem == 0)) && strings.HasPrefix(line, "rename to "):
			flushHunk()
			if cur == nil {
				cur = &filePatch{}
			}
			cur.renameTo = normalizeRawRepoPath(strings.TrimPrefix(line, "rename to "))
		case strings.HasPrefix(line, "--- "):
			flushHunk()
			if cur == nil {
				cur = &filePatch{}
			}
			cur.oldPath = normalizeDiffHeaderPath(strings.TrimPrefix(line, "--- "), "a/")
		case strings.HasPrefix(line, "+++ "):
			flushHunk()
			if cur == nil {
				cur = &filePatch{}
			}
			cur.newPath = normalizeDiffHeaderPath(strings.TrimPrefix(line, "+++ "), "b/")
		case strings.HasPrefix(line, "@@ "):
			if cur == nil {
				return nil, errors.New("hunk encountered before file header")
			}
			flushHunk()
			oldStart, oldCount, newCount, err := parseHunkHeader(line)
			if err != nil {
				return nil, err
			}
			curHunk = &diffHunk{oldStart: oldStart}
			oldRem = oldCount
			newRem = newCount
		}
	}
	if curHunk != nil && (oldRem > 0 || newRem > 0) {
		return nil, errors.New("truncated diff hunk")
	}
	flushFile()
	return patches, nil
}

func normalizeRawRepoPath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.Trim(trimmed, `"`)
	if trimmed == "" || trimmed == "/dev/null" {
		return ""
	}
	return path.Clean(trimmed)
}

func normalizeDiffHeaderPath(raw, prefix string) string {
	trimmed := strings.TrimSpace(raw)
	if idx := strings.IndexByte(trimmed, '\t'); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	trimmed = strings.Trim(trimmed, `"`)
	if trimmed == "/dev/null" {
		return ""
	}
	trimmed = strings.TrimPrefix(trimmed, prefix)
	return path.Clean(trimmed)
}

func parseHunkHeader(header string) (oldStart, oldCount, newCount int, err error) {
	if !strings.HasPrefix(header, "@@ ") {
		return 0, 0, 0, fmt.Errorf("invalid hunk header %q", header)
	}
	end := strings.Index(header[3:], " @@")
	if end < 0 {
		return 0, 0, 0, fmt.Errorf("invalid hunk header %q", header)
	}
	fields := strings.Fields(header[3 : 3+end])
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "-") || !strings.HasPrefix(fields[1], "+") {
		return 0, 0, 0, fmt.Errorf("invalid hunk header %q", header)
	}
	oldStart, oldCount, err = parseHunkRange(fields[0][1:])
	if err != nil {
		return 0, 0, 0, fmt.Errorf("parse hunk old range in %q: %w", header, err)
	}
	_, newCount, err = parseHunkRange(fields[1][1:])
	if err != nil {
		return 0, 0, 0, fmt.Errorf("parse hunk new range in %q: %w", header, err)
	}
	return oldStart, oldCount, newCount, nil
}

func parseHunkRange(spec string) (start, count int, err error) {
	if idx := strings.IndexByte(spec, ','); idx >= 0 {
		start, err = strconv.Atoi(spec[:idx])
		if err != nil || start < 0 {
			return 0, 0, errors.New("invalid range start")
		}
		count, err = strconv.Atoi(spec[idx+1:])
		if err != nil || count < 0 {
			return 0, 0, errors.New("invalid range count")
		}
		return start, count, nil
	}
	start, err = strconv.Atoi(spec)
	if err != nil || start < 0 {
		return 0, 0, errors.New("invalid range start")
	}
	return start, 1, nil
}

func applyHunks(base string, hunks []diffHunk) (string, error) {
	baseHasTrailingNL := strings.HasSuffix(base, "\n")
	var src []string
	if base != "" {
		src = strings.Split(strings.TrimSuffix(base, "\n"), "\n")
	}

	var out []string
	srcIdx := 0
	var prevOp byte
	outHasTrailingNL := true

	for _, h := range hunks {
		targetIdx := h.oldStart - 1
		if h.oldStart == 0 {
			targetIdx = 0
		}
		if targetIdx < srcIdx || targetIdx > len(src) {
			return "", fmt.Errorf("hunk oldStart=%d out of range for %d lines (cursor=%d)", h.oldStart, len(src), srcIdx)
		}
		out = append(out, src[srcIdx:targetIdx]...)
		srcIdx = targetIdx

		for _, l := range h.lines {
			if l == "" {
				continue
			}
			if strings.HasPrefix(l, noNewlineMarker) {
				if prevOp == '+' || prevOp == ' ' {
					outHasTrailingNL = false
				}
				prevOp = 0
				continue
			}
			op := l[0]
			text := l[1:]
			switch op {
			case ' ':
				if srcIdx >= len(src) || src[srcIdx] != text {
					return "", fmt.Errorf("context mismatch at line %d: got %q, want %q", srcIdx+1, safeIndex(src, srcIdx), text)
				}
				out = append(out, src[srcIdx])
				srcIdx++
				outHasTrailingNL = true
				prevOp = ' '
			case '-':
				if srcIdx >= len(src) || src[srcIdx] != text {
					return "", fmt.Errorf("delete mismatch at line %d: got %q, want %q", srcIdx+1, safeIndex(src, srcIdx), text)
				}
				srcIdx++
				prevOp = '-'
			case '+':
				out = append(out, text)
				outHasTrailingNL = true
				prevOp = '+'
			}
		}
	}

	if srcIdx < len(src) {
		out = append(out, src[srcIdx:]...)
		outHasTrailingNL = baseHasTrailingNL
	}
	if len(out) == 0 {
		return "", nil
	}
	joined := strings.Join(out, "\n")
	if outHasTrailingNL {
		return joined + "\n", nil
	}
	return joined, nil
}

func safeIndex(lines []string, idx int) string {
	if idx < 0 || idx >= len(lines) {
		return "<EOF>"
	}
	return lines[idx]
}

// HTTPGitConfig configures HTTPGitClient for zero-LLM clean rebases over HTTP(S)
// or local bare repositories.
type HTTPGitConfig struct {
	BaseURL       string
	DefaultBranch string
	Token         string
	TokenUsername string
	AuthorName    string
	AuthorEmail   string
	GitBinary     string
}

// HTTPGitClient implements converge.BranchRebaser using the git CLI with
// explicit --force-with-lease protection and zero token leakage in argv/config.
type HTTPGitClient struct {
	baseURL       string
	defaultBranch string
	token         string
	tokenUsername string
	authorName    string
	authorEmail   string
	gitBinary     string
}

var _ converge.BranchRebaser = (*HTTPGitClient)(nil)

// NewHTTPGitClient constructs an HTTPGitClient with safe defaults.
func NewHTTPGitClient(cfg HTTPGitConfig) *HTTPGitClient {
	defBranch := strings.TrimSpace(cfg.DefaultBranch)
	if defBranch == "" {
		defBranch = "main"
	}
	tokUser := strings.TrimSpace(cfg.TokenUsername)
	if tokUser == "" {
		tokUser = "oauth2"
	}
	authorName := strings.TrimSpace(cfg.AuthorName)
	if authorName == "" {
		authorName = defaultBotAuthorName
	}
	authorEmail := strings.TrimSpace(cfg.AuthorEmail)
	if authorEmail == "" {
		authorEmail = defaultBotAuthorEmail
	}
	gitBin := strings.TrimSpace(cfg.GitBinary)
	if gitBin == "" {
		gitBin = "git"
	}
	return &HTTPGitClient{
		baseURL:       strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/"),
		defaultBranch: defBranch,
		token:         strings.TrimSpace(cfg.Token),
		tokenUsername: tokUser,
		authorName:    authorName,
		authorEmail:   authorEmail,
		gitBinary:     gitBin,
	}
}

func (c *HTTPGitClient) repoRemoteURL(repoPath string) (string, error) {
	trimmedRepo := strings.TrimSpace(repoPath)
	if trimmedRepo == "" {
		return "", errors.New("repoPath is required")
	}
	if strings.HasPrefix(trimmedRepo, "file://") || strings.HasPrefix(trimmedRepo, "http://") || strings.HasPrefix(trimmedRepo, "https://") {
		return trimmedRepo, nil
	}
	if filepath.IsAbs(trimmedRepo) {
		return trimmedRepo, nil
	}
	if c.baseURL == "" {
		return "", errors.New("HTTPGitClient BaseURL is required for relative repoPath")
	}
	cleanRepo := strings.Trim(trimmedRepo, "/")
	if strings.HasPrefix(c.baseURL, "http://") || strings.HasPrefix(c.baseURL, "https://") {
		if strings.HasSuffix(cleanRepo, ".git") {
			return c.baseURL + "/" + cleanRepo, nil
		}
		return c.baseURL + "/" + cleanRepo + ".git", nil
	}
	if strings.HasPrefix(c.baseURL, "file://") {
		return c.baseURL + "/" + cleanRepo, nil
	}
	return filepath.Join(c.baseURL, cleanRepo), nil
}

func (c *HTTPGitClient) gitCmd(ctx context.Context, dir string, remoteURL string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, c.gitBinary, args...)
	cmd.Dir = dir
	env := append([]string(nil), os.Environ()...)
	env = append(env, "GIT_TERMINAL_PROMPT=0")
	if c.token != "" && (strings.HasPrefix(remoteURL, "http://") || strings.HasPrefix(remoteURL, "https://")) {
		cred := base64.StdEncoding.EncodeToString([]byte(c.tokenUsername + ":" + c.token))
		env = append(env,
			"GIT_CONFIG_COUNT=1",
			"GIT_CONFIG_KEY_0=http.extraHeader",
			"GIT_CONFIG_VALUE_0=Authorization: Basic "+cred,
		)
	}
	cmd.Env = env
	return cmd.CombinedOutput()
}

// TryCleanRebase fetches the working branch and default branch, verifies expectedHeadSHA
// when provided, performs a conflict-free git rebase onto origin/<defaultBranch>, and pushes
// using --force-with-lease=<branch>:<expectedHeadSHA>.
func (c *HTTPGitClient) TryCleanRebase(ctx context.Context, repoPath, branch, expectedHeadSHA, _ string) (converge.RebaseResult, error) {
	br := strings.TrimPrefix(strings.TrimSpace(branch), "refs/heads/")
	if br == "" || strings.HasPrefix(br, "-") {
		return converge.RebaseResult{}, fmt.Errorf("invalid branch name %q", branch)
	}
	if br == c.defaultBranch || br == "main" || br == "master" {
		return converge.RebaseResult{}, fmt.Errorf("refusing to rebase protected branch %q", br)
	}
	remoteURL, err := c.repoRemoteURL(repoPath)
	if err != nil {
		return converge.RebaseResult{}, err
	}

	tmpDir, err := os.MkdirTemp("", "converge-rebase-*")
	if err != nil {
		return converge.RebaseResult{}, fmt.Errorf("create rebase temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	if out, err := c.gitCmd(ctx, tmpDir, remoteURL, "init", "-q"); err != nil {
		return converge.RebaseResult{}, fmt.Errorf("git init: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if out, err := c.gitCmd(ctx, tmpDir, remoteURL, "remote", "add", "origin", remoteURL); err != nil {
		return converge.RebaseResult{}, fmt.Errorf("git remote add: %w: %s", err, strings.TrimSpace(string(out)))
	}
	fetchArgs := []string{
		"fetch", "-q", "--no-tags", "origin",
		fmt.Sprintf("+refs/heads/%s:refs/remotes/origin/%s", c.defaultBranch, c.defaultBranch),
		fmt.Sprintf("+refs/heads/%s:refs/remotes/origin/%s", br, br),
	}
	if out, err := c.gitCmd(ctx, tmpDir, remoteURL, fetchArgs...); err != nil {
		return converge.RebaseResult{}, fmt.Errorf("git fetch: %w: %s", err, strings.TrimSpace(string(out)))
	}

	mainRef := "refs/remotes/origin/" + c.defaultBranch
	branchRef := "refs/remotes/origin/" + br
	newMainBytes, err := c.gitCmd(ctx, tmpDir, remoteURL, "rev-parse", mainRef)
	if err != nil {
		return converge.RebaseResult{}, fmt.Errorf("rev-parse %s: %w: %s", mainRef, err, strings.TrimSpace(string(newMainBytes)))
	}
	newMain := strings.TrimSpace(string(newMainBytes))

	branchHeadBytes, err := c.gitCmd(ctx, tmpDir, remoteURL, "rev-parse", branchRef)
	if err != nil {
		return converge.RebaseResult{}, fmt.Errorf("rev-parse %s: %w: %s", branchRef, err, strings.TrimSpace(string(branchHeadBytes)))
	}
	branchHead := strings.TrimSpace(string(branchHeadBytes))

	expHead := strings.TrimSpace(expectedHeadSHA)
	if expHead != "" && branchHead != expHead {
		return converge.RebaseResult{
			Rebased: false,
			Reason:  "head_sha_stale",
		}, nil
	}

	if out, err := c.gitCmd(ctx, tmpDir, remoteURL, "config", "user.name", c.authorName); err != nil {
		return converge.RebaseResult{}, fmt.Errorf("git config user.name: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if out, err := c.gitCmd(ctx, tmpDir, remoteURL, "config", "user.email", c.authorEmail); err != nil {
		return converge.RebaseResult{}, fmt.Errorf("git config user.email: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if out, err := c.gitCmd(ctx, tmpDir, remoteURL, "checkout", "-q", "-B", br, branchRef); err != nil {
		return converge.RebaseResult{}, fmt.Errorf("git checkout: %w: %s", err, strings.TrimSpace(string(out)))
	}

	if _, err := c.gitCmd(ctx, tmpDir, remoteURL, "rebase", mainRef); err != nil {
		_, _ = c.gitCmd(ctx, tmpDir, remoteURL, "rebase", "--abort")
		return converge.RebaseResult{
			Rebased:     false,
			HasConflict: true,
			Reason:      "rebase_conflict",
		}, nil
	}

	newHeadBytes, err := c.gitCmd(ctx, tmpDir, remoteURL, "rev-parse", "HEAD")
	if err != nil {
		return converge.RebaseResult{}, fmt.Errorf("rev-parse HEAD: %w: %s", err, strings.TrimSpace(string(newHeadBytes)))
	}
	newHead := strings.TrimSpace(string(newHeadBytes))

	if newHead == branchHead {
		return converge.RebaseResult{
			Rebased:    false,
			NewHeadSHA: newHead,
			NewMainSHA: newMain,
			Reason:     "already_up_to_date",
		}, nil
	}

	leaseSHA := expHead
	if leaseSHA == "" {
		leaseSHA = branchHead
	}
	pushArgs := []string{
		"push", "-q",
		fmt.Sprintf("--force-with-lease=%s:%s", br, leaseSHA),
		"origin",
		fmt.Sprintf("HEAD:refs/heads/%s", br),
	}
	if out, err := c.gitCmd(ctx, tmpDir, remoteURL, pushArgs...); err != nil {
		return converge.RebaseResult{
			Rebased: false,
			Reason:  "push_failed",
		}, fmt.Errorf("git push --force-with-lease: %w: %s", err, strings.TrimSpace(string(out)))
	}

	return converge.RebaseResult{
		Rebased:    true,
		NewHeadSHA: newHead,
		NewMainSHA: newMain,
		Reason:     "rebased",
	}, nil
}

type composedFileState struct {
	exists  bool
	content string
	exec    *bool
}

type composedPatchState struct {
	base  map[string]composedFileState
	final map[string]composedFileState
}

func (c *composedPatchState) sortedPaths() []string {
	keys := make([]string, 0, len(c.final))
	for k := range c.final {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func composeFileStates(
	ctx context.Context,
	fetchRaw func(ctx context.Context, repo, filePath, ref string) (string, error),
	repo, baseRef string,
	parentPatch, childPatch []byte,
) (*composedPatchState, error) {
	st := &composedPatchState{
		base:  make(map[string]composedFileState),
		final: make(map[string]composedFileState),
	}
	ensureLoaded := func(p string) (composedFileState, error) {
		if cur, ok := st.final[p]; ok {
			return cur, nil
		}
		raw, err := fetchRaw(ctx, repo, p, baseRef)
		if err != nil {
			return composedFileState{}, fmt.Errorf("fetch base file %s@%s: %w", p, baseRef, err)
		}
		b := composedFileState{exists: true, content: raw}
		st.base[p] = b
		st.final[p] = b
		return b, nil
	}
	applyOne := func(patchBytes []byte) error {
		if len(bytes.TrimSpace(patchBytes)) == 0 {
			return nil
		}
		fps, err := parseUnifiedDiff(patchBytes)
		if err != nil {
			return fmt.Errorf("parse unified diff: %w", err)
		}
		for _, fp := range fps {
			switch {
			case fp.oldPath == "" && fp.newPath != "":
				content, err := applyHunks("", fp.hunks)
				if err != nil {
					return fmt.Errorf("create %s: %w", fp.newPath, err)
				}
				if _, ok := st.base[fp.newPath]; !ok {
					st.base[fp.newPath] = composedFileState{exists: false}
				}
				st.final[fp.newPath] = composedFileState{exists: true, content: content, exec: fp.executeFileMode}
			case fp.newPath == "" && fp.oldPath != "":
				if _, err := ensureLoaded(fp.oldPath); err != nil {
					return err
				}
				st.final[fp.oldPath] = composedFileState{exists: false}
			case fp.oldPath != "" && fp.newPath != "":
				prev, err := ensureLoaded(fp.oldPath)
				if err != nil {
					return err
				}
				content := prev.content
				if len(fp.hunks) > 0 {
					content, err = applyHunks(prev.content, fp.hunks)
					if err != nil {
						return fmt.Errorf("apply patch to %s: %w", fp.newPath, err)
					}
				}
				execMode := prev.exec
				if fp.executeFileMode != nil {
					execMode = fp.executeFileMode
				}
				if fp.oldPath != fp.newPath {
					st.final[fp.oldPath] = composedFileState{exists: false}
					if _, ok := st.base[fp.newPath]; !ok {
						st.base[fp.newPath] = composedFileState{exists: false}
					}
				}
				st.final[fp.newPath] = composedFileState{exists: true, content: content, exec: execMode}
			}
		}
		return nil
	}
	if err := applyOne(parentPatch); err != nil {
		return nil, fmt.Errorf("compose parent patch: %w", err)
	}
	if err := applyOne(childPatch); err != nil {
		return nil, fmt.Errorf("compose child patch: %w", err)
	}
	return st, nil
}

func buildComposedGitLabActions(
	ctx context.Context,
	fetchRaw func(ctx context.Context, repo, filePath, ref string) (string, error),
	repo, baseRef string,
	parentPatch, childPatch []byte,
) ([]gitlabCommitAction, []byte, error) {
	st, err := composeFileStates(ctx, fetchRaw, repo, baseRef, parentPatch, childPatch)
	if err != nil {
		return nil, nil, err
	}
	paths := st.sortedPaths()
	actions := make([]gitlabCommitAction, 0, len(paths))
	for _, p := range paths {
		b := st.base[p]
		f := st.final[p]
		if !b.exists && !f.exists {
			continue
		}
		if b.exists && f.exists && b.content == f.content && f.exec == nil {
			continue
		}
		switch {
		case !b.exists && f.exists:
			actions = append(actions, gitlabCommitAction{
				Action:          "create",
				FilePath:        p,
				Content:         f.content,
				ExecuteFileMode: f.exec,
			})
		case b.exists && !f.exists:
			actions = append(actions, gitlabCommitAction{
				Action:   "delete",
				FilePath: p,
			})
		default:
			actions = append(actions, gitlabCommitAction{
				Action:          "update",
				FilePath:        p,
				Content:         f.content,
				ExecuteFileMode: f.exec,
			})
		}
	}
	if len(actions) == 0 {
		return nil, nil, errors.New("composed patch produced zero file actions")
	}
	return actions, synthesizeCumulativeDiff(st), nil
}

func synthesizeCumulativeDiff(st *composedPatchState) []byte {
	var buf strings.Builder
	for _, p := range st.sortedPaths() {
		b := st.base[p]
		f := st.final[p]
		if !b.exists && !f.exists {
			continue
		}
		if b.exists && f.exists && b.content == f.content && f.exec == nil {
			continue
		}
		fmt.Fprintf(&buf, "diff --git a/%s b/%s\n", p, p)
		mode := "100644"
		if f.exec != nil && *f.exec {
			mode = "100755"
		}
		splitLines := func(s string) []string {
			if s == "" {
				return nil
			}
			return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
		}
		oldLines := splitLines(b.content)
		newLines := splitLines(f.content)
		switch {
		case !b.exists && f.exists:
			fmt.Fprintf(&buf, "new file mode %s\n", mode)
			buf.WriteString("--- /dev/null\n")
			fmt.Fprintf(&buf, "+++ b/%s\n", p)
			fmt.Fprintf(&buf, "@@ -0,0 +1,%d @@\n", len(newLines))
		case b.exists && !f.exists:
			fmt.Fprintf(&buf, "deleted file mode 100644\n")
			fmt.Fprintf(&buf, "--- a/%s\n", p)
			buf.WriteString("+++ /dev/null\n")
			fmt.Fprintf(&buf, "@@ -1,%d +0,0 @@\n", len(oldLines))
		default:
			if f.exec != nil {
				fmt.Fprintf(&buf, "new mode %s\n", mode)
			}
			fmt.Fprintf(&buf, "--- a/%s\n", p)
			fmt.Fprintf(&buf, "+++ b/%s\n", p)
			fmt.Fprintf(&buf, "@@ -1,%d +1,%d @@\n", len(oldLines), len(newLines))
		}
		for _, l := range oldLines {
			fmt.Fprintf(&buf, "-%s\n", l)
		}
		for _, l := range newLines {
			fmt.Fprintf(&buf, "+%s\n", l)
		}
	}
	return []byte(buf.String())
}
