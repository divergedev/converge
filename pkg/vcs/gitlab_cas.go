package vcs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"time"

	"github.com/go-git/go-billy/v5"
	"github.com/go-git/go-billy/v5/memfs"
	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/format/packfile"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/protocol/packp"
	"github.com/go-git/go-git/v5/plumbing/protocol/packp/capability"
	"github.com/go-git/go-git/v5/plumbing/revlist"
	"github.com/go-git/go-git/v5/plumbing/transport"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	"github.com/go-git/go-git/v5/storage/memory"
	"go.temporal.io/sdk/temporal"

	"github.com/divergedev/converge/pkg/inspector"
)

type atomicCASPushParams struct {
	repoPath        string
	branch          string
	baseSHA         string
	expectedHeadSHA string
	parentPatch     []byte
	patch           []byte
	commitTitle     string
	replaceBranch   bool
}

func newHumanCommitConflictError(detail string) error {
	wrapped := fmt.Errorf("%w: %w: %s", ErrHumanCommitDetected, inspector.ErrHumanPushConflict, strings.TrimSpace(detail))
	return temporal.NewNonRetryableApplicationError(wrapped.Error(), "ERR_HUMAN_COMMIT_CONFLICT", wrapped)
}

func (p *GitLabCommitPusher) pushAtomicCAS(ctx context.Context, in atomicCASPushParams) (string, []byte, error) {
	repo := strings.Trim(strings.TrimSpace(in.repoPath), "/")
	branch := strings.TrimPrefix(strings.TrimSpace(in.branch), "refs/heads/")
	if repo == "" || branch == "" {
		return "", nil, errors.New("repoPath and branch are required")
	}
	if in.replaceBranch && strings.TrimSpace(in.expectedHeadSHA) == "" {
		return "", nil, errors.New("expectedHeadSHA is required when ReplaceBranch is true")
	}
	if in.replaceBranch && !strings.HasPrefix(branch, "converge/") && !strings.HasPrefix(branch, "factory/") {
		return "", nil, fmt.Errorf("refusing to replace non-bot branch %q", branch)
	}

	var (
		parentPatches []filePatch
		mainPatches   []filePatch
		err           error
	)
	if len(bytes.TrimSpace(in.parentPatch)) > 0 {
		parentPatches, err = parseUnifiedDiff(in.parentPatch)
		if err != nil {
			return "", nil, fmt.Errorf("parse parent diff: %w", err)
		}
	}
	if len(bytes.TrimSpace(in.patch)) > 0 {
		mainPatches, err = parseUnifiedDiff(in.patch)
		if err != nil {
			return "", nil, fmt.Errorf("parse unified diff: %w", err)
		}
	}
	if len(parentPatches) == 0 && len(mainPatches) == 0 {
		return "", nil, errors.New("patch produced zero file actions")
	}

	gitURL := fmt.Sprintf("%s/%s.git", strings.TrimRight(p.provider.baseURL, "/"), repo)
	ep, err := transport.NewEndpoint(gitURL)
	if err != nil {
		return "", nil, fmt.Errorf("parse git endpoint: %w", err)
	}
	auth := &githttp.BasicAuth{Username: "oauth2", Password: p.provider.token}
	httpClient := githttp.NewClient(p.provider.client)

	storer := memory.NewStorage()
	fs := memfs.New()
	repoObj, err := git.Init(storer, fs)
	if err != nil {
		return "", nil, fmt.Errorf("init in-memory git repo: %w", err)
	}

	baseHash, err := fetchBaseCommit(ctx, httpClient, ep, auth, storer, branch, strings.TrimSpace(in.baseSHA), strings.TrimSpace(in.expectedHeadSHA))
	if err != nil {
		return "", nil, err
	}

	wt, err := repoObj.Worktree()
	if err != nil {
		return "", nil, fmt.Errorf("open in-memory worktree: %w", err)
	}
	if err := wt.Checkout(&git.CheckoutOptions{Hash: baseHash, Force: true}); err != nil {
		return "", nil, fmt.Errorf("checkout base %s: %w", baseHash.String(), err)
	}

	var cumulative []byte
	if len(parentPatches) > 0 {
		baseSnapshots := snapshotMemFSFiles(fs, parentPatches, mainPatches)
		if err := applyFilePatchesToMemFS(wt, fs, parentPatches); err != nil {
			return "", nil, fmt.Errorf("apply parent patch: %w", err)
		}
		if len(mainPatches) > 0 {
			if err := applyFilePatchesToMemFS(wt, fs, mainPatches); err != nil {
				return "", nil, fmt.Errorf("apply patch: %w", err)
			}
		}
		cumulative = buildCumulativeDiffFromMemFS(fs, baseSnapshots)
	} else {
		if err := applyFilePatchesToMemFS(wt, fs, mainPatches); err != nil {
			return "", nil, fmt.Errorf("apply patch: %w", err)
		}
	}

	now := time.Now().UTC()
	sig := &object.Signature{
		Name:  p.authorName,
		Email: p.authorEmail,
		When:  now,
	}
	title := strings.TrimSpace(in.commitTitle)
	if title == "" {
		title = "converge: apply verified patch"
	}
	newHash, err := wt.Commit(title, &git.CommitOptions{
		Author:    sig,
		Committer: sig,
		Parents:   []plumbing.Hash{baseHash},
	})
	if err != nil {
		return "", nil, fmt.Errorf("commit in memory: %w", err)
	}

	// Send atomic Smart HTTP git-receive-pack update: <expectedHeadSHA> <newCommitSHA> refs/heads/<branch>.
	recvSess, err := httpClient.NewReceivePackSession(ep, auth)
	if err != nil {
		return "", nil, fmt.Errorf("open git-receive-pack session: %w", err)
	}
	defer func() { _ = recvSess.Close() }()

	recvAdv, err := recvSess.AdvertisedReferencesContext(ctx)
	if err != nil {
		return "", nil, fmt.Errorf("discover receive-pack refs: %w", err)
	}

	oldHash := plumbing.ZeroHash
	if exp := strings.TrimSpace(in.expectedHeadSHA); exp != "" {
		oldHash = plumbing.NewHash(exp)
	}
	refName := plumbing.ReferenceName("refs/heads/" + branch)
	updReq := packp.NewReferenceUpdateRequestFromCapabilities(recvAdv.Capabilities)
	if recvAdv.Capabilities.Supports(capability.Atomic) {
		_ = updReq.Capabilities.Set(capability.Atomic)
	}
	updReq.Commands = []*packp.Command{{
		Name: refName,
		Old:  oldHash,
		New:  newHash,
	}}

	objs, err := revlist.Objects(storer, []plumbing.Hash{newHash}, []plumbing.Hash{baseHash})
	if err != nil {
		return "", nil, fmt.Errorf("collect pack objects: %w", err)
	}
	var packBuf bytes.Buffer
	if _, err := packfile.NewEncoder(&packBuf, storer, false).Encode(objs, 10); err != nil {
		return "", nil, fmt.Errorf("encode packfile: %w", err)
	}
	updReq.Packfile = io.NopCloser(&packBuf)

	status, err := recvSess.ReceivePack(ctx, updReq)
	if status != nil {
		if status.UnpackStatus != "" && status.UnpackStatus != "ok" {
			return "", nil, fmt.Errorf("git-receive-pack unpack failed: %s", status.UnpackStatus)
		}
		for _, cs := range status.CommandStatuses {
			if cs == nil {
				continue
			}
			if cmdErr := cs.Error(); cmdErr != nil {
				return "", nil, newHumanCommitConflictError(cmdErr.Error())
			}
		}
	}
	if err != nil {
		if strings.Contains(err.Error(), "command error on ") || strings.Contains(err.Error(), "atomic transaction failed") {
			return "", nil, newHumanCommitConflictError(err.Error())
		}
		return "", nil, fmt.Errorf("git-receive-pack failed: %w", err)
	}
	return newHash.String(), cumulative, nil
}

func fetchBaseCommit(
	ctx context.Context,
	httpClient transport.Transport,
	ep *transport.Endpoint,
	auth transport.AuthMethod,
	storer *memory.Storage,
	branch, baseSHA, expectedHeadSHA string,
) (plumbing.Hash, error) {
	uploadSess, err := httpClient.NewUploadPackSession(ep, auth)
	if err != nil {
		return plumbing.ZeroHash, fmt.Errorf("open git-upload-pack session: %w", err)
	}
	defer func() { _ = uploadSess.Close() }()

	adv, err := uploadSess.AdvertisedReferencesContext(ctx)
	if err != nil {
		return plumbing.ZeroHash, fmt.Errorf("discover upload-pack refs: %w", err)
	}

	var baseHash plumbing.Hash
	switch {
	case baseSHA != "":
		baseHash = plumbing.NewHash(baseSHA)
	case expectedHeadSHA != "":
		baseHash = plumbing.NewHash(expectedHeadSHA)
	default:
		ref, ok := adv.References["refs/heads/"+branch]
		if !ok || ref.IsZero() {
			return plumbing.ZeroHash, errors.New("baseSHA is required when creating a new working branch")
		}
		baseHash = ref
	}

	ulReq := packp.NewUploadPackRequestFromCapabilities(adv.Capabilities)
	ulReq.Capabilities.Delete(capability.Sideband64k)
	ulReq.Capabilities.Delete(capability.Sideband)
	ulReq.Wants = []plumbing.Hash{baseHash}
	if adv.Capabilities.Supports(capability.Shallow) {
		_ = ulReq.Capabilities.Set(capability.Shallow)
		ulReq.Depth = packp.DepthCommits(1)
	}
	ulResp, err := uploadSess.UploadPack(ctx, ulReq)
	if err != nil {
		return plumbing.ZeroHash, fmt.Errorf("fetch base commit %s: %w", baseHash.String(), err)
	}
	defer func() { _ = ulResp.Close() }()
	if err := packfile.UpdateObjectStorage(storer, ulResp); err != nil {
		return plumbing.ZeroHash, fmt.Errorf("store base packfile: %w", err)
	}
	return baseHash, nil
}

func applyFilePatchesToMemFS(wt *git.Worktree, fs billy.Filesystem, patches []filePatch) error {
	for _, fp := range patches {
		switch {
		case fp.oldPath == "" && fp.newPath != "":
			content, err := applyHunks("", fp.hunks)
			if err != nil {
				return fmt.Errorf("create %s: %w", fp.newPath, err)
			}
			mode := os.FileMode(0o644)
			if fp.executeFileMode != nil && *fp.executeFileMode {
				mode = 0o755
			}
			if err := writeMemFSFile(fs, fp.newPath, content, mode); err != nil {
				return err
			}
			if _, err := wt.Add(fp.newPath); err != nil {
				return fmt.Errorf("stage %s: %w", fp.newPath, err)
			}
		case fp.newPath == "" && fp.oldPath != "":
			if err := fs.Remove(fp.oldPath); err != nil {
				return fmt.Errorf("delete %s: %w", fp.oldPath, err)
			}
			if _, err := wt.Remove(fp.oldPath); err != nil {
				return fmt.Errorf("stage delete %s: %w", fp.oldPath, err)
			}
		case fp.oldPath != "" && fp.newPath != "" && fp.oldPath != fp.newPath && len(fp.hunks) == 0:
			raw, mode, err := readMemFSFile(fs, fp.oldPath)
			if err != nil {
				return fmt.Errorf("read %s for move: %w", fp.oldPath, err)
			}
			if fp.executeFileMode != nil {
				if *fp.executeFileMode {
					mode = 0o755
				} else {
					mode = 0o644
				}
			}
			if err := writeMemFSFile(fs, fp.newPath, raw, mode); err != nil {
				return err
			}
			if err := fs.Remove(fp.oldPath); err != nil {
				return fmt.Errorf("remove moved source %s: %w", fp.oldPath, err)
			}
			if _, err := wt.Remove(fp.oldPath); err != nil {
				return fmt.Errorf("stage move remove %s: %w", fp.oldPath, err)
			}
			if _, err := wt.Add(fp.newPath); err != nil {
				return fmt.Errorf("stage move add %s: %w", fp.newPath, err)
			}
		case fp.oldPath != "" && fp.newPath != "":
			raw, mode, err := readMemFSFile(fs, fp.oldPath)
			if err != nil {
				return fmt.Errorf("read base file %s: %w", fp.oldPath, err)
			}
			content, err := applyHunks(raw, fp.hunks)
			if err != nil {
				return fmt.Errorf("apply patch to %s: %w", fp.newPath, err)
			}
			if fp.executeFileMode != nil {
				if *fp.executeFileMode {
					mode = 0o755
				} else {
					mode = 0o644
				}
			}
			if err := writeMemFSFile(fs, fp.newPath, content, mode); err != nil {
				return err
			}
			if fp.oldPath != fp.newPath {
				if err := fs.Remove(fp.oldPath); err != nil {
					return fmt.Errorf("remove moved source %s: %w", fp.oldPath, err)
				}
				if _, err := wt.Remove(fp.oldPath); err != nil {
					return fmt.Errorf("stage move remove %s: %w", fp.oldPath, err)
				}
			}
			if _, err := wt.Add(fp.newPath); err != nil {
				return fmt.Errorf("stage %s: %w", fp.newPath, err)
			}
		}
	}
	return nil
}

func readMemFSFile(fs billy.Filesystem, filePath string) (string, os.FileMode, error) {
	info, err := fs.Stat(filePath)
	if err != nil {
		return "", 0, err
	}
	f, err := fs.Open(filePath)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, 16<<20))
	if err != nil {
		return "", 0, err
	}
	return string(data), info.Mode().Perm(), nil
}

func writeMemFSFile(fs billy.Filesystem, filePath, content string, mode os.FileMode) error {
	if dir := path.Dir(filePath); dir != "." && dir != "/" {
		if err := fs.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("mkdir %s: %w", dir, err)
		}
	}
	f, err := fs.OpenFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return fmt.Errorf("open %s: %w", filePath, err)
	}
	if _, err := io.WriteString(f, content); err != nil {
		_ = f.Close()
		return fmt.Errorf("write %s: %w", filePath, err)
	}
	return f.Close()
}

type memFileSnapshot struct {
	existed bool
	content string
}

func snapshotMemFSFiles(fs billy.Filesystem, sets ...[]filePatch) map[string]memFileSnapshot {
	out := make(map[string]memFileSnapshot)
	for _, s := range sets {
		for _, fp := range s {
			for _, p := range []string{fp.oldPath, fp.newPath} {
				if p == "" {
					continue
				}
				if _, seen := out[p]; seen {
					continue
				}
				raw, _, err := readMemFSFile(fs, p)
				out[p] = memFileSnapshot{existed: err == nil, content: raw}
			}
		}
	}
	return out
}

func buildCumulativeDiffFromMemFS(fs billy.Filesystem, base map[string]memFileSnapshot) []byte {
	var buf bytes.Buffer
	for p, prev := range base {
		curRaw, _, err := readMemFSFile(fs, p)
		curExists := err == nil
		if prev.existed == curExists && (!curExists || prev.content == curRaw) {
			continue
		}
		var prevPtr, curPtr *string
		if prev.existed {
			s := prev.content
			prevPtr = &s
		}
		if curExists {
			s := curRaw
			curPtr = &s
		}
		fmt.Fprintf(&buf, "%s", formatMinimalUnifiedDiff(p, prevPtr, curPtr))
	}
	return buf.Bytes()
}

func formatMinimalUnifiedDiff(filePath string, oldContent, newContent *string) string {
	var oldLines, newLines []string
	if oldContent != nil && *oldContent != "" {
		oldLines = strings.Split(strings.TrimSuffix(*oldContent, "\n"), "\n")
	}
	if newContent != nil && *newContent != "" {
		newLines = strings.Split(strings.TrimSuffix(*newContent, "\n"), "\n")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "diff --git a/%s b/%s\n", filePath, filePath)
	if oldContent == nil {
		b.WriteString("--- /dev/null\n")
	} else {
		fmt.Fprintf(&b, "--- a/%s\n", filePath)
	}
	if newContent == nil {
		b.WriteString("+++ /dev/null\n")
	} else {
		fmt.Fprintf(&b, "+++ b/%s\n", filePath)
	}
	fmt.Fprintf(&b, "@@ -%d,%d +%d,%d @@\n", min(1, len(oldLines)), len(oldLines), min(1, len(newLines)), len(newLines))
	for _, l := range oldLines {
		b.WriteByte('-')
		b.WriteString(l)
		b.WriteByte('\n')
	}
	for _, l := range newLines {
		b.WriteByte('+')
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return b.String()
}
