package storage

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/inspector"
	"go.temporal.io/sdk/temporal"
)

const (
	defaultMaxParentPatchBytes int64 = 10 * 1024 * 1024
	patchNoNewlineMarker             = `\ No newline at end of file`
)

var (
	_ converge.ParentPatchStager = (*GCSStore)(nil)
	_ converge.ParentPatchStager = (*S3Store)(nil)
	_ converge.ParentPatchStager = (*SignedLocalStore)(nil)
)

type unifiedDiffHunk struct {
	oldStart int
	oldCount int
	oldRem   int
	newRem   int
	lines    []string
}

type unifiedFilePatch struct {
	gitOldPath      string
	gitNewPath      string
	oldPath         string
	newPath         string
	renameFrom      string
	renameTo        string
	isNewFile       bool
	isDeletedFile   bool
	executeFileMode *bool
	hunks           []unifiedDiffHunk
}

// ApplyUnifiedDiffToTarball applies a unified git diff onto a gzip-compressed tar archive
// purely in memory (distroless-safe, zero git CLI). It preserves .git/ (never advancing HEAD)
// and .factory-context/ untouched, rejects absolute paths, path traversal, and .git/ edits,
// and writes newly added files in deterministic sorted order.
func ApplyUnifiedDiffToTarball(baseGz, patch []byte) ([]byte, error) {
	if len(bytes.TrimSpace(patch)) == 0 {
		return append([]byte(nil), baseGz...), nil
	}
	filePatches, err := parseUnifiedDiffForTarball(patch)
	if err != nil {
		return nil, fmt.Errorf("parse parent patch: %w", err)
	}
	for _, fp := range filePatches {
		for _, candidate := range []string{fp.oldPath, fp.newPath} {
			if candidate == "" {
				continue
			}
			if err := validateTarPatchPath(candidate); err != nil {
				return nil, err
			}
		}
	}

	type tarFileEntry struct {
		hdr  *tar.Header
		data []byte
	}

	gr, err := gzip.NewReader(bytes.NewReader(baseGz))
	if err != nil {
		return nil, fmt.Errorf("open base tarball gzip: %w", err)
	}
	defer func() { _ = gr.Close() }()

	tr := tar.NewReader(gr)
	var (
		order   []string
		entries = make(map[string]*tarFileEntry)
		hasDot  bool
	)
	for {
		hdr, readErr := tr.Next()
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return nil, fmt.Errorf("read base tarball entry: %w", readErr)
		}
		rawName := hdr.Name
		if strings.HasPrefix(rawName, "./") {
			hasDot = true
		}
		norm := normalizeTarEntryName(rawName)
		if norm == "" {
			continue
		}
		var data []byte
		if hdr.Typeflag == tar.TypeReg {
			data, err = io.ReadAll(tr)
			if err != nil {
				return nil, fmt.Errorf("read tar entry %q: %w", rawName, err)
			}
		}
		cpHdr := *hdr
		entries[norm] = &tarFileEntry{hdr: &cpHdr, data: data}
		order = append(order, norm)
	}

	var added []string
	deleted := make(map[string]bool)

	for _, fp := range filePatches {
		oldNorm := fp.oldPath
		newNorm := fp.newPath
		isDelete := newNorm == "" && oldNorm != ""
		isAdd := oldNorm == "" && newNorm != ""
		isRename := oldNorm != "" && newNorm != "" && oldNorm != newNorm

		if isDelete {
			if _, ok := entries[oldNorm]; !ok {
				return nil, fmt.Errorf("delete target %q not found in base tarball", oldNorm)
			}
			deleted[oldNorm] = true
			continue
		}

		var (
			baseContent string
			baseMode    int64 = 0o644
		)
		if !isAdd {
			existing, ok := entries[oldNorm]
			if !ok {
				return nil, fmt.Errorf("patch target %q not found in base tarball", oldNorm)
			}
			if existing.hdr == nil || existing.hdr.Typeflag != tar.TypeReg {
				return nil, fmt.Errorf("patch target %q is not a regular file", oldNorm)
			}
			baseContent = string(existing.data)
			if existing.hdr != nil && existing.hdr.Mode != 0 {
				baseMode = existing.hdr.Mode
			}
		}
		nextContent := baseContent
		if len(fp.hunks) > 0 {
			updated, applyErr := applyUnifiedHunks(baseContent, fp.hunks)
			if applyErr != nil {
				return nil, fmt.Errorf("apply hunks to %q: %w", newNorm, applyErr)
			}
			nextContent = updated
		}
		if fp.executeFileMode != nil {
			if *fp.executeFileMode {
				baseMode = 0o755
			} else {
				baseMode = 0o644
			}
		}

		if isRename {
			deleted[oldNorm] = true
		}

		tarName := newNorm
		if hasDot && !strings.HasPrefix(tarName, "./") {
			tarName = "./" + tarName
		}
		if existing, ok := entries[newNorm]; ok && !deleted[newNorm] {
			existing.data = []byte(nextContent)
			existing.hdr.Size = int64(len(existing.data))
			existing.hdr.Mode = baseMode
			continue
		}
		deleted[newNorm] = false
		hdr := &tar.Header{
			Name:     tarName,
			Typeflag: tar.TypeReg,
			Mode:     baseMode,
			Size:     int64(len(nextContent)),
			ModTime:  time.Unix(0, 0).UTC(),
		}
		entries[newNorm] = &tarFileEntry{hdr: hdr, data: []byte(nextContent)}
		if !slices.Contains(order, newNorm) {
			added = append(added, newNorm)
		}
	}

	slices.Sort(added)
	order = append(order, added...)

	var outBuf bytes.Buffer
	gw := gzip.NewWriter(&outBuf)
	tw := tar.NewWriter(gw)
	for _, norm := range order {
		if deleted[norm] {
			continue
		}
		entry := entries[norm]
		if entry == nil || entry.hdr == nil {
			continue
		}
		if entry.hdr.Typeflag == tar.TypeReg {
			entry.hdr.Size = int64(len(entry.data))
		}
		if err := tw.WriteHeader(entry.hdr); err != nil {
			_ = tw.Close()
			_ = gw.Close()
			return nil, fmt.Errorf("write tar header %q: %w", entry.hdr.Name, err)
		}
		if len(entry.data) > 0 {
			if _, err := tw.Write(entry.data); err != nil {
				_ = tw.Close()
				_ = gw.Close()
				return nil, fmt.Errorf("write tar entry %q: %w", entry.hdr.Name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		_ = gw.Close()
		return nil, fmt.Errorf("close tar writer: %w", err)
	}
	if err := gw.Close(); err != nil {
		return nil, fmt.Errorf("close gzip writer: %w", err)
	}
	return outBuf.Bytes(), nil
}

func validateParentPatchDigestInput(parentPatchURI, parentPatchSHA256 string) (trimmedURI, trimmedDigest string, err error) {
	trimmedURI = strings.TrimSpace(parentPatchURI)
	if trimmedURI == "" {
		return "", "", temporal.NewNonRetryableApplicationError("parent patch URI is required", "ERR_INPUT", nil)
	}
	trimmedDigest = strings.ToLower(strings.TrimSpace(parentPatchSHA256))
	if err := inspector.VerifyPatchSHA256(nil, trimmedDigest, true); err != nil && strings.Contains(err.Error(), "missing") {
		return "", "", err
	} else if err != nil && strings.Contains(err.Error(), "malformed") {
		return "", "", err
	}
	return trimmedURI, trimmedDigest, nil
}

func validateAndHashParentPatch(patch []byte, expectedSHA256 string) (string, error) {
	trimmedDigest := strings.ToLower(strings.TrimSpace(expectedSHA256))
	if err := inspector.VerifyPatchSHA256(patch, trimmedDigest, true); err != nil {
		return "", err
	}
	files := inspector.ExtractChangedFiles(patch)
	if protectedHits := converge.CheckProtectedPaths(files, []string{".factory-context", ".factory-context/**"}); len(protectedHits) > 0 {
		return "", temporal.NewNonRetryableApplicationError(
			fmt.Sprintf("parent patch touches protected paths: %s", strings.Join(protectedHits, ", ")),
			"ERR_POLICY",
			nil,
		)
	}
	if ruleHits := converge.CheckDiffContent(patch, inspector.DefaultDiffContentRules()); len(ruleHits) > 0 {
		return "", temporal.NewNonRetryableApplicationError(
			fmt.Sprintf("parent patch violates diff guard rules: %d hit(s)", len(ruleHits)),
			"ERR_POLICY",
			nil,
		)
	}
	if len(trimmedDigest) > 16 {
		return trimmedDigest[:16], nil
	}
	return trimmedDigest, nil
}

// MintPatchedTarballDownloadURL verifies parentPatchURI against parentPatchSHA256 and
// PatchInspector safety rules, applies the cumulative patch onto baseSHA without advancing
// HEAD, uploads a content-addressed tarball into GCS, and returns a V4 signed GET URL.
func (s *GCSStore) MintPatchedTarballDownloadURL(
	ctx context.Context,
	runID, repoPath, baseSHA string,
	parentPatchURI, parentPatchSHA256 string,
) (string, error) {
	safeRun, err := safeSegment(runID)
	if err != nil {
		return "", err
	}
	safeSHA, err := safeSegment(baseSHA)
	if err != nil {
		return "", err
	}
	trimmedURI, trimmedDigest, err := validateParentPatchDigestInput(parentPatchURI, parentPatchSHA256)
	if err != nil {
		return "", err
	}

	patch, err := s.FetchPatch(ctx, trimmedURI, defaultMaxParentPatchBytes)
	if err != nil {
		return "", fmt.Errorf("fetch parent patch: %w", err)
	}
	shaPrefix, err := validateAndHashParentPatch(patch, trimmedDigest)
	if err != nil {
		return "", err
	}
	key := s.objectKey("tarballs", safeRun, safeSHA+"-p"+shaPrefix+".tar.gz")

	if s.stageTarball != nil {
		exists, err := s.objectExists(ctx, key)
		if err != nil {
			return "", fmt.Errorf("check patched tarball existence: %w", err)
		}
		if !exists {
			baseGz, err := s.stageTarball(ctx, runID, repoPath, baseSHA)
			if err != nil {
				return "", fmt.Errorf("stage base tarball: %w", err)
			}
			patchedGz, err := ApplyUnifiedDiffToTarball(baseGz, patch)
			if err != nil {
				return "", temporal.NewNonRetryableApplicationError(
					fmt.Sprintf("apply parent patch to tarball: %v", err),
					"ERR_INTEGRITY",
					nil,
				)
			}
			if err := s.uploadObject(ctx, key, "application/gzip", patchedGz); err != nil {
				return "", fmt.Errorf("upload patched tarball: %w", err)
			}
		}
	}

	return s.mintSandboxStagingURL(ctx, http.MethodGet, "tarballs", runID, safeRun, safeSHA+"-p"+shaPrefix+".tar.gz", key)
}

// UploadPatch stores a composed cumulative patch artifact under artifacts/<keySuffix>/patch-cumulative.diff
// and returns the relative object URI for subsequent fetch/staging.
func (s *GCSStore) UploadPatch(ctx context.Context, keySuffix string, patch []byte) (string, error) {
	safeSuffix, err := safeSegment(keySuffix)
	if err != nil {
		return "", err
	}
	key := s.objectKey("artifacts", safeSuffix, "patch-cumulative.diff")
	if err := s.uploadObject(ctx, key, "text/x-diff; charset=utf-8", patch); err != nil {
		return "", fmt.Errorf("upload cumulative patch: %w", err)
	}
	return key, nil
}

// MintPatchedTarballDownloadURL verifies parentPatchURI against parentPatchSHA256 and
// PatchInspector safety rules, applies the cumulative patch onto baseSHA without advancing
// HEAD, uploads a content-addressed tarball into S3, and returns a SigV4 presigned GET URL.
func (s *S3Store) MintPatchedTarballDownloadURL(
	ctx context.Context,
	runID, repoPath, baseSHA string,
	parentPatchURI, parentPatchSHA256 string,
) (string, error) {
	safeRun, err := safeSegment(runID)
	if err != nil {
		return "", err
	}
	safeSHA, err := safeSegment(baseSHA)
	if err != nil {
		return "", err
	}
	trimmedURI, trimmedDigest, err := validateParentPatchDigestInput(parentPatchURI, parentPatchSHA256)
	if err != nil {
		return "", err
	}

	patch, err := s.FetchPatch(ctx, trimmedURI, defaultMaxParentPatchBytes)
	if err != nil {
		return "", fmt.Errorf("fetch parent patch: %w", err)
	}
	shaPrefix, err := validateAndHashParentPatch(patch, trimmedDigest)
	if err != nil {
		return "", err
	}
	key := s.objectKey("tarballs", safeRun, safeSHA+"-p"+shaPrefix+".tar.gz")

	if s.stageTarball != nil {
		headURL, err := s.PresignURL(http.MethodHead, key)
		if err != nil {
			return "", err
		}
		headReq, err := http.NewRequestWithContext(ctx, http.MethodHead, headURL, nil)
		if err != nil {
			return "", fmt.Errorf("create patched tarball HEAD request: %w", err)
		}
		headResp, err := s.client.Do(headReq)
		if err != nil {
			return "", fmt.Errorf("check patched tarball existence: %w", err)
		}
		_ = headResp.Body.Close()

		if headResp.StatusCode == http.StatusNotFound {
			baseGz, err := s.stageTarball(ctx, runID, repoPath, baseSHA)
			if err != nil {
				return "", fmt.Errorf("stage base tarball: %w", err)
			}
			patchedGz, err := ApplyUnifiedDiffToTarball(baseGz, patch)
			if err != nil {
				return "", temporal.NewNonRetryableApplicationError(
					fmt.Sprintf("apply parent patch to tarball: %v", err),
					"ERR_INTEGRITY",
					nil,
				)
			}
			putURL, err := s.PresignURL(http.MethodPut, key)
			if err != nil {
				return "", err
			}
			putReq, err := http.NewRequestWithContext(ctx, http.MethodPut, putURL, bytes.NewReader(patchedGz))
			if err != nil {
				return "", fmt.Errorf("create patched tarball PUT request: %w", err)
			}
			putReq.ContentLength = int64(len(patchedGz))
			putReq.Header.Set("Content-Type", "application/gzip")
			putResp, err := s.client.Do(putReq)
			if err != nil {
				return "", fmt.Errorf("upload patched tarball: %w", err)
			}
			defer func() { _ = putResp.Body.Close() }()
			if putResp.StatusCode < 200 || putResp.StatusCode >= 300 {
				return "", fmt.Errorf("upload patched tarball: unexpected HTTP status %d", putResp.StatusCode)
			}
		} else if headResp.StatusCode < 200 || headResp.StatusCode >= 300 {
			return "", fmt.Errorf("check patched tarball existence: unexpected HTTP status %d", headResp.StatusCode)
		}
	}

	return s.PresignURL(http.MethodGet, key)
}

// UploadPatch stores a composed cumulative patch artifact under artifacts/<keySuffix>/patch-cumulative.diff
// in S3 and returns the object key for subsequent fetch/staging.
func (s *S3Store) UploadPatch(ctx context.Context, keySuffix string, patch []byte) (string, error) {
	safeSuffix, err := safeSegment(keySuffix)
	if err != nil {
		return "", err
	}
	key := s.objectKey("artifacts", safeSuffix, "patch-cumulative.diff")
	putURL, err := s.PresignURL(http.MethodPut, key)
	if err != nil {
		return "", err
	}
	putReq, err := http.NewRequestWithContext(ctx, http.MethodPut, putURL, bytes.NewReader(patch))
	if err != nil {
		return "", fmt.Errorf("create cumulative patch PUT request: %w", err)
	}
	putReq.ContentLength = int64(len(patch))
	putReq.Header.Set("Content-Type", "text/x-diff; charset=utf-8")
	putResp, err := s.client.Do(putReq)
	if err != nil {
		return "", fmt.Errorf("upload cumulative patch: %w", err)
	}
	defer func() { _ = putResp.Body.Close() }()
	if putResp.StatusCode < 200 || putResp.StatusCode >= 300 {
		return "", fmt.Errorf("upload cumulative patch: unexpected HTTP status %d", putResp.StatusCode)
	}
	return key, nil
}

// MintPatchedTarballDownloadURL verifies parentPatchURI against parentPatchSHA256 and
// PatchInspector safety rules, applies the cumulative patch onto baseSHA without advancing
// HEAD, persists a content-addressed tarball under RootDir, and returns a signed GET URL.
func (s *SignedLocalStore) MintPatchedTarballDownloadURL(
	ctx context.Context,
	runID, repoPath, baseSHA string,
	parentPatchURI, parentPatchSHA256 string,
) (string, error) {
	safeRun, err := safeSegment(runID)
	if err != nil {
		return "", err
	}
	safeSHA, err := safeSegment(baseSHA)
	if err != nil {
		return "", err
	}
	trimmedURI, trimmedDigest, err := validateParentPatchDigestInput(parentPatchURI, parentPatchSHA256)
	if err != nil {
		return "", err
	}

	patch, err := s.FetchPatch(ctx, trimmedURI, defaultMaxParentPatchBytes)
	if err != nil {
		return "", fmt.Errorf("fetch parent patch: %w", err)
	}
	shaPrefix, err := validateAndHashParentPatch(patch, trimmedDigest)
	if err != nil {
		return "", err
	}
	tarName := safeSHA + "-p" + shaPrefix
	diskPath := filepath.Join(s.rootDir, "tarballs", safeRun, tarName+".tar.gz")

	if _, statErr := os.Stat(diskPath); errors.Is(statErr, os.ErrNotExist) && s.stageTarball != nil {
		baseGz, err := s.stageTarball(ctx, runID, repoPath, baseSHA)
		if err != nil {
			return "", fmt.Errorf("stage base tarball: %w", err)
		}
		patchedGz, err := ApplyUnifiedDiffToTarball(baseGz, patch)
		if err != nil {
			return "", temporal.NewNonRetryableApplicationError(
				fmt.Sprintf("apply parent patch to tarball: %v", err),
				"ERR_INTEGRITY",
				nil,
			)
		}
		if err := s.PutTarball(safeRun, repoPath, tarName, patchedGz); err != nil {
			return "", fmt.Errorf("persist patched tarball: %w", err)
		}
	} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return "", fmt.Errorf("check patched tarball existence: %w", statErr)
	}

	return s.signURL(http.MethodGet, fmt.Sprintf("/tarballs/%s/%s.tar.gz", safeRun, tarName))
}

// UploadPatch stores a composed cumulative patch artifact under RootDir/artifacts/<keySuffix>/patch-cumulative.diff
// and returns its relative URI for subsequent fetch/staging.
func (s *SignedLocalStore) UploadPatch(_ context.Context, keySuffix string, patch []byte) (string, error) {
	safeSuffix, err := safeSegment(keySuffix)
	if err != nil {
		return "", err
	}
	dst := filepath.Join(s.rootDir, "artifacts", safeSuffix, "patch-cumulative.diff")
	if err := writeFileAtomic(dst, patch); err != nil {
		return "", fmt.Errorf("persist cumulative patch: %w", err)
	}
	return fmt.Sprintf("/artifacts/%s/patch-cumulative.diff", safeSuffix), nil
}

func normalizeTarEntryName(raw string) string {
	trimmed := strings.TrimPrefix(raw, "./")
	trimmed = strings.TrimLeft(trimmed, "/")
	cleaned := path.Clean(trimmed)
	if cleaned == "" || cleaned == "." {
		return ""
	}
	return cleaned
}

func validateTarPatchPath(raw string) error {
	if raw == "" {
		return nil
	}
	if strings.HasPrefix(raw, "/") || strings.ContainsRune(raw, '\\') {
		return fmt.Errorf("unsafe patch path %q", raw)
	}
	cleaned := path.Clean(raw)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.Contains(cleaned, "/../") {
		return fmt.Errorf("patch path escapes repository root: %q", raw)
	}
	if cleaned == ".git" || strings.HasPrefix(cleaned, ".git/") {
		return fmt.Errorf("patch must not modify .git metadata: %q", raw)
	}
	if cleaned == ".factory-context" || strings.HasPrefix(cleaned, ".factory-context/") {
		return fmt.Errorf("patch must not modify .factory-context metadata: %q", raw)
	}
	return nil
}

func parseGitDiffHeaderPaths(rest string) (oldPath, newPath string) {
	// Standard git format: "a/<old> b/<new>" (with optional surrounding quotes).
	trimmed := strings.TrimSpace(rest)
	if idx := strings.Index(trimmed, " b/"); idx > 0 && strings.HasPrefix(trimmed, "a/") {
		return trimmed[2:idx], trimmed[idx+3:]
	}
	fields := strings.Fields(trimmed)
	if len(fields) >= 2 {
		return strings.TrimPrefix(strings.Trim(fields[0], `"`), "a/"),
			strings.TrimPrefix(strings.Trim(fields[1], `"`), "b/")
	}
	return "", ""
}

func parseSupportedGitFileMode(line string) (execute bool, err error) {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return false, fmt.Errorf("empty file mode line %q", line)
	}
	mode := fields[len(fields)-1]
	switch mode {
	case "100644":
		return false, nil
	case "100755":
		return true, nil
	default:
		return false, fmt.Errorf("unsupported git file mode %q", mode)
	}
}

func parseUnifiedDiffForTarball(diffBytes []byte) ([]unifiedFilePatch, error) {
	rawLines := strings.Split(strings.TrimSuffix(string(diffBytes), "\n"), "\n")
	var (
		patches []unifiedFilePatch
		cur     *unifiedFilePatch
		curHunk *unifiedDiffHunk
	)

	flushHunk := func() {
		if cur != nil && curHunk != nil {
			cur.hunks = append(cur.hunks, *curHunk)
			curHunk = nil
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
			if cur.oldPath == "" && cur.newPath == "" {
				switch {
				case cur.isNewFile && cur.gitNewPath != "":
					cur.newPath = cur.gitNewPath
				case cur.isDeletedFile && cur.gitOldPath != "":
					cur.oldPath = cur.gitOldPath
				case cur.executeFileMode != nil && (cur.gitOldPath != "" || cur.gitNewPath != ""):
					cur.oldPath = cur.gitOldPath
					cur.newPath = cur.gitNewPath
				}
			}
			if cur.oldPath != "" || cur.newPath != "" {
				patches = append(patches, *cur)
			}
			cur = nil
		}
	}

	for _, line := range rawLines {
		// While inside an active hunk body (remaining old/new lines > 0), never strip CR
		// and never treat payload lines beginning with "--- " or "+++ " as file headers.
		if curHunk != nil && (curHunk.oldRem > 0 || curHunk.newRem > 0) {
			if strings.HasPrefix(line, patchNoNewlineMarker) {
				curHunk.lines = append(curHunk.lines, strings.TrimRight(line, "\r"))
				continue
			}
			if len(line) > 0 && (line[0] == ' ' || line[0] == '+' || line[0] == '-') {
				switch line[0] {
				case ' ':
					curHunk.oldRem--
					curHunk.newRem--
				case '-':
					curHunk.oldRem--
				case '+':
					curHunk.newRem--
				}
				curHunk.lines = append(curHunk.lines, line)
				continue
			}
		}
		if curHunk != nil && curHunk.oldRem == 0 && curHunk.newRem == 0 && strings.HasPrefix(line, patchNoNewlineMarker) {
			curHunk.lines = append(curHunk.lines, strings.TrimRight(line, "\r"))
			continue
		}

		hdrLine := strings.TrimRight(line, "\r")
		switch {
		case strings.HasPrefix(hdrLine, "diff --git "):
			flushFile()
			oldP, newP := parseGitDiffHeaderPaths(strings.TrimPrefix(hdrLine, "diff --git "))
			cur = &unifiedFilePatch{gitOldPath: oldP, gitNewPath: newP}
		case curHunk == nil && strings.HasPrefix(hdrLine, "new file mode "):
			if cur == nil {
				cur = &unifiedFilePatch{}
			}
			cur.isNewFile = true
			execMode, modeErr := parseSupportedGitFileMode(hdrLine)
			if modeErr != nil {
				return nil, modeErr
			}
			cur.executeFileMode = &execMode
		case curHunk == nil && strings.HasPrefix(hdrLine, "deleted file mode "):
			if cur == nil {
				cur = &unifiedFilePatch{}
			}
			cur.isDeletedFile = true
			if _, modeErr := parseSupportedGitFileMode(hdrLine); modeErr != nil {
				return nil, modeErr
			}
		case curHunk == nil && strings.HasPrefix(hdrLine, "new mode "):
			if cur == nil {
				cur = &unifiedFilePatch{}
			}
			execMode, modeErr := parseSupportedGitFileMode(hdrLine)
			if modeErr != nil {
				return nil, modeErr
			}
			cur.executeFileMode = &execMode
		case curHunk == nil && strings.HasPrefix(hdrLine, "old mode "):
			if cur == nil {
				cur = &unifiedFilePatch{}
			}
			if _, modeErr := parseSupportedGitFileMode(hdrLine); modeErr != nil {
				return nil, modeErr
			}
		case curHunk == nil && strings.HasPrefix(hdrLine, "rename from "):
			if cur == nil {
				cur = &unifiedFilePatch{}
			}
			cur.renameFrom = normalizePatchRawPath(strings.TrimPrefix(hdrLine, "rename from "))
		case curHunk == nil && strings.HasPrefix(hdrLine, "rename to "):
			if cur == nil {
				cur = &unifiedFilePatch{}
			}
			cur.renameTo = normalizePatchRawPath(strings.TrimPrefix(hdrLine, "rename to "))
		case strings.HasPrefix(hdrLine, "--- "):
			flushHunk()
			if cur == nil {
				cur = &unifiedFilePatch{}
			}
			cur.oldPath = normalizePatchHeaderPath(strings.TrimPrefix(hdrLine, "--- "), "a/")
		case strings.HasPrefix(hdrLine, "+++ "):
			flushHunk()
			if cur == nil {
				cur = &unifiedFilePatch{}
			}
			cur.newPath = normalizePatchHeaderPath(strings.TrimPrefix(hdrLine, "+++ "), "b/")
		case strings.HasPrefix(hdrLine, "@@ "):
			if cur == nil {
				return nil, errors.New("hunk encountered before file header")
			}
			flushHunk()
			oldStart, oldCount, newCount, err := parseTarHunkRange(hdrLine)
			if err != nil {
				return nil, err
			}
			curHunk = &unifiedDiffHunk{
				oldStart: oldStart,
				oldCount: oldCount,
				oldRem:   oldCount,
				newRem:   newCount,
			}
		case curHunk != nil && (strings.HasPrefix(hdrLine, " ") || strings.HasPrefix(hdrLine, "+") || strings.HasPrefix(hdrLine, "-") || strings.HasPrefix(hdrLine, patchNoNewlineMarker)):
			curHunk.lines = append(curHunk.lines, line)
		}
	}
	flushFile()
	return patches, nil
}

func normalizePatchRawPath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.Trim(trimmed, `"`)
	if trimmed == "" || trimmed == "/dev/null" {
		return ""
	}
	return strings.TrimLeft(trimmed, "")
}

func normalizePatchHeaderPath(raw, prefix string) string {
	trimmed := strings.TrimSpace(raw)
	if idx := strings.IndexByte(trimmed, '\t'); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	trimmed = strings.Trim(trimmed, `"`)
	if trimmed == "/dev/null" {
		return ""
	}
	return strings.TrimPrefix(trimmed, prefix)
}

func parseTarHunkRange(header string) (oldStart, oldCount, newCount int, err error) {
	minusIdx := strings.IndexByte(header, '-')
	if minusIdx < 0 {
		return 0, 0, 0, fmt.Errorf("invalid hunk header %q", header)
	}
	parseRange := func(s string) (start, count int, parseErr error) {
		end := strings.IndexByte(s, ' ')
		if end >= 0 {
			s = s[:end]
		}
		if comma := strings.IndexByte(s, ','); comma >= 0 {
			start, parseErr = strconv.Atoi(s[:comma])
			if parseErr != nil {
				return 0, 0, parseErr
			}
			count, parseErr = strconv.Atoi(s[comma+1:])
			if parseErr != nil {
				return 0, 0, parseErr
			}
			return start, count, nil
		}
		start, parseErr = strconv.Atoi(s)
		if parseErr != nil {
			return 0, 0, parseErr
		}
		return start, 1, nil
	}
	oldRest := header[minusIdx+1:]
	oldStart, oldCount, err = parseRange(oldRest)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("parse old range in %q: %w", header, err)
	}
	plusIdx := strings.IndexByte(oldRest, '+')
	if plusIdx < 0 {
		return 0, 0, 0, fmt.Errorf("invalid hunk header %q: missing + range", header)
	}
	_, newCount, err = parseRange(oldRest[plusIdx+1:])
	if err != nil {
		return 0, 0, 0, fmt.Errorf("parse new range in %q: %w", header, err)
	}
	return oldStart, oldCount, newCount, nil
}

func applyUnifiedHunks(base string, hunks []unifiedDiffHunk) (string, error) {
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
		if h.oldCount == 0 {
			targetIdx = h.oldStart
		}
		if targetIdx < 0 {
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
			if strings.HasPrefix(l, patchNoNewlineMarker) {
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
					return "", fmt.Errorf("context mismatch at line %d", srcIdx+1)
				}
				out = append(out, src[srcIdx])
				srcIdx++
				outHasTrailingNL = true
				prevOp = ' '
			case '-':
				if srcIdx >= len(src) || src[srcIdx] != text {
					return "", fmt.Errorf("delete mismatch at line %d", srcIdx+1)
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
