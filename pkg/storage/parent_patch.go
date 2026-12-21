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
	"path"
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

var _ converge.ParentPatchStager = (*GCSStore)(nil)

type unifiedDiffHunk struct {
	oldStart int
	lines    []string
}

type unifiedFilePatch struct {
	oldPath         string
	newPath         string
	renameFrom      string
	renameTo        string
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
	trimmedURI := strings.TrimSpace(parentPatchURI)
	if trimmedURI == "" {
		return "", temporal.NewNonRetryableApplicationError("parent patch URI is required", "ERR_INPUT", nil)
	}
	trimmedDigest := strings.ToLower(strings.TrimSpace(parentPatchSHA256))
	if err := inspector.VerifyPatchSHA256(nil, trimmedDigest, true); err != nil && strings.Contains(err.Error(), "missing") {
		return "", err
	} else if err != nil && strings.Contains(err.Error(), "malformed") {
		return "", err
	}

	patch, err := s.FetchPatch(ctx, trimmedURI, defaultMaxParentPatchBytes)
	if err != nil {
		return "", fmt.Errorf("fetch parent patch: %w", err)
	}
	if err := inspector.VerifyPatchSHA256(patch, trimmedDigest, true); err != nil {
		return "", err
	}
	files := inspector.ExtractChangedFiles(patch)
	if protectedHits := converge.CheckProtectedPaths(files, nil); len(protectedHits) > 0 {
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

	shaPrefix := trimmedDigest
	if len(shaPrefix) > 16 {
		shaPrefix = shaPrefix[:16]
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

	return s.presignV4(ctx, http.MethodGet, key)
}

func normalizeTarEntryName(raw string) string {
	trimmed := strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/"))
	trimmed = strings.TrimPrefix(trimmed, "./")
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
	return nil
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
			if cur.oldPath != "" || cur.newPath != "" {
				patches = append(patches, *cur)
			}
			cur = nil
		}
	}

	for _, line := range rawLines {
		line = strings.TrimRight(line, "\r")
		switch {
		case strings.HasPrefix(line, "diff --git "):
			flushFile()
			cur = &unifiedFilePatch{}
		case curHunk == nil && (strings.HasPrefix(line, "new file mode ") || strings.HasPrefix(line, "new mode ")):
			if cur == nil {
				cur = &unifiedFilePatch{}
			}
			if strings.HasSuffix(strings.TrimSpace(line), "100755") {
				v := true
				cur.executeFileMode = &v
			} else if strings.HasSuffix(strings.TrimSpace(line), "100644") {
				v := false
				cur.executeFileMode = &v
			}
		case curHunk == nil && strings.HasPrefix(line, "rename from "):
			if cur == nil {
				cur = &unifiedFilePatch{}
			}
			cur.renameFrom = normalizePatchRawPath(strings.TrimPrefix(line, "rename from "))
		case curHunk == nil && strings.HasPrefix(line, "rename to "):
			if cur == nil {
				cur = &unifiedFilePatch{}
			}
			cur.renameTo = normalizePatchRawPath(strings.TrimPrefix(line, "rename to "))
		case strings.HasPrefix(line, "--- "):
			if cur == nil {
				cur = &unifiedFilePatch{}
			}
			cur.oldPath = normalizePatchHeaderPath(strings.TrimPrefix(line, "--- "), "a/")
		case strings.HasPrefix(line, "+++ "):
			if cur == nil {
				cur = &unifiedFilePatch{}
			}
			cur.newPath = normalizePatchHeaderPath(strings.TrimPrefix(line, "+++ "), "b/")
		case strings.HasPrefix(line, "@@ "):
			if cur == nil {
				return nil, errors.New("hunk encountered before file header")
			}
			flushHunk()
			oldStart, err := parseTarHunkOldStart(line)
			if err != nil {
				return nil, err
			}
			curHunk = &unifiedDiffHunk{oldStart: oldStart}
		case curHunk != nil && (strings.HasPrefix(line, " ") || strings.HasPrefix(line, "+") || strings.HasPrefix(line, "-") || strings.HasPrefix(line, patchNoNewlineMarker)):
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

func parseTarHunkOldStart(header string) (int, error) {
	minusIdx := strings.IndexByte(header, '-')
	if minusIdx < 0 {
		return 0, fmt.Errorf("invalid hunk header %q", header)
	}
	rest := header[minusIdx+1:]
	end := strings.IndexAny(rest, ", ")
	if end >= 0 {
		rest = rest[:end]
	}
	n, err := strconv.Atoi(rest)
	if err != nil {
		return 0, fmt.Errorf("parse hunk start in %q: %w", header, err)
	}
	return n, nil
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
