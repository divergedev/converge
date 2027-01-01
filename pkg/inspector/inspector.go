package inspector

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/divergedev/converge/internal/diffwalk"
	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/dlp"
	"go.temporal.io/sdk/temporal"
)

const defaultMaxPatchBytes int64 = 10 * 1024 * 1024

// ErrPatchTooLarge indicates that a fetched patch exceeded MaxPatchBytes.
var ErrPatchTooLarge = errors.New("patch exceeds maximum allowed size")

// DefaultDiffContentRules returns guard rules that detect newly added linter,
// type-checker, and coverage suppression directives inside untrusted patches.
func DefaultDiffContentRules() []converge.DiffContentRule {
	return []converge.DiffContentRule{
		{
			Name:             "go_nolint",
			FileGlob:         "*",
			AddedLinePattern: regexp.MustCompile(`//\s*nolint\b`),
		},
		{
			Name:             "ts_ignore",
			FileGlob:         "*",
			AddedLinePattern: regexp.MustCompile(`@ts-(ignore|expect-error)\b`),
		},
		{
			Name:             "eslint_disable",
			FileGlob:         "*",
			AddedLinePattern: regexp.MustCompile(`eslint-disable`),
		},
		{
			Name:             "python_noqa",
			FileGlob:         "*",
			AddedLinePattern: regexp.MustCompile(`#\s*noqa\b`),
		},
		{
			Name:             "python_type_ignore",
			FileGlob:         "*",
			AddedLinePattern: regexp.MustCompile(`#\s*type:\s*ignore\b`),
		},
		{
			Name:             "python_no_cover",
			FileGlob:         "*",
			AddedLinePattern: regexp.MustCompile(`#\s*pragma:\s*no\s+cover\b`),
		},
		{
			Name:             "go_mod_replace",
			FileGlob:         "go.mod",
			AddedLinePrefix:  "replace ",
			AddedLinePattern: regexp.MustCompile(`^replace\s*\(`),
		},
		{
			Name:             "go_test_skip",
			FileGlob:         "*_test.go",
			AddedLinePattern: regexp.MustCompile(`\b[tb]\.Skip(?:f|Now)?\s*\(`),
		},
		{
			Name:             "js_test_skip",
			FileGlob:         "*.test.*",
			AddedLinePattern: regexp.MustCompile(`\.(?:skip|only)\s*\(|\bx(?:it|test|describe)\s*\(`),
		},
		{
			Name:             "js_spec_skip",
			FileGlob:         "*.spec.*",
			AddedLinePattern: regexp.MustCompile(`\.(?:skip|only)\s*\(|\bx(?:it|test|describe)\s*\(`),
		},
	}
}

// ValidateUntrustedUnifiedDiff rejects unified diffs carrying header/path smuggling,
// symlink or gitlink modes, or binary patch payloads.
func ValidateUntrustedUnifiedDiff(diff []byte) error {
	checkHeaderPath := func(raw string) error {
		trimmed := strings.TrimSpace(raw)
		if idx := strings.IndexByte(trimmed, '\t'); idx >= 0 {
			trimmed = trimmed[:idx]
		}
		if trimmed == "" || trimmed == "/dev/null" {
			return nil
		}
		if strings.HasPrefix(trimmed, `"`) && strings.Contains(trimmed, `\`) {
			return fmt.Errorf("quoted backslash-escaped path rejected: %q", trimmed)
		}
		unquoted := strings.Trim(trimmed, `"`)
		unquoted = strings.TrimPrefix(unquoted, "a/")
		unquoted = strings.TrimPrefix(unquoted, "b/")
		for _, seg := range strings.FieldsFunc(unquoted, func(r rune) bool { return r == '/' || r == '\\' }) {
			if seg == ".." {
				return fmt.Errorf("path traversal segment rejected: %q", trimmed)
			}
		}
		return nil
	}

	rawLines := bytes.Split(diff, []byte{'\n'})
	if len(rawLines) > 0 && len(rawLines[len(rawLines)-1]) == 0 {
		rawLines = rawLines[:len(rawLines)-1]
	}

	inHunk := false
	oldRem, newRem := 0, 0
	for _, rawLine := range rawLines {
		trimmedBytes := bytes.TrimSuffix(rawLine, []byte{'\r'})
		line := string(trimmedBytes)
		if inHunk {
			switch {
			case len(trimmedBytes) == 0:
				return errors.New("bare empty line inside diff hunk rejected")
			case strings.HasPrefix(line, `\`):
				continue
			case strings.HasPrefix(line, " "):
				oldRem--
				newRem--
				if oldRem < 0 || newRem < 0 {
					return errors.New("hunk body exceeds header counts")
				}
				if oldRem == 0 && newRem == 0 {
					inHunk = false
				}
				continue
			case strings.HasPrefix(line, "-"):
				oldRem--
				if oldRem < 0 {
					return errors.New("hunk body exceeds header counts")
				}
				if oldRem == 0 && newRem == 0 {
					inHunk = false
				}
				continue
			case strings.HasPrefix(line, "+"):
				newRem--
				if newRem < 0 {
					return errors.New("hunk body exceeds header counts")
				}
				if oldRem == 0 && newRem == 0 {
					inHunk = false
				}
				continue
			default:
				return errors.New("unexpected line inside unfinished diff hunk")
			}
		}
		if len(trimmedBytes) == 0 {
			continue
		}
		if strings.HasPrefix(line, "@@ ") {
			var err error
			oldRem, newRem, err = parseDiffHunkCounts(line)
			if err != nil {
				return fmt.Errorf("malformed hunk header %q: %w", line, err)
			}
			inHunk = oldRem > 0 || newRem > 0
			continue
		}
		isHeader := strings.HasPrefix(line, "diff --git ") ||
			strings.HasPrefix(line, "--- ") ||
			strings.HasPrefix(line, "+++ ") ||
			strings.HasPrefix(line, "rename from ") ||
			strings.HasPrefix(line, "rename to ") ||
			strings.HasPrefix(line, "copy from ") ||
			strings.HasPrefix(line, "copy to ") ||
			strings.HasPrefix(line, "new file mode ") ||
			strings.HasPrefix(line, "old mode ") ||
			strings.HasPrefix(line, "new mode ") ||
			strings.HasPrefix(line, "deleted file mode ") ||
			strings.HasPrefix(line, "index ") ||
			strings.HasPrefix(line, "GIT binary patch") ||
			strings.HasPrefix(line, "Binary files ")
		if isHeader && bytes.IndexByte(trimmedBytes, 0) >= 0 {
			return errors.New("NUL byte in diff header rejected")
		}
		switch {
		case strings.HasPrefix(line, "GIT binary patch"), strings.HasPrefix(line, "Binary files "):
			return fmt.Errorf("binary diff payload rejected: %q", line)
		case strings.HasPrefix(line, "new file mode "),
			strings.HasPrefix(line, "old mode "),
			strings.HasPrefix(line, "new mode "),
			strings.HasPrefix(line, "deleted file mode "),
			strings.HasPrefix(line, "index "):
			if err := validateDiffModeHeader(line); err != nil {
				return err
			}
		case strings.HasPrefix(line, "diff --git "):
			rest := strings.TrimPrefix(line, "diff --git ")
			if strings.Contains(rest, `"`) && strings.Contains(rest, `\`) {
				return fmt.Errorf("quoted backslash-escaped path rejected in %q", line)
			}
			for _, field := range strings.Fields(rest) {
				if err := checkHeaderPath(field); err != nil {
					return err
				}
			}
		case strings.HasPrefix(line, "--- "):
			if err := checkHeaderPath(strings.TrimPrefix(line, "--- ")); err != nil {
				return err
			}
		case strings.HasPrefix(line, "+++ "):
			if err := checkHeaderPath(strings.TrimPrefix(line, "+++ ")); err != nil {
				return err
			}
		case strings.HasPrefix(line, "rename from "):
			if err := checkHeaderPath(strings.TrimPrefix(line, "rename from ")); err != nil {
				return err
			}
		case strings.HasPrefix(line, "rename to "):
			if err := checkHeaderPath(strings.TrimPrefix(line, "rename to ")); err != nil {
				return err
			}
		case strings.HasPrefix(line, "copy from "):
			if err := checkHeaderPath(strings.TrimPrefix(line, "copy from ")); err != nil {
				return err
			}
		case strings.HasPrefix(line, "copy to "):
			if err := checkHeaderPath(strings.TrimPrefix(line, "copy to ")); err != nil {
				return err
			}
		}
	}
	return nil
}

func parseDiffHunkCounts(line string) (oldCount, newCount int, err error) {
	end := strings.Index(line[3:], " @@")
	if end < 0 {
		return 0, 0, errors.New("missing closing @@")
	}
	ranges := strings.Fields(line[3 : 3+end])
	if len(ranges) < 2 || !strings.HasPrefix(ranges[0], "-") || !strings.HasPrefix(ranges[1], "+") {
		return 0, 0, errors.New("invalid hunk ranges")
	}
	oldCount, err = parseDiffHunkSpan(ranges[0][1:])
	if err != nil {
		return 0, 0, err
	}
	newCount, err = parseDiffHunkSpan(ranges[1][1:])
	if err != nil {
		return 0, 0, err
	}
	return oldCount, newCount, nil
}

func parseDiffHunkSpan(spec string) (int, error) {
	if comma := strings.IndexByte(spec, ','); comma >= 0 {
		n, err := strconv.Atoi(spec[comma+1:])
		if err != nil || n < 0 {
			return 0, fmt.Errorf("invalid count %q", spec)
		}
		return n, nil
	}
	if _, err := strconv.Atoi(spec); err != nil {
		return 0, fmt.Errorf("invalid start %q", spec)
	}
	return 1, nil
}

// ExtractChangedFiles parses unified diff headers to collect every created, modified,
// deleted, or renamed repository-relative path in deterministic sorted order.
// Headers injected inside active hunks are ignored via diffwalk.Walk.
// Returns nil on structural walk errors; security callers must use ExtractChangedFilesStrict.
func ExtractChangedFiles(diff []byte) []string {
	files, err := ExtractChangedFilesStrict(diff)
	if err != nil {
		return nil
	}
	return files
}

// ExtractChangedFilesStrict parses unified diff headers to collect every created, modified,
// deleted, or renamed repository-relative path in deterministic sorted order.
// Unlike ExtractChangedFiles, structural walk errors fail closed with an input-free error
// rather than returning a partial list.
func ExtractChangedFilesStrict(diff []byte) ([]string, error) {
	seen := make(map[string]struct{})
	addRepoPath := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || raw == "/dev/null" {
			return
		}
		clean := path.Clean(raw)
		if clean == "." || clean == "" || clean == "/dev/null" {
			return
		}
		seen[clean] = struct{}{}
	}
	addHeaderPath := func(raw, prefix string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || raw == "/dev/null" {
			return
		}
		raw = strings.TrimPrefix(raw, prefix)
		addRepoPath(raw)
	}

	if err := diffwalk.Walk(diff, func(ev diffwalk.Event) error {
		switch ev.Kind {
		case diffwalk.KindDiffGit:
			oldP, newP := diffwalk.ParseGitDiffHeaderPaths(ev.RawArg)
			addRepoPath(oldP)
			addRepoPath(newP)
		case diffwalk.KindOldFile:
			addHeaderPath(ev.Path, "a/")
		case diffwalk.KindNewFile:
			addHeaderPath(ev.Path, "b/")
		case diffwalk.KindRenameFrom, diffwalk.KindRenameTo,
			diffwalk.KindCopyFrom, diffwalk.KindCopyTo:
			addRepoPath(ev.Path)
		}
		return nil
	}); err != nil {
		return nil, errors.New("malformed unified diff")
	}

	if len(seen) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out, nil
}

// PatchFetcher downloads raw unified diff bytes from a signed object URL or store URI.
type PatchFetcher interface {
	FetchPatch(ctx context.Context, uri string, maxBytes int64) ([]byte, error)
}

// ApplyAndPushRequest contains the verified patch to apply against BaseSHA and push.
type ApplyAndPushRequest struct {
	RepoPath        string
	BaseSHA         string
	ExpectedHeadSHA string
	WorkingBranch   string
	ParentPatch     []byte
	Patch           []byte
	ReplaceBranch   bool
	CommitTitle     string
}

// BranchPusher applies an inspected patch outside the builder sandbox and pushes it.
type BranchPusher interface {
	ApplyAndPush(ctx context.Context, req ApplyAndPushRequest) (headSHA string, err error)
}

// CumulativePatchPusher is optionally implemented by BranchPushers that compose ParentPatch + Patch
// and return the squashed cumulative diff relative to BaseSHA.
type CumulativePatchPusher interface {
	ApplyAndPushCumulative(ctx context.Context, req ApplyAndPushRequest) (headSHA string, cumulativePatch []byte, err error)
}

// PatchUploader is optionally implemented by PatchFetchers (e.g., GCSStore) that can persist
// a composed cumulative patch artifact for subsequent archive replay.
type PatchUploader interface {
	UploadPatch(ctx context.Context, keySuffix string, patch []byte) (uri string, err error)
}

// PatchInspector implements activities.DiffInspector by fetching patches out-of-band,
// checking protected paths and diff content rules, and delegating clean pushes.
type PatchInspector struct {
	Fetcher             PatchFetcher
	Pusher              BranchPusher
	ExtraProtectedPaths []string
	// ImmutablePrefixes blocks any modification, addition, or deletion of files
	// beneath the specified relative directory prefixes at arbitrary nesting depth.
	ImmutablePrefixes []string
	// HardBlockedPatterns contains doublestar glob patterns matched via converge.MatchGlob
	// that fail closed with non-retryable ERR_POLICY before pushing.
	HardBlockedPatterns []string
	DiffRules           []converge.DiffContentRule
	BlockOnDiffRuleHits bool
	DLPInspector        dlp.Inspector
	DisableDiffDLP      bool
	MaxPatchBytes       int64
	RequirePatchSHA256  bool
}

// VerifyPatchSHA256 checks that patch matches expectedHex (a 64-character hex SHA-256 digest).
// When expectedHex is empty, it fails closed with non-retryable ERR_INTEGRITY if required is true,
// and succeeds otherwise. Any non-empty expectedHex is always strictly verified.
func VerifyPatchSHA256(patch []byte, expectedHex string, required bool) error {
	trimmed := strings.ToLower(strings.TrimSpace(expectedHex))
	if trimmed == "" {
		if required {
			return temporal.NewNonRetryableApplicationError(
				"missing expected patch sha256 digest",
				"ERR_INTEGRITY",
				nil,
			)
		}
		return nil
	}
	expectedBytes, err := hex.DecodeString(trimmed)
	if err != nil || len(expectedBytes) != sha256.Size {
		return temporal.NewNonRetryableApplicationError(
			fmt.Sprintf("malformed expected patch sha256 digest %q", expectedHex),
			"ERR_INTEGRITY",
			nil,
		)
	}
	actual := sha256.Sum256(patch)
	if subtle.ConstantTimeCompare(actual[:], expectedBytes) != 1 {
		return temporal.NewNonRetryableApplicationError(
			fmt.Sprintf("patch sha256 mismatch: got %x, expected %s", actual, trimmed),
			"ERR_INTEGRITY",
			nil,
		)
	}
	return nil
}

var _ activities.CheckpointValidator = (*PatchInspector)(nil)

// ValidateCheckpoint downloads and verifies a wip.patch checkpoint out-of-band without
// passing raw diff bytes through Temporal workflow history. Fails closed on missing fetcher,
// size overflow, SHA-256 mismatch, protected path violations, or diff content policy hits.
func (p *PatchInspector) ValidateCheckpoint(ctx context.Context, req activities.ValidateCheckpointRequest) (activities.ValidateCheckpointResult, error) {
	if p.Fetcher == nil {
		return activities.ValidateCheckpointResult{Valid: false, RejectReason: "patch fetcher not configured"}, nil
	}
	if strings.TrimSpace(req.CheckpointURI) == "" {
		return activities.ValidateCheckpointResult{Valid: false, RejectReason: "missing checkpoint URI"}, nil
	}
	maxBytes := p.MaxPatchBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxPatchBytes
	}
	patch, err := p.Fetcher.FetchPatch(ctx, req.CheckpointURI, maxBytes)
	if err != nil {
		return activities.ValidateCheckpointResult{Valid: false, RejectReason: fmt.Sprintf("fetch checkpoint: %v", err)}, nil
	}
	if int64(len(patch)) > maxBytes {
		return activities.ValidateCheckpointResult{Valid: false, RejectReason: fmt.Sprintf("%v: %d > %d", ErrPatchTooLarge, len(patch), maxBytes)}, nil
	}
	if err := VerifyPatchSHA256(patch, req.ExpectedSHA256, true); err != nil {
		return activities.ValidateCheckpointResult{Valid: false, RejectReason: fmt.Sprintf("checkpoint integrity check failed: %v", err)}, nil
	}
	if len(bytes.TrimSpace(patch)) == 0 {
		return activities.ValidateCheckpointResult{Valid: false, RejectReason: "checkpoint diff is empty"}, nil
	}
	if err := ValidateUntrustedUnifiedDiff(patch); err != nil {
		return activities.ValidateCheckpointResult{
			Valid:        false,
			DiffBytes:    len(patch),
			RejectReason: fmt.Sprintf("checkpoint diff rejected: %v", err),
		}, nil
	}
	files, err := ExtractChangedFilesStrict(patch)
	if err != nil {
		return activities.ValidateCheckpointResult{
			Valid:        false,
			DiffBytes:    len(patch),
			RejectReason: fmt.Sprintf("checkpoint diff rejected: %v", err),
		}, nil
	}
	sort.Strings(files)

	normImmutable := normalizeImmutablePrefixes(p.ImmutablePrefixes)
	extraProtected := append([]string(nil), p.ExtraProtectedPaths...)
	extraProtected = append(extraProtected, normImmutable...)
	if hardBlockedHits := CheckHardBlockedPaths(files, p.HardBlockedPatterns); len(hardBlockedHits) > 0 {
		return activities.ValidateCheckpointResult{
			Valid:        false,
			DiffBytes:    len(patch),
			FilesChanged: files,
			RejectReason: "checkpoint touches hard-blocked paths: " + strings.Join(hardBlockedHits, ", "),
		}, temporal.NewNonRetryableApplicationError("checkpoint touches hard-blocked paths: "+strings.Join(hardBlockedHits, ", "), "ERR_POLICY", nil)
	}
	if protectedHits := converge.CheckProtectedPaths(files, extraProtected); len(protectedHits) > 0 {
		return activities.ValidateCheckpointResult{
			Valid:        false,
			DiffBytes:    len(patch),
			FilesChanged: files,
			RejectReason: "checkpoint touches protected paths: " + strings.Join(protectedHits, ", "),
		}, nil
	}
	if immutableHits := checkImmutablePrefixes(files, normImmutable); len(immutableHits) > 0 {
		return activities.ValidateCheckpointResult{
			Valid:        false,
			DiffBytes:    len(patch),
			FilesChanged: files,
			RejectReason: "checkpoint touches immutable prefixes: " + strings.Join(immutableHits, ", "),
		}, nil
	}
	if hits := converge.CheckDiffContent(patch, p.DiffRules); len(hits) > 0 {
		names := make([]string, 0, len(hits))
		for _, h := range hits {
			names = append(names, h.Rule+":"+h.File)
		}
		return activities.ValidateCheckpointResult{
			Valid:        false,
			DiffBytes:    len(patch),
			FilesChanged: files,
			RejectReason: "checkpoint blocked by diff content policy rules: " + strings.Join(names, ", "),
		}, nil
	}
	if !p.DisableDiffDLP {
		dlpHits, dlpErr := dlp.CheckUnifiedDiff(ctx, p.DLPInspector, patch)
		if dlpErr != nil && isOnlyInspectorErrors(dlpHits) {
			return activities.ValidateCheckpointResult{}, dlp.ErrInspectorFailed
		}
		if dlpErr != nil || len(dlpHits) > 0 {
			return activities.ValidateCheckpointResult{
				Valid:        false,
				DiffBytes:    len(patch),
				FilesChanged: nil,
				RejectReason: formatDiffDLPRejection("checkpoint", dlpHits, dlpErr),
			}, nil
		}
	}
	return activities.ValidateCheckpointResult{
		Valid:        true,
		DiffBytes:    len(patch),
		FilesChanged: files,
	}, nil
}

// InspectAndPush downloads, checks, applies, and pushes the sandbox's output patch.
func (p *PatchInspector) InspectAndPush(ctx context.Context, req activities.DiffInspectAndPushRequest) (activities.DiffInspectAndPushResult, error) {
	if p.Fetcher == nil || p.Pusher == nil {
		return activities.DiffInspectAndPushResult{}, temporal.NewNonRetryableApplicationError(
			"patch inspector requires both Fetcher and Pusher",
			"ERR_CONFIG",
			nil,
		)
	}
	maxBytes := p.MaxPatchBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxPatchBytes
	}

	patch, err := p.Fetcher.FetchPatch(ctx, req.PatchURI, maxBytes)
	if err != nil {
		return activities.DiffInspectAndPushResult{}, err
	}
	if int64(len(patch)) > maxBytes {
		return activities.DiffInspectAndPushResult{}, fmt.Errorf("%w: %d > %d", ErrPatchTooLarge, len(patch), maxBytes)
	}
	if err := VerifyPatchSHA256(patch, req.ExpectedPatchSHA256, p.RequirePatchSHA256); err != nil {
		return activities.DiffInspectAndPushResult{}, err
	}
	if len(bytes.TrimSpace(patch)) == 0 && strings.TrimSpace(req.ParentPatchURI) == "" {
		return activities.DiffInspectAndPushResult{EmptyDiff: true}, nil
	}

	var parentPatch []byte
	if parentURI := strings.TrimSpace(req.ParentPatchURI); parentURI != "" {
		parentPatch, err = p.Fetcher.FetchPatch(ctx, parentURI, maxBytes)
		if err != nil {
			return activities.DiffInspectAndPushResult{}, fmt.Errorf("fetch parent patch: %w", err)
		}
		if int64(len(parentPatch)) > maxBytes {
			return activities.DiffInspectAndPushResult{}, fmt.Errorf("%w: parent %d > %d", ErrPatchTooLarge, len(parentPatch), maxBytes)
		}
		if err := VerifyPatchSHA256(parentPatch, req.ExpectedParentPatchSHA256, true); err != nil {
			return activities.DiffInspectAndPushResult{}, fmt.Errorf("verify parent patch: %w", err)
		}
	}

	if len(bytes.TrimSpace(patch)) == 0 && len(bytes.TrimSpace(parentPatch)) == 0 {
		return activities.DiffInspectAndPushResult{EmptyDiff: true}, nil
	}
	if len(bytes.TrimSpace(parentPatch)) > 0 {
		if err := ValidateUntrustedUnifiedDiff(parentPatch); err != nil {
			return activities.DiffInspectAndPushResult{}, temporal.NewNonRetryableApplicationError(
				fmt.Sprintf("parent patch rejected: %v", err),
				"ERR_POLICY",
				nil,
			)
		}
	}
	if len(bytes.TrimSpace(patch)) > 0 {
		if err := ValidateUntrustedUnifiedDiff(patch); err != nil {
			return activities.DiffInspectAndPushResult{}, temporal.NewNonRetryableApplicationError(
				fmt.Sprintf("patch rejected: %v", err),
				"ERR_POLICY",
				nil,
			)
		}
	}

	seenFiles := make(map[string]struct{})
	if len(bytes.TrimSpace(parentPatch)) > 0 {
		parentFiles, err := ExtractChangedFilesStrict(parentPatch)
		if err != nil {
			return activities.DiffInspectAndPushResult{}, temporal.NewNonRetryableApplicationError(
				fmt.Sprintf("parent patch rejected: %v", err),
				"ERR_POLICY",
				nil,
			)
		}
		for _, f := range parentFiles {
			seenFiles[f] = struct{}{}
		}
	}
	if len(bytes.TrimSpace(patch)) > 0 {
		patchFiles, err := ExtractChangedFilesStrict(patch)
		if err != nil {
			return activities.DiffInspectAndPushResult{}, temporal.NewNonRetryableApplicationError(
				fmt.Sprintf("patch rejected: %v", err),
				"ERR_POLICY",
				nil,
			)
		}
		for _, f := range patchFiles {
			seenFiles[f] = struct{}{}
		}
	}
	files := make([]string, 0, len(seenFiles))
	for f := range seenFiles {
		files = append(files, f)
	}
	sort.Strings(files)

	combinedHardBlocked := append([]string(nil), p.HardBlockedPatterns...)
	combinedHardBlocked = append(combinedHardBlocked, req.HardBlockedPatterns...)
	if hardBlockedHits := CheckHardBlockedPaths(files, combinedHardBlocked); len(hardBlockedHits) > 0 {
		return activities.DiffInspectAndPushResult{
			TouchedProtectedPaths: true,
			ProtectedHits:         hardBlockedHits,
			ChangedFilesCount:     len(files),
		}, temporal.NewNonRetryableApplicationError(
			"patch touches hard-blocked paths: "+strings.Join(hardBlockedHits, ", "),
			"ERR_POLICY",
			nil,
		)
	}

	normImmutable := normalizeImmutablePrefixes(p.ImmutablePrefixes)
	extraProtected := append([]string(nil), p.ExtraProtectedPaths...)
	extraProtected = append(extraProtected, normImmutable...)
	protectedHits := converge.CheckProtectedPaths(files, extraProtected)

	var ruleHits []string
	seenRule := make(map[string]struct{})
	addHits := func(buf []byte) {
		for _, h := range converge.CheckDiffContent(buf, p.DiffRules) {
			entry := h.Rule + ":" + h.File
			if _, ok := seenRule[entry]; !ok {
				seenRule[entry] = struct{}{}
				ruleHits = append(ruleHits, entry)
			}
		}
	}
	if len(parentPatch) > 0 {
		addHits(parentPatch)
	}
	addHits(patch)
	immutableHits := checkImmutablePrefixes(files, normImmutable)
	for _, hit := range immutableHits {
		ruleHits = append(ruleHits, "immutable_prefix:"+hit)
	}

	res := activities.DiffInspectAndPushResult{
		TouchedProtectedPaths: len(protectedHits) > 0,
		ProtectedHits:         protectedHits,
		DiffRuleHits:          ruleHits,
		ChangedFilesCount:     len(files),
	}

	if len(immutableHits) > 0 || (p.BlockOnDiffRuleHits && len(ruleHits) > 0) {
		return res, temporal.NewNonRetryableApplicationError(
			fmt.Sprintf("patch blocked by diff content policy rules: %s", strings.Join(ruleHits, ", ")),
			"ERR_POLICY",
			nil,
		)
	}

	title := strings.TrimSpace(req.CommitTitle)
	if title == "" {
		title = fmt.Sprintf("converge: apply verified patch for %s", req.RunID)
	}
	if !p.DisableDiffDLP {
		var dlpHits []dlp.DiffDLPHit
		var dlpErr error
		if len(parentPatch) > 0 {
			pHits, pErr := dlp.CheckUnifiedDiff(ctx, p.DLPInspector, parentPatch)
			dlpHits = append(dlpHits, pHits...)
			if pErr != nil {
				dlpErr = pErr
			}
		}
		hits, err := dlp.CheckUnifiedDiff(ctx, p.DLPInspector, patch)
		dlpHits = append(dlpHits, hits...)
		if err != nil && dlpErr == nil {
			dlpErr = err
		}
		titleHits, titleErr := dlp.CheckTextWith(ctx, p.DLPInspector, title)
		if len(titleHits) > 0 {
			dlpHits = append(dlpHits, dlp.DiffDLPHit{File: "commit_title", Violations: titleHits})
		}
		if titleErr != nil && dlpErr == nil {
			dlpErr = titleErr
		}
		if dlpErr != nil || len(dlpHits) > 0 {
			return res, temporal.NewNonRetryableApplicationError(
				formatDiffDLPRejection("patch", dlpHits, dlpErr),
				"ERR_DLP",
				nil,
			)
		}
	}
	pushReq := ApplyAndPushRequest{
		RepoPath:        req.RepoPath,
		BaseSHA:         req.BaseSHA,
		ExpectedHeadSHA: req.ExpectedHeadSHA,
		WorkingBranch:   req.WorkingBranch,
		ParentPatch:     parentPatch,
		Patch:           patch,
		ReplaceBranch:   req.ReplaceBranch,
		CommitTitle:     title,
	}
	var (
		headSHA         string
		cumulativePatch []byte
	)
	if len(parentPatch) > 0 {
		if cumPusher, ok := p.Pusher.(CumulativePatchPusher); ok {
			headSHA, cumulativePatch, err = cumPusher.ApplyAndPushCumulative(ctx, pushReq)
		} else {
			headSHA, err = p.Pusher.ApplyAndPush(ctx, pushReq)
		}
	} else {
		headSHA, err = p.Pusher.ApplyAndPush(ctx, pushReq)
	}
	if err != nil {
		var appErr *temporal.ApplicationError
		if errors.As(err, &appErr) && appErr.Type() == "ERR_HUMAN_COMMIT_CONFLICT" && appErr.NonRetryable() {
			return res, err
		}
		if errors.Is(err, ErrHumanPushConflict) {
			return res, temporal.NewNonRetryableApplicationError(err.Error(), "HumanPushConflict", err)
		}
		return res, err
	}
	if len(cumulativePatch) > 0 {
		sum := sha256.Sum256(cumulativePatch)
		res.EffectivePatchSHA256 = hex.EncodeToString(sum[:])
		if uploader, ok := p.Fetcher.(PatchUploader); ok {
			suffix := strings.TrimSpace(req.RunID) + "-" + res.EffectivePatchSHA256[:12]
			if uri, upErr := uploader.UploadPatch(ctx, suffix, cumulativePatch); upErr == nil && strings.TrimSpace(uri) != "" {
				res.EffectivePatchURI = uri
			}
		}
	}
	res.HeadSHA = headSHA
	return res, nil
}

// LocalGitBranchPusher clones the repository into an isolated temp directory, checks out
// BaseSHA, applies the verified patch, commits with configured bot identity, and pushes.
type LocalGitBranchPusher struct {
	RepoURLFor     func(repoPath string) string
	AuthorName     string
	AuthorEmail    string
	HTTPAuthHeader string
}

// ApplyAndPush applies req.Patch (and optional req.ParentPatch) onto req.BaseSHA and pushes to req.WorkingBranch.
func (l *LocalGitBranchPusher) ApplyAndPush(ctx context.Context, req ApplyAndPushRequest) (string, error) {
	headSHA, _, err := l.applyAndPush(ctx, req)
	return headSHA, err
}

// ApplyAndPushCumulative applies req.ParentPatch + req.Patch onto req.BaseSHA, pushes to req.WorkingBranch,
// and returns the squashed cumulative diff relative to req.BaseSHA.
func (l *LocalGitBranchPusher) ApplyAndPushCumulative(ctx context.Context, req ApplyAndPushRequest) (string, []byte, error) {
	return l.applyAndPush(ctx, req)
}

func (l *LocalGitBranchPusher) applyAndPush(ctx context.Context, req ApplyAndPushRequest) (string, []byte, error) {
	if l.RepoURLFor == nil {
		return "", nil, errors.New("RepoURLFor resolver not configured")
	}
	repoURL := strings.TrimSpace(l.RepoURLFor(req.RepoPath))
	if repoURL == "" {
		return "", nil, fmt.Errorf("empty repository URL for %q", req.RepoPath)
	}
	if strings.TrimSpace(req.BaseSHA) == "" || strings.TrimSpace(req.WorkingBranch) == "" {
		return "", nil, errors.New("BaseSHA and WorkingBranch are required")
	}
	normBranch := strings.TrimPrefix(strings.TrimSpace(req.WorkingBranch), "refs/heads/")
	if req.ReplaceBranch {
		if strings.TrimSpace(req.ExpectedHeadSHA) == "" {
			return "", nil, errors.New("ExpectedHeadSHA is required when ReplaceBranch is true")
		}
		if !strings.HasPrefix(normBranch, "converge/") && !strings.HasPrefix(normBranch, "factory/") {
			return "", nil, fmt.Errorf("refusing to replace non-bot branch %q", normBranch)
		}
	}

	authorName := l.AuthorName
	if authorName == "" {
		authorName = "converge-bot"
	}
	authorEmail := l.AuthorEmail
	if authorEmail == "" {
		authorEmail = "converge-bot@example.invalid"
	}

	tmpDir, err := os.MkdirTemp("", "converge-push-*")
	if err != nil {
		return "", nil, fmt.Errorf("create temp clone dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	allowFileProtocol := !isRemoteGitURL(repoURL)
	if err := runGitWithProtocol(ctx, "", nil, authorName, authorEmail, l.HTTPAuthHeader, allowFileProtocol, "clone", "--no-tags", repoURL, tmpDir); err != nil {
		return "", nil, fmt.Errorf("git clone: %w", err)
	}
	if err := runGit(ctx, tmpDir, nil, authorName, authorEmail, "", "checkout", req.BaseSHA); err != nil {
		return "", nil, fmt.Errorf("git checkout %s: %w", req.BaseSHA, err)
	}
	if len(bytes.TrimSpace(req.ParentPatch)) > 0 {
		if err := runGit(ctx, tmpDir, req.ParentPatch, authorName, authorEmail, "", "apply", "--index", "-"); err != nil {
			return "", nil, fmt.Errorf("git apply parent patch: %w", err)
		}
	}
	if len(bytes.TrimSpace(req.Patch)) > 0 {
		if err := runGit(ctx, tmpDir, req.Patch, authorName, authorEmail, "", "apply", "--index", "-"); err != nil {
			return "", nil, fmt.Errorf("git apply: %w", err)
		}
	}
	if err := validateStagedGitModes(ctx, tmpDir, authorName, authorEmail); err != nil {
		return "", nil, err
	}
	if err := runGit(ctx, tmpDir, nil, authorName, authorEmail, "",
		"-c", "user.name="+authorName,
		"-c", "user.email="+authorEmail,
		"commit", "-m", req.CommitTitle,
	); err != nil {
		return "", nil, fmt.Errorf("git commit: %w", err)
	}
	expectedHead := strings.TrimSpace(req.ExpectedHeadSHA)
	if !req.ReplaceBranch && expectedHead != "" {
		lsOut, lsErr := runGitOutputWithProtocol(ctx, tmpDir, authorName, authorEmail, l.HTTPAuthHeader, allowFileProtocol, "ls-remote", "origin", "refs/heads/"+normBranch)
		if lsErr != nil {
			return "", nil, fmt.Errorf("git ls-remote %s: %w", normBranch, lsErr)
		}
		if fields := strings.Fields(lsOut); len(fields) > 0 && fields[0] != "" && !strings.EqualFold(fields[0], expectedHead) {
			return "", nil, &HumanPushConflictError{
				Branch:      normBranch,
				ExpectedSHA: expectedHead,
				Cause:       fmt.Errorf("remote head is %s", fields[0]),
			}
		}
	}
	refSpec := "HEAD:refs/heads/" + normBranch
	pushArgs := []string{"push"}
	if expectedHead != "" {
		pushArgs = append(pushArgs, fmt.Sprintf("--force-with-lease=refs/heads/%s:%s", normBranch, expectedHead))
	}
	pushArgs = append(pushArgs, "origin", refSpec)
	if err := runGitWithProtocol(ctx, tmpDir, nil, authorName, authorEmail, l.HTTPAuthHeader, allowFileProtocol, pushArgs...); err != nil {
		if (req.ReplaceBranch || expectedHead != "") && isPushCASMismatch(err) {
			return "", nil, &HumanPushConflictError{
				Branch:      normBranch,
				ExpectedSHA: expectedHead,
				Cause:       err,
			}
		}
		return "", nil, fmt.Errorf("git push %s: %w", refSpec, err)
	}

	out, err := runGitOutput(ctx, tmpDir, authorName, authorEmail, "", "rev-parse", "HEAD")
	if err != nil {
		return "", nil, fmt.Errorf("git rev-parse HEAD: %w", err)
	}
	var cumulative []byte
	if len(bytes.TrimSpace(req.ParentPatch)) > 0 {
		diffOut, diffErr := runGitOutput(ctx, tmpDir, authorName, authorEmail, "", "diff", req.BaseSHA, "HEAD")
		if diffErr == nil {
			cumulative = []byte(diffOut)
		}
	}
	return strings.TrimSpace(out), cumulative, nil
}

// ErrHumanPushConflict is returned when a lease-protected branch push fails
// because a human or external automation advanced the branch concurrently.
var ErrHumanPushConflict = errors.New("human push conflict: remote branch head diverged from expected SHA")

// HumanPushConflictError wraps a branch CAS mismatch so workflow callers can
// fail fast without retrying against a human-modified branch.
type HumanPushConflictError struct {
	Branch      string
	ExpectedSHA string
	Cause       error
}

func (e *HumanPushConflictError) Error() string {
	return fmt.Sprintf("human push conflict on branch %s (expected %s): %v", e.Branch, e.ExpectedSHA, e.Cause)
}

func (e *HumanPushConflictError) Unwrap() error {
	return ErrHumanPushConflict
}

func isPushCASMismatch(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "stale info") ||
		strings.Contains(msg, "non-fast-forward") ||
		strings.Contains(msg, "fetch first")
}

func validateDiffModeHeader(line string) error {
	if rest, ok := strings.CutPrefix(line, "index "); ok {
		fields := strings.Fields(rest)
		if len(fields) != 1 && len(fields) != 2 {
			return errors.New("malformed index header in diff")
		}
		if len(fields) == 2 {
			return validateRegularFileMode(fields[1])
		}
		return nil
	}
	for _, prefix := range []string{"new file mode ", "old mode ", "new mode ", "deleted file mode "} {
		if rest, ok := strings.CutPrefix(line, prefix); ok {
			fields := strings.Fields(rest)
			if len(fields) != 1 {
				return errors.New("malformed mode header in diff")
			}
			return validateRegularFileMode(fields[0])
		}
	}
	return nil
}

func validateRegularFileMode(raw string) error {
	modeVal, err := strconv.ParseUint(raw, 8, 32)
	if err != nil {
		return errors.New("invalid octal git mode in diff header")
	}
	if (modeVal & 0o170000) != 0o100000 {
		return errors.New("forbidden git mode in diff header")
	}
	return nil
}

func validateStagedGitModes(ctx context.Context, dir, authorName, authorEmail string) error {
	out, err := runGitOutput(ctx, dir, authorName, authorEmail, "", "diff", "--cached", "--raw", "-z")
	if err != nil {
		return fmt.Errorf("git diff --cached --raw: %w", err)
	}
	tokens := strings.Split(out, "\x00")
	for i := 0; i < len(tokens); i++ {
		hdr := tokens[i]
		if hdr == "" {
			continue
		}
		if !strings.HasPrefix(hdr, ":") {
			return temporal.NewNonRetryableApplicationError("malformed staged git diff mode record", "ERR_POLICY", nil)
		}
		fields := strings.Fields(hdr[1:])
		if len(fields) < 5 {
			return temporal.NewNonRetryableApplicationError("malformed staged git diff mode record", "ERR_POLICY", nil)
		}
		for _, modeStr := range fields[:2] {
			modeVal, parseErr := strconv.ParseUint(modeStr, 8, 32)
			if parseErr != nil {
				return temporal.NewNonRetryableApplicationError("invalid octal mode in staged git diff", "ERR_POLICY", nil)
			}
			if modeVal != 0 && (modeVal&0o170000) != 0o100000 {
				return temporal.NewNonRetryableApplicationError("staged diff modifies forbidden git mode (symlink or gitlink)", "ERR_POLICY", nil)
			}
		}
		status := fields[4]
		if strings.HasPrefix(status, "R") || strings.HasPrefix(status, "C") {
			i += 2
		} else {
			i++
		}
	}
	return nil
}

func isRemoteGitURL(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)
	for _, scheme := range []string{"http://", "https://", "ssh://", "git://"} {
		if strings.HasPrefix(lower, scheme) {
			return true
		}
	}
	at := strings.IndexByte(trimmed, '@')
	colon := strings.IndexByte(trimmed, ':')
	slash := strings.IndexByte(trimmed, '/')
	return at > 0 && colon > at && (slash == -1 || colon < slash)
}

func safeGitArgs(allowFileProtocol bool, args ...string) []string {
	prefix := []string{
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.symlinks=false",
		"-c", "core.fsmonitor=false",
	}
	if !allowFileProtocol {
		prefix = append(prefix, "-c", "protocol.file.allow=never")
	}
	out := make([]string, 0, len(prefix)+len(args))
	out = append(out, prefix...)
	out = append(out, args...)
	return out
}

func runGit(ctx context.Context, dir string, stdin []byte, authorName, authorEmail, httpAuthHeader string, args ...string) error {
	return runGitWithProtocol(ctx, dir, stdin, authorName, authorEmail, httpAuthHeader, false, args...)
}

func runGitWithProtocol(ctx context.Context, dir string, stdin []byte, authorName, authorEmail, httpAuthHeader string, allowFileProtocol bool, args ...string) error {
	cmd := exec.CommandContext(ctx, "git", safeGitArgs(allowFileProtocol, args...)...)
	if dir != "" {
		cmd.Dir = dir
	}
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	cmd.Env = gitEnv(authorName, authorEmail, httpAuthHeader)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func runGitOutput(ctx context.Context, dir, authorName, authorEmail, httpAuthHeader string, args ...string) (string, error) {
	return runGitOutputWithProtocol(ctx, dir, authorName, authorEmail, httpAuthHeader, false, args...)
}

func runGitOutputWithProtocol(ctx context.Context, dir, authorName, authorEmail, httpAuthHeader string, allowFileProtocol bool, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", safeGitArgs(allowFileProtocol, args...)...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Env = gitEnv(authorName, authorEmail, httpAuthHeader)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func gitEnv(authorName, authorEmail, httpAuthHeader string) []string {
	env := make([]string, 0, 11)
	for _, key := range []string{"PATH", "HOME", "TMPDIR"} {
		if val, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+val)
		}
	}
	env = append(env,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME="+authorName,
		"GIT_COMMITTER_NAME="+authorName,
		"GIT_AUTHOR_EMAIL="+authorEmail,
		"GIT_COMMITTER_EMAIL="+authorEmail,
	)
	if auth := strings.TrimSpace(httpAuthHeader); auth != "" {
		env = append(env,
			"GIT_CONFIG_COUNT=1",
			"GIT_CONFIG_KEY_0=http.extraheader",
			"GIT_CONFIG_VALUE_0=Authorization: "+auth,
		)
	}
	return env
}

func normalizeImmutablePrefixes(prefixes []string) []string {
	var out []string
	for _, raw := range prefixes {
		p := strings.TrimLeft(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/"), "/")
		if p == "" {
			continue
		}
		if !strings.HasSuffix(p, "/") {
			p += "/"
		}
		out = append(out, p)
	}
	return out
}

// CheckHardBlockedPaths returns sorted files matching any doublestar glob pattern
// via converge.MatchGlob. Malformed patterns fail closed by matching the file list entry.
func CheckHardBlockedPaths(changedFiles, patterns []string) []string {
	if len(changedFiles) == 0 || len(patterns) == 0 {
		return nil
	}
	var hits []string
	for _, raw := range changedFiles {
		clean := strings.TrimLeft(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/"), "/")
		if clean == "" {
			continue
		}
		for _, rawPat := range patterns {
			pat := strings.TrimLeft(strings.ReplaceAll(strings.TrimSpace(rawPat), "\\", "/"), "/")
			if pat == "" {
				continue
			}
			ok, err := converge.MatchGlob(pat, clean)
			if err != nil || ok {
				hits = append(hits, clean)
				break
			}
		}
	}
	sort.Strings(hits)
	return hits
}

func checkImmutablePrefixes(changedFiles, prefixes []string) []string {
	if len(changedFiles) == 0 || len(prefixes) == 0 {
		return nil
	}
	var hits []string
	for _, raw := range changedFiles {
		clean := strings.TrimLeft(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/"), "/")
		lower := strings.ToLower(clean)
		for _, pref := range prefixes {
			lowerPref := strings.ToLower(pref)
			if strings.HasPrefix(lower, lowerPref) || lower == strings.TrimSuffix(lowerPref, "/") {
				hits = append(hits, clean)
				break
			}
		}
	}
	return hits
}

func isOnlyInspectorErrors(hits []dlp.DiffDLPHit) bool {
	if len(hits) == 0 {
		return true
	}
	for _, h := range hits {
		for _, v := range h.Violations {
			if v != "dlp_inspector_error" {
				return false
			}
		}
	}
	return true
}

func formatDiffDLPRejection(kind string, hits []dlp.DiffDLPHit, err error) string {
	parts := make([]string, 0, len(hits)+1)
	for _, h := range hits {
		label := "commit_title"
		if h.File != "commit_title" {
			sum := sha256.Sum256([]byte(h.File))
			label = "file_sha256:" + hex.EncodeToString(sum[:6])
		}
		parts = append(parts, label+":"+strings.Join(h.Violations, "+"))
	}
	if err != nil && len(parts) == 0 {
		parts = append(parts, "dlp_inspector_error")
	}
	return fmt.Sprintf("%s blocked by DLP policy: %s", kind, strings.Join(parts, ", "))
}
