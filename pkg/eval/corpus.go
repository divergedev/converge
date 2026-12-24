// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package eval

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/divergedev/converge/pkg/converge"
)

const (
	// BucketFirstTryPass holds runs that passed on their first attempt.
	BucketFirstTryPass = "first_try_pass"
	// BucketMultiTryPass holds runs that passed after two or more attempts.
	BucketMultiTryPass = "multi_try_pass"
	// BucketFailedOrEscalated holds runs that failed, aborted, timed out, or escalated.
	BucketFailedOrEscalated = "failed_or_escalated"

	// DefaultCorpusLimit is the default maximum number of runs selected by stratification.
	DefaultCorpusLimit = 30

	corpusSchemaVersion = "converge.eval.corpus/v1"
)

// CorpusOptions controls corpus construction and deterministic stratification.
type CorpusOptions struct {
	// Limit caps the total number of entries included in the stratified corpus.
	// Values <= 0 default to DefaultCorpusLimit.
	Limit int
}

// CorpusAttempt records sanitized telemetry for one historical attempt export.
type CorpusAttempt struct {
	Attempt             int      `json:"attempt"`
	RunID               string   `json:"runId"`
	RepoPath            string   `json:"repoPath,omitempty"`
	BaseSHA             string   `json:"baseSha,omitempty"`
	Prompt              string   `json:"prompt,omitempty"`
	Model               string   `json:"model,omitempty"`
	ExitCode            int      `json:"exitCode"`
	TerminationReason   string   `json:"terminationReason,omitempty"`
	DurationMs          int64    `json:"durationMs,omitempty"`
	PatchSHA256         string   `json:"patchSha256,omitempty"`
	PrefixSHA256        string   `json:"prefixSha256,omitempty"`
	PromptBytes         int      `json:"promptBytes,omitempty"`
	ApproxPromptTokens  int      `json:"approxPromptTokens,omitempty"`
	CitedContextPaths   []string `json:"citedContextPaths,omitempty"`
	PromptCacheHitRatio float64  `json:"promptCacheHitRatio,omitempty"`
}

// CorpusEntry represents one redacted historical run selected into an evaluation corpus.
type CorpusEntry struct {
	RunID                 string          `json:"runId"`
	RepoPath              string          `json:"repoPath"`
	BaseSHA               string          `json:"baseSha,omitempty"`
	Prompt                string          `json:"prompt,omitempty"`
	Model                 string          `json:"model,omitempty"`
	Bucket                string          `json:"bucket"`
	OutcomeStatus         string          `json:"outcomeStatus,omitempty"`
	AttemptCount          int             `json:"attemptCount"`
	DurationMs            int64           `json:"durationMs,omitempty"`
	PatchSHA256           string          `json:"patchSha256,omitempty"`
	PrefixSHA256          string          `json:"prefixSha256,omitempty"`
	PromptBytes           int             `json:"promptBytes,omitempty"`
	ApproxPromptTokens    int             `json:"approxPromptTokens,omitempty"`
	CitedContextPaths     []string        `json:"citedContextPaths,omitempty"`
	PromptCacheHitRatio   float64         `json:"promptCacheHitRatio,omitempty"`
	LastTerminationReason string          `json:"lastTerminationReason,omitempty"`
	LastExitCode          int             `json:"lastExitCode"`
	Attempts              []CorpusAttempt `json:"attempts,omitempty"`
}

// Corpus is a deterministically stratified snapshot of historical runs for offline replay.
type Corpus struct {
	Version      string         `json:"version"`
	SourceDir    string         `json:"sourceDir,omitempty"`
	TotalScanned int            `json:"totalScanned"`
	Selected     int            `json:"selected"`
	Skipped      int            `json:"skipped"`
	BucketCounts map[string]int `json:"bucketCounts,omitempty"`
	Entries      []CorpusEntry  `json:"entries"`
}

type rawOutcome struct {
	RunID    string `json:"runId"`
	RepoPath string `json:"repoPath"`
	BaseSHA  string `json:"baseSha"`
	Prompt   string `json:"prompt"`
	Model    string `json:"model"`
	Status   string `json:"status"`
}

type rawAttempt struct {
	RunID               string   `json:"runId"`
	RepoPath            string   `json:"repoPath"`
	BaseSHA             string   `json:"baseSha"`
	Prompt              string   `json:"prompt"`
	Model               string   `json:"model"`
	ExitCode            *int     `json:"exitCode"`
	TerminationReason   string   `json:"terminationReason"`
	DurationMs          int64    `json:"durationMs"`
	PatchSHA256         string   `json:"patchSha256"`
	PrefixSHA256        string   `json:"prefixSha256"`
	PromptBytes         int      `json:"promptBytes"`
	ApproxPromptTokens  int      `json:"approxPromptTokens"`
	CitedContextPaths   []string `json:"citedContextPaths"`
	PromptCacheHitRatio float64  `json:"promptCacheHitRatio"`
}

// BuildCorpusFromDir scans a redacted run-export directory containing
// runs/<runID>/attempts/*/attempt.json and optional outcomes/*.json files,
// rejecting path traversal outside rootDir and stratifying deterministically
// across first_try_pass, multi_try_pass, and failed_or_escalated buckets.
func BuildCorpusFromDir(rootDir string, opts CorpusOptions) (Corpus, error) {
	if strings.TrimSpace(rootDir) == "" {
		return Corpus{}, fmt.Errorf("corpus root directory is required")
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return Corpus{}, fmt.Errorf("resolve corpus root %q: %w", rootDir, err)
	}
	resolvedRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return Corpus{}, fmt.Errorf("resolve corpus root symlinks %q: %w", rootDir, err)
	}
	info, err := os.Stat(resolvedRoot)
	if err != nil {
		return Corpus{}, fmt.Errorf("stat corpus root %q: %w", rootDir, err)
	}
	if !info.IsDir() {
		return Corpus{}, fmt.Errorf("corpus root %q is not a directory", rootDir)
	}

	limit := opts.Limit
	if limit <= 0 {
		limit = DefaultCorpusLimit
	}

	corpus := Corpus{
		Version:      corpusSchemaVersion,
		SourceDir:    filepath.Clean(rootDir),
		BucketCounts: map[string]int{},
		Entries:      []CorpusEntry{},
	}

	outcomes, skippedOutcomes, err := readOutcomesDir(resolvedRoot)
	if err != nil {
		return Corpus{}, err
	}
	corpus.Skipped += skippedOutcomes

	runsDir, err := safeSubdirPath(resolvedRoot, "runs")
	if err != nil {
		return Corpus{}, err
	}
	runEntries, err := os.ReadDir(runsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return corpus, nil
		}
		return Corpus{}, fmt.Errorf("read runs directory: %w", err)
	}

	buckets := map[string][]CorpusEntry{
		BucketFirstTryPass:      {},
		BucketMultiTryPass:      {},
		BucketFailedOrEscalated: {},
	}

	for _, runDirEntry := range runEntries {
		name := runDirEntry.Name()
		if !isSafeSegment(name) {
			return Corpus{}, fmt.Errorf("unsafe run directory name %q", name)
		}
		runPath, err := safeJoinWithin(resolvedRoot, filepath.Join("runs", name))
		if err != nil {
			return Corpus{}, err
		}
		st, err := os.Stat(runPath)
		if err != nil {
			corpus.Skipped++
			continue
		}
		if !st.IsDir() {
			corpus.Skipped++
			continue
		}

		entry, ok, err := readRunEntry(resolvedRoot, name, outcomes[name])
		if err != nil {
			return Corpus{}, err
		}
		if !ok {
			corpus.Skipped++
			continue
		}
		corpus.TotalScanned++
		buckets[entry.Bucket] = append(buckets[entry.Bucket], entry)
	}

	selected := stratifyBuckets(buckets, limit)
	sort.Slice(selected, func(i, j int) bool {
		return selected[i].RunID < selected[j].RunID
	})
	for _, e := range selected {
		corpus.BucketCounts[e.Bucket]++
	}
	corpus.Selected = len(selected)
	corpus.Entries = selected
	return corpus, nil
}

func readOutcomesDir(rootAbs string) (map[string]rawOutcome, int, error) {
	out := make(map[string]rawOutcome)
	dirPath, err := safeSubdirPath(rootAbs, "outcomes")
	if err != nil {
		return nil, 0, err
	}
	entries, err := os.ReadDir(dirPath)
	if err != nil {
		if os.IsNotExist(err) {
			return out, 0, nil
		}
		return nil, 0, fmt.Errorf("read outcomes directory: %w", err)
	}

	skipped := 0
	for _, entry := range entries {
		name := entry.Name()
		if !isSafeSegment(name) {
			return nil, 0, fmt.Errorf("unsafe outcome entry name %q", name)
		}
		fullPath, err := safeJoinWithin(rootAbs, filepath.Join("outcomes", name))
		if err != nil {
			return nil, 0, err
		}
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(name), ".json") {
			continue
		}
		raw, err := os.ReadFile(fullPath)
		if err != nil {
			skipped++
			continue
		}
		var o rawOutcome
		if err := json.Unmarshal(raw, &o); err != nil {
			skipped++
			continue
		}
		runID := strings.TrimSpace(o.RunID)
		if runID == "" {
			runID = strings.TrimSuffix(name, filepath.Ext(name))
		}
		if !isSafeSegment(runID) {
			return nil, 0, fmt.Errorf("unsafe runId %q in outcome %q", runID, name)
		}
		o.RunID = runID
		out[runID] = o
	}
	return out, skipped, nil
}

func readRunEntry(rootAbs, runDirName string, outcome rawOutcome) (CorpusEntry, bool, error) {
	attemptsRel := filepath.Join("runs", runDirName, "attempts")
	attemptsDir, err := safeJoinWithin(rootAbs, attemptsRel)
	if err != nil {
		return CorpusEntry{}, false, err
	}
	dirEntries, err := os.ReadDir(attemptsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return CorpusEntry{}, false, nil
		}
		return CorpusEntry{}, false, fmt.Errorf("read attempts for run %q: %w", runDirName, err)
	}

	sort.Slice(dirEntries, func(i, j int) bool {
		ni, iok := parseAttemptNumber(dirEntries[i].Name())
		nj, jok := parseAttemptNumber(dirEntries[j].Name())
		if iok && jok && ni != nj {
			return ni < nj
		}
		return dirEntries[i].Name() < dirEntries[j].Name()
	})

	var attempts []CorpusAttempt
	var totalDuration int64
	var repoPath, baseSHA, prompt, model, runID string
	runID = runDirName

	for _, ae := range dirEntries {
		aname := ae.Name()
		if !isSafeSegment(aname) {
			return CorpusEntry{}, false, fmt.Errorf("unsafe attempt directory name %q in run %q", aname, runDirName)
		}
		attemptFileRel := filepath.Join(attemptsRel, aname, "attempt.json")
		attemptFile, err := safeJoinWithin(rootAbs, attemptFileRel)
		if err != nil {
			return CorpusEntry{}, false, err
		}
		raw, err := os.ReadFile(attemptFile)
		if err != nil {
			continue
		}
		var ra rawAttempt
		if err := json.Unmarshal(raw, &ra); err != nil {
			continue
		}
		if ra.ExitCode == nil {
			continue
		}
		aRunID := strings.TrimSpace(ra.RunID)
		if aRunID != "" {
			if !isSafeSegment(aRunID) {
				return CorpusEntry{}, false, fmt.Errorf("unsafe runId %q in attempt %q", aRunID, attemptFileRel)
			}
			runID = aRunID
		} else {
			aRunID = runID
		}

		attemptNum := len(attempts) + 1
		if parsed, ok := parseAttemptNumber(aname); ok && parsed > 0 {
			attemptNum = parsed
		}

		if r := strings.TrimSpace(ra.RepoPath); r != "" {
			repoPath = r
		}
		if b := strings.TrimSpace(ra.BaseSHA); b != "" {
			baseSHA = b
		}
		if p := strings.TrimSpace(ra.Prompt); p != "" && prompt == "" {
			prompt = p
		}
		if m := strings.TrimSpace(ra.Model); m != "" {
			model = m
		}
		totalDuration += ra.DurationMs

		attempts = append(attempts, CorpusAttempt{
			Attempt:             attemptNum,
			RunID:               aRunID,
			RepoPath:            strings.TrimSpace(ra.RepoPath),
			BaseSHA:             strings.TrimSpace(ra.BaseSHA),
			Prompt:              ra.Prompt,
			Model:               strings.TrimSpace(ra.Model),
			ExitCode:            *ra.ExitCode,
			TerminationReason:   strings.TrimSpace(ra.TerminationReason),
			DurationMs:          ra.DurationMs,
			PatchSHA256:         strings.TrimSpace(ra.PatchSHA256),
			PrefixSHA256:        strings.TrimSpace(ra.PrefixSHA256),
			PromptBytes:         ra.PromptBytes,
			ApproxPromptTokens:  ra.ApproxPromptTokens,
			CitedContextPaths:   ra.CitedContextPaths,
			PromptCacheHitRatio: ra.PromptCacheHitRatio,
		})
	}

	if len(attempts) == 0 {
		return CorpusEntry{}, false, nil
	}

	if repoPath == "" {
		repoPath = strings.TrimSpace(outcome.RepoPath)
	}
	if baseSHA == "" {
		baseSHA = strings.TrimSpace(outcome.BaseSHA)
	}
	if prompt == "" {
		prompt = strings.TrimSpace(outcome.Prompt)
	}
	if model == "" {
		model = strings.TrimSpace(outcome.Model)
	}
	if repoPath == "" {
		return CorpusEntry{}, false, nil
	}

	last := attempts[len(attempts)-1]
	outcomeStatus := strings.TrimSpace(outcome.Status)
	passed := classifyPassed(outcomeStatus, last.ExitCode)
	bucket := BucketFailedOrEscalated
	if passed {
		if len(attempts) == 1 {
			bucket = BucketFirstTryPass
		} else {
			bucket = BucketMultiTryPass
		}
	}

	return CorpusEntry{
		RunID:                 runID,
		RepoPath:              repoPath,
		BaseSHA:               baseSHA,
		Prompt:                prompt,
		Model:                 model,
		Bucket:                bucket,
		OutcomeStatus:         outcomeStatus,
		AttemptCount:          len(attempts),
		DurationMs:            totalDuration,
		PatchSHA256:           last.PatchSHA256,
		PrefixSHA256:          last.PrefixSHA256,
		PromptBytes:           last.PromptBytes,
		ApproxPromptTokens:    last.ApproxPromptTokens,
		CitedContextPaths:     last.CitedContextPaths,
		PromptCacheHitRatio:   last.PromptCacheHitRatio,
		LastTerminationReason: last.TerminationReason,
		LastExitCode:          last.ExitCode,
		Attempts:              attempts,
	}, true, nil
}

func classifyPassed(outcomeStatus string, lastExitCode int) bool {
	switch strings.ToLower(strings.TrimSpace(outcomeStatus)) {
	case "pass", "passed", "merged", "success", "succeeded", "green", "ok", "approved", "completed":
		return true
	case "fail", "failed", "escalated", "aborted", "timeout", "timed_out", "error", "rejected", "blocked", "cancelled", "canceled":
		return false
	default:
		return lastExitCode == 0
	}
}

func stratifyBuckets(buckets map[string][]CorpusEntry, limit int) []CorpusEntry {
	order := []string{BucketFirstTryPass, BucketMultiTryPass, BucketFailedOrEscalated}
	for _, b := range order {
		entries := buckets[b]
		sort.Slice(entries, func(i, j int) bool {
			return entries[i].RunID < entries[j].RunID
		})
		buckets[b] = entries
	}

	idx := make(map[string]int, len(order))
	selected := make([]CorpusEntry, 0, limit)
	for len(selected) < limit {
		progressed := false
		for _, b := range order {
			if len(selected) >= limit {
				break
			}
			i := idx[b]
			if i < len(buckets[b]) {
				selected = append(selected, buckets[b][i])
				idx[b] = i + 1
				progressed = true
			}
		}
		if !progressed {
			break
		}
	}
	return selected
}

func parseAttemptNumber(name string) (int, bool) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return 0, false
	}
	if n, err := strconv.Atoi(trimmed); err == nil {
		return n, true
	}
	for _, prefix := range []string{"attempt-", "attempt_", "a"} {
		if strings.HasPrefix(strings.ToLower(trimmed), prefix) {
			if n, err := strconv.Atoi(trimmed[len(prefix):]); err == nil {
				return n, true
			}
		}
	}
	return 0, false
}

func isSafeSegment(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, `/\`) {
		return false
	}
	return true
}

func safeSubdirPath(rootAbs, name string) (string, error) {
	if !isSafeSegment(name) {
		return "", fmt.Errorf("unsafe directory name %q", name)
	}
	return safeJoinWithin(rootAbs, name)
}

func safeJoinWithin(rootAbs, rel string) (string, error) {
	if filepath.IsAbs(rel) {
		return "", fmt.Errorf("path traversal rejected: absolute path %q", rel)
	}
	cleaned := filepath.Clean(rel)
	if cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path traversal rejected: %q escapes root", rel)
	}
	candidate := filepath.Join(rootAbs, cleaned)
	relCheck, err := filepath.Rel(rootAbs, candidate)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path traversal rejected: %q escapes root", rel)
	}

	// If the path exists (or is a symlink), resolve symlinks and verify the target stays inside rootAbs.
	if _, lerr := os.Lstat(candidate); lerr == nil {
		resolved, rerr := filepath.EvalSymlinks(candidate)
		if rerr != nil {
			return "", fmt.Errorf("resolve symlink %q: %w", rel, rerr)
		}
		resolvedRel, rerr := filepath.Rel(rootAbs, resolved)
		if rerr != nil || resolvedRel == ".." || strings.HasPrefix(resolvedRel, ".."+string(filepath.Separator)) {
			return "", fmt.Errorf("path traversal rejected: symlink %q escapes root", rel)
		}
		return resolved, nil
	}
	return candidate, nil
}

// WriteCorpusJSON writes a Corpus as formatted JSON, creating parent directories if needed.
func WriteCorpusJSON(path string, corpus Corpus) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("corpus output path is required")
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create corpus output directory %q: %w", dir, err)
		}
	}
	data, err := json.MarshalIndent(corpus, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal corpus JSON: %w", err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return fmt.Errorf("write corpus %q: %w", path, err)
	}
	return nil
}

// ReadCorpusJSON loads a Corpus JSON file produced by WriteCorpusJSON.
func ReadCorpusJSON(path string) (Corpus, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Corpus{}, fmt.Errorf("read corpus %q: %w", path, err)
	}
	var corpus Corpus
	if err := json.Unmarshal(data, &corpus); err != nil {
		return Corpus{}, fmt.Errorf("decode corpus %q: %w", path, err)
	}
	return corpus, nil
}

// ShadowTickets converts corpus entries into offline ShadowTicket inputs ready for RunShadowReplay.
func (c Corpus) ShadowTickets() []ShadowTicket {
	if len(c.Entries) == 0 {
		return nil
	}
	tickets := make([]ShadowTicket, len(c.Entries))
	for i, e := range c.Entries {
		maxAttempts := e.AttemptCount
		if maxAttempts <= 0 {
			maxAttempts = 1
		}
		tickets[i] = ShadowTicket{
			ID:       e.RunID,
			RepoPath: e.RepoPath,
			BaseSHA:  e.BaseSHA,
			Order: converge.WorkOrder{
				RunID:             e.RunID,
				TargetRepos:       []string{e.RepoPath},
				IntentSummary:     e.Prompt,
				MaxRepairAttempts: maxAttempts,
			},
			Command:     e.Prompt,
			Model:       e.Model,
			MaxAttempts: maxAttempts,
		}
	}
	return tickets
}
