// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package eval

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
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
	Attempt             int                             `json:"attempt"`
	RunID               string                          `json:"runId"`
	RepoPath            string                          `json:"repoPath,omitempty"`
	BaseSHA             string                          `json:"baseSha,omitempty"`
	Prompt              string                          `json:"prompt,omitempty"`
	Model               string                          `json:"model,omitempty"`
	ExitCode            int                             `json:"exitCode"`
	TerminationReason   string                          `json:"terminationReason,omitempty"`
	DurationMs          int64                           `json:"durationMs,omitempty"`
	PatchSHA256         string                          `json:"patchSha256,omitempty"`
	PrefixSHA256        string                          `json:"prefixSha256,omitempty"`
	PromptBytes         int                             `json:"promptBytes,omitempty"`
	ApproxPromptTokens  int                             `json:"approxPromptTokens,omitempty"`
	CitedContextPaths   []string                        `json:"citedContextPaths,omitempty"`
	ContextManifest     []converge.ContextManifestEntry `json:"contextManifest,omitempty"`
	PromptCacheHitRatio float64                         `json:"promptCacheHitRatio,omitempty"`
}

// CorpusEntry represents one redacted historical run selected into an evaluation corpus.
type CorpusEntry struct {
	RunID                 string                          `json:"runId"`
	RepoPath              string                          `json:"repoPath"`
	BaseSHA               string                          `json:"baseSha,omitempty"`
	Prompt                string                          `json:"prompt,omitempty"`
	Model                 string                          `json:"model,omitempty"`
	Bucket                string                          `json:"bucket"`
	OutcomeStatus         string                          `json:"outcomeStatus,omitempty"`
	AttemptCount          int                             `json:"attemptCount"`
	DurationMs            int64                           `json:"durationMs,omitempty"`
	PatchSHA256           string                          `json:"patchSha256,omitempty"`
	PrefixSHA256          string                          `json:"prefixSha256,omitempty"`
	PromptBytes           int                             `json:"promptBytes,omitempty"`
	ApproxPromptTokens    int                             `json:"approxPromptTokens,omitempty"`
	CitedContextPaths     []string                        `json:"citedContextPaths,omitempty"`
	ContextManifest       []converge.ContextManifestEntry `json:"contextManifest,omitempty"`
	PromptCacheHitRatio   float64                         `json:"promptCacheHitRatio,omitempty"`
	LastTerminationReason string                          `json:"lastTerminationReason,omitempty"`
	LastExitCode          int                             `json:"lastExitCode"`
	Attempts              []CorpusAttempt                 `json:"attempts,omitempty"`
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
	Attempt             *int     `json:"attempt"`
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
	CitedContextPaths   []string                        `json:"citedContextPaths"`
	ContextManifest     []converge.ContextManifestEntry `json:"contextManifest"`
	PromptCacheHitRatio float64                         `json:"promptCacheHitRatio"`
}

// BuildCorpusFromDir scans a redacted run-export directory containing
// runs/<runID>/attempts/*/attempt.json and optional outcomes/*.json files.
// File access is confined via os.OpenRoot so path traversal and escaping symlinks
// are rejected without TOCTOU races. Entries are stratified deterministically
// across first_try_pass, multi_try_pass, and failed_or_escalated buckets.
func BuildCorpusFromDir(rootDir string, opts CorpusOptions) (Corpus, error) {
	if strings.TrimSpace(rootDir) == "" {
		return Corpus{}, fmt.Errorf("corpus root directory is required")
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return Corpus{}, fmt.Errorf("open corpus root %q: %w", rootDir, err)
	}
	defer func() { _ = root.Close() }()

	info, err := root.Stat(".")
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

	outcomes, skippedOutcomes, err := readOutcomesDir(root)
	if err != nil {
		return Corpus{}, err
	}
	corpus.Skipped += skippedOutcomes

	runEntries, err := rootReadDir(root, "runs")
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
		runRel := path.Join("runs", name)
		st, err := root.Stat(runRel)
		if err != nil {
			if os.IsNotExist(err) {
				corpus.Skipped++
				continue
			}
			return Corpus{}, fmt.Errorf("stat run directory %q: %w", runRel, err)
		}
		if !st.IsDir() {
			corpus.Skipped++
			continue
		}

		entry, ok, err := readRunEntry(root, name, outcomes[name])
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

func rootReadDir(root *os.Root, rel string) ([]os.DirEntry, error) {
	f, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	entries, err := f.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})
	return entries, nil
}

func readOutcomesDir(root *os.Root) (map[string]rawOutcome, int, error) {
	out := make(map[string]rawOutcome)
	entries, err := rootReadDir(root, "outcomes")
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
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(name), ".json") {
			continue
		}
		rel := path.Join("outcomes", name)
		raw, err := root.ReadFile(rel)
		if err != nil {
			if os.IsNotExist(err) {
				skipped++
				continue
			}
			return nil, 0, fmt.Errorf("read outcome %q: %w", rel, err)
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

func readRunEntry(root *os.Root, runDirName string, outcome rawOutcome) (CorpusEntry, bool, error) {
	attemptsRel := path.Join("runs", runDirName, "attempts")
	dirEntries, err := rootReadDir(root, attemptsRel)
	if err != nil {
		if os.IsNotExist(err) {
			return CorpusEntry{}, false, nil
		}
		return CorpusEntry{}, false, fmt.Errorf("read attempts for run %q: %w", runDirName, err)
	}

	// Strict weak ordering: numeric attempt names sort before non-numeric names,
	// then by parsed attempt number, then by raw directory name.
	sort.Slice(dirEntries, func(i, j int) bool {
		ni, iok := parseAttemptNumber(dirEntries[i].Name())
		nj, jok := parseAttemptNumber(dirEntries[j].Name())
		if iok != jok {
			return iok
		}
		if iok && ni != nj {
			return ni < nj
		}
		return dirEntries[i].Name() < dirEntries[j].Name()
	})

	var attempts []CorpusAttempt
	var totalDuration int64
	var maxAttemptNum int
	var repoPath, baseSHA, prompt, model string

	for _, ae := range dirEntries {
		aname := ae.Name()
		if !isSafeSegment(aname) {
			return CorpusEntry{}, false, fmt.Errorf("unsafe attempt directory name %q in run %q", aname, runDirName)
		}
		attemptFileRel := path.Join(attemptsRel, aname, "attempt.json")
		raw, err := root.ReadFile(attemptFileRel)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return CorpusEntry{}, false, fmt.Errorf("read attempt %q: %w", attemptFileRel, err)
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
			if aRunID != runDirName {
				// Inconsistent run identity: attempt runId disagrees with directory name.
				return CorpusEntry{}, false, nil
			}
		} else {
			aRunID = runDirName
		}

		r := strings.TrimSpace(ra.RepoPath)
		if r != "" {
			if repoPath != "" && r != repoPath {
				// Inconsistent run identity across attempts.
				return CorpusEntry{}, false, nil
			}
			repoPath = r
		}
		b := strings.TrimSpace(ra.BaseSHA)
		if b != "" {
			if baseSHA != "" && b != baseSHA {
				// Inconsistent base commit across attempts.
				return CorpusEntry{}, false, nil
			}
			baseSHA = b
		}
		if p := strings.TrimSpace(ra.Prompt); p != "" && prompt == "" {
			prompt = p
		}
		if m := strings.TrimSpace(ra.Model); m != "" {
			model = m
		}

		attemptNum := len(attempts) + 1
		switch {
		case ra.Attempt != nil && *ra.Attempt > 0:
			attemptNum = *ra.Attempt
		default:
			if parsed, ok := parseAttemptNumber(aname); ok && parsed > 0 {
				attemptNum = parsed
			}
		}
		if attemptNum > maxAttemptNum {
			maxAttemptNum = attemptNum
		}
		totalDuration += ra.DurationMs

		attempts = append(attempts, CorpusAttempt{
			Attempt:             attemptNum,
			RunID:               aRunID,
			RepoPath:            r,
			BaseSHA:             b,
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
			ContextManifest:     ra.ContextManifest,
			PromptCacheHitRatio: ra.PromptCacheHitRatio,
		})
	}

	if len(attempts) == 0 {
		return CorpusEntry{}, false, nil
	}

	sort.SliceStable(attempts, func(i, j int) bool {
		return attempts[i].Attempt < attempts[j].Attempt
	})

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

	attemptCount := len(attempts)
	if maxAttemptNum > attemptCount {
		attemptCount = maxAttemptNum
	}

	last := attempts[len(attempts)-1]
	outcomeStatus := strings.TrimSpace(outcome.Status)
	passed := classifyPassed(outcomeStatus, last.TerminationReason, last.ExitCode)
	bucket := BucketFailedOrEscalated
	if passed {
		if len(attempts) == 1 && last.Attempt == 1 {
			bucket = BucketFirstTryPass
		} else {
			bucket = BucketMultiTryPass
		}
	}

	return CorpusEntry{
		RunID:                 runDirName,
		RepoPath:              repoPath,
		BaseSHA:               baseSHA,
		Prompt:                prompt,
		Model:                 model,
		Bucket:                bucket,
		OutcomeStatus:         outcomeStatus,
		AttemptCount:          attemptCount,
		DurationMs:            totalDuration,
		PatchSHA256:           last.PatchSHA256,
		PrefixSHA256:          last.PrefixSHA256,
		PromptBytes:           last.PromptBytes,
		ApproxPromptTokens:    last.ApproxPromptTokens,
		CitedContextPaths:     last.CitedContextPaths,
		ContextManifest:       last.ContextManifest,
		PromptCacheHitRatio:   last.PromptCacheHitRatio,
		LastTerminationReason: last.TerminationReason,
		LastExitCode:          last.ExitCode,
		Attempts:              attempts,
	}, true, nil
}

func classifyPassed(outcomeStatus, lastTerminationReason string, lastExitCode int) bool {
	switch strings.ToLower(strings.TrimSpace(outcomeStatus)) {
	case "pass", "passed", "merged", "success", "succeeded", "green", "ok", "approved", "completed":
		return true
	case "fail", "failed", "escalated", "aborted", "timeout", "timed_out", "error", "rejected", "blocked", "cancelled", "canceled":
		return false
	}

	switch strings.ToLower(strings.TrimSpace(lastTerminationReason)) {
	case "failed", "error", "timeout", "aborted", "cancelled", "canceled", "escalated":
		return false
	}

	return lastExitCode == 0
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

// WriteCorpusJSON atomically writes a Corpus as formatted JSON, creating parent directories if needed.
func WriteCorpusJSON(outPath string, corpus Corpus) error {
	if strings.TrimSpace(outPath) == "" {
		return fmt.Errorf("corpus output path is required")
	}
	dir := filepath.Dir(outPath)
	if dir == "" {
		dir = "."
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create corpus output directory %q: %w", dir, err)
	}
	data, err := json.MarshalIndent(corpus, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal corpus JSON: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".corpus-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp corpus file in %q: %w", dir, err)
	}
	tmpPath := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp corpus file %q: %w", tmpPath, err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp corpus file %q: %w", tmpPath, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp corpus file %q: %w", tmpPath, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp corpus file %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		return fmt.Errorf("rename corpus file to %q: %w", outPath, err)
	}
	committed = true
	return nil
}

// ReadCorpusJSON loads a Corpus JSON file produced by WriteCorpusJSON.
func ReadCorpusJSON(inPath string) (Corpus, error) {
	data, err := os.ReadFile(inPath)
	if err != nil {
		return Corpus{}, fmt.Errorf("read corpus %q: %w", inPath, err)
	}
	var corpus Corpus
	if err := json.Unmarshal(data, &corpus); err != nil {
		return Corpus{}, fmt.Errorf("decode corpus %q: %w", inPath, err)
	}
	return corpus, nil
}

// ShadowTickets converts corpus entries into offline ShadowTicket inputs ready for RunShadowReplay.
// Order.RunID is intentionally left empty so RunShadowReplay isolates replay dispatch IDs
// ("shadow-" + ticket ID) instead of reusing historical production run IDs.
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
