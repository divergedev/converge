package converge

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// ParseNDJSONTrace decodes newline-delimited JSON TraceEvents emitted by a TraceSink.
func ParseNDJSONTrace(r io.Reader) ([]TraceEvent, error) {
	var events []TraceEvent
	scanner := bufio.NewScanner(r)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev TraceEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			return nil, fmt.Errorf("line %d: decode trace event: %w", lineNo, err)
		}
		events = append(events, ev)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan trace: %w", err)
	}
	return events, nil
}

type transitionRule struct {
	from []string
	to   string
}

var controlPlaneRules = map[string]transitionRule{
	"StartBuild":              {from: []string{"INIT"}, to: "BUILDING"},
	"AdoptExternalMR":         {from: []string{"INIT"}, to: "PUBLISHED"},
	"RecordExternalCIPass":    {from: []string{"PUBLISHED"}, to: "PUBLISHED"},
	"VerifyProofs":            {from: []string{"PUBLISHED"}, to: "PUBLISHED"},
	"RecordShadowDecision":    {from: []string{"PUBLISHED"}, to: "SHADOW_EVALUATED"},
	"RetryBuild":                     {from: []string{"VERIFYING", "PUBLISHED"}, to: "BUILDING"},
	"RetryAfterReviewRejection":      {from: []string{"PUBLISHED"}, to: "BUILDING"},
	"ExternalRepair":                 {from: []string{"PUBLISHED"}, to: "BUILDING"},
	"PreemptSteer":                   {from: []string{"BUILDING", "VERIFYING", "PUBLISHED"}, to: "BUILDING"},
	"FinishBuildAndTriggerCI":        {from: []string{"BUILDING"}, to: "VERIFYING"},
	"BeginPublishMR":                 {from: []string{"VERIFYING", "PUBLISHED"}, to: "PUBLISHING"},
	"CommitPublishMR":                {from: []string{"PUBLISHING"}, to: "PUBLISHED"},
	"BeginCleanRebase":               {from: []string{"MERGING"}, to: "PUBLISHING"},
	"CommitCleanRebase":              {from: []string{"PUBLISHING"}, to: "PUBLISHED"},
	"AutoEscalateStuckLoop":          {from: []string{"PUBLISHED"}, to: "PUBLISHED"},
	"RecordReview":                   {from: []string{"PUBLISHED"}, to: "PUBLISHED"},
	"LateVerdictOverwrite":           {from: []string{"PUBLISHED", "MERGING"}, to: ""},
	"LateReviewRejectionBeforeMerge": {from: []string{"MERGING"}, to: "MERGING"},
	"PauseRun":                {from: []string{"INIT", "BUILDING", "VERIFYING", "PUBLISHED"}, to: "PAUSED"},
	"ResumeRun":               {from: []string{"PAUSED"}, to: ""},
	"PauseTimeoutCancel":      {from: []string{"PAUSED"}, to: "CANCELLED"},
	"BeginAutoMerge":          {from: []string{"PUBLISHED"}, to: "MERGING"},
	"CommitAutoMerge":         {from: []string{"MERGING"}, to: "MERGED"},
	"LeaseExpires":            {from: []string{"MERGING"}, to: "ZOMBIE_MERGING"},
	"ZombieCommitAutoMerge":   {from: []string{"ZOMBIE_MERGING"}, to: "MERGED"},
	"AbortStaleMerge":           {from: []string{"MERGING", "ZOMBIE_MERGING", "PUBLISHED", "PUBLISHING"}, to: "ESCALATED"},
	"RestartMergeOnHeadAdvance": {from: []string{"MERGING"}, to: "PUBLISHED"},
	"EscalateDraft":           {from: []string{"INIT", "BUILDING", "VERIFYING", "PUBLISHING", "PUBLISHED", "PAUSED", "MERGING"}, to: "ESCALATED"},
	"CancelRun":               {from: []string{"INIT", "BUILDING", "VERIFYING", "PUBLISHING", "PUBLISHED", "PAUSED", "MERGING", "ZOMBIE_MERGING"}, to: "CANCELLED"},
	"CancelBlockedDownstream": {from: []string{"INIT"}, to: "CANCELLED"},
	"HumanMergeEscalated":     {from: []string{"ESCALATED"}, to: "MERGED"},
	"DispatchCandidateCell":   {from: []string{"BUILDING"}, to: "BUILDING"},
	"FinishCandidateCell":     {from: []string{"BUILDING"}, to: "BUILDING"},
	"RecordInfraFailure":      {from: []string{"BUILDING"}, to: "BUILDING"},
	"PauseRunArchive":         {from: []string{"BUILDING"}, to: "PAUSED"},
	"ResumeRunArchive":        {from: []string{"PAUSED"}, to: ""},
	"PromoteWinningCell":      {from: []string{"BUILDING"}, to: "VERIFYING"},
	"BeginPromoteCellReplace": {from: []string{"PUBLISHED"}, to: "PUBLISHING"},
	"RecordPostCI":            {from: []string{"PUBLISHED"}, to: "PUBLISHED"},
}

// ValidateControlPlaneTrace validates a sequence of TraceEvents against the
// FactoryControlPlane.tla state machine, fencing-epoch matching, and review ordering.
func ValidateControlPlaneTrace(events []TraceEvent) error {
	if len(events) == 0 {
		return fmt.Errorf("trace has no events")
	}

	state := "INIT"
	pausedFrom := ""
	var publishEpoch uint64
	var mergeEpoch uint64
	reviewRecorded := false
	reviewApproved := false
	var lastVerdictSeq uint64
	activeBuilders := 0
	isExternal := false
	externalLLMRepaired := false
	criteriaVerified := false

	for i, ev := range events {
		if state == "MERGED" || state == "CANCELLED" || state == "SHADOW_EVALUATED" {
			return fmt.Errorf("event %d (%s): transition attempted from terminal state %s", i, ev.Action, state)
		}

		rule, ok := controlPlaneRules[ev.Action]
		if !ok {
			return fmt.Errorf("event %d: unknown action %q", i, ev.Action)
		}
		if !containsState(rule.from, state) {
			return fmt.Errorf("event %d (%s): illegal transition from %s (allowed: %s)", i, ev.Action, state, strings.Join(rule.from, ", "))
		}
		wantState := rule.to
		switch ev.Action {
		case "ResumeRun", "ResumeRunArchive":
			if pausedFrom == "" {
				return fmt.Errorf("event %d (%s): %s without prior PauseRun", i, ev.Action, ev.Action)
			}
			wantState = pausedFrom
		case "LateVerdictOverwrite":
			wantState = state
		}
		if ev.State != wantState {
			return fmt.Errorf("event %d (%s): expected state %s, got %s", i, ev.Action, wantState, ev.State)
		}

		switch ev.Action {
		case "PauseRun", "PauseRunArchive":
			if ev.Epoch != 0 {
				return fmt.Errorf("event %d (%s): cannot pause while holding lease epoch %d", i, ev.Action, ev.Epoch)
			}
			pausedFrom = state
			if ev.Action == "PauseRunArchive" {
				activeBuilders = 0
			}
		case "DispatchCandidateCell":
			activeBuilders++
		case "FinishCandidateCell", "RecordInfraFailure":
			if activeBuilders <= 0 {
				return fmt.Errorf("event %d (%s): no active candidate builder", i, ev.Action)
			}
			activeBuilders--
		case "PromoteWinningCell":
			if activeBuilders != 0 {
				return fmt.Errorf("event %d (%s): cannot promote winning cell while %d candidate builder(s) remain active", i, ev.Action, activeBuilders)
			}
		case "ResumeRun", "ResumeRunArchive":
			pausedFrom = ""
		case "PauseTimeoutCancel":
			pausedFrom = ""
		case "BeginPublishMR":
			if ev.Epoch == 0 {
				return fmt.Errorf("event %d (%s): lease epoch must be > 0", i, ev.Action)
			}
			publishEpoch = ev.Epoch
		case "CommitPublishMR":
			if ev.Epoch == 0 || ev.Epoch != publishEpoch {
				return fmt.Errorf("event %d (%s): epoch mismatch (got %d, want %d)", i, ev.Action, ev.Epoch, publishEpoch)
			}
		case "AdoptExternalMR":
			isExternal = true
			externalLLMRepaired = false
			criteriaVerified = false
			reviewRecorded = false
			reviewApproved = false
		case "VerifyProofs":
			criteriaVerified = true
		case "BeginCleanRebase", "BeginPromoteCellReplace":
			if ev.Epoch == 0 {
				return fmt.Errorf("event %d (%s): lease epoch must be > 0", i, ev.Action)
			}
			publishEpoch = ev.Epoch
			mergeEpoch = 0
			reviewRecorded = false
			reviewApproved = false
			criteriaVerified = false
		case "CommitCleanRebase":
			if ev.Epoch == 0 || ev.Epoch != publishEpoch {
				return fmt.Errorf("event %d (%s): epoch mismatch (got %d, want %d)", i, ev.Action, ev.Epoch, publishEpoch)
			}
		case "RecordReview":
			if rawSeq := strings.TrimSpace(ev.Metadata["verdictSeq"]); rawSeq != "" {
				seq, err := strconv.ParseUint(rawSeq, 10, 64)
				if err != nil {
					return fmt.Errorf("event %d (%s): invalid verdictSeq %q: %w", i, ev.Action, rawSeq, err)
				}
				if seq <= lastVerdictSeq {
					return fmt.Errorf("event %d (%s): stale verdictSeq %d (last=%d)", i, ev.Action, seq, lastVerdictSeq)
				}
				lastVerdictSeq = seq
			}
			reviewRecorded = true
			verdict := strings.ToUpper(strings.TrimSpace(ev.Metadata["verdict"]))
			reviewApproved = verdict == "" || verdict == string(VerdictApproved)
		case "LateVerdictOverwrite":
			if rawSeq := strings.TrimSpace(ev.Metadata["verdictSeq"]); rawSeq != "" && lastVerdictSeq > 0 {
				seq, err := strconv.ParseUint(rawSeq, 10, 64)
				if err != nil {
					return fmt.Errorf("event %d (%s): invalid verdictSeq %q: %w", i, ev.Action, rawSeq, err)
				}
				if seq > lastVerdictSeq {
					return fmt.Errorf("event %d (%s): non-stale verdictSeq %d (last=%d)", i, ev.Action, seq, lastVerdictSeq)
				}
			}
		case "LateReviewRejectionBeforeMerge":
			if rawSeq := strings.TrimSpace(ev.Metadata["verdictSeq"]); rawSeq != "" {
				seq, err := strconv.ParseUint(rawSeq, 10, 64)
				if err != nil {
					return fmt.Errorf("event %d (%s): invalid verdictSeq %q: %w", i, ev.Action, rawSeq, err)
				}
				if seq <= lastVerdictSeq {
					return fmt.Errorf("event %d (%s): stale verdictSeq %d (last=%d)", i, ev.Action, seq, lastVerdictSeq)
				}
				lastVerdictSeq = seq
			}
			reviewRecorded = true
			reviewApproved = false
		case "BeginAutoMerge":
			if ev.Epoch == 0 {
				return fmt.Errorf("event %d (%s): lease epoch must be > 0", i, ev.Action)
			}
			if isExternal && externalLLMRepaired {
				return fmt.Errorf("event %d (%s): cannot auto-merge external MR after ExternalRepair", i, ev.Action)
			}
			if isExternal && !criteriaVerified {
				return fmt.Errorf("event %d (%s): BeginAutoMerge before VerifyProofs", i, ev.Action)
			}
			if !reviewRecorded {
				return fmt.Errorf("event %d (%s): BeginAutoMerge before RecordReview", i, ev.Action)
			}
			if !reviewApproved {
				return fmt.Errorf("event %d (%s): BeginAutoMerge without APPROVED review verdict", i, ev.Action)
			}
			mergeEpoch = ev.Epoch
		case "CommitAutoMerge":
			if isExternal && externalLLMRepaired {
				return fmt.Errorf("event %d (%s): cannot auto-merge external MR after ExternalRepair", i, ev.Action)
			}
			if isExternal && !criteriaVerified {
				return fmt.Errorf("event %d (%s): CommitAutoMerge without prior VerifyProofs", i, ev.Action)
			}
			if !reviewRecorded {
				return fmt.Errorf("event %d (%s): CommitAutoMerge without prior RecordReview", i, ev.Action)
			}
			if !reviewApproved {
				return fmt.Errorf("event %d (%s): CommitAutoMerge without APPROVED review verdict", i, ev.Action)
			}
			if ev.Epoch == 0 || ev.Epoch != mergeEpoch {
				return fmt.Errorf("event %d (%s): epoch mismatch (got %d, want %d)", i, ev.Action, ev.Epoch, mergeEpoch)
			}
		case "ZombieCommitAutoMerge":
			if isExternal && externalLLMRepaired {
				return fmt.Errorf("event %d (%s): cannot auto-merge external MR after ExternalRepair", i, ev.Action)
			}
			if isExternal && !criteriaVerified {
				return fmt.Errorf("event %d (%s): ZombieCommitAutoMerge without prior VerifyProofs", i, ev.Action)
			}
			if !reviewRecorded {
				return fmt.Errorf("event %d (%s): ZombieCommitAutoMerge without prior RecordReview", i, ev.Action)
			}
			if !reviewApproved {
				return fmt.Errorf("event %d (%s): ZombieCommitAutoMerge without APPROVED review verdict", i, ev.Action)
			}
			if ev.Epoch == 0 || ev.Epoch != mergeEpoch {
				return fmt.Errorf("event %d (%s): epoch mismatch (got %d, want %d)", i, ev.Action, ev.Epoch, mergeEpoch)
			}
		case "AbortStaleMerge":
			if mergeEpoch != 0 && ev.Epoch != 0 && ev.Epoch != mergeEpoch {
				return fmt.Errorf("event %d (%s): epoch mismatch (got %d, want %d)", i, ev.Action, ev.Epoch, mergeEpoch)
			}
		case "RetryAfterReviewRejection":
			if isExternal {
				return fmt.Errorf("event %d (%s): RetryAfterReviewRejection only allowed for factory runs", i, ev.Action)
			}
			publishEpoch = 0
			mergeEpoch = 0
			reviewRecorded = false
			reviewApproved = false
			activeBuilders = 0
		case "ExternalRepair":
			if !isExternal {
				return fmt.Errorf("event %d (%s): ExternalRepair only allowed for external runs", i, ev.Action)
			}
			externalLLMRepaired = true
			criteriaVerified = false
			publishEpoch = 0
			mergeEpoch = 0
			reviewRecorded = false
			reviewApproved = false
			activeBuilders = 0
		case "RetryBuild", "PreemptSteer":
			publishEpoch = 0
			mergeEpoch = 0
			reviewRecorded = false
			reviewApproved = false
			activeBuilders = 0
		case "CancelRun", "EscalateDraft":
			pausedFrom = ""
			activeBuilders = 0
		}

		state = wantState
	}

	return nil
}

func containsState(allowed []string, target string) bool {
	for _, s := range allowed {
		if s == target {
			return true
		}
	}
	return false
}
