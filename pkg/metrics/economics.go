package metrics

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/dlp"
)

// Closed allowed archive_mode values matching converge.RepoPolicy.ArchiveMode.
const (
	ArchiveModeUnspecified       = ""
	ArchiveModeLinear            = "linear"
	ArchiveModeExploreThenRefine = "explore_then_refine"
	ArchiveModeCriterionRepair   = "criterion_repair"
)

// Closed allowed terminal run outcome values matching workflow outcomes.
const (
	RunOutcomeMerged          = "MERGED"
	RunOutcomeEscalated       = "ESCALATED"
	RunOutcomeFailed          = "FAILED"
	RunOutcomeCancelled       = "CANCELLED"
	RunOutcomeNoop            = "NOOP"
	RunOutcomeShadowEvaluated = "SHADOW_EVALUATED"
)

// W3C baggage keys used to propagate run and mission correlation IDs.
const (
	BaggageKeyRunID     = "converge_run_id"
	BaggageKeyMissionID = "converge_mission_id"
)

const maxEconomicsIDLen = 256

var (
	traceparentRe = regexp.MustCompile(`^00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$`)
	safeIDRe      = regexp.MustCompile(`^[A-Za-z0-9._:-]+$`)
	zeroTraceID   = strings.Repeat("0", 32)
	zeroSpanID    = strings.Repeat("0", 16)

	allowedEconomicsOrigins = map[string]struct{}{
		string(converge.OriginFactory):  {},
		string(converge.OriginExternal): {},
	}
	allowedEconomicsWorkOrderKinds = map[string]struct{}{
		string(converge.WorkOrderKindUnspecified):         {},
		string(converge.WorkOrderKindCVEFix):              {},
		string(converge.WorkOrderKindDependencyFix):       {},
		string(converge.WorkOrderKindFleetBump):           {},
		string(converge.WorkOrderKindTicket):              {},
		string(converge.WorkOrderKindContractPropagation): {},
		string(converge.WorkOrderKindAlertRepro):          {},
		string(converge.WorkOrderKindReviewFixup):         {},
		string(converge.WorkOrderKindFlakeQuarantine):     {},
	}
	allowedEconomicsArchiveModes = map[string]struct{}{
		ArchiveModeUnspecified:       {},
		ArchiveModeLinear:            {},
		ArchiveModeExploreThenRefine: {},
		ArchiveModeCriterionRepair:   {},
	}
	allowedEconomicsOutcomes = map[string]struct{}{
		RunOutcomeMerged:          {},
		RunOutcomeEscalated:       {},
		RunOutcomeFailed:          {},
		RunOutcomeCancelled:       {},
		RunOutcomeNoop:            {},
		RunOutcomeShadowEvaluated: {},
	}
)

// RunEconomicsRecord is a closed, zero-free-text ledger record capturing unit
// economics and outcome telemetry for a single completed run.
// It intentionally contains no prompt, diff, summary, or free-form prose fields.
type RunEconomicsRecord struct {
	RunID               string    `json:"run_id"`
	MissionID           string    `json:"mission_id,omitempty"`
	Team                string    `json:"team,omitempty"`
	Repo                string    `json:"repo"`
	Origin              string    `json:"origin"`
	WorkOrderKind       string    `json:"work_order_kind,omitempty"`
	ArchiveMode         string    `json:"archive_mode"`
	Outcome             string    `json:"outcome"`
	Attempts            int       `json:"attempts"`
	LLMCostUSD          float64   `json:"llm_cost_usd"`
	PromptCacheHitRatio *float64  `json:"prompt_cache_hit_ratio,omitempty"`
	SandboxComputeUSD   float64   `json:"sandbox_compute_usd"`
	PreviewComputeUSD   float64   `json:"preview_compute_usd"`
	CIRunnerMinutes     float64   `json:"ci_runner_minutes"`
	WallClockSec        float64   `json:"wall_clock_sec"`
	HumanReviewTouches  int       `json:"human_review_touches"`
	RevertedWithin7d    bool      `json:"reverted_within_7d"`
	Traceparent         string    `json:"traceparent,omitempty"`
	CompletedAt         time.Time `json:"completed_at"`
}

// EconomicsSummary holds rolled-up unit economics metrics for a group of runs.
type EconomicsSummary struct {
	RunCount                int      `json:"run_count"`
	MergedCount             int      `json:"merged_count"`
	TotalLLMCostUSD         float64  `json:"total_llm_cost_usd"`
	TotalSandboxComputeUSD  float64  `json:"total_sandbox_compute_usd"`
	TotalPreviewComputeUSD  float64  `json:"total_preview_compute_usd"`
	TotalCombinedCostUSD    float64  `json:"total_combined_cost_usd"`
	TotalCIRunnerMinutes    float64  `json:"total_ci_runner_minutes"`
	TotalWallClockSec       float64  `json:"total_wall_clock_sec"`
	CostPerMergedRunUSD     *float64 `json:"cost_per_merged_run_usd,omitempty"`
	AvgPromptCacheHitRatio  *float64 `json:"avg_prompt_cache_hit_ratio,omitempty"`
	CacheMeasuredCount      int      `json:"cache_measured_count"`
	RevertedCount           int      `json:"reverted_count"`
	RevertRate              float64  `json:"revert_rate"`
	HumanTouchedCount       int      `json:"human_touched_count"`
	HumanTouchRate          float64  `json:"human_touch_rate"`
	TotalHumanReviewTouches int      `json:"total_human_review_touches"`
}

// EconomicsRollup aggregates RunEconomicsRecord entries globally and partitioned
// by origin, repository, and optional work_order_kind.
type EconomicsRollup struct {
	EconomicsSummary
	ByOrigin        map[string]EconomicsSummary `json:"by_origin"`
	ByRepo          map[string]EconomicsSummary `json:"by_repo"`
	ByWorkOrderKind map[string]EconomicsSummary `json:"by_work_order_kind,omitempty"`
}

// ValidateRunEconomicsRecord validates a RunEconomicsRecord strictly and fails
// closed on any DLP hit, missing required identifier, unknown enum value,
// invalid numeric bound, or malformed W3C traceparent. Error messages never
// echo raw field values.
func ValidateRunEconomicsRecord(rec RunEconomicsRecord) error {
	// Fail closed on DLP checks across every string field first so secrets or
	// PII placed in any field only ever surface rule codes.
	stringFields := []struct {
		name  string
		value string
	}{
		{"run_id", rec.RunID},
		{"mission_id", rec.MissionID},
		{"team", rec.Team},
		{"repo", rec.Repo},
		{"origin", rec.Origin},
		{"work_order_kind", rec.WorkOrderKind},
		{"archive_mode", rec.ArchiveMode},
		{"outcome", rec.Outcome},
		{"traceparent", rec.Traceparent},
	}
	for _, f := range stringFields {
		if hits := dlp.CheckText(f.value); len(hits) > 0 {
			return fmt.Errorf("economics: dlp violation in %s: %s", f.name, strings.Join(hits, ","))
		}
	}

	if strings.TrimSpace(rec.RunID) == "" {
		return errors.New("economics: run_id is required")
	}
	if strings.TrimSpace(rec.Repo) == "" {
		return errors.New("economics: repo is required")
	}
	if rec.CompletedAt.IsZero() {
		return errors.New("economics: completed_at is required")
	}

	if _, ok := allowedEconomicsOrigins[rec.Origin]; !ok {
		return errors.New("economics: invalid origin")
	}
	if _, ok := allowedEconomicsWorkOrderKinds[rec.WorkOrderKind]; !ok {
		return errors.New("economics: invalid work_order_kind")
	}
	if _, ok := allowedEconomicsArchiveModes[rec.ArchiveMode]; !ok {
		return errors.New("economics: invalid archive_mode")
	}
	if _, ok := allowedEconomicsOutcomes[rec.Outcome]; !ok {
		return errors.New("economics: invalid outcome")
	}

	if rec.Attempts < 0 {
		return errors.New("economics: attempts must be non-negative")
	}
	if rec.HumanReviewTouches < 0 {
		return errors.New("economics: human_review_touches must be non-negative")
	}

	numericFields := []struct {
		name  string
		value float64
	}{
		{"llm_cost_usd", rec.LLMCostUSD},
		{"sandbox_compute_usd", rec.SandboxComputeUSD},
		{"preview_compute_usd", rec.PreviewComputeUSD},
		{"ci_runner_minutes", rec.CIRunnerMinutes},
		{"wall_clock_sec", rec.WallClockSec},
	}
	for _, f := range numericFields {
		if err := validateNonNegativeFinite(f.name, f.value); err != nil {
			return err
		}
	}

	if rec.PromptCacheHitRatio != nil {
		v := *rec.PromptCacheHitRatio
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 1 {
			return errors.New("economics: prompt_cache_hit_ratio must be finite and within [0, 1]")
		}
	}

	if rec.Traceparent != "" {
		if err := validateTraceparent(rec.Traceparent); err != nil {
			return err
		}
	}

	return nil
}

func validateNonNegativeFinite(name string, v float64) error {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return fmt.Errorf("economics: %s must be finite and non-negative", name)
	}
	return nil
}

func validateTraceparent(tp string) error {
	m := traceparentRe.FindStringSubmatch(tp)
	if len(m) != 3 {
		return errors.New("economics: invalid traceparent format")
	}
	if m[1] == zeroTraceID {
		return errors.New("economics: traceparent trace-id must not be all zeros")
	}
	if m[2] == zeroSpanID {
		return errors.New("economics: traceparent parent-id must not be all zeros")
	}
	return nil
}

func validateSafeEconomicsID(name, value string) error {
	if len(value) > maxEconomicsIDLen {
		return fmt.Errorf("economics: %s exceeds maximum length", name)
	}
	if hits := dlp.CheckText(value); len(hits) > 0 {
		return fmt.Errorf("economics: dlp violation in %s: %s", name, strings.Join(hits, ","))
	}
	if !safeIDRe.MatchString(value) {
		return fmt.Errorf("economics: %s contains disallowed characters", name)
	}
	return nil
}

// FormatEconomicsBaggage formats converge_run_id and converge_mission_id as a
// W3C baggage header value. Non-empty IDs must contain only safe identifier
// characters (rejecting commas, semicolons, equals signs, whitespace, slashes,
// control characters, and CRLF) and pass DLP inspection.
func FormatEconomicsBaggage(runID, missionID string) (string, error) {
	var members []string
	if runID != "" {
		if err := validateSafeEconomicsID("run_id", runID); err != nil {
			return "", err
		}
		members = append(members, BaggageKeyRunID+"="+runID)
	}
	if missionID != "" {
		if err := validateSafeEconomicsID("mission_id", missionID); err != nil {
			return "", err
		}
		members = append(members, BaggageKeyMissionID+"="+missionID)
	}
	return strings.Join(members, ","), nil
}

// ParseEconomicsBaggage extracts converge_run_id and converge_mission_id from
// a W3C baggage header value. Malformed headers, control characters, unsafe
// values, and values triggering DLP rules are ignored. First valid occurrence
// per key wins.
func ParseEconomicsBaggage(header string) (runID, missionID string) {
	if header == "" {
		return "", ""
	}
	for i := 0; i < len(header); i++ {
		c := header[i]
		if (c < 0x20 && c != '\t') || c == 0x7f {
			return "", ""
		}
	}
	for _, rawMember := range strings.Split(header, ",") {
		pair, _, _ := strings.Cut(rawMember, ";")
		rawKey, rawVal, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		key := strings.Trim(rawKey, " \t")
		val := strings.Trim(rawVal, " \t")
		if val == "" {
			continue
		}
		switch key {
		case BaggageKeyRunID:
			if runID == "" && validateSafeEconomicsID("run_id", val) == nil {
				runID = val
			}
		case BaggageKeyMissionID:
			if missionID == "" && validateSafeEconomicsID("mission_id", val) == nil {
				missionID = val
			}
		}
	}
	return runID, missionID
}

// RunEconomicsObjectKey returns the deterministic UTC date-partitioned object
// key economics/YYYY-MM-DD/<runID>.json. It rejects empty timestamps, unsafe
// characters, path traversal segments, and DLP violations in runID.
func RunEconomicsObjectKey(completedAt time.Time, runID string) (string, error) {
	if completedAt.IsZero() {
		return "", errors.New("economics: completed_at is required")
	}
	if runID == "" {
		return "", errors.New("economics: run_id is required")
	}
	if err := validateSafeEconomicsID("run_id", runID); err != nil {
		return "", err
	}
	if runID == "." || runID == ".." || strings.Contains(runID, "..") {
		return "", errors.New("economics: run_id must not contain path traversal")
	}
	return fmt.Sprintf("economics/%s/%s.json", completedAt.UTC().Format("2006-01-02"), runID), nil
}

// EncodeRunEconomicsJSON validates rec before serializing it to JSON so
// unvalidated or policy-violating records can never be encoded.
func EncodeRunEconomicsJSON(rec RunEconomicsRecord) ([]byte, error) {
	if err := ValidateRunEconomicsRecord(rec); err != nil {
		return nil, err
	}
	rec.CompletedAt = rec.CompletedAt.UTC()
	return json.Marshal(rec)
}

type summaryAccumulator struct {
	summary    EconomicsSummary
	cacheSum   float64
	cacheCount int
}

func (a *summaryAccumulator) add(rec RunEconomicsRecord) {
	a.summary.RunCount++
	if rec.Outcome == RunOutcomeMerged {
		a.summary.MergedCount++
	}
	a.summary.TotalLLMCostUSD += rec.LLMCostUSD
	a.summary.TotalSandboxComputeUSD += rec.SandboxComputeUSD
	a.summary.TotalPreviewComputeUSD += rec.PreviewComputeUSD
	a.summary.TotalCombinedCostUSD += rec.LLMCostUSD + rec.SandboxComputeUSD + rec.PreviewComputeUSD
	a.summary.TotalCIRunnerMinutes += rec.CIRunnerMinutes
	a.summary.TotalWallClockSec += rec.WallClockSec
	if rec.PromptCacheHitRatio != nil {
		a.cacheSum += *rec.PromptCacheHitRatio
		a.cacheCount++
	}
	if rec.RevertedWithin7d {
		a.summary.RevertedCount++
	}
	if rec.HumanReviewTouches > 0 {
		a.summary.HumanTouchedCount++
		a.summary.TotalHumanReviewTouches += rec.HumanReviewTouches
	}
}

func (a *summaryAccumulator) finalize() EconomicsSummary {
	out := a.summary
	out.CacheMeasuredCount = a.cacheCount
	if out.MergedCount > 0 {
		costPerMerged := out.TotalCombinedCostUSD / float64(out.MergedCount)
		out.CostPerMergedRunUSD = &costPerMerged
		out.RevertRate = float64(out.RevertedCount) / float64(out.MergedCount)
	}
	if a.cacheCount > 0 {
		avg := a.cacheSum / float64(a.cacheCount)
		out.AvgPromptCacheHitRatio = &avg
	}
	if out.RunCount > 0 {
		out.HumanTouchRate = float64(out.HumanTouchedCount) / float64(out.RunCount)
	}
	return out
}

// AggregateRunEconomics computes global, per-origin, and per-repo unit
// economics rollups. CostPerMergedRunUSD is nil when MergedCount is 0.
// AvgPromptCacheHitRatio averages only records with a non-nil
// PromptCacheHitRatio (distinguishing unavailable nil from measured &0.0) and
// is nil when no records were measured. RevertRate is reverted_count /
// merged_count (0 when MergedCount is 0). HumanTouchRate is
// human_touched_count / run_count (0 when RunCount is 0).
func AggregateRunEconomics(records []RunEconomicsRecord) EconomicsRollup {
	var total summaryAccumulator
	byOriginAcc := make(map[string]*summaryAccumulator)
	byRepoAcc := make(map[string]*summaryAccumulator)
	byKindAcc := make(map[string]*summaryAccumulator)

	for _, rec := range records {
		total.add(rec)

		origAcc, ok := byOriginAcc[rec.Origin]
		if !ok {
			origAcc = &summaryAccumulator{}
			byOriginAcc[rec.Origin] = origAcc
		}
		origAcc.add(rec)

		repoAcc, ok := byRepoAcc[rec.Repo]
		if !ok {
			repoAcc = &summaryAccumulator{}
			byRepoAcc[rec.Repo] = repoAcc
		}
		repoAcc.add(rec)

		if rec.WorkOrderKind != "" {
			kindAcc, ok := byKindAcc[rec.WorkOrderKind]
			if !ok {
				kindAcc = &summaryAccumulator{}
				byKindAcc[rec.WorkOrderKind] = kindAcc
			}
			kindAcc.add(rec)
		}
	}

	byOrigin := make(map[string]EconomicsSummary, len(byOriginAcc))
	for k, acc := range byOriginAcc {
		byOrigin[k] = acc.finalize()
	}
	byRepo := make(map[string]EconomicsSummary, len(byRepoAcc))
	for k, acc := range byRepoAcc {
		byRepo[k] = acc.finalize()
	}
	var byKind map[string]EconomicsSummary
	if len(byKindAcc) > 0 {
		byKind = make(map[string]EconomicsSummary, len(byKindAcc))
		for k, acc := range byKindAcc {
			byKind[k] = acc.finalize()
		}
	}

	return EconomicsRollup{
		EconomicsSummary: total.finalize(),
		ByOrigin:         byOrigin,
		ByRepo:           byRepo,
		ByWorkOrderKind:  byKind,
	}
}
