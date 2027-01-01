package metrics

import (
	"context"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/converge"
)

func float64Ptr(v float64) *float64 {
	return &v
}

func validTestEconomicsRecord() RunEconomicsRecord {
	return RunEconomicsRecord{
		RunID:               "run-20261225-001",
		MissionID:           "mission-alpha-7",
		Team:                "platform-eng",
		Repo:                "acme/billing-api",
		Origin:              "factory",
		ArchiveMode:         ArchiveModeExploreThenRefine,
		Outcome:             RunOutcomeMerged,
		Attempts:            2,
		LLMCostUSD:          1.25,
		PromptCacheHitRatio: float64Ptr(0.75),
		SandboxComputeUSD:   0.35,
		PreviewComputeUSD:   0.15,
		CIRunnerMinutes:     4.5,
		WallClockSec:        180.2,
		HumanReviewTouches:  1,
		RevertedWithin7d:    false,
		Traceparent:         "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		CompletedAt:         time.Date(2026, 12, 25, 14, 30, 0, 0, time.UTC),
	}
}

func TestRunEconomicsRecord_EncodeRoundTripAndClosedKeys(t *testing.T) {
	rec := validTestEconomicsRecord()
	rec.CompletedAt = rec.CompletedAt.In(time.FixedZone("EST", -5*3600))

	data, err := EncodeRunEconomicsJSON(rec)
	if err != nil {
		t.Fatalf("EncodeRunEconomicsJSON unexpected error: %v", err)
	}

	var decoded RunEconomicsRecord
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("json.Unmarshal into RunEconomicsRecord failed: %v", err)
	}
	if decoded.RunID != rec.RunID || decoded.MissionID != rec.MissionID || decoded.Repo != rec.Repo {
		t.Fatalf("round-trip mismatch: got %+v, want %+v", decoded, rec)
	}
	if decoded.PromptCacheHitRatio == nil || *decoded.PromptCacheHitRatio != 0.75 {
		t.Fatalf("expected cache ratio 0.75, got %v", decoded.PromptCacheHitRatio)
	}
	if !decoded.CompletedAt.Equal(rec.CompletedAt) || decoded.CompletedAt.Location() != time.UTC {
		t.Fatalf("expected UTC normalized CompletedAt, got %v (%v)", decoded.CompletedAt, decoded.CompletedAt.Location())
	}

	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("json.Unmarshal into map failed: %v", err)
	}
	allowedKeys := map[string]struct{}{
		"run_id":                 {},
		"mission_id":             {},
		"team":                   {},
		"repo":                   {},
		"origin":                 {},
		"archive_mode":           {},
		"outcome":                {},
		"attempts":               {},
		"llm_cost_usd":           {},
		"prompt_cache_hit_ratio": {},
		"sandbox_compute_usd":    {},
		"preview_compute_usd":    {},
		"ci_runner_minutes":      {},
		"wall_clock_sec":         {},
		"human_review_touches":   {},
		"reverted_within_7d":     {},
		"traceparent":            {},
		"completed_at":           {},
	}
	if len(raw) != len(allowedKeys) {
		t.Fatalf("expected exactly %d keys, got %d: %v", len(allowedKeys), len(raw), raw)
	}
	for k := range raw {
		if _, ok := allowedKeys[k]; !ok {
			t.Fatalf("unexpected JSON key %q", k)
		}
	}
	for _, forbidden := range []string{"prompt", "diff", "summary", "body", "description"} {
		if _, exists := raw[forbidden]; exists {
			t.Fatalf("forbidden free-text key %q present in JSON", forbidden)
		}
	}

	// Verify nil vs &0.0 encoding distinction.
	nilRec := validTestEconomicsRecord()
	nilRec.PromptCacheHitRatio = nil
	nilData, err := EncodeRunEconomicsJSON(nilRec)
	if err != nil {
		t.Fatalf("EncodeRunEconomicsJSON nil cache ratio error: %v", err)
	}
	var nilMap map[string]any
	if err := json.Unmarshal(nilData, &nilMap); err != nil {
		t.Fatalf("unmarshal nil cache record: %v", err)
	}
	if _, exists := nilMap["prompt_cache_hit_ratio"]; exists {
		t.Fatalf("expected prompt_cache_hit_ratio to be omitted when nil")
	}

	zeroRec := validTestEconomicsRecord()
	zeroRec.PromptCacheHitRatio = float64Ptr(0.0)
	zeroData, err := EncodeRunEconomicsJSON(zeroRec)
	if err != nil {
		t.Fatalf("EncodeRunEconomicsJSON zero cache ratio error: %v", err)
	}
	var zeroMap map[string]any
	if err := json.Unmarshal(zeroData, &zeroMap); err != nil {
		t.Fatalf("unmarshal zero cache record: %v", err)
	}
	v, exists := zeroMap["prompt_cache_hit_ratio"]
	if !exists || v != float64(0) {
		t.Fatalf("expected prompt_cache_hit_ratio=0 when &0.0, got exists=%v val=%v", exists, v)
	}
}

func TestValidateRunEconomicsRecord_DLPFailClosed(t *testing.T) {
	secret := "sk-TESTONLYNOTREALSECRET1234567890"
	email := "alice@example.org"
	ssn := "123-45-6789"

	cases := []struct {
		name   string
		mutate func(*RunEconomicsRecord)
		leak   string
		code   string
	}{
		{"secret in run_id", func(r *RunEconomicsRecord) { r.RunID = secret }, secret, "secret_token_pattern"},
		{"secret in mission_id", func(r *RunEconomicsRecord) { r.MissionID = secret }, secret, "secret_token_pattern"},
		{"email in team", func(r *RunEconomicsRecord) { r.Team = email }, email, "pii_email_pattern"},
		{"ssn in repo", func(r *RunEconomicsRecord) { r.Repo = "acme/" + ssn }, ssn, "phi_ssn_pattern"},
		{"secret in origin", func(r *RunEconomicsRecord) { r.Origin = secret }, secret, "secret_token_pattern"},
		{"secret in archive_mode", func(r *RunEconomicsRecord) { r.ArchiveMode = secret }, secret, "secret_token_pattern"},
		{"secret in outcome", func(r *RunEconomicsRecord) { r.Outcome = secret }, secret, "secret_token_pattern"},
		{"secret in traceparent", func(r *RunEconomicsRecord) { r.Traceparent = secret }, secret, "secret_token_pattern"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := validTestEconomicsRecord()
			tc.mutate(&rec)
			err := ValidateRunEconomicsRecord(rec)
			if err == nil {
				t.Fatalf("expected DLP error for %s, got nil", tc.name)
			}
			if !strings.Contains(err.Error(), tc.code) {
				t.Fatalf("expected rule code %q in error %q", tc.code, err.Error())
			}
			if strings.Contains(err.Error(), tc.leak) {
				t.Fatalf("error message leaked raw sensitive value: %q", err.Error())
			}
			if _, encErr := EncodeRunEconomicsJSON(rec); encErr == nil {
				t.Fatalf("expected EncodeRunEconomicsJSON to reject unvalidated DLP hit for %s", tc.name)
			}
		})
	}
}

func TestValidateRunEconomicsRecord_Rejections(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*RunEconomicsRecord)
	}{
		{"missing run_id", func(r *RunEconomicsRecord) { r.RunID = "   " }},
		{"missing repo", func(r *RunEconomicsRecord) { r.Repo = "" }},
		{"zero completed_at", func(r *RunEconomicsRecord) { r.CompletedAt = time.Time{} }},
		{"invalid origin", func(r *RunEconomicsRecord) { r.Origin = "manual" }},
		{"invalid archive_mode", func(r *RunEconomicsRecord) { r.ArchiveMode = "tree_search" }},
		{"invalid outcome", func(r *RunEconomicsRecord) { r.Outcome = "UNKNOWN" }},
		{"negative attempts", func(r *RunEconomicsRecord) { r.Attempts = -1 }},
		{"negative human touches", func(r *RunEconomicsRecord) { r.HumanReviewTouches = -2 }},
		{"negative llm cost", func(r *RunEconomicsRecord) { r.LLMCostUSD = -0.01 }},
		{"NaN llm cost", func(r *RunEconomicsRecord) { r.LLMCostUSD = math.NaN() }},
		{"Inf sandbox cost", func(r *RunEconomicsRecord) { r.SandboxComputeUSD = math.Inf(1) }},
		{"neg Inf preview cost", func(r *RunEconomicsRecord) { r.PreviewComputeUSD = math.Inf(-1) }},
		{"negative ci minutes", func(r *RunEconomicsRecord) { r.CIRunnerMinutes = -1 }},
		{"NaN wall clock", func(r *RunEconomicsRecord) { r.WallClockSec = math.NaN() }},
		{"cache ratio below 0", func(r *RunEconomicsRecord) { r.PromptCacheHitRatio = float64Ptr(-0.001) }},
		{"cache ratio above 1", func(r *RunEconomicsRecord) { r.PromptCacheHitRatio = float64Ptr(1.001) }},
		{"cache ratio NaN", func(r *RunEconomicsRecord) { r.PromptCacheHitRatio = float64Ptr(math.NaN()) }},
		{"cache ratio Inf", func(r *RunEconomicsRecord) { r.PromptCacheHitRatio = float64Ptr(math.Inf(1)) }},
		{"traceparent wrong version", func(r *RunEconomicsRecord) { r.Traceparent = "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01" }},
		{"traceparent uppercase hex", func(r *RunEconomicsRecord) { r.Traceparent = "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01" }},
		{"traceparent short trace id", func(r *RunEconomicsRecord) { r.Traceparent = "00-4bf92f3577b34da6-00f067aa0ba902b7-01" }},
		{"traceparent all-zero trace id", func(r *RunEconomicsRecord) { r.Traceparent = "00-00000000000000000000000000000000-00f067aa0ba902b7-01" }},
		{"traceparent all-zero span id", func(r *RunEconomicsRecord) { r.Traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01" }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := validTestEconomicsRecord()
			tc.mutate(&rec)
			if err := ValidateRunEconomicsRecord(rec); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}

	// Ensure all allowed archive modes, origins, and outcomes validate cleanly.
	for _, orig := range []string{"factory", "external"} {
		for _, mode := range []string{ArchiveModeUnspecified, ArchiveModeLinear, ArchiveModeExploreThenRefine, ArchiveModeCriterionRepair} {
			for _, outcome := range []string{RunOutcomeMerged, RunOutcomeEscalated, RunOutcomeFailed, RunOutcomeCancelled, RunOutcomeNoop, RunOutcomeShadowEvaluated} {
				rec := validTestEconomicsRecord()
				rec.Origin = orig
				rec.ArchiveMode = mode
				rec.Outcome = outcome
				rec.Traceparent = ""
				rec.PromptCacheHitRatio = nil
				if err := ValidateRunEconomicsRecord(rec); err != nil {
					t.Fatalf("expected valid combo (%s, %s, %s), got error: %v", orig, mode, outcome, err)
				}
			}
		}
	}
}

func TestEconomicsBaggage_RoundTripAndInjectionRejection(t *testing.T) {
	header, err := FormatEconomicsBaggage("run-123:abc", "mission_456.v1")
	if err != nil {
		t.Fatalf("FormatEconomicsBaggage unexpected error: %v", err)
	}
	if header != "converge_run_id=run-123:abc,converge_mission_id=mission_456.v1" {
		t.Fatalf("unexpected header: %q", header)
	}
	gotRun, gotMission := ParseEconomicsBaggage("other=val;prop=1, " + header + ", trailing=x")
	if gotRun != "run-123:abc" || gotMission != "mission_456.v1" {
		t.Fatalf("ParseEconomicsBaggage got (%q, %q)", gotRun, gotMission)
	}

	// Single-key and empty formatting.
	if h, err := FormatEconomicsBaggage("run-only", ""); err != nil || h != "converge_run_id=run-only" {
		t.Fatalf("expected run-only baggage, got (%q, %v)", h, err)
	}
	if h, err := FormatEconomicsBaggage("", "m-only"); err != nil || h != "converge_mission_id=m-only" {
		t.Fatalf("expected mission-only baggage, got (%q, %v)", h, err)
	}
	if h, err := FormatEconomicsBaggage("", ""); err != nil || h != "" {
		t.Fatalf("expected empty baggage, got (%q, %v)", h, err)
	}

	// Injection rejections on format.
	badInputs := []string{
		"run,converge_mission_id=evil",
		"run;prop=1",
		"run=extra",
		"run with space",
		"run\twith\ttab",
		"run\r\nX-Injected: 1",
		"run\nnext",
		"run\x00null",
		"run/slash",
		`run\backslash`,
		"sk-TESTONLYNOTREALSECRET123456",
		strings.Repeat("a", maxEconomicsIDLen+1),
	}
	for _, bad := range badInputs {
		if _, err := FormatEconomicsBaggage(bad, "m-1"); err == nil {
			t.Fatalf("expected FormatEconomicsBaggage to reject bad runID %q", bad)
		}
		if _, err := FormatEconomicsBaggage("r-1", bad); err == nil {
			t.Fatalf("expected FormatEconomicsBaggage to reject bad missionID %q", bad)
		}
	}

	// Injection rejections on parse.
	if r, m := ParseEconomicsBaggage("converge_run_id=ok\r\nX-Evil: 1,converge_mission_id=m1"); r != "" || m != "" {
		t.Fatalf("expected CRLF header to be rejected completely, got (%q, %q)", r, m)
	}
	if r, m := ParseEconomicsBaggage("converge_run_id=bad=val,converge_mission_id=ok-m;meta=1"); r != "" || m != "ok-m" {
		t.Fatalf("expected bad value skipped and valid kept, got (%q, %q)", r, m)
	}
	// First valid occurrence wins.
	if r, m := ParseEconomicsBaggage("converge_run_id=first,converge_run_id=second,converge_mission_id=m1"); r != "first" || m != "m1" {
		t.Fatalf("expected first valid key to win, got (%q, %q)", r, m)
	}
}

func TestRunEconomicsObjectKey(t *testing.T) {
	ts := time.Date(2026, 12, 25, 23, 59, 0, 0, time.FixedZone("PST", -8*3600))
	key, err := RunEconomicsObjectKey(ts, "run-abc_123")
	if err != nil {
		t.Fatalf("RunEconomicsObjectKey unexpected error: %v", err)
	}
	// UTC date rolls over to 2026-12-26.
	if key != "economics/2026-12-26/run-abc_123.json" {
		t.Fatalf("unexpected object key: %q", key)
	}

	if _, err := RunEconomicsObjectKey(time.Time{}, "run-1"); err == nil {
		t.Fatal("expected error for zero timestamp")
	}
	for _, bad := range []string{"", " ", ".", "..", "../evil", "a/../b", "a/b", `a\b`, "a..b", "run\r\n1", "sk-TESTONLYNOTREALSECRET123456"} {
		if _, err := RunEconomicsObjectKey(ts, bad); err == nil {
			t.Fatalf("expected RunEconomicsObjectKey to reject %q", bad)
		}
	}
}

func TestAggregateRunEconomics(t *testing.T) {
	// Empty input.
	empty := AggregateRunEconomics(nil)
	if empty.RunCount != 0 || empty.MergedCount != 0 || empty.CostPerMergedRunUSD != nil || empty.AvgPromptCacheHitRatio != nil {
		t.Fatalf("unexpected empty rollup: %+v", empty)
	}
	if empty.ByOrigin == nil || empty.ByRepo == nil {
		t.Fatal("expected non-nil empty maps in rollup")
	}

	// Zero-merged case with nil vs &0.0 cache ratios.
	zeroMerged := []RunEconomicsRecord{
		{
			RunID:               "r1",
			Repo:                "acme/svc-a",
			Origin:              "factory",
			ArchiveMode:         ArchiveModeLinear,
			Outcome:             RunOutcomeFailed,
			LLMCostUSD:          2.0,
			PromptCacheHitRatio: nil, // unavailable
			SandboxComputeUSD:   0.5,
			PreviewComputeUSD:   0.0,
			HumanReviewTouches:  1,
		},
		{
			RunID:               "r2",
			Repo:                "acme/svc-a",
			Origin:              "external",
			ArchiveMode:         ArchiveModeUnspecified,
			Outcome:             RunOutcomeEscalated,
			LLMCostUSD:          1.0,
			PromptCacheHitRatio: float64Ptr(0.0), // measured zero
			SandboxComputeUSD:   0.25,
			PreviewComputeUSD:   0.25,
			HumanReviewTouches:  0,
		},
	}
	zmRollup := AggregateRunEconomics(zeroMerged)
	if zmRollup.CostPerMergedRunUSD != nil {
		t.Fatalf("expected nil CostPerMergedRunUSD when MergedCount==0, got %v", *zmRollup.CostPerMergedRunUSD)
	}
	if zmRollup.CacheMeasuredCount != 1 || zmRollup.AvgPromptCacheHitRatio == nil || *zmRollup.AvgPromptCacheHitRatio != 0.0 {
		t.Fatalf("expected measured avg cache ratio 0.0 across 1 record, got count=%d avg=%v", zmRollup.CacheMeasuredCount, zmRollup.AvgPromptCacheHitRatio)
	}
	if zmRollup.RevertRate != 0 {
		t.Fatalf("expected RevertRate 0 when MergedCount==0, got %v", zmRollup.RevertRate)
	}
	if math.Abs(zmRollup.HumanTouchRate-0.5) > 1e-9 {
		t.Fatalf("expected HumanTouchRate 0.5, got %v", zmRollup.HumanTouchRate)
	}

	// Mixed multi-origin / multi-repo aggregation.
	records := []RunEconomicsRecord{
		{
			RunID:               "r1",
			Repo:                "acme/svc-a",
			Origin:              "factory",
			Outcome:             RunOutcomeMerged,
			LLMCostUSD:          1.0,
			PromptCacheHitRatio: float64Ptr(0.0), // measured zero counts in average
			SandboxComputeUSD:   0.5,
			PreviewComputeUSD:   0.5,
			CIRunnerMinutes:     3.0,
			WallClockSec:        60.0,
			HumanReviewTouches:  0,
			RevertedWithin7d:    true,
		},
		{
			RunID:               "r2",
			Repo:                "acme/svc-a",
			Origin:              "factory",
			Outcome:             RunOutcomeMerged,
			LLMCostUSD:          3.0,
			PromptCacheHitRatio: float64Ptr(0.8),
			SandboxComputeUSD:   0.5,
			PreviewComputeUSD:   0.5,
			CIRunnerMinutes:     5.0,
			WallClockSec:        120.0,
			HumanReviewTouches:  2,
			RevertedWithin7d:    false,
		},
		{
			RunID:               "r3",
			Repo:                "acme/svc-b",
			Origin:              "external",
			Outcome:             RunOutcomeFailed,
			LLMCostUSD:          2.0,
			PromptCacheHitRatio: nil, // excluded from average
			SandboxComputeUSD:   1.0,
			PreviewComputeUSD:   1.0,
			CIRunnerMinutes:     2.0,
			WallClockSec:        40.0,
			HumanReviewTouches:  1,
			RevertedWithin7d:    false,
		},
	}

	rollup := AggregateRunEconomics(records)
	if rollup.RunCount != 3 || rollup.MergedCount != 2 {
		t.Fatalf("unexpected counts: %+v", rollup)
	}
	assertApprox(t, "TotalLLMCostUSD", rollup.TotalLLMCostUSD, 6.0)
	assertApprox(t, "TotalSandboxComputeUSD", rollup.TotalSandboxComputeUSD, 2.0)
	assertApprox(t, "TotalPreviewComputeUSD", rollup.TotalPreviewComputeUSD, 2.0)
	assertApprox(t, "TotalCombinedCostUSD", rollup.TotalCombinedCostUSD, 10.0)
	assertApprox(t, "TotalCIRunnerMinutes", rollup.TotalCIRunnerMinutes, 10.0)
	assertApprox(t, "TotalWallClockSec", rollup.TotalWallClockSec, 220.0)
	if rollup.CostPerMergedRunUSD == nil {
		t.Fatal("expected non-nil CostPerMergedRunUSD")
	}
	assertApprox(t, "CostPerMergedRunUSD", *rollup.CostPerMergedRunUSD, 5.0)
	if rollup.CacheMeasuredCount != 2 || rollup.AvgPromptCacheHitRatio == nil {
		t.Fatalf("expected 2 measured cache records, got %d (%v)", rollup.CacheMeasuredCount, rollup.AvgPromptCacheHitRatio)
	}
	assertApprox(t, "AvgPromptCacheHitRatio", *rollup.AvgPromptCacheHitRatio, 0.4)
	assertApprox(t, "RevertRate", rollup.RevertRate, 0.5)
	assertApprox(t, "HumanTouchRate", rollup.HumanTouchRate, 2.0/3.0)
	if rollup.TotalHumanReviewTouches != 3 {
		t.Fatalf("expected TotalHumanReviewTouches=3, got %d", rollup.TotalHumanReviewTouches)
	}

	// Verify origin partitions.
	fac := rollup.ByOrigin["factory"]
	if fac.RunCount != 2 || fac.MergedCount != 2 || fac.CostPerMergedRunUSD == nil {
		t.Fatalf("unexpected factory partition: %+v", fac)
	}
	assertApprox(t, "factory.TotalCombinedCostUSD", fac.TotalCombinedCostUSD, 6.0)
	assertApprox(t, "factory.CostPerMergedRunUSD", *fac.CostPerMergedRunUSD, 3.0)

	ext := rollup.ByOrigin["external"]
	if ext.RunCount != 1 || ext.MergedCount != 0 || ext.CostPerMergedRunUSD != nil || ext.AvgPromptCacheHitRatio != nil {
		t.Fatalf("unexpected external partition: %+v", ext)
	}
	assertApprox(t, "external.TotalCombinedCostUSD", ext.TotalCombinedCostUSD, 4.0)

	// Verify repo partitions.
	svcA := rollup.ByRepo["acme/svc-a"]
	if svcA.RunCount != 2 || svcA.MergedCount != 2 {
		t.Fatalf("unexpected svc-a partition: %+v", svcA)
	}
	svcB := rollup.ByRepo["acme/svc-b"]
	if svcB.RunCount != 1 || svcB.MergedCount != 0 {
		t.Fatalf("unexpected svc-b partition: %+v", svcB)
	}
}

func TestRunEconomicsRecord_WorkOrderKindValidationAndRollup(t *testing.T) {
	// All 9 valid WorkOrderKind values (unspecified + 8 defined) pass validation.
	validKinds := []converge.WorkOrderKind{
		converge.WorkOrderKindUnspecified,
		converge.WorkOrderKindCVEFix,
		converge.WorkOrderKindDependencyFix,
		converge.WorkOrderKindFleetBump,
		converge.WorkOrderKindTicket,
		converge.WorkOrderKindContractPropagation,
		converge.WorkOrderKindAlertRepro,
		converge.WorkOrderKindReviewFixup,
		converge.WorkOrderKindFlakeQuarantine,
	}
	for _, k := range validKinds {
		rec := validTestEconomicsRecord()
		rec.WorkOrderKind = string(k)
		if err := ValidateRunEconomicsRecord(rec); err != nil {
			t.Fatalf("expected valid work_order_kind %q, got error: %v", k, err)
		}
	}

	// Invalid work_order_kind rejected.
	badKind := validTestEconomicsRecord()
	badKind.WorkOrderKind = "unknown_kind"
	if err := ValidateRunEconomicsRecord(badKind); err == nil || !strings.Contains(err.Error(), "invalid work_order_kind") {
		t.Fatalf("expected invalid work_order_kind error, got %v", err)
	}

	// DLP rejection on work_order_kind fails closed without leaking raw secret.
	secret := "sk-TESTONLYNOTREALSECRET1234567890"
	dlpKind := validTestEconomicsRecord()
	dlpKind.WorkOrderKind = secret
	if err := ValidateRunEconomicsRecord(dlpKind); err == nil || !strings.Contains(err.Error(), "secret_token_pattern") || strings.Contains(err.Error(), secret) {
		t.Fatalf("expected DLP rule code without leaking secret, got %v", err)
	}

	// Origin remains strictly binary (factory | external).
	for _, badOrigin := range []string{"alert_repro", "review_fixup", "flake_quarantine"} {
		rec := validTestEconomicsRecord()
		rec.Origin = badOrigin
		if err := ValidateRunEconomicsRecord(rec); err == nil || !strings.Contains(err.Error(), "invalid origin") {
			t.Fatalf("expected origin=%q rejected, got %v", badOrigin, err)
		}
	}

	// ByWorkOrderKind aggregation skips empty WorkOrderKind and partitions non-empty values.
	r1 := validTestEconomicsRecord()
	r1.RunID = "r-kind-1"
	r1.WorkOrderKind = string(converge.WorkOrderKindAlertRepro)
	r1.Outcome = RunOutcomeEscalated
	r2 := validTestEconomicsRecord()
	r2.RunID = "r-kind-2"
	r2.WorkOrderKind = string(converge.WorkOrderKindAlertRepro)
	r2.Outcome = RunOutcomeMerged
	r3 := validTestEconomicsRecord()
	r3.RunID = "r-kind-3"
	r3.WorkOrderKind = string(converge.WorkOrderKindCVEFix)
	r4 := validTestEconomicsRecord()
	r4.RunID = "r-kind-4"
	r4.WorkOrderKind = ""

	rollup := AggregateRunEconomics([]RunEconomicsRecord{r1, r2, r3, r4})
	if len(rollup.ByWorkOrderKind) != 2 {
		t.Fatalf("expected 2 work_order_kind buckets, got %+v", rollup.ByWorkOrderKind)
	}
	if rollup.ByWorkOrderKind[string(converge.WorkOrderKindAlertRepro)].RunCount != 2 {
		t.Fatalf("unexpected alert_repro count: %+v", rollup.ByWorkOrderKind[string(converge.WorkOrderKindAlertRepro)])
	}
	if rollup.ByWorkOrderKind[string(converge.WorkOrderKindCVEFix)].RunCount != 1 {
		t.Fatalf("unexpected cve_fix count: %+v", rollup.ByWorkOrderKind[string(converge.WorkOrderKindCVEFix)])
	}

	// MemoryEconomicsStore WorkOrderKind filter.
	store := NewMemoryEconomicsStore()
	ctx := context.Background()
	for _, r := range []RunEconomicsRecord{r1, r2, r3, r4} {
		if err := store.WriteRunEconomics(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	filtered, skipped, err := store.ListRunEconomics(ctx, EconomicsQuery{
		StartDate:     r1.CompletedAt,
		EndDate:       r1.CompletedAt,
		WorkOrderKind: string(converge.WorkOrderKindAlertRepro),
	})
	if err != nil || skipped != 0 || len(filtered) != 2 {
		t.Fatalf("filtered WorkOrderKind query got len=%d skipped=%d err=%v, want len=2", len(filtered), skipped, err)
	}
}

func assertApprox(t *testing.T, name string, got, want float64) {
	t.Helper()
	if math.Abs(got-want) > 1e-9 {
		t.Fatalf("%s: got %v, want %v", name, got, want)
	}
}
