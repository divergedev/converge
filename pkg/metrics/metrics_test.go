package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRegistry_MetricsAndHTTP(t *testing.T) {
	reg := NewRegistry()

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			reg.IncRunOutcome("MERGED")
			reg.IncAutoMergeDenial(`quote"line\nbreak`)
			reg.IncVCSRequest("gitlab", "200")
			reg.IncEgressRequest("200")
			reg.AddTokens("input", 150)
			reg.AddTokens("cache_read", 120)
		}()
	}
	wg.Wait()

	// Reject non-GET with 405.
	postRec := httptest.NewRecorder()
	reg.ServeHTTP(postRec, httptest.NewRequest(http.MethodPost, "/metrics", nil))
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST /metrics, got %d", postRec.Code)
	}

	getRec := httptest.NewRecorder()
	reg.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if getRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for GET /metrics, got %d", getRec.Code)
	}
	if ct := getRec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
		t.Fatalf("unexpected Content-Type: %q", ct)
	}

	body := getRec.Body.String()
	for _, want := range []string{
		`converge_runs_total{outcome="MERGED"} 10`,
		`converge_automerge_denials_total{reason="quote\"line\\nbreak"} 10`,
		`converge_vcs_requests_total{provider="gitlab",status="200"} 10`,
		`converge_egress_requests_total{status="200"} 10`,
		`converge_llm_tokens_total{kind="input"} 1500`,
		`converge_llm_tokens_total{kind="cache_read"} 1200`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing line %q in metrics output:\n%s", want, body)
		}
	}
}

func TestRegistry_SandboxJanitorAndPreviewMetrics(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	reg := NewRegistry()
	reg.Now = func() time.Time { return now }

	reg.IncSandboxRun("ok")
	reg.IncSandboxRun("failed")
	reg.ObserveSandboxDuration(-5)
	reg.ObserveSandboxDuration(25)
	reg.ObserveSandboxDuration(2000)

	reg.IncJanitorSweep("stale_previews", "ok", 3)
	now = now.Add(-10 * time.Second)
	reg.IncJanitorSweep("stale_previews", "ok", 0)
	now = now.Add(70 * time.Second)
	reg.IncJanitorSweep("stale_previews", "error", 0)
	reg.IncPreviewAction("ensure", "quota_exceeded")

	body := reg.Render()
	for _, want := range []string{
		`converge_sandbox_runs_total{outcome="ok"} 1`,
		`converge_sandbox_runs_total{outcome="failed"} 1`,
		`converge_sandbox_duration_seconds_bucket{le="10"} 1`,
		`converge_sandbox_duration_seconds_bucket{le="30"} 2`,
		`converge_sandbox_duration_seconds_bucket{le="1800"} 2`,
		`converge_sandbox_duration_seconds_bucket{le="+Inf"} 3`,
		`converge_sandbox_duration_seconds_sum 2025`,
		`converge_sandbox_duration_seconds_count 3`,
		`converge_janitor_sweeps_total{sweep="stale_previews",outcome="ok"} 2`,
		`converge_janitor_sweeps_total{sweep="stale_previews",outcome="error"} 1`,
		`converge_janitor_cleaned_total{sweep="stale_previews"} 3`,
		`converge_janitor_last_success_timestamp_seconds{sweep="stale_previews"} 1700000000`,
		`converge_preview_actions_total{action="ensure",outcome="quota_exceeded"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing line %q in metrics output:\n%s", want, body)
		}
	}
}

func TestRegistry_GraphMetricsAndDynamicAge(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	now := t0.Add(-5 * time.Second)
	reg := NewRegistry()
	reg.Now = func() time.Time { return now }

	// Zero timestamp is a no-op.
	reg.SetGraphSnapshotGeneratedAt(time.Time{})
	if body := reg.Render(); strings.Contains(body, "\nconverge_graph_cache_age_seconds ") {
		t.Fatalf("expected no age sample for zero timestamp, got:\n%s", body)
	}

	// Negative clock skew clamps to 0.
	reg.SetGraphSnapshotGeneratedAt(t0)
	if body := reg.Render(); !strings.Contains(body, "converge_graph_cache_age_seconds 0\n") {
		t.Fatalf("expected clamped age 0, got:\n%s", body)
	}

	// Advances dynamically as clock advances.
	now = t0.Add(2 * time.Minute)
	if body := reg.Render(); !strings.Contains(body, "converge_graph_cache_age_seconds 120\n") {
		t.Fatalf("expected dynamic age 120, got:\n%s", body)
	}
	now = t0.Add(62 * time.Minute)
	if body := reg.Render(); !strings.Contains(body, "converge_graph_cache_age_seconds 3720\n") {
		t.Fatalf("expected dynamic age 3720, got:\n%s", body)
	}

	// Explicit static age override clears dynamic timestamp.
	reg.SetGraphCacheAge(42)
	now = t0.Add(2 * time.Hour)
	reg.IncGraphCacheRefresh("updated")
	reg.IncGraphSliceTruncated()
	reg.IncGraphContextMissing("graph_slice")
	body := reg.Render()
	for _, want := range []string{
		"converge_graph_cache_age_seconds 42\n",
		`converge_graph_cache_refresh_total{result="updated"} 1`,
		`converge_graph_slice_truncated_total 1`,
		`converge_graph_context_missing_total{source="graph_slice"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing line %q in metrics output:\n%s", want, body)
		}
	}
}

func TestRegistry_ExternalAdoptionAndVerifierMetrics(t *testing.T) {
	reg := NewRegistry()
	reg.IncExternalShadowDecision("would_auto_merge")
	reg.IncExternalShadowDecision("would_escalate")
	reg.IncExternalShadowCalibration("tp")
	reg.IncVerifierOutcome("depsdev", "proven")
	reg.IncVerifierOutcome("sbomdiff", "failed")
	reg.ObserveVerifierDuration(-1)
	reg.ObserveVerifierDuration(0.4)
	reg.ObserveVerifierDuration(90)

	body := reg.Render()
	for _, want := range []string{
		`converge_external_shadow_decisions_total{outcome="would_auto_merge"} 1`,
		`converge_external_shadow_decisions_total{outcome="would_escalate"} 1`,
		`converge_external_shadow_calibration_total{classification="tp"} 1`,
		`converge_verifier_outcomes_total{verifier="depsdev",outcome="proven"} 1`,
		`converge_verifier_outcomes_total{verifier="sbomdiff",outcome="failed"} 1`,
		`converge_verifier_duration_seconds_bucket{le="0.05"} 1`,
		`converge_verifier_duration_seconds_bucket{le="0.5"} 2`,
		`converge_verifier_duration_seconds_bucket{le="+Inf"} 3`,
		`converge_verifier_duration_seconds_sum 90.4`,
		`converge_verifier_duration_seconds_count 3`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing line %q in metrics output:\n%s", want, body)
		}
	}
}
