package metrics

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/divergedev/converge/pkg/converge"
)

var sandboxDurationBounds = []float64{10, 30, 60, 120, 300, 600, 1200, 1800}
var verifierDurationBounds = []float64{0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60}

// Registry maintains thread-safe counters, gauges, and histograms exported in Prometheus text exposition format.
type Registry struct {
	Now func() time.Time

	mu                        sync.Mutex
	runOutcomes               map[string]int64
	autoMergeDenials          map[string]int64
	vcsRequests               map[string]int64
	egressRequests            map[string]int64
	llmTokens                 map[string]int64
	sandboxRuns               map[string]int64
	sandboxDurationBuckets    []int64
	sandboxDurationSum        float64
	sandboxDurationCount      int64
	janitorSweeps             map[string]int64
	janitorCleaned            map[string]int64
	janitorLastSuccess        map[string]float64
	previewActions            map[string]int64
	graphCacheAgeSeconds      float64
	graphCacheAgeSet          bool
	graphSnapshotGeneratedAt  time.Time
	graphCacheRefresh         map[string]int64
	graphSliceTruncated       int64
	graphContextMissing       map[string]int64
	externalShadowDecisions   map[string]int64
	externalShadowCalibration map[string]int64
	verifierOutcomes          map[string]int64
	verifierDurationBuckets   []int64
	verifierDurationSum       float64
	verifierDurationCount     int64
	remoteRPCRequests         map[string]int64
	pushDispatched            map[string]int64
	extModuleRequests         map[string]int64
	externalRuns              map[string]int64
	externalEscalatedRepos    map[string]float64
	externalTriageLastSuccess float64
	digestDeliveries          map[string]int64
	alertResolutions          map[string]int64
}

// NewRegistry creates an initialized Prometheus metrics Registry.
func NewRegistry() *Registry {
	return &Registry{
		runOutcomes:               make(map[string]int64),
		autoMergeDenials:          make(map[string]int64),
		vcsRequests:               make(map[string]int64),
		egressRequests:            make(map[string]int64),
		llmTokens:                 make(map[string]int64),
		sandboxRuns:               make(map[string]int64),
		sandboxDurationBuckets:    make([]int64, len(sandboxDurationBounds)),
		janitorSweeps:             make(map[string]int64),
		janitorCleaned:            make(map[string]int64),
		janitorLastSuccess:        make(map[string]float64),
		previewActions:            make(map[string]int64),
		graphCacheRefresh:         make(map[string]int64),
		graphContextMissing:       make(map[string]int64),
		externalShadowDecisions:   make(map[string]int64),
		externalShadowCalibration: make(map[string]int64),
		verifierOutcomes:          make(map[string]int64),
		verifierDurationBuckets:   make([]int64, len(verifierDurationBounds)),
		remoteRPCRequests:         make(map[string]int64),
		pushDispatched:            make(map[string]int64),
		extModuleRequests:         make(map[string]int64),
		externalRuns:              make(map[string]int64),
		externalEscalatedRepos:    make(map[string]float64),
		digestDeliveries:          make(map[string]int64),
		alertResolutions:          make(map[string]int64),
	}
}

func (r *Registry) currentTime() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// IncRunOutcome increments converge_runs_total{outcome="..."}.
func (r *Registry) IncRunOutcome(outcome string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.runOutcomes[outcome]++
}

// IncAutoMergeDenial increments converge_automerge_denials_total{reason="..."}.
func (r *Registry) IncAutoMergeDenial(reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.autoMergeDenials[reason]++
}

// IncVCSRequest increments converge_vcs_requests_total{provider="...",status="..."}.
func (r *Registry) IncVCSRequest(provider, status string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := provider + "\x00" + status
	r.vcsRequests[key]++
}

// IncEgressRequest increments converge_egress_requests_total{status="..."}.
func (r *Registry) IncEgressRequest(status string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.egressRequests[status]++
}

// AddTokens adds count to converge_llm_tokens_total{kind="..."}.
func (r *Registry) AddTokens(kind string, count int64) {
	if count <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.llmTokens[kind] += count
}

// IncSandboxRun increments converge_sandbox_runs_total{outcome="..."}.
func (r *Registry) IncSandboxRun(outcome string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sandboxRuns[outcome]++
}

// ObserveSandboxDuration records a sandbox execution duration in converge_sandbox_duration_seconds.
func (r *Registry) ObserveSandboxDuration(seconds float64) {
	if seconds < 0 {
		seconds = 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.sandboxDurationBuckets) != len(sandboxDurationBounds) {
		r.sandboxDurationBuckets = make([]int64, len(sandboxDurationBounds))
	}
	for i, bound := range sandboxDurationBounds {
		if seconds <= bound {
			r.sandboxDurationBuckets[i]++
		}
	}
	r.sandboxDurationSum += seconds
	r.sandboxDurationCount++
}

// IncJanitorSweep records a janitor sweep execution, cleaned object count, and last-success timestamp.
func (r *Registry) IncJanitorSweep(sweep, outcome string, cleaned int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := sweep + "\x00" + outcome
	r.janitorSweeps[key]++
	if cleaned > 0 {
		r.janitorCleaned[sweep] += int64(cleaned)
	}
	if outcome == "ok" {
		if ts := float64(r.currentTime().UTC().Unix()); ts > r.janitorLastSuccess[sweep] {
			r.janitorLastSuccess[sweep] = ts
		}
	}
}

// IncPreviewAction increments converge_preview_actions_total{action="...",outcome="..."}.
func (r *Registry) IncPreviewAction(action, outcome string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := action + "\x00" + outcome
	r.previewActions[key]++
}

// SetGraphCacheAge records the current code graph snapshot age in seconds.
func (r *Registry) SetGraphCacheAge(seconds float64) {
	if seconds < 0 {
		seconds = 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.graphCacheAgeSeconds = seconds
	r.graphSnapshotGeneratedAt = time.Time{}
	r.graphCacheAgeSet = true
}

// SetGraphSnapshotGeneratedAt records the snapshot generation timestamp so
// converge_graph_cache_age_seconds advances dynamically on every scrape.
func (r *Registry) SetGraphSnapshotGeneratedAt(ts time.Time) {
	if ts.IsZero() {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.graphSnapshotGeneratedAt = ts.UTC()
	r.graphCacheAgeSet = true
}

// IncGraphCacheRefresh increments converge_graph_cache_refresh_total{result="..."}.
func (r *Registry) IncGraphCacheRefresh(result string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.graphCacheRefresh[result]++
}

// IncGraphSliceTruncated increments converge_graph_slice_truncated_total.
func (r *Registry) IncGraphSliceTruncated() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.graphSliceTruncated++
}

// IncGraphContextMissing increments converge_graph_context_missing_total{source="..."}.
func (r *Registry) IncGraphContextMissing(source string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.graphContextMissing[source]++
}

// IncExternalShadowDecision increments converge_external_shadow_decisions_total{outcome="..."}.
func (r *Registry) IncExternalShadowDecision(outcome string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.externalShadowDecisions[outcome]++
}

// IncExternalShadowCalibration increments converge_external_shadow_calibration_total{classification="..."}.
func (r *Registry) IncExternalShadowCalibration(classification string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.externalShadowCalibration[classification]++
}

// IncVerifierOutcome increments converge_verifier_outcomes_total{verifier="...",outcome="..."}.
func (r *Registry) IncVerifierOutcome(verifier, outcome string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := verifier + "\x00" + outcome
	r.verifierOutcomes[key]++
}

// ObserveVerifierDuration records a verifier execution duration in converge_verifier_duration_seconds.
func (r *Registry) ObserveVerifierDuration(seconds float64) {
	if seconds < 0 {
		seconds = 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.verifierDurationBuckets) != len(verifierDurationBounds) {
		r.verifierDurationBuckets = make([]int64, len(verifierDurationBounds))
	}
	for i, bound := range verifierDurationBounds {
		if seconds <= bound {
			r.verifierDurationBuckets[i]++
		}
	}
	r.verifierDurationSum += seconds
	r.verifierDurationCount++
}

// IncRemoteRPC increments converge_remote_rpc_requests_total{channel="...",method="..."}.
// Excludes delegated AGENT_OBO calls and health pings so WAU/PMF counts reflect intentional human traffic.
func (r *Registry) IncRemoteRPC(channel, method string) {
	ch := strings.TrimSpace(strings.ToLower(channel))
	m := strings.TrimSpace(method)
	if ch == "" || ch == "agent_obo" || m == "" || m == "/healthz" || m == "/readyz" || m == "/livez" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.remoteRPCRequests == nil {
		r.remoteRPCRequests = make(map[string]int64)
	}
	r.remoteRPCRequests[ch+"\x00"+m]++
}

// IncPushDispatched increments converge_remote_push_dispatched_total{kind="..."}.
func (r *Registry) IncPushDispatched(kind string) {
	k := strings.TrimSpace(strings.ToLower(kind))
	if k == "" {
		k = "unknown"
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pushDispatched == nil {
		r.pushDispatched = make(map[string]int64)
	}
	r.pushDispatched[k]++
}

// IncExtModuleRequest increments converge_remote_ext_requests_total{module_id="...",endpoint="..."}.
// Keeps endpoint distinct (slot vs screen vs action vs manifest) so intentional pulls can be measured independently.
func (r *Registry) IncExtModuleRequest(moduleID, endpoint string) {
	mod := strings.TrimSpace(strings.ToLower(moduleID))
	ep := strings.TrimSpace(strings.ToLower(endpoint))
	if mod == "" || ep == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.extModuleRequests == nil {
		r.extModuleRequests = make(map[string]int64)
	}
	r.extModuleRequests[mod+"\x00"+ep]++
}

// IncExternalRunOutcome increments converge_external_runs_total{outcome="...",reason="..."}
// using a bounded low-cardinality normalized reason token.
func (r *Registry) IncExternalRunOutcome(outcome, reason string) {
	out := strings.ToUpper(strings.TrimSpace(outcome))
	if out == "" {
		out = "UNKNOWN"
	}
	norm := converge.NormalizeEscalationReason(reason)
	if out == "MERGED" {
		norm = "allowed"
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.externalRuns[out+"\x00"+norm]++
}

// SetExternalEscalatedRepos replaces the converge_external_escalated_repos{reason="..."} gauge snapshot.
func (r *Registry) SetExternalEscalatedRepos(counts map[string]int) {
	next := make(map[string]float64, len(counts))
	for reason, cnt := range counts {
		norm := converge.NormalizeEscalationReason(reason)
		next[norm] += float64(cnt)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.externalEscalatedRepos = next
}

// RecordExternalTriageSuccess updates converge_external_triage_last_success_timestamp_seconds.
func (r *Registry) RecordExternalTriageSuccess() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ts := float64(r.currentTime().UTC().Unix()); ts > r.externalTriageLastSuccess {
		r.externalTriageLastSuccess = ts
	}
}

// IncDigestDelivery increments converge_digest_deliveries_total{sink="...",outcome="..."}.
func (r *Registry) IncDigestDelivery(sink, outcome string) {
	s := strings.TrimSpace(sink)
	if s == "" {
		s = "unknown"
	}
	o := strings.ToLower(strings.TrimSpace(outcome))
	if o == "" {
		o = "unknown"
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.digestDeliveries[s+"\x00"+o]++
}

// IncAlertResolution increments converge_alert_resolutions_total{sink="...",outcome="..."}.
func (r *Registry) IncAlertResolution(sink, outcome string) {
	s := strings.TrimSpace(sink)
	if s == "" {
		s = "unknown"
	}
	o := strings.ToLower(strings.TrimSpace(outcome))
	if o == "" {
		o = "unknown"
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.alertResolutions[s+"\x00"+o]++
}

// Render returns deterministic Prometheus text exposition output for all recorded metrics.
func (r *Registry) Render() string {
	r.mu.Lock()
	runSnap := copyMap(r.runOutcomes)
	denialSnap := copyMap(r.autoMergeDenials)
	vcsSnap := copyMap(r.vcsRequests)
	egressSnap := copyMap(r.egressRequests)
	tokenSnap := copyMap(r.llmTokens)
	sandboxRunSnap := copyMap(r.sandboxRuns)
	durBucketsSnap := append([]int64(nil), r.sandboxDurationBuckets...)
	durSumSnap := r.sandboxDurationSum
	durCountSnap := r.sandboxDurationCount
	janitorSweepSnap := copyMap(r.janitorSweeps)
	janitorCleanedSnap := copyMap(r.janitorCleaned)
	janitorLastSuccessSnap := copyFloatMap(r.janitorLastSuccess)
	previewActionSnap := copyMap(r.previewActions)
	graphAge := r.graphCacheAgeSeconds
	graphAgeSet := r.graphCacheAgeSet
	graphGeneratedAt := r.graphSnapshotGeneratedAt
	graphRefreshSnap := copyMap(r.graphCacheRefresh)
	graphTruncated := r.graphSliceTruncated
	graphMissingSnap := copyMap(r.graphContextMissing)
	shadowDecisionSnap := copyMap(r.externalShadowDecisions)
	shadowCalSnap := copyMap(r.externalShadowCalibration)
	verifierOutcomeSnap := copyMap(r.verifierOutcomes)
	verBucketsSnap := append([]int64(nil), r.verifierDurationBuckets...)
	verSumSnap := r.verifierDurationSum
	verCountSnap := r.verifierDurationCount
	remoteRPCSnap := copyMap(r.remoteRPCRequests)
	pushSnap := copyMap(r.pushDispatched)
	extSnap := copyMap(r.extModuleRequests)
	externalRunsSnap := copyMap(r.externalRuns)
	externalReposSnap := copyFloatMap(r.externalEscalatedRepos)
	externalTriageTS := r.externalTriageLastSuccess
	digestDelivSnap := copyMap(r.digestDeliveries)
	alertResSnap := copyMap(r.alertResolutions)
	r.mu.Unlock()

	var b strings.Builder
	writeCounterSingleLabel(&b, "converge_runs_total", "Terminal repository task outcomes.", "outcome", runSnap)
	writeCounterSingleLabel(&b, "converge_automerge_denials_total", "Auto-merge gate denials partitioned by reason.", "reason", denialSnap)
	writeCounterTwoLabels(&b, "converge_vcs_requests_total", "VCS API requests partitioned by provider and status.", "provider", "status", vcsSnap)
	writeCounterSingleLabel(&b, "converge_egress_requests_total", "Egress proxy requests partitioned by HTTP/gate status.", "status", egressSnap)
	writeCounterSingleLabel(&b, "converge_llm_tokens_total", "LLM tokens observed across builder telemetry.", "kind", tokenSnap)
	writeCounterSingleLabel(&b, "converge_sandbox_runs_total", "Sandbox execution outcomes partitioned by outcome.", "outcome", sandboxRunSnap)
	writeHistogram(&b, "converge_sandbox_duration_seconds", "Sandbox execution duration in seconds.", sandboxDurationBounds, durBucketsSnap, durSumSnap, durCountSnap)
	writeCounterTwoLabels(&b, "converge_janitor_sweeps_total", "Janitor sweep runs partitioned by sweep and outcome.", "sweep", "outcome", janitorSweepSnap)
	writeCounterSingleLabel(&b, "converge_janitor_cleaned_total", "Items cleaned by janitor sweeps partitioned by sweep.", "sweep", janitorCleanedSnap)
	writeGaugeSingleLabel(&b, "converge_janitor_last_success_timestamp_seconds", "Unix timestamp of last successful janitor sweep partitioned by sweep.", "sweep", janitorLastSuccessSnap)
	writeCounterTwoLabels(&b, "converge_preview_actions_total", "Ephemeral preview actions partitioned by action and outcome.", "action", "outcome", previewActionSnap)
	b.WriteString("# HELP converge_graph_cache_age_seconds Age of the cached code knowledge graph snapshot in seconds.\n")
	b.WriteString("# TYPE converge_graph_cache_age_seconds gauge\n")
	if graphAgeSet {
		age := graphAge
		if !graphGeneratedAt.IsZero() {
			age = r.currentTime().UTC().Sub(graphGeneratedAt).Seconds()
			if age < 0 {
				age = 0
			}
		}
		fmt.Fprintf(&b, "converge_graph_cache_age_seconds %s\n", strconv.FormatFloat(age, 'f', -1, 64))
	}
	writeCounterSingleLabel(&b, "converge_graph_cache_refresh_total", "Code graph cache refresh outcomes.", "result", graphRefreshSnap)
	b.WriteString("# HELP converge_graph_slice_truncated_total Total number of truncated repository graph slices.\n")
	b.WriteString("# TYPE converge_graph_slice_truncated_total counter\n")
	fmt.Fprintf(&b, "converge_graph_slice_truncated_total %d\n", graphTruncated)
	writeCounterSingleLabel(&b, "converge_graph_context_missing_total", "Missing context artifacts during staging or planning.", "source", graphMissingSnap)
	writeCounterSingleLabel(&b, "converge_external_shadow_decisions_total", "External change shadow evaluation decisions partitioned by outcome.", "outcome", shadowDecisionSnap)
	writeCounterSingleLabel(&b, "converge_external_shadow_calibration_total", "External change shadow calibration classifications.", "classification", shadowCalSnap)
	writeCounterTwoLabels(&b, "converge_verifier_outcomes_total", "Composable proof verifier outcomes partitioned by verifier and outcome.", "verifier", "outcome", verifierOutcomeSnap)
	writeHistogram(&b, "converge_verifier_duration_seconds", "Composable proof verifier execution duration in seconds.", verifierDurationBounds, verBucketsSnap, verSumSnap, verCountSnap)
	writeCounterTwoLabels(&b, "converge_remote_rpc_requests_total", "Intentional non-OBO Remote RPC requests partitioned by channel and method.", "channel", "method", remoteRPCSnap)
	writeCounterSingleLabel(&b, "converge_remote_push_dispatched_total", "Zero-PII mobile push notifications dispatched partitioned by kind.", "kind", pushSnap)
	writeCounterTwoLabels(&b, "converge_remote_ext_requests_total", "Remote module proxy requests partitioned by module_id and endpoint.", "module_id", "endpoint", extSnap)
	writeCounterTwoLabels(&b, "converge_external_runs_total", "External change adoption outcomes partitioned by outcome and normalized reason.", "outcome", "reason", externalRunsSnap)
	writeGaugeSingleLabel(&b, "converge_external_escalated_repos", "Distinct repositories with escalated external changes partitioned by normalized reason.", "reason", externalReposSnap)
	b.WriteString("# HELP converge_external_triage_last_success_timestamp_seconds Unix timestamp of the last completed external triage sweep.\n")
	b.WriteString("# TYPE converge_external_triage_last_success_timestamp_seconds gauge\n")
	if externalTriageTS > 0 {
		fmt.Fprintf(&b, "converge_external_triage_last_success_timestamp_seconds %s\n", strconv.FormatFloat(externalTriageTS, 'f', -1, 64))
	}
	writeCounterTwoLabels(&b, "converge_digest_deliveries_total", "Escalation digest deliveries partitioned by sink and outcome.", "sink", "outcome", digestDelivSnap)
	writeCounterTwoLabels(&b, "converge_alert_resolutions_total", "Stateful alert auto-resolutions partitioned by sink and outcome.", "sink", "outcome", alertResSnap)
	return b.String()
}

// ServeHTTP serves Prometheus metrics on GET and rejects other methods with 405 Method Not Allowed.
func (r *Registry) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(r.Render()))
}

func copyMap(src map[string]int64) map[string]int64 {
	dst := make(map[string]int64, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func copyFloatMap(src map[string]float64) map[string]float64 {
	dst := make(map[string]float64, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func writeCounterSingleLabel(b *strings.Builder, name, help, labelKey string, data map[string]int64) {
	fmt.Fprintf(b, "# HELP %s %s\n", name, help)
	fmt.Fprintf(b, "# TYPE %s counter\n", name)
	keys := sortedKeys(data)
	for _, k := range keys {
		fmt.Fprintf(b, "%s{%s=\"%s\"} %d\n", name, labelKey, escapeLabelValue(k), data[k])
	}
}

func writeCounterTwoLabels(b *strings.Builder, name, help, key1, key2 string, data map[string]int64) {
	fmt.Fprintf(b, "# HELP %s %s\n", name, help)
	fmt.Fprintf(b, "# TYPE %s counter\n", name)
	keys := sortedKeys(data)
	for _, k := range keys {
		v1, v2, _ := strings.Cut(k, "\x00")
		fmt.Fprintf(b, "%s{%s=\"%s\",%s=\"%s\"} %d\n", name, key1, escapeLabelValue(v1), key2, escapeLabelValue(v2), data[k])
	}
}

func writeGaugeSingleLabel(b *strings.Builder, name, help, labelKey string, data map[string]float64) {
	fmt.Fprintf(b, "# HELP %s %s\n", name, help)
	fmt.Fprintf(b, "# TYPE %s gauge\n", name)
	keys := make([]string, 0, len(data))
	for k := range data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(b, "%s{%s=\"%s\"} %s\n", name, labelKey, escapeLabelValue(k), strconv.FormatFloat(data[k], 'f', -1, 64))
	}
}

func writeHistogram(b *strings.Builder, name, help string, bounds []float64, buckets []int64, sum float64, count int64) {
	fmt.Fprintf(b, "# HELP %s %s\n", name, help)
	fmt.Fprintf(b, "# TYPE %s histogram\n", name)
	if count == 0 {
		return
	}
	for i, bound := range bounds {
		var c int64
		if i < len(buckets) {
			c = buckets[i]
		}
		fmt.Fprintf(b, "%s_bucket{le=\"%s\"} %d\n", name, strconv.FormatFloat(bound, 'g', -1, 64), c)
	}
	fmt.Fprintf(b, "%s_bucket{le=\"+Inf\"} %d\n", name, count)
	fmt.Fprintf(b, "%s_sum %s\n", name, strconv.FormatFloat(sum, 'f', -1, 64))
	fmt.Fprintf(b, "%s_count %d\n", name, count)
}

func sortedKeys(m map[string]int64) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

var labelEscaper = strings.NewReplacer(
	`\`, `\\`,
	`"`, `\"`,
	"\n", `\n`,
)

func escapeLabelValue(s string) string {
	return labelEscaper.Replace(s)
}
