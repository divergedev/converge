package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type fakeIssueUpserter struct {
	repo, marker, title, body string
	labels                    []string
}

func (f *fakeIssueUpserter) UpsertIssue(_ context.Context, repo, marker, title, body string, labels []string) (string, error) {
	f.repo, f.marker, f.title, f.body, f.labels = repo, marker, title, body, labels
	return "https://forge.example/issues/1", nil
}

func TestCloudEventsTeamsAndForgeIssueSinks(t *testing.T) {
	var (
		ceBody []byte
		ceSig  string
		ceType string
		tmBody map[string]any
	)
	ceSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ceType = r.Header.Get("Content-Type")
		ceSig = r.Header.Get("X-Converge-Signature-256")
		ceBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer ceSrv.Close()

	tmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&tmBody)
		w.WriteHeader(http.StatusOK)
	}))
	defer tmSrv.Close()

	pol := NotificationPolicy{
		APIVersion: NotificationPolicyAPIVersion,
		Kind:       NotificationPolicyKind,
		Sinks: map[string]SinkConfig{
			"ce":      {Type: SinkTypeCloudEvents, URLEnv: "CE_URL", HMACSecretEnv: "CE_HMAC", AllowInsecureLoopback: true},
			"tm":      {Type: SinkTypeTeams, URLEnv: "TM_URL", AllowInsecureLoopback: true},
			"unset":   {Type: SinkTypeTeams, URLEnv: "MISSING_URL"},
			"tracker": {Type: SinkTypeForgeIssue, RepoPath: "org/factory", Labels: []string{"converge-digest"}},
		},
	}
	env := map[string]string{
		"CE_URL":  ceSrv.URL,
		"CE_HMAC": "super-secret-key",
		"TM_URL":  tmSrv.URL,
	}
	upserter := &fakeIssueUpserter{}
	sinks, err := BuildSinksFromPolicy(pol, upserter, "https://factory.example.com", func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("BuildSinksFromPolicy: %v", err)
	}
	if _, exists := sinks["unset"]; exists {
		t.Fatal("expected unset env sink to be omitted cleanly")
	}

	batch := DigestBatch{
		SinkKey:     "ce",
		DataRegion:  "us",
		Team:        "platform",
		GeneratedAt: time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC),
		StudioURL:   "https://factory.example.com/ui/",
		TotalItems:  1,
		Items: []DigestItem{
			{RepoPath: "org/svc", ChangeID: "12", ChangeURL: "https://gitlab.example/org/svc/-/merge_requests/12", ShortSHA: "abc123", NormalizedReason: "ci_failed", FaultDomain: FaultDomainRepoLocal, Team: "platform"},
		},
	}
	if err := sinks["ce"].DeliverDigest(context.Background(), batch); err != nil {
		t.Fatalf("cloudevents deliver: %v", err)
	}
	if ceType != "application/cloudevents+json" {
		t.Fatalf("unexpected content type: %q", ceType)
	}
	mac := hmac.New(sha256.New, []byte("super-secret-key"))
	_, _ = mac.Write(ceBody)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if ceSig != wantSig {
		t.Fatalf("signature mismatch: got %q want %q", ceSig, wantSig)
	}

	// Teams Adaptive Card with >25 items truncates to 25 + summary row.
	bigBatch := batch
	bigBatch.Items = make([]DigestItem, 30)
	for i := range bigBatch.Items {
		bigBatch.Items[i] = batch.Items[0]
	}
	bigBatch.TotalItems = 30
	if err := sinks["tm"].DeliverDigest(context.Background(), bigBatch); err != nil {
		t.Fatalf("teams deliver: %v", err)
	}
	if tmBody["type"] != "message" {
		t.Fatalf("unexpected teams envelope: %+v", tmBody)
	}

	if err := sinks["tracker"].DeliverDigest(context.Background(), batch); err != nil {
		t.Fatalf("forge_issue deliver: %v", err)
	}
	if !strings.Contains(upserter.body, "<!-- converge-escalation-digest:tracker:platform -->") {
		t.Fatalf("missing digest marker in issue body: %s", upserter.body)
	}
}

func TestGoAlertSink_CreateCloseDLPAndGranularity(t *testing.T) {
	var received []url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		vals, err := url.ParseQuery(string(body))
		if err != nil {
			t.Errorf("parse form body: %v", err)
		}
		received = append(received, vals)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Reject redirects fail-closed.
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL, http.StatusFound)
	}))
	defer redirSrv.Close()

	batchSink := &GoAlertSink{
		SinkName:              "queue",
		EndpointURL:           srv.URL,
		GranularityMode:       GranularityBatch,
		AllowInsecureLoopback: true,
	}
	batch := DigestBatch{
		SinkKey:     "queue",
		DataRegion:  "us",
		Team:        "platform",
		FaultDomain: FaultDomainHumanGate,
		GeneratedAt: time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC),
		StudioURL:   "https://factory.example.com/ui/?tab=inbox&origin=external&reason=human_merge_ready",
		TotalItems:  2,
		Items: []DigestItem{
			{RepoPath: "org/infra-a", ChangeID: "10", ShortSHA: "aaa111", NormalizedReason: "human_merge_ready", FaultDomain: FaultDomainHumanGate, ProofsVerified: true, SLABreached: true, ChangeURL: "https://forge.example/org/infra-a/-/merge_requests/10"},
			{RepoPath: "org/infra-b", ChangeID: "11", ShortSHA: "bbb222", NormalizedReason: "human_merge_ready", FaultDomain: FaultDomainHumanGate, ProofsVerified: true, SLABreached: true, ChangeURL: "https://forge.example/org/infra-b/-/merge_requests/11"},
		},
	}
	if err := batchSink.DeliverDigest(context.Background(), batch); err != nil {
		t.Fatalf("batch DeliverDigest: %v", err)
	}
	if len(received) != 1 {
		t.Fatalf("expected 1 batch POST, got %d", len(received))
	}
	if received[0].Get("action") != "create" || received[0].Get("dedup") != "converge:us:batch:queue:platform" {
		t.Fatalf("unexpected batch payload: %+v", received[0])
	}
	if !strings.Contains(received[0].Get("summary"), "2 verified MR(s) awaiting platform merge") {
		t.Fatalf("unexpected batch summary: %q", received[0].Get("summary"))
	}
	if !strings.Contains(received[0].Get("details"), "reason=human_merge_ready") {
		t.Fatalf("expected human_merge_ready Action Inbox deep link in details: %q", received[0].Get("details"))
	}

	// per_item fires SHA-free dedup keys.
	itemSink := &GoAlertSink{
		SinkName:              "oncall",
		EndpointURL:           srv.URL,
		GranularityMode:       GranularityPerItem,
		AllowInsecureLoopback: true,
	}
	if err := itemSink.DeliverDigest(context.Background(), batch); err != nil {
		t.Fatalf("per_item DeliverDigest: %v", err)
	}
	if len(received) != 3 {
		t.Fatalf("expected 3 total POSTs, got %d", len(received))
	}
	if received[1].Get("dedup") != "converge:us:org/infra-a!10" || received[2].Get("dedup") != "converge:us:org/infra-b!11" {
		t.Fatalf("unexpected per_item dedup keys: %q %q", received[1].Get("dedup"), received[2].Get("dedup"))
	}
	if !strings.Contains(received[1].Get("details"), "Pre-flight verified") {
		t.Fatalf("expected pre-flight verified wording in details: %q", received[1].Get("details"))
	}

	// Explicit ResolveAlert sends action=close.
	if err := itemSink.ResolveAlert(context.Background(), "converge:us:org/infra-a!10"); err != nil {
		t.Fatalf("ResolveAlert: %v", err)
	}
	if received[3].Get("action") != "close" || received[3].Get("dedup") != "converge:us:org/infra-a!10" {
		t.Fatalf("unexpected resolve payload: %+v", received[3])
	}

	// Redirect must fail closed.
	redirSink := &GoAlertSink{
		SinkName:              "redir",
		EndpointURL:           redirSrv.URL,
		AllowInsecureLoopback: true,
	}
	if err := redirSink.ResolveAlert(context.Background(), "converge:us:org/a!1"); err == nil {
		t.Fatal("expected redirect to fail closed")
	}

	// DLP blocks secrets in alert summary/details.
	if err := itemSink.FireAlert(context.Background(), AlertPayload{
		DedupKey: "converge:us:org/a!1",
		Summary:  "token glpat-synthetic12345",
		Details:  "ok",
	}); err == nil {
		t.Fatal("expected DLP to block secret token in GoAlert summary")
	}
}

func TestBatchDedupKey_CollisionFreeEncoding(t *testing.T) {
	if a, b := BatchDedupKey("us", "queue", "ops.eu"), BatchDedupKey("us", "queue", "opseu"); a == b {
		t.Fatalf("expected distinct batch keys for ops.eu and opseu, both got %q", a)
	}
	if a, b := BatchDedupKey("us", "a.b", "t"), BatchDedupKey("us", "ab", "t"); a == b {
		t.Fatalf("expected distinct batch keys for sink a.b and ab, both got %q", a)
	}
}

func TestGoAlertSink_TokenEnvAndFormBody(t *testing.T) {
	var received []url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		vals, err := url.ParseQuery(string(body))
		if err != nil {
			t.Errorf("parse form body: %v", err)
		}
		if r.URL.RawQuery != "" {
			t.Errorf("expected no query string credentials, got %q", r.URL.RawQuery)
		}
		received = append(received, vals)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	pol := NotificationPolicy{
		APIVersion: NotificationPolicyAPIVersion,
		Kind:       NotificationPolicyKind,
		Sinks: map[string]SinkConfig{
			"ok":    {Type: SinkTypeGoAlert, URL: srv.URL, TokenEnv: "GOALERT_TOK", AllowInsecureLoopback: true},
			"unset": {Type: SinkTypeGoAlert, URL: srv.URL, TokenEnv: "MISSING_TOK", AllowInsecureLoopback: true},
		},
	}
	sinks, err := BuildSinksFromPolicy(pol, nil, "", func(k string) string {
		if k == "GOALERT_TOK" {
			return "integ-key-123"
		}
		return ""
	})
	if err != nil {
		t.Fatalf("BuildSinksFromPolicy: %v", err)
	}
	if _, exists := sinks["unset"]; exists {
		t.Fatal("expected sink with unset token_env to be skipped")
	}
	gs := sinks["ok"].(*GoAlertSink)
	if err := gs.FireAlert(context.Background(), AlertPayload{DedupKey: "k1", Summary: "s1", Details: "d1"}); err != nil {
		t.Fatalf("FireAlert: %v", err)
	}
	if err := gs.ResolveAlert(context.Background(), "k1"); err != nil {
		t.Fatalf("ResolveAlert: %v", err)
	}
	if len(received) != 2 || received[0].Get("token") != "integ-key-123" || received[1].Get("token") != "integ-key-123" {
		t.Fatalf("expected token in both create/close form bodies, got %+v", received)
	}
}
