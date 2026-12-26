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
