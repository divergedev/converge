package egress

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestStatelessProxy_AuthPathAndHeaderInjection(t *testing.T) {
	fixedNow := time.Date(2026, 12, 12, 1, 0, 0, 0, time.UTC)
	now := fixedNow

	var (
		gotAuth        string
		gotXAPIKey     string
		gotJobID       string
		recordedStatus string
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotXAPIKey = r.Header.Get("X-Api-Key")
		gotJobID = r.Header.Get("X-Converge-Job-Id")
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	upURL, _ := url.Parse(upstream.URL)
	proxy, err := NewStatelessProxy(StatelessProxyConfig{
		UpstreamURL:         upURL,
		UpstreamAPIKey:      "real-upstream-sa-jwt",
		SigningKey:          "shared-secret-key",
		StripHeaderPrefixes: []string{"x-custom-"},
		Now:                 func() time.Time { return now },
		OnRequest:           func(status string) { recordedStatus = status },
	})
	if err != nil {
		t.Fatal(err)
	}

	tok := SignNonce("shared-secret-key", "run-9/repo", now.Add(30*time.Minute))
	if tok == "" {
		t.Fatal("expected nonce")
	}

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("X-Api-Key", "spoofed")
	req.Header.Set("X-Converge-Job-Id", "spoofed-job")
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || recordedStatus != "200" {
		t.Fatalf("expected 200 OK, got rec=%d recorded=%q", rec.Code, recordedStatus)
	}
	if gotAuth != "Bearer real-upstream-sa-jwt" || gotXAPIKey != "" || gotJobID != SanitizeTaskID("run-9/repo") {
		t.Fatalf("unexpected upstream headers auth=%q x-api-key=%q jobID=%q", gotAuth, gotXAPIKey, gotJobID)
	}

	req2 := httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	req2.Header.Set("X-Api-Key", tok)
	rec2 := httptest.NewRecorder()
	proxy.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK || gotXAPIKey != "" {
		t.Fatalf("expected x-api-key auth to work and strip client header, code=%d", rec2.Code)
	}

	req3 := httptest.NewRequest(http.MethodGet, "/api/v1/task-budgets", nil)
	req3.Header.Set("Authorization", "Bearer "+tok)
	rec3 := httptest.NewRecorder()
	proxy.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on disallowed path, got %d", rec3.Code)
	}

	req4 := httptest.NewRequest(http.MethodPost, "/v1/../admin", nil)
	req4.Header.Set("Authorization", "Bearer "+tok)
	rec4 := httptest.NewRecorder()
	proxy.ServeHTTP(rec4, req4)
	if rec4.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on traversal path, got %d", rec4.Code)
	}

	now = fixedNow.Add(31 * time.Minute)
	req5 := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	req5.Header.Set("Authorization", "Bearer "+tok)
	rec5 := httptest.NewRecorder()
	proxy.ServeHTTP(rec5, req5)
	if rec5.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on expired token, got %d", rec5.Code)
	}

	now = fixedNow
	var seenGoogKey, seenSpoofedCustom string
	upstream2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenGoogKey = r.Header.Get("X-Goog-Api-Key")
		seenSpoofedCustom = r.Header.Get("X-Custom-Region")
		gotJobID = r.Header.Get("X-Job-Id")
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream2.Close()
	upURL2, _ := url.Parse(upstream2.URL)
	proxy2, err := NewStatelessProxy(StatelessProxyConfig{
		UpstreamURL:         upURL2,
		UpstreamAPIKey:      "real-upstream-sa-jwt",
		SigningKey:          "shared-secret-key",
		JobIDHeader:         "X-Job-Id",
		StripHeaderPrefixes: []string{"x-custom-"},
		Now:                 func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	req6 := httptest.NewRequest(http.MethodPost, "/proxy/google/v1beta/models/gemini:generateContent", nil)
	req6.Header.Set("X-Goog-Api-Key", tok)
	req6.Header.Set("X-Custom-Region", "global")
	rec6 := httptest.NewRecorder()
	proxy2.ServeHTTP(rec6, req6)
	if rec6.Code != http.StatusOK || seenGoogKey != "" || seenSpoofedCustom != "" || gotJobID != SanitizeTaskID("run-9/repo") {
		t.Fatalf("expected X-Goog-Api-Key auth & X-Custom-* stripping, code=%d googKey=%q region=%q job=%q", rec6.Code, seenGoogKey, seenSpoofedCustom, gotJobID)
	}
}

func TestStatelessProxy_DispatchSeqGenerationEnforcement(t *testing.T) {
	fixedNow := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	var gotJobID string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotJobID = r.Header.Get("X-Converge-Job-Id")
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)

	proxy, err := NewStatelessProxy(StatelessProxyConfig{
		UpstreamURL:    upURL,
		UpstreamAPIKey: "real-key",
		SigningKey:     "shared-secret-key",
		Now:            func() time.Time { return fixedNow },
		MinDispatchSeq: func(taskID string) int {
			if taskID == SanitizeTaskID("run-seq/1") {
				return 2
			}
			return 0
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	tokV1 := SignNonce("shared-secret-key", "run-seq/1", fixedNow.Add(15*time.Minute))
	tokSeq1 := SignNonceForDispatch("shared-secret-key", "run-seq/1", 1, fixedNow.Add(15*time.Minute))
	tokSeq2 := SignNonceForDispatch("shared-secret-key", "run-seq/1", 2, fixedNow.Add(15*time.Minute))

	for _, stale := range []string{tokV1, tokSeq1} {
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
		req.Header.Set("Authorization", "Bearer "+stale)
		rec := httptest.NewRecorder()
		proxy.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for stale token %q, got %d", stale, rec.Code)
		}
	}

	reqOK := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	reqOK.Header.Set("Authorization", "Bearer "+tokSeq2)
	recOK := httptest.NewRecorder()
	proxy.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK || gotJobID != SanitizeTaskID("run-seq/1") {
		t.Fatalf("expected 200 and run-scoped jobID for seq=2, got code=%d jobID=%q", recOK.Code, gotJobID)
	}
}
