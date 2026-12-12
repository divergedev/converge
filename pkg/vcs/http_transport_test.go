package vcs

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestRateLimitTransport_Retries429AndRecordsStatuses(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if attempts.Add(1) < 3 {
			w.Header().Set("Retry-After", "0")
			http.Error(w, "rate limited", http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var seenCodes []int
	client := NewRateLimitedHTTPClient(5*time.Second, HTTPTransportConfig{
		RequestsPerSecond: 1000,
		Burst:             10,
		MaxRetries:        3,
		InitialBackoff:    time.Millisecond,
		OnRequest: func(code int) {
			seenCodes = append(seenCodes, code)
		},
	})

	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("expected retry to succeed, got %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || attempts.Load() != 3 || len(seenCodes) != 3 {
		t.Fatalf("unexpected retry state status=%d attempts=%d codes=%v", resp.StatusCode, attempts.Load(), seenCodes)
	}
}
