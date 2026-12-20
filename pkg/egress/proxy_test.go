package egress

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
)

func TestProxy_NonceSwapAllowlistBudgetAndRevocation(t *testing.T) {
	var seenAuths []string
	var mu sync.Mutex
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenAuths = append(seenAuths, r.Header.Get("Authorization"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	upURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}

	store := NewNonceBudgetStore()
	statusCounts := make(map[string]int)
	var statusMu sync.Mutex
	proxy, err := NewProxy(ProxyConfig{
		UpstreamURL:         upURL,
		UpstreamAPIKey:      "real-provider-secret",
		AllowedPathPrefixes: []string{"/v1/chat/completions"},
		CostPerRequestCents: 10,
		Store:               store,
		OnRequest: func(status string) {
			statusMu.Lock()
			statusCounts[status]++
			statusMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewProxy failed: %v", err)
	}

	nonce, err := store.MintTaskNonce(t.Context(), "run-1", 25)
	if err != nil {
		t.Fatalf("MintTaskNonce failed: %v", err)
	}

	// Missing nonce -> 401
	recMissing := httptest.NewRecorder()
	proxy.ServeHTTP(recMissing, httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil))
	if recMissing.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing nonce, got %d", recMissing.Code)
	}

	// Disallowed path and traversal -> 403
	for _, p := range []string{"/v1/models", "/v1/chat/completions/../../admin"} {
		req := httptest.NewRequest(http.MethodPost, p, nil)
		req.Header.Set("Authorization", "Bearer "+nonce)
		rec := httptest.NewRecorder()
		proxy.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for path %q, got %d", p, rec.Code)
		}
	}

	// Allowed requests succeed and swap nonce for upstream key.
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
		req.Header.Set("Authorization", "Bearer "+nonce)
		rec := httptest.NewRecorder()
		proxy.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d failed: %d (%s)", i, rec.Code, rec.Body.String())
		}
	}

	// Third request exceeds 25c budget -> 402
	reqExhausted := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	reqExhausted.Header.Set("Authorization", "Bearer "+nonce)
	recExhausted := httptest.NewRecorder()
	proxy.ServeHTTP(recExhausted, reqExhausted)
	if recExhausted.Code != http.StatusPaymentRequired {
		t.Fatalf("expected 402 when budget exhausted, got %d", recExhausted.Code)
	}

	// DeleteTaskBudget revokes the nonce -> 401
	if err := store.DeleteTaskBudget(t.Context(), "run-1"); err != nil {
		t.Fatal(err)
	}
	reqRevoked := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	reqRevoked.Header.Set("Authorization", "Bearer "+nonce)
	recRevoked := httptest.NewRecorder()
	proxy.ServeHTTP(recRevoked, reqRevoked)
	if recRevoked.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after revocation, got %d", recRevoked.Code)
	}

	// Upstream must only have seen the real key, never the sandbox nonce.
	mu.Lock()
	defer mu.Unlock()
	if len(seenAuths) != 2 {
		t.Fatalf("expected 2 proxied requests, got %d", len(seenAuths))
	}
	for _, gotAuth := range seenAuths {
		if gotAuth != "Bearer real-provider-secret" {
			t.Fatalf("upstream saw unexpected auth header %q", gotAuth)
		}
	}

	statusMu.Lock()
	defer statusMu.Unlock()
	if statusCounts["401"] != 2 || statusCounts["403"] != 2 || statusCounts["200"] != 2 || statusCounts["402"] != 1 {
		t.Fatalf("unexpected OnRequest status counts: %+v", statusCounts)
	}
}

func TestNonceBudgetStore_ConcurrentSafety(t *testing.T) {
	store := NewNonceBudgetStore()
	nonce, err := store.MintTaskNonce(t.Context(), "run-race", 50)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	var okCount, exhaustedCount int
	var mu sync.Mutex
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := store.ValidateAndCharge(nonce, 10)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				okCount++
			case errors.Is(err, ErrBudgetExhausted):
				exhaustedCount++
			default:
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}
	wg.Wait()

	if okCount != 5 || exhaustedCount != 5 {
		t.Fatalf("expected 5 ok + 5 exhausted under concurrency, got ok=%d exhausted=%d", okCount, exhaustedCount)
	}
	snap, ok := store.Snapshot("run-race")
	if !ok || snap.SpentCents != 50 {
		t.Fatalf("expected 50 spent cents, got %+v ok=%v", snap, ok)
	}
}

func TestProxy_GoogApiKeyAndHeaderSanitization(t *testing.T) {
	var seenGoogKey, seenBillingJob, seenBillingRegion string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenGoogKey = r.Header.Get("X-Goog-Api-Key")
		seenBillingJob = r.Header.Get("X-Billing-Job-Id")
		seenBillingRegion = r.Header.Get("X-Billing-Region")
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	upURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	store := NewNonceBudgetStore()
	proxy, err := NewProxy(ProxyConfig{
		UpstreamURL:         upURL,
		UpstreamAPIKey:      "real-key",
		AllowedPathPrefixes: []string{"/proxy/google/"},
		StripHeaderPrefixes: []string{"x-billing-"},
		Store:               store,
	})
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := store.MintTaskNonce(t.Context(), "run-agy", 20)
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/proxy/google/v1beta/models/gemini:generateContent", nil)
	req.Header.Set("X-Goog-Api-Key", nonce)
	req.Header.Set("X-Billing-Job-Id", "spoofed")
	req.Header.Set("X-Billing-Region", "spoofed")
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for X-Goog-Api-Key nonce, got %d (%s)", rec.Code, rec.Body.String())
	}
	if seenGoogKey != "" || seenBillingJob != "" || seenBillingRegion != "" {
		t.Fatalf("expected spoofable headers stripped, got googKey=%q job=%q region=%q", seenGoogKey, seenBillingJob, seenBillingRegion)
	}
}

func TestNonceBudgetStore_RefreshTaskBudgetRotatesNonceAndPreservesSpend(t *testing.T) {
	store := NewNonceBudgetStore()
	oldNonce, err := store.MintTaskNonce(t.Context(), "run-refresh", 50)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ValidateAndCharge(oldNonce, 20); err != nil {
		t.Fatalf("initial charge failed: %v", err)
	}

	if err := store.RefreshTaskBudget(t.Context(), "run-refresh", 50); err != nil {
		t.Fatalf("RefreshTaskBudget failed: %v", err)
	}
	newNonce, ok := store.NonceForRun("run-refresh")
	if !ok || newNonce == "" || newNonce == oldNonce {
		t.Fatalf("expected rotated nonce, old=%q new=%q ok=%v", oldNonce, newNonce, ok)
	}

	// Dying prior-generation pod nonce must be rejected immediately.
	if _, err := store.ValidateAndCharge(oldNonce, 1); !errors.Is(err, ErrUnknownNonce) {
		t.Fatalf("expected ErrUnknownNonce for old nonce, got %v", err)
	}

	// Cumulative spend of 20 cents must be preserved across refresh.
	entry, err := store.ValidateAndCharge(newNonce, 25)
	if err != nil || entry.SpentCents != 45 || entry.BudgetCents != 50 {
		t.Fatalf("unexpected entry after refresh charge: entry=%+v err=%v", entry, err)
	}
	if _, err := store.ValidateAndCharge(newNonce, 10); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("expected ErrBudgetExhausted (45+10 > 50), got %v", err)
	}
}
