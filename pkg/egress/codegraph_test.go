package egress

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/converge"
)

func TestCodeGraphHandler_AuthRateLimitFilterAndProxyRouting(t *testing.T) {
	fixedNow := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	now := fixedNow
	signingKey := "egress-signing-key"

	graph := converge.NewStaticCodeGraph(
		[]converge.GraphEntity{
			{ID: "a:1", Kind: "svc", Repo: "org/allowed", Name: "AllowedSvc"},
			{ID: "b:1", Kind: "svc", Repo: "org/denied", Name: "DeniedSvc"},
		},
		[]converge.GraphRelation{
			{From: "a:1", To: "b:1", Kind: "calls"},
		},
		[]converge.RepoDependency{
			{Repo: "org/denied", DependsOn: "org/allowed", Reason: "cross-repo"},
		},
	)

	cgHandler := NewCodeGraphHandler(graph, CodeGraphHandlerConfig{
		SigningKey:      signingKey,
		RateLimitPerMin: 2,
		RepoFilter: func(repo string) bool {
			return repo == "org/allowed"
		},
		Now: func() time.Time { return now },
	})

	tok := SignNonce(signingKey, "run-cg-1", now.Add(15*time.Minute))

	// Method strictly GET.
	postReq := httptest.NewRequest(http.MethodPost, "/context/graph?kind=summary", nil)
	postReq.Header.Set("Authorization", "Bearer "+tok)
	postRec := httptest.NewRecorder()
	cgHandler.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST, got %d", postRec.Code)
	}

	// Missing auth rejected.
	unauthReq := httptest.NewRequest(http.MethodGet, "/context/graph?kind=summary", nil)
	unauthRec := httptest.NewRecorder()
	cgHandler.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", unauthRec.Code)
	}

	// Disallowed repo returns 403.
	deniedReq := httptest.NewRequest(http.MethodGet, "/context/graph?kind=summary&repo=org/denied", nil)
	deniedReq.Header.Set("Authorization", "Bearer "+tok)
	deniedRec := httptest.NewRecorder()
	cgHandler.ServeHTTP(deniedRec, deniedReq)
	if deniedRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for filtered repo, got %d", deniedRec.Code)
	}

	// Summary strips denied entities and relations referencing denied entities.
	okReq := httptest.NewRequest(http.MethodGet, "/context/graph?kind=summary&max_hops=99&limit=500", nil)
	okReq.Header.Set("Authorization", "Bearer "+tok)
	okRec := httptest.NewRecorder()
	cgHandler.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d (%s)", okRec.Code, okRec.Body.String())
	}
	var res converge.GraphQueryResult
	if err := json.Unmarshal(okRec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Entities) != 1 || res.Entities[0].Repo != "org/allowed" || len(res.Relations) != 0 {
		t.Fatalf("expected denied entity/relation stripped, got %+v", res)
	}

	// Rate limit (2 req/min): 3rd request hits 429.
	rlReq := httptest.NewRequest(http.MethodGet, "/context/graph?kind=summary", nil)
	rlReq.Header.Set("Authorization", "Bearer "+tok)
	rlRec := httptest.NewRecorder()
	cgHandler.ServeHTTP(rlRec, rlReq)
	if rlRec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 3rd request, got %d", rlRec.Code)
	}

	// Advance clock by 1 minute -> allowed again behind StatelessProxy.
	now = fixedNow.Add(1 * time.Minute)
	upstreamHit := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)
	proxy, err := NewStatelessProxy(StatelessProxyConfig{
		UpstreamURL:    upURL,
		SigningKey:     signingKey,
		ContextHandler: cgHandler,
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Unauthenticated /context/ request rejected at proxy boundary.
	proxyUnauth := httptest.NewRequest(http.MethodGet, "/context/graph?kind=summary", nil)
	proxyUnauthRec := httptest.NewRecorder()
	proxy.ServeHTTP(proxyUnauthRec, proxyUnauth)
	if proxyUnauthRec.Code != http.StatusUnauthorized || upstreamHit {
		t.Fatalf("expected proxy 401 without upstream call, got %d upstreamHit=%v", proxyUnauthRec.Code, upstreamHit)
	}

	proxyOK := httptest.NewRequest(http.MethodGet, "/context/graph?kind=summary", nil)
	proxyOK.Header.Set("Authorization", "Bearer "+tok)
	proxyOKRec := httptest.NewRecorder()
	proxy.ServeHTTP(proxyOKRec, proxyOK)
	if proxyOKRec.Code != http.StatusOK || upstreamHit {
		t.Fatalf("expected proxy 200 routed to ContextHandler (no upstream LLM hit), got %d upstreamHit=%v", proxyOKRec.Code, upstreamHit)
	}
}
