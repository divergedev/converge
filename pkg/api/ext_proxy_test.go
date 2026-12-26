package api

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/metrics"
	"github.com/divergedev/converge/pkg/remotemodule"
	"github.com/divergedev/converge/pkg/residency"
)

func TestExtProxyHandler_StripsHeadersEnforcesCSRFAndCapsResponse(t *testing.T) {
	const secret = "ext-hmac-test-secret"
	var sawCookie, sawAuth, sawSpoofedChannel, sawAE string
	var verifiedCaller remotemodule.Caller
	var verifyErr error
	respMode := "ok"

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawCookie = r.Header.Get("Cookie")
		sawAuth = r.Header.Get("Authorization")
		sawSpoofedChannel = r.Header.Get("X-Auth-Request-Email")
		sawAE = r.Header.Get("Accept-Encoding")
		verifiedCaller, verifyErr = remotemodule.VerifyProxyHMACAssertion(r, "spend-prod", secret, 60*time.Second, time.Now())

		switch respMode {
		case "html":
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html>not json</html>`))
		case "gzip":
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "huge":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("a"), 70000))
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"moduleId":"spend-prod"}`))
		}
	}))
	defer upstream.Close()

	reg := metrics.NewRegistry()
	srv := NewServer(Config{
		Residency:      &residency.Config{CellRegion: "us"},
		AllowedOrigins: []string{"https://studio.example.com"},
		Metrics:        reg,
		Authenticator: missionFnAuth{fn: func(_ context.Context, _ *http.Request) (auth.Principal, error) {
			return auth.Principal{
				ID:          "alice@example.com",
				Email:       "alice@example.com",
				Kind:        auth.PrincipalHuman,
				Channel:     auth.ChannelWebInteractive,
				AuthTime:    time.Now().UTC(),
				AMR:         []string{"hwk"},
				GlobalRoles: []string{"engineer"},
			}, nil
		}},
		ExtModules: map[string]ExtModuleTarget{
			"spend-prod": {
				ModuleID:     "spend-prod",
				UpstreamURL:  upstream.URL,
				HMACSecret:   secret,
				CellRegion:   "us",
				AllowedRoles: []string{"engineer"},
			},
		},
	})
	mux := http.NewServeMux()
	srv.Register(mux)

	makeReq := func(method, ct, sfs, origin, body string) *http.Request {
		req := httptest.NewRequest(method, "/ext/spend-prod/v1alpha1/manifest", strings.NewReader(body))
		if ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		if sfs != "" {
			req.Header.Set("Sec-Fetch-Site", sfs)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		req.Header.Set("Cookie", "__Host-converge_session=super-secret")
		req.Header.Set("Authorization", "Bearer should-be-stripped")
		req.Header.Set("X-Auth-Request-Email", "spoof@evil.com")
		req.Header.Set("X-Remote-Channel", "SPOOFED")
		return req
	}

	// Reject GET, non-JSON, cross-site, bad origin.
	for _, tc := range []struct {
		name string
		req  *http.Request
		want int
	}{
		{"get", makeReq(http.MethodGet, "application/json", "same-origin", "https://studio.example.com", "{}"), http.StatusMethodNotAllowed},
		{"text_plain", makeReq(http.MethodPost, "text/plain", "same-origin", "https://studio.example.com", "{}"), http.StatusUnsupportedMediaType},
		{"cross_site", makeReq(http.MethodPost, "application/json", "cross-site", "https://studio.example.com", "{}"), http.StatusForbidden},
		{"bad_origin", makeReq(http.MethodPost, "application/json", "same-origin", "https://evil.example.com", "{}"), http.StatusForbidden},
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, tc.req)
		if rec.Code != tc.want {
			t.Fatalf("%s: got %d, want %d", tc.name, rec.Code, tc.want)
		}
	}

	// Happy path strips inbound auth/cookies and signs verified caller assertion.
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, makeReq(http.MethodPost, "application/json; charset=utf-8", "same-origin", "https://studio.example.com", `{"client":{"remoteVersion":"0.6.0","platform":"web"}}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store")
	}
	if sawCookie != "" || sawAuth != "" || sawSpoofedChannel != "" || sawAE != "identity" {
		t.Fatalf("header hygiene failed: cookie=%q auth=%q x-auth=%q ae=%q", sawCookie, sawAuth, sawSpoofedChannel, sawAE)
	}
	if verifyErr != nil || verifiedCaller.Channel != "WEB_INTERACTIVE" || verifiedCaller.Sub != "alice@example.com" {
		t.Fatalf("proxy assertion failed: err=%v caller=%+v", verifyErr, verifiedCaller)
	}
	if !strings.Contains(reg.Render(), `converge_remote_ext_requests_total{module_id="spend-prod",endpoint="manifest"} 1`) {
		t.Fatalf("expected ext PMF metric, got:\n%s", reg.Render())
	}
	if strings.Contains(reg.Render(), `/ext/spend-prod`) {
		t.Fatalf("expected /ext/* excluded from converge_remote_rpc_requests_total, got:\n%s", reg.Render())
	}

	// Reject non-JSON upstream Content-Type.
	respMode = "html"
	htmlRec := httptest.NewRecorder()
	mux.ServeHTTP(htmlRec, makeReq(http.MethodPost, "application/json", "same-origin", "https://studio.example.com", `{}`))
	if htmlRec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on non-JSON upstream Content-Type, got %d", htmlRec.Code)
	}

	// Reject >64 KiB request body.
	respMode = "ok"
	bigReqRec := httptest.NewRecorder()
	mux.ServeHTTP(bigReqRec, makeReq(http.MethodPost, "application/json", "same-origin", "https://studio.example.com", `{"x":"`+strings.Repeat("a", 70000)+`"}`))
	if bigReqRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on oversized request body, got %d", bigReqRec.Code)
	}

	// Reject upstream Content-Encoding.
	respMode = "gzip"
	gzipRec := httptest.NewRecorder()
	mux.ServeHTTP(gzipRec, makeReq(http.MethodPost, "application/json", "same-origin", "https://studio.example.com", `{}`))
	if gzipRec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on upstream Content-Encoding, got %d", gzipRec.Code)
	}

	// Reject >64 KiB upstream body.
	respMode = "huge"
	hugeRec := httptest.NewRecorder()
	mux.ServeHTTP(hugeRec, makeReq(http.MethodPost, "application/json", "same-origin", "https://studio.example.com", `{}`))
	if hugeRec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on oversized upstream response, got %d", hugeRec.Code)
	}
}
