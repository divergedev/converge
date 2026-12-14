package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestUIHandler_ServesEmbeddedAssetsWithStrictSecurityHeaders(t *testing.T) {
	srv := NewServer(Config{})
	mux := http.NewServeMux()
	srv.Register(mux)

	// /ui redirects to /ui/ cleanly under http.ServeMux.
	redirReq := httptest.NewRequest(http.MethodGet, "/ui", nil)
	redirRec := httptest.NewRecorder()
	mux.ServeHTTP(redirRec, redirReq)
	if redirRec.Code != http.StatusTemporaryRedirect || redirRec.Header().Get("Location") != "/ui/" {
		t.Fatalf("expected /ui to redirect with 307 to /ui/, got code=%d location=%q", redirRec.Code, redirRec.Header().Get("Location"))
	}

	// GET /ui/ returns HTML + strict security headers + accessible dialog/dark-mode markup.
	req := httptest.NewRequest(http.MethodGet, "/ui/", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for /ui/, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("unexpected Content-Type: %q", ct)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	for _, directive := range []string{
		"default-src 'none'",
		"script-src 'self'",
		"style-src 'self'",
		"connect-src 'self'",
		"frame-ancestors 'none'",
		"require-trusted-types-for 'script'",
	} {
		if !strings.Contains(csp, directive) {
			t.Fatalf("CSP missing %q: %q", directive, csp)
		}
	}
	for header, want := range map[string]string{
		"X-Content-Type-Options":     "nosniff",
		"X-Frame-Options":            "DENY",
		"Referrer-Policy":            "no-referrer",
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Cross-Origin-Resource-Policy": "same-origin",
		"Cache-Control":              "no-store",
	} {
		if got := rec.Header().Get(header); got != want {
			t.Fatalf("header %s = %q, want %q", header, got, want)
		}
	}
	if rec.Header().Get("Permissions-Policy") == "" {
		t.Fatal("expected non-empty Permissions-Policy header")
	}

	htmlBody := rec.Body.String()
	for _, needle := range []string{`<meta name="color-scheme" content="light dark">`, `<dialog id="confirm-dialog"`, `./styles.css`, `./app.js`} {
		if !strings.Contains(htmlBody, needle) {
			t.Fatalf("index.html missing %q", needle)
		}
	}

	// HEAD /ui/ returns 200 with empty body.
	headRec := httptest.NewRecorder()
	mux.ServeHTTP(headRec, httptest.NewRequest(http.MethodHead, "/ui/", nil))
	if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 {
		t.Fatalf("expected 200 with empty body for HEAD /ui/, got %d len=%d", headRec.Code, headRec.Body.Len())
	}

	// styles.css & app.js are served with strict headers and zero dangerous DOM/storage sinks.
	cssRec := httptest.NewRecorder()
	mux.ServeHTTP(cssRec, httptest.NewRequest(http.MethodGet, "/ui/styles.css", nil))
	if cssRec.Code != http.StatusOK || !strings.Contains(cssRec.Header().Get("Content-Type"), "text/css") {
		t.Fatalf("unexpected /ui/styles.css response: code=%d ct=%q", cssRec.Code, cssRec.Header().Get("Content-Type"))
	}

	jsRec := httptest.NewRecorder()
	mux.ServeHTTP(jsRec, httptest.NewRequest(http.MethodGet, "/ui/app.js", nil))
	if jsRec.Code != http.StatusOK || !strings.Contains(jsRec.Header().Get("Content-Type"), "text/javascript") {
		t.Fatalf("unexpected /ui/app.js response: code=%d ct=%q", jsRec.Code, jsRec.Header().Get("Content-Type"))
	}
	jsBody := jsRec.Body.String()
	for _, forbidden := range []string{"innerHTML", "outerHTML", "localStorage", "sessionStorage", "document.write"} {
		if strings.Contains(jsBody, forbidden) {
			t.Fatalf("app.js must not use %q", forbidden)
		}
	}

	// POST /ui/ -> 405 Method Not Allowed with Allow: GET, HEAD; unknown asset -> 404.
	postRec := httptest.NewRecorder()
	mux.ServeHTTP(postRec, httptest.NewRequest(http.MethodPost, "/ui/", nil))
	if postRec.Code != http.StatusMethodNotAllowed || postRec.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("expected 405 Allow: GET, HEAD on POST /ui/, got %d allow=%q", postRec.Code, postRec.Header().Get("Allow"))
	}

	missRec := httptest.NewRecorder()
	mux.ServeHTTP(missRec, httptest.NewRequest(http.MethodGet, "/ui/does-not-exist.js", nil))
	if missRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown UI asset, got %d", missRec.Code)
	}
}
