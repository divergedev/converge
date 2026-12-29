package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

var (
	builtJSRefRe       = regexp.MustCompile(`src="(/ui/_expo/static/js/web/[^"]+\.js)"`)
	builtResetCSSRefRe = regexp.MustCompile(`href="(/ui/reset\.css)"`)
	builtRNWCSSRefRe   = regexp.MustCompile(`id="react-native-stylesheet"\s+href="(/ui/rnw-empty\.css)"`)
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

	// GET /ui/ returns built index.html + strict security headers.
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
		"img-src 'self' data:",
		"frame-ancestors 'none'",
		"require-trusted-types-for 'script'",
	} {
		if !strings.Contains(csp, directive) {
			t.Fatalf("CSP missing %q: %q", directive, csp)
		}
	}
	for header, want := range map[string]string{
		"X-Content-Type-Options":       "nosniff",
		"X-Frame-Options":              "DENY",
		"Referrer-Policy":              "no-referrer",
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Cross-Origin-Resource-Policy": "same-origin",
		"Cache-Control":                "no-store",
	} {
		if got := rec.Header().Get(header); got != want {
			t.Fatalf("header %s = %q, want %q", header, got, want)
		}
	}
	if rec.Header().Get("Permissions-Policy") == "" {
		t.Fatal("expected non-empty Permissions-Policy header")
	}

	htmlBody := rec.Body.String()
	if !strings.Contains(htmlBody, `<meta name="color-scheme" content="light dark"`) {
		t.Fatalf("built index.html missing color-scheme meta: %s", htmlBody)
	}
	jsMatch := builtJSRefRe.FindStringSubmatch(htmlBody)
	resetCSSMatch := builtResetCSSRefRe.FindStringSubmatch(htmlBody)
	rnwCSSMatch := builtRNWCSSRefRe.FindStringSubmatch(htmlBody)
	if len(jsMatch) != 2 || len(resetCSSMatch) != 2 || len(rnwCSSMatch) != 2 {
		t.Fatalf("expected Expo universal bundle, reset.css, and 0-byte rnw-empty.css references in index.html, got:\n%s", htmlBody)
	}

	// HEAD /ui/ returns 200 with empty body.
	headRec := httptest.NewRecorder()
	mux.ServeHTTP(headRec, httptest.NewRequest(http.MethodHead, "/ui/", nil))
	if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 {
		t.Fatalf("expected 200 with empty body for HEAD /ui/, got %d len=%d", headRec.Code, headRec.Body.Len())
	}

	// Static CSP-safe reset.css & 0-byte rnw-empty.css.
	resetRec := httptest.NewRecorder()
	mux.ServeHTTP(resetRec, httptest.NewRequest(http.MethodGet, resetCSSMatch[1], nil))
	if resetRec.Code != http.StatusOK || !strings.Contains(resetRec.Header().Get("Content-Type"), "text/css") {
		t.Fatalf("unexpected %s response: code=%d ct=%q", resetCSSMatch[1], resetRec.Code, resetRec.Header().Get("Content-Type"))
	}
	if cc := resetRec.Header().Get("Cache-Control"); cc != "public, max-age=300, must-revalidate" {
		t.Fatalf("expected revalidate Cache-Control on %s, got %q", resetCSSMatch[1], cc)
	}

	rnwRec := httptest.NewRecorder()
	mux.ServeHTTP(rnwRec, httptest.NewRequest(http.MethodGet, rnwCSSMatch[1], nil))
	if rnwRec.Code != http.StatusOK || !strings.Contains(rnwRec.Header().Get("Content-Type"), "text/css") || rnwRec.Body.Len() != 0 {
		t.Fatalf("unexpected %s response: code=%d ct=%q len=%d (want 0 bytes)", rnwCSSMatch[1], rnwRec.Code, rnwRec.Header().Get("Content-Type"), rnwRec.Body.Len())
	}
	if cc := rnwRec.Header().Get("Cache-Control"); cc != "public, max-age=300, must-revalidate" {
		t.Fatalf("expected revalidate Cache-Control on %s, got %q", rnwCSSMatch[1], cc)
	}

	// Built JS asset has immutable cache, text/javascript, and zero browser storage or document.write sinks.
	jsPath := jsMatch[1]
	jsRec := httptest.NewRecorder()
	mux.ServeHTTP(jsRec, httptest.NewRequest(http.MethodGet, jsPath, nil))
	if jsRec.Code != http.StatusOK || !strings.Contains(jsRec.Header().Get("Content-Type"), "text/javascript") {
		t.Fatalf("unexpected %s response: code=%d ct=%q", jsPath, jsRec.Code, jsRec.Header().Get("Content-Type"))
	}
	if cc := jsRec.Header().Get("Cache-Control"); cc != "public, max-age=31536000, immutable" {
		t.Fatalf("expected immutable Cache-Control on %s, got %q", jsPath, cc)
	}
	jsBody := jsRec.Body.String()
	for _, forbidden := range []string{"localStorage", "sessionStorage", "indexedDB", "document.write"} {
		if strings.Contains(jsBody, forbidden) {
			t.Fatalf("built studio JS bundle must not reference %q", forbidden)
		}
	}

	// Allowlisted SPA routes serve embedded index.html with no-store & strict CSP.
	for _, spaRoute := range []string{"/ui/inbox", "/ui/missions", "/ui/missions/mis-1", "/ui/runs/wf-1", "/ui/ops", "/ui/new-task", "/ui/pair", "/ui/p/diverge/hub"} {
		spaRec := httptest.NewRecorder()
		mux.ServeHTTP(spaRec, httptest.NewRequest(http.MethodGet, spaRoute, nil))
		if spaRec.Code != http.StatusOK || !strings.Contains(spaRec.Header().Get("Content-Type"), "text/html") || spaRec.Header().Get("Cache-Control") != "no-store" || spaRec.Header().Get("Content-Security-Policy") != uiCSP {
			t.Fatalf("unexpected SPA response for %s: code=%d ct=%q cc=%q", spaRoute, spaRec.Code, spaRec.Header().Get("Content-Type"), spaRec.Header().Get("Cache-Control"))
		}
	}

	// POST /ui/ -> 405 Method Not Allowed with Allow: GET, HEAD; unknown & traversal -> 404.
	postRec := httptest.NewRecorder()
	mux.ServeHTTP(postRec, httptest.NewRequest(http.MethodPost, "/ui/", nil))
	if postRec.Code != http.StatusMethodNotAllowed || postRec.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("expected 405 Allow: GET, HEAD on POST /ui/, got %d allow=%q", postRec.Code, postRec.Header().Get("Allow"))
	}

	for _, badPath := range []string{"/ui/does-not-exist.js", "/ui/assets/"} {
		missRec := httptest.NewRecorder()
		mux.ServeHTTP(missRec, httptest.NewRequest(http.MethodGet, badPath, nil))
		if missRec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 on %q, got %d", badPath, missRec.Code)
		}
	}
	travRec := httptest.NewRecorder()
	srv.UIHandler().ServeHTTP(travRec, httptest.NewRequest(http.MethodGet, "/assets/../index.html", nil))
	if travRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on UIHandler direct traversal path, got %d", travRec.Code)
	}
}

func TestUIHandler_ExpoUniversalLayoutAndSPARoutes(t *testing.T) {
	mockFS := fstest.MapFS{
		"index.html":                                 {Data: []byte("<!doctype html><html><body>expo</body></html>")},
		"reset.css":                                  {Data: []byte("html,body,#root{height:100%}")},
		"rnw-empty.css":                              {Data: []byte{}},
		"manifest.webmanifest":                       {Data: []byte(`{"name":"Converge"}`)},
		"icons/icon-192.png":                         {Data: []byte("png-bytes")},
		"_expo/static/js/web/entry-abc123.js":        {Data: []byte("console.log('ok')")},
		"_expo/static/js/web/entry-abc123.js.map":    {Data: []byte("{}")},
		".env":                                       {Data: []byte("SECRET=1")},
		"assets/app-def456.css":                      {Data: []byte("body{}")},
		"assets/app-def456.css.map":                  {Data: []byte("{}")},
	}
	handler := uiHandlerWithFS(mockFS)

	// Immutable Expo static bundles.
	for _, tc := range []struct {
		path string
		ct   string
		cc   string
	}{
		{"/_expo/static/js/web/entry-abc123.js", "text/javascript", "public, max-age=31536000, immutable"},
		{"/assets/app-def456.css", "text/css", "public, max-age=31536000, immutable"},
		{"/reset.css", "text/css; charset=utf-8", "public, max-age=300, must-revalidate"},
		{"/rnw-empty.css", "text/css; charset=utf-8", "public, max-age=300, must-revalidate"},
		{"/manifest.webmanifest", "application/manifest+json; charset=utf-8", "public, max-age=300, must-revalidate"},
		{"/icons/icon-192.png", "image/png", "public, max-age=300, must-revalidate"},
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", tc.path, rec.Code)
		}
		if gotCT := rec.Header().Get("Content-Type"); !strings.Contains(gotCT, tc.ct) {
			t.Fatalf("GET %s Content-Type = %q, want substring %q", tc.path, gotCT, tc.ct)
		}
		if gotCC := rec.Header().Get("Cache-Control"); gotCC != tc.cc {
			t.Fatalf("GET %s Cache-Control = %q, want %q", tc.path, gotCC, tc.cc)
		}
		if rec.Header().Get("Content-Security-Policy") != uiCSP {
			t.Fatalf("GET %s did not preserve strict uiCSP", tc.path)
		}
	}

	// Allowlisted extensionless SPA routes serve index.html with no-store.
	for _, route := range []string{
		"/inbox",
		"/inbox/",
		"/missions",
		"/missions/m-123",
		"/runs/wf-456",
		"/incidents/inc-789",
		"/floor",
		"/catalog",
		"/ops",
		"/pair",
		"/p/diverge/hub",
		"/p/diverge/envs/e1",
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, route, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", route, rec.Code)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("GET %s Cache-Control = %q, want no-store", route, cc)
		}
		if !strings.Contains(rec.Body.String(), "expo") {
			t.Fatalf("GET %s did not serve index.html, got %q", route, rec.Body.String())
		}
	}

	// Reject dotfiles, source maps, traversal, backslashes, multi-segment SPA paths, and unknown paths.
	for _, bad := range []string{
		"/.env",
		"/_expo/static/js/web/entry-abc123.js.map",
		"/assets/app-def456.css.map",
		"/_expo/static/../index.html",
		"/icons/../index.html",
		`/assets\..\index.html`,
		"/missions/a/b",
		"/missions/foo.js",
		"/runs/",
		"/p",
		"/p/",
		"/p/diverge",
		"/p/diverge/",
		"/p/diverge/bad.js",
		"/p//hub",
		"/unknown",
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, bad, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %q = %d, want 404", bad, rec.Code)
		}
	}
}

func TestUIHandler_DisableEmbeddedUI(t *testing.T) {
	srv := NewServer(Config{DisableEmbeddedUI: true})
	mux := http.NewServeMux()
	srv.Register(mux)

	for _, target := range []string{"/ui/", "/ui"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 for %s when DisableEmbeddedUI is true, got %d", target, rec.Code)
		}
	}

	directRec := httptest.NewRecorder()
	srv.UIHandler().ServeHTTP(directRec, httptest.NewRequest(http.MethodGet, "/", nil))
	if directRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 from direct UIHandler() when DisableEmbeddedUI is true, got %d", directRec.Code)
	}
}

func TestUIHandler_UIDirOverride(t *testing.T) {
	uiDir := t.TempDir()
	customHTML := "<!doctype html><html><body>custom-ui-dir</body></html>"
	if err := os.WriteFile(filepath.Join(uiDir, "index.html"), []byte(customHTML), 0o600); err != nil {
		t.Fatalf("write custom index.html: %v", err)
	}

	srv := NewServer(Config{UIDir: uiDir})
	mux := http.NewServeMux()
	srv.Register(mux)

	for _, target := range []string{"/ui/", "/ui/incidents/inc-42"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", target, rec.Code)
		}
		if rec.Body.String() != customHTML {
			t.Fatalf("GET %s body = %q, want %q", target, rec.Body.String(), customHTML)
		}
		for header, want := range map[string]string{
			"Content-Security-Policy":      uiCSP,
			"X-Content-Type-Options":       "nosniff",
			"X-Frame-Options":              "DENY",
			"Referrer-Policy":              "no-referrer",
			"Cross-Origin-Opener-Policy":   "same-origin",
			"Cross-Origin-Resource-Policy": "same-origin",
			"Cache-Control":                "no-store",
		} {
			if got := rec.Header().Get(header); got != want {
				t.Fatalf("GET %s header %s = %q, want %q", target, header, got, want)
			}
		}
		if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
			t.Fatalf("GET %s unexpected Content-Type: %q", target, ct)
		}
		if rec.Header().Get("Permissions-Policy") == "" {
			t.Fatalf("GET %s expected non-empty Permissions-Policy header", target)
		}
	}
}

func TestUIHandler_IncidentsRoute(t *testing.T) {
	srv := NewServer(Config{})
	mux := http.NewServeMux()
	srv.Register(mux)

	okRec := httptest.NewRecorder()
	mux.ServeHTTP(okRec, httptest.NewRequest(http.MethodGet, "/ui/incidents/inc-42", nil))
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for /ui/incidents/inc-42, got %d", okRec.Code)
	}
	if ct := okRec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("unexpected Content-Type for /ui/incidents/inc-42: %q", ct)
	}
	if cc := okRec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("unexpected Cache-Control for /ui/incidents/inc-42: %q", cc)
	}
	if csp := okRec.Header().Get("Content-Security-Policy"); csp != uiCSP {
		t.Fatalf("unexpected CSP for /ui/incidents/inc-42: %q", csp)
	}

	missRec := httptest.NewRecorder()
	mux.ServeHTTP(missRec, httptest.NewRequest(http.MethodGet, "/ui/incidents/", nil))
	if missRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for /ui/incidents/ with empty id, got %d", missRec.Code)
	}
}
