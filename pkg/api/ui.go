package api

import (
	"embed"
	"net/http"
)

//go:embed ui/index.html ui/styles.css ui/app.js
var uiAssets embed.FS

const uiCSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; require-trusted-types-for 'script'"

type uiAssetSpec struct {
	file         string
	contentType  string
	cacheControl string
}

var uiRouteAssets = map[string]uiAssetSpec{
	"":            {file: "ui/index.html", contentType: "text/html; charset=utf-8", cacheControl: "no-store"},
	"/":           {file: "ui/index.html", contentType: "text/html; charset=utf-8", cacheControl: "no-store"},
	"/index.html": {file: "ui/index.html", contentType: "text/html; charset=utf-8", cacheControl: "no-store"},
	"/styles.css": {file: "ui/styles.css", contentType: "text/css; charset=utf-8", cacheControl: "no-cache"},
	"/app.js":     {file: "ui/app.js", contentType: "text/javascript; charset=utf-8", cacheControl: "no-cache"},
}

// UIHandler serves the embedded zero-dependency Converge Web UI with strict CSP,
// anti-framing, Trusted Types, and same-origin isolation headers.
func (s *Server) UIHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}

		spec, ok := uiRouteAssets[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}

		data, err := uiAssets.ReadFile(spec.file)
		if err != nil {
			http.NotFound(w, r)
			return
		}

		h := w.Header()
		h.Set("Content-Security-Policy", uiCSP)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Cache-Control", spec.cacheControl)
		h.Set("Content-Type", spec.contentType)

		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(data)
	})
}
