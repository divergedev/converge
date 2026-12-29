package api

import (
	"embed"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
)

//go:embed all:ui/dist
var uiAssets embed.FS

const uiCSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; require-trusted-types-for 'script'"

func contentTypeForUIPath(cleanPath string) string {
	switch strings.ToLower(filepath.Ext(cleanPath)) {
	case ".html":
		return "text/html; charset=utf-8"
	case ".js", ".mjs":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".png":
		return "image/png"
	case ".webp":
		return "image/webp"
	case ".ico":
		return "image/x-icon"
	case ".webmanifest":
		return "application/manifest+json; charset=utf-8"
	case ".json":
		return "application/json; charset=utf-8"
	default:
		if ct := mime.TypeByExtension(filepath.Ext(cleanPath)); ct != "" {
			return ct
		}
		return "application/octet-stream"
	}
}

func isAllowedSPARoute(rawPath string) bool {
	if !strings.HasPrefix(rawPath, "/") {
		return false
	}
	if strings.ContainsAny(rawPath, ".\\") || strings.Contains(rawPath, "//") {
		return false
	}
	trimmed := strings.TrimSuffix(rawPath, "/")
	switch trimmed {
	case "/inbox", "/missions", "/floor", "/catalog", "/ops", "/new-task", "/pair":
		return true
	}
	for _, prefix := range []string{"/missions/", "/runs/", "/incidents/"} {
		if strings.HasPrefix(trimmed, prefix) {
			id := strings.TrimPrefix(trimmed, prefix)
			if id != "" && !strings.ContainsAny(id, "/ \t\r\n") {
				return true
			}
		}
	}
	if strings.HasPrefix(trimmed, "/p/") {
		rest := strings.TrimPrefix(trimmed, "/p/")
		parts := strings.Split(rest, "/")
		if len(parts) >= 2 {
			for _, part := range parts {
				if part == "" || strings.ContainsAny(part, " \t\r\n") {
					return false
				}
			}
			return true
		}
	}
	return false
}

func resolveUIRequest(rawPath string) (relPath, cacheControl string, ok bool) {
	if strings.Contains(rawPath, "..") || strings.Contains(rawPath, `\`) || strings.ContainsRune(rawPath, '\x00') {
		return "", "", false
	}
	switch rawPath {
	case "", "/", "/index.html":
		return "index.html", "no-store", true
	case "/reset.css", "/rnw-empty.css", "/manifest.webmanifest":
		return strings.TrimPrefix(rawPath, "/"), "public, max-age=300, must-revalidate", true
	}
	if strings.HasPrefix(rawPath, "/assets/") || strings.HasPrefix(rawPath, "/_expo/static/") {
		cleaned := strings.TrimPrefix(path.Clean(rawPath), "/")
		if (!strings.HasPrefix(cleaned, "assets/") && !strings.HasPrefix(cleaned, "_expo/static/")) ||
			strings.Contains(cleaned, "..") ||
			strings.HasSuffix(strings.ToLower(cleaned), ".map") {
			return "", "", false
		}
		return cleaned, "public, max-age=31536000, immutable", true
	}
	if strings.HasPrefix(rawPath, "/icons/") {
		cleaned := strings.TrimPrefix(path.Clean(rawPath), "/")
		if !strings.HasPrefix(cleaned, "icons/") ||
			strings.Contains(cleaned, "..") ||
			strings.HasSuffix(strings.ToLower(cleaned), ".map") {
			return "", "", false
		}
		return cleaned, "public, max-age=300, must-revalidate", true
	}
	if isAllowedSPARoute(rawPath) {
		return "index.html", "no-store", true
	}
	return "", "", false
}

// UIHandler serves the embedded Converge Studio production bundle (or UIDir when
// configured) with strict CSP, anti-framing, Trusted Types, and same-origin
// isolation headers. Returns 404 when DisableEmbeddedUI is true.
func (s *Server) UIHandler() http.Handler {
	if s.cfg.DisableEmbeddedUI {
		return http.NotFoundHandler()
	}
	if dir := strings.TrimSpace(s.cfg.UIDir); dir != "" {
		return uiHandlerWithFS(os.DirFS(dir))
	}
	distFS, err := fs.Sub(uiAssets, "ui/dist")
	if err != nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.NotFound(w, nil)
		})
	}
	return uiHandlerWithFS(distFS)
}

func uiHandlerWithFS(distFS fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}

		relPath, cacheControl, ok := resolveUIRequest(strings.TrimSpace(r.URL.Path))
		if !ok {
			http.NotFound(w, r)
			return
		}

		info, statErr := fs.Stat(distFS, relPath)
		if statErr != nil || info.IsDir() {
			http.NotFound(w, r)
			return
		}
		data, readErr := fs.ReadFile(distFS, relPath)
		if readErr != nil {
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
		h.Set("Cache-Control", cacheControl)
		h.Set("Content-Type", contentTypeForUIPath(relPath))

		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(data)
	})
}
