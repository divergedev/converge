package api

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/remotemodule"
)

// ExtModuleTarget registers an approved customer-hosted remote.module.v1alpha1 backend
// proxied via POST /ext/<moduleId>/v1alpha1/{manifest,slot,screen,action}.
type ExtModuleTarget struct {
	ModuleID     string
	UpstreamURL  string
	HMACSecret   string
	CellRegion   string
	AllowedRoles []string
}

var allowedExtEndpoints = map[string]string{
	"manifest": "/v1alpha1/manifest",
	"slot":     "/v1alpha1/slot",
	"screen":   "/v1alpha1/screen",
	"action":   "/v1alpha1/action",
}

func (s *Server) extProxyMaxBytes() int64 {
	if s != nil && s.cfg.ExtProxyMaxBytes > 0 {
		return s.cfg.ExtProxyMaxBytes
	}
	return remotemodule.MaxBodyBytes
}

func (s *Server) extProxyHTTPClient(endpoint string) *http.Client {
	timeout := 10 * time.Second
	if endpoint == "slot" {
		timeout = 3 * time.Second
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DisableCompression: true,
		},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("upstream redirects are forbidden")
		},
	}
}

func normalizeMetricRoute(rawPath string) string {
	switch {
	case strings.HasPrefix(rawPath, "/ext/"):
		// Counted exclusively by converge_remote_ext_requests_total.
		return ""
	case strings.HasPrefix(rawPath, "/converge.v1.ConvergeService/"):
		return rawPath
	case strings.HasPrefix(rawPath, "/auth/web/step-up"):
		return "/auth/web/step-up"
	case strings.HasPrefix(rawPath, "/api/"):
		return "/api/other"
	default:
		return "/other"
	}
}

func isAllowedOriginHeader(originHeader string, r *http.Request, allowedOrigins []string) bool {
	origin := strings.TrimSpace(originHeader)
	if origin == "" {
		return false
	}
	parsedOrigin, err := url.Parse(origin)
	if err != nil || parsedOrigin.Scheme == "" || parsedOrigin.Host == "" {
		return false
	}
	if len(allowedOrigins) > 0 {
		for _, cand := range allowedOrigins {
			if strings.EqualFold(strings.TrimRight(strings.TrimSpace(cand), "/"), strings.TrimRight(origin, "/")) {
				return true
			}
		}
		return false
	}
	// Default strict same-origin match: require https (or http on loopback only) and matching Host.
	scheme := strings.ToLower(parsedOrigin.Scheme)
	host := strings.ToLower(parsedOrigin.Hostname())
	isLoopback := host == "127.0.0.1" || host == "localhost" || host == "::1"
	if scheme != "https" && !(scheme == "http" && isLoopback) {
		return false
	}
	return strings.EqualFold(parsedOrigin.Host, r.Host)
}

func callerHasAnyRole(p auth.Principal, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, want := range allowed {
		w := strings.TrimSpace(want)
		for _, have := range p.GlobalRoles {
			if strings.EqualFold(strings.TrimSpace(have), w) {
				return true
			}
		}
	}
	return false
}

// ExtProxyHandler serves uniform POST /ext/<moduleId>/v1alpha1/{manifest,slot,screen,action}.
// Strips cookies/auth headers, enforces CSRF + 64 KiB req/resp caps + Accept-Encoding: identity,
// rejects upstream Content-Encoding, and injects HMAC-signed caller assertions.
func (s *Server) ExtProxyHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")

		if r.Method != http.MethodPost {
			remotemodule.WriteError(w, http.StatusMethodNotAllowed, remotemodule.ErrorBody{
				Code:    "INVALID_ARGUMENT",
				Message: "Only POST is permitted on /ext/ module endpoints.",
			})
			return
		}
		ct := strings.TrimSpace(r.Header.Get("Content-Type"))
		if !remotemodule.JSONContentTypeRe.MatchString(ct) {
			remotemodule.WriteError(w, http.StatusUnsupportedMediaType, remotemodule.ErrorBody{
				Code:    "INVALID_ARGUMENT",
				Message: "Content-Type must be application/json.",
			})
			return
		}
		if sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); sfs != "same-origin" {
			remotemodule.WriteError(w, http.StatusForbidden, remotemodule.ErrorBody{
				Code:    "PERMISSION_DENIED",
				Message: "Sec-Fetch-Site must be same-origin.",
			})
			return
		}
		if !isAllowedOriginHeader(r.Header.Get("Origin"), r, s.cfg.AllowedOrigins) {
			remotemodule.WriteError(w, http.StatusForbidden, remotemodule.ErrorBody{
				Code:    "PERMISSION_DENIED",
				Message: "Origin header is missing or does not match allowed origins.",
			})
			return
		}

		// Parse /ext/<moduleId>/v1alpha1/<endpoint>
		rest := strings.TrimPrefix(r.URL.Path, "/ext/")
		parts := strings.Split(rest, "/")
		if len(parts) != 3 || parts[1] != "v1alpha1" {
			remotemodule.WriteError(w, http.StatusNotFound, remotemodule.ErrorBody{
				Code:    "INVALID_ARGUMENT",
				Message: "Unknown extension module route.",
			})
			return
		}
		moduleID := parts[0]
		endpoint := parts[2]
		upstreamSuffix, ok := allowedExtEndpoints[endpoint]
		if !remotemodule.ModuleIDRe.MatchString(moduleID) || !ok {
			remotemodule.WriteError(w, http.StatusNotFound, remotemodule.ErrorBody{
				Code:    "INVALID_ARGUMENT",
				Message: "Invalid module id or endpoint.",
			})
			return
		}

		p, authFail := s.authenticateHTTPRequest(r.Context(), r)
		if authFail != nil {
			remotemodule.WriteError(w, authFail.httpStatus, remotemodule.ErrorBody{
				Code:    authFail.code,
				Message: authFail.err.Error(),
			})
			return
		}
		if p.Kind != auth.PrincipalHuman || p.Channel == auth.ChannelAgentOBO || strings.TrimSpace(p.DelegatedByAgent) != "" {
			remotemodule.WriteError(w, http.StatusForbidden, remotemodule.ErrorBody{
				Code:    "PERMISSION_DENIED",
				Message: "Extension modules require a non-delegated human principal.",
			})
			return
		}

		target, configured := s.cfg.ExtModules[moduleID]
		if !configured || strings.TrimSpace(target.UpstreamURL) == "" || strings.TrimSpace(target.HMACSecret) == "" {
			remotemodule.WriteError(w, http.StatusNotFound, remotemodule.ErrorBody{
				Code:    "INVALID_ARGUMENT",
				Message: "Extension module is not registered.",
			})
			return
		}
		cellRegion := strings.TrimSpace(strings.ToLower(s.cellRegion()))
		modRegion := strings.TrimSpace(strings.ToLower(target.CellRegion))
		if modRegion == "" || modRegion == "default" || cellRegion == "" || cellRegion == "default" || modRegion != cellRegion {
			remotemodule.WriteError(w, http.StatusForbidden, remotemodule.ErrorBody{
				Code:    "PERMISSION_DENIED",
				Message: "Extension module residency does not match cell region.",
			})
			return
		}
		if !callerHasAnyRole(p, target.AllowedRoles) {
			remotemodule.WriteError(w, http.StatusForbidden, remotemodule.ErrorBody{
				Code:    "PERMISSION_DENIED",
				Message: "Caller is not authorized for this extension module.",
			})
			return
		}

		maxBytes := s.extProxyMaxBytes()
		r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
		reqBody, readErr := io.ReadAll(r.Body)
		if readErr != nil {
			var maxErr *http.MaxBytesError
			if errors.As(readErr, &maxErr) {
				remotemodule.WriteError(w, http.StatusRequestEntityTooLarge, remotemodule.ErrorBody{
					Code:    "INVALID_ARGUMENT",
					Message: "Extension request exceeds maximum byte limit.",
				})
				return
			}
			remotemodule.WriteError(w, http.StatusBadRequest, remotemodule.ErrorBody{
				Code:    "INVALID_ARGUMENT",
				Message: "Failed to read request body.",
			})
			return
		}

		upstreamBase := strings.TrimRight(strings.TrimSpace(target.UpstreamURL), "/")
		upstreamReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, upstreamBase+upstreamSuffix, bytes.NewReader(reqBody))
		if err != nil {
			remotemodule.WriteError(w, http.StatusBadGateway, remotemodule.ErrorBody{
				Code:    "INTERNAL",
				Message: "Invalid upstream module URL.",
			})
			return
		}

		// Explicitly do NOT copy inbound Cookie, Authorization, X-Auth-Request-*, X-Verified-*, or X-Remote-Channel.
		upstreamReq.Header.Set("Content-Type", "application/json")
		upstreamReq.Header.Set("Accept", "application/json")
		upstreamReq.Header.Set("Accept-Encoding", "identity")

		now := time.Now().UTC()
		if p.Channel == auth.ChannelWebInteractive {
			if suTime, suAMR, ok := s.verifyStepUpCookie(r, p.ID, now); ok && suTime.After(p.AuthTime) {
				p.AuthTime = suTime
				if len(suAMR) > 0 {
					p.AMR = suAMR
				}
			}
		}
		ts := strconv.FormatInt(now.Unix(), 10)
		authTime := ""
		if !p.AuthTime.IsZero() {
			authTime = strconv.FormatInt(p.AuthTime.UTC().Unix(), 10)
		}
		groups := strings.Join(p.GlobalRoles, ",")
		amr := strings.Join(p.AMR, ",")
		channel := string(p.Channel)
		sig := remotemodule.SignProxyAssertion(target.HMACSecret, moduleID, p.ID, p.Email, groups, authTime, amr, channel, ts)

		upstreamReq.Header.Set(remotemodule.HeaderModuleID, moduleID)
		upstreamReq.Header.Set(remotemodule.HeaderSub, p.ID)
		upstreamReq.Header.Set(remotemodule.HeaderEmail, p.Email)
		upstreamReq.Header.Set(remotemodule.HeaderGroups, groups)
		if authTime != "" {
			upstreamReq.Header.Set(remotemodule.HeaderAuthTime, authTime)
		}
		upstreamReq.Header.Set(remotemodule.HeaderAMR, amr)
		upstreamReq.Header.Set(remotemodule.HeaderChannel, channel)
		upstreamReq.Header.Set(remotemodule.HeaderTimestamp, ts)
		upstreamReq.Header.Set(remotemodule.HeaderSignature, sig)

		resp, doErr := s.extProxyHTTPClient(endpoint).Do(upstreamReq)
		if doErr != nil {
			var netErr net.Error
			if errors.Is(doErr, context.DeadlineExceeded) || (errors.As(doErr, &netErr) && netErr.Timeout()) {
				remotemodule.WriteError(w, http.StatusGatewayTimeout, remotemodule.ErrorBody{
					Code:    "RATE_LIMITED",
					Message: "Extension module timed out.",
				})
				return
			}
			remotemodule.WriteError(w, http.StatusBadGateway, remotemodule.ErrorBody{
				Code:    "INTERNAL",
				Message: "Extension module request failed.",
			})
			return
		}
		defer func() { _ = resp.Body.Close() }()

		if ce := strings.TrimSpace(resp.Header.Get("Content-Encoding")); ce != "" {
			remotemodule.WriteError(w, http.StatusBadGateway, remotemodule.ErrorBody{
				Code:    "INTERNAL",
				Message: "Upstream module must not return Content-Encoding.",
			})
			return
		}
		if upstreamCT := strings.TrimSpace(resp.Header.Get("Content-Type")); !remotemodule.JSONContentTypeRe.MatchString(upstreamCT) {
			remotemodule.WriteError(w, http.StatusBadGateway, remotemodule.ErrorBody{
				Code:    "INTERNAL",
				Message: "Upstream module must return application/json.",
			})
			return
		}

		limitedBody, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
		if err != nil {
			remotemodule.WriteError(w, http.StatusBadGateway, remotemodule.ErrorBody{
				Code:    "INTERNAL",
				Message: "Failed to read upstream module response.",
			})
			return
		}
		if int64(len(limitedBody)) > maxBytes {
			remotemodule.WriteError(w, http.StatusBadGateway, remotemodule.ErrorBody{
				Code:    "INTERNAL",
				Message: "Upstream module response exceeds 64 KiB cap.",
			})
			return
		}

		if s.cfg.Metrics != nil {
			s.cfg.Metrics.IncExtModuleRequest(moduleID, endpoint)
		}

		h.Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(limitedBody)
	})
}
