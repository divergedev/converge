package egress

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultJobIDHeader      = "X-Converge-Job-Id"
	maxSanitizedTaskLen     = 128
	statelessNonceVer       = "cvg1"
	statelessNonceVer2      = "cvg2"
	defaultPausedCacheTTL   = 2 * time.Second
	maxPausedCacheEntries   = 4096
)

type jobIDContextKey struct{}

// SanitizeTaskID normalizes any runID into ^[a-zA-Z0-9\-._]{1,128}$. When characters are
// replaced or runID exceeds 128 bytes, an 8-hex-char SHA-256 suffix prevents collisions.
func SanitizeTaskID(runID string) string {
	trimmed := strings.TrimSpace(runID)
	if trimmed == "" {
		return "task"
	}

	var b strings.Builder
	b.Grow(len(trimmed))
	modified := false
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
			modified = true
		}
	}

	cleaned := strings.Trim(b.String(), "-")
	if cleaned != b.String() {
		modified = true
	}
	if !modified && len(cleaned) > 0 && len(cleaned) <= maxSanitizedTaskLen {
		return cleaned
	}

	sum := sha256.Sum256([]byte(trimmed))
	suffix := hex.EncodeToString(sum[:4])
	if cleaned == "" {
		cleaned = "task"
	}
	maxPrefix := maxSanitizedTaskLen - 1 - len(suffix)
	if len(cleaned) > maxPrefix {
		cleaned = strings.TrimRight(cleaned[:maxPrefix], "-")
		if cleaned == "" {
			cleaned = "task"
		}
	}
	return cleaned + "-" + suffix
}

// SignNonce mints a stateless HMAC-SHA256 bearer token cvg1.<taskID>.<expUnix>.<hexHMAC>.
func SignNonce(signingKey, runID string, exp time.Time) string {
	key := strings.TrimSpace(signingKey)
	if key == "" || strings.TrimSpace(runID) == "" {
		return ""
	}
	taskID := SanitizeTaskID(runID)
	payload := fmt.Sprintf("%s.%s.%d", statelessNonceVer, taskID, exp.UTC().Unix())
	return payload + "." + computeNonceHMAC(key, payload)
}

// SignNonceForDispatch mints a generation-scoped stateless HMAC-SHA256 bearer token
// cvg2.<taskID>.<dispatchSeq>.<expUnix>.<hexHMAC> when dispatchSeq > 0, or cvg1 otherwise.
func SignNonceForDispatch(signingKey, runID string, dispatchSeq int, exp time.Time) string {
	if dispatchSeq <= 0 {
		return SignNonce(signingKey, runID, exp)
	}
	key := strings.TrimSpace(signingKey)
	if key == "" || strings.TrimSpace(runID) == "" {
		return ""
	}
	taskID := SanitizeTaskID(runID)
	payload := fmt.Sprintf("%s.%s.%d.%d", statelessNonceVer2, taskID, dispatchSeq, exp.UTC().Unix())
	return payload + "." + computeNonceHMAC(key, payload)
}

// VerifySignedNonce validates a stateless cvg1 or cvg2 token against now.
func VerifySignedNonce(signingKey, token string, now time.Time) (string, bool) {
	taskID, _, ok := VerifySignedNonceWithSeq(signingKey, token, now)
	return taskID, ok
}

// VerifySignedNonceWithSeq validates a stateless cvg1 or cvg2 token against now and returns
// its sanitized taskID and dispatch sequence (0 for legacy cvg1 tokens).
func VerifySignedNonceWithSeq(signingKey, token string, now time.Time) (string, int, bool) {
	key := strings.TrimSpace(signingKey)
	if key == "" {
		return "", 0, false
	}
	isV2 := strings.HasPrefix(token, statelessNonceVer2+".")
	isV1 := strings.HasPrefix(token, statelessNonceVer+".")
	if !isV1 && !isV2 {
		return "", 0, false
	}
	verPrefixLen := len(statelessNonceVer) + 1
	if isV2 {
		verPrefixLen = len(statelessNonceVer2) + 1
	}

	lastDot := strings.LastIndexByte(token, '.')
	if lastDot <= verPrefixLen {
		return "", 0, false
	}
	sigHex := token[lastDot+1:]
	payload := token[:lastDot]

	prevDot := strings.LastIndexByte(payload, '.')
	if prevDot <= verPrefixLen {
		return "", 0, false
	}
	expStr := payload[prevDot+1:]
	middle := payload[verPrefixLen:prevDot]

	var (
		taskID      string
		dispatchSeq int
	)
	if isV2 {
		seqDot := strings.LastIndexByte(middle, '.')
		if seqDot <= 0 || seqDot >= len(middle)-1 {
			return "", 0, false
		}
		taskID = middle[:seqDot]
		seq, err := strconv.Atoi(middle[seqDot+1:])
		if err != nil || seq <= 0 {
			return "", 0, false
		}
		dispatchSeq = seq
	} else {
		taskID = middle
	}
	if !isValidTaskID(taskID) {
		return "", 0, false
	}

	expUnix, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || now.UTC().Unix() > expUnix {
		return "", 0, false
	}

	gotSig, err := hex.DecodeString(sigHex)
	if err != nil {
		return "", 0, false
	}
	wantSig, err := hex.DecodeString(computeNonceHMAC(key, payload))
	if err != nil || !hmac.Equal(gotSig, wantSig) {
		return "", 0, false
	}
	return taskID, dispatchSeq, true
}

func computeNonceHMAC(signingKey, payload string) string {
	mac := hmac.New(sha256.New, []byte(signingKey))
	_, _ = mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

func isValidTaskID(id string) bool {
	if len(id) == 0 || len(id) > maxSanitizedTaskLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' {
			continue
		}
		return false
	}
	return true
}

// StatelessProxyConfig configures a multi-replica LLM egress reverse proxy validating
// stateless HMAC sandbox nonces, stripping untrusted headers, and injecting JobIDHeader.
type StatelessProxyConfig struct {
	UpstreamURL         *url.URL
	UpstreamAPIKey      string
	UpstreamAuthHeader  string
	UpstreamAuthPrefix  string
	SigningKey          string
	JobIDHeader         string
	StripHeaderPrefixes []string
	AllowedPathPrefixes []string
	MinDispatchSeq      func(taskID string) int
	IsRunPaused         func(ctx context.Context, taskID string) bool
	PausedCacheTTL      time.Duration
	ContextHandler      http.Handler
	OnRequest           func(status string)
	Now                 func() time.Time
	Transport           http.RoundTripper
}

type pausedCacheEntry struct {
	paused    bool
	expiresAt time.Time
}

type pausedCache struct {
	mu      sync.Mutex
	entries map[string]pausedCacheEntry
	ttl     time.Duration
	maxSize int
	nowFn   func() time.Time
	lookup  func(ctx context.Context, taskID string) bool
}

func newPausedCache(lookup func(ctx context.Context, taskID string) bool, ttl time.Duration, nowFn func() time.Time) *pausedCache {
	if lookup == nil {
		return nil
	}
	if ttl <= 0 {
		ttl = defaultPausedCacheTTL
	}
	return &pausedCache{
		entries: make(map[string]pausedCacheEntry),
		ttl:     ttl,
		maxSize: maxPausedCacheEntries,
		nowFn:   nowFn,
		lookup:  lookup,
	}
}

func (c *pausedCache) isPaused(ctx context.Context, taskID string) bool {
	if c == nil {
		return false
	}
	now := c.nowFn().UTC()
	c.mu.Lock()
	if ent, ok := c.entries[taskID]; ok && now.Before(ent.expiresAt) {
		c.mu.Unlock()
		return ent.paused
	}
	c.mu.Unlock()

	paused := c.lookup(ctx, taskID)

	c.mu.Lock()
	if len(c.entries) >= c.maxSize {
		for k, v := range c.entries {
			if !now.Before(v.expiresAt) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= c.maxSize {
			for k := range c.entries {
				delete(c.entries, k)
				break
			}
		}
	}
	c.entries[taskID] = pausedCacheEntry{
		paused:    paused,
		expiresAt: now.Add(c.ttl),
	}
	c.mu.Unlock()
	return paused
}

// NewStatelessProxy constructs a stateless HMAC-authenticated outbound LLM egress reverse proxy.
func NewStatelessProxy(cfg StatelessProxyConfig) (http.Handler, error) {
	if cfg.UpstreamURL == nil || (cfg.UpstreamURL.Scheme != "http" && cfg.UpstreamURL.Scheme != "https") || cfg.UpstreamURL.Host == "" {
		return nil, errors.New("stateless egress proxy UpstreamURL must be a valid HTTP(S) URL")
	}
	signingKey := strings.TrimSpace(cfg.SigningKey)
	if signingKey == "" {
		return nil, errors.New("stateless egress proxy SigningKey is required")
	}

	rawPrefixes := cfg.AllowedPathPrefixes
	if len(rawPrefixes) == 0 {
		rawPrefixes = []string{"/proxy/google/", "/proxy/anthropic/", "/v1beta/", "/v1/"}
	}
	cleanPrefixes := make([]string, 0, len(rawPrefixes))
	for _, p := range rawPrefixes {
		if cleaned := path.Clean("/" + strings.TrimSpace(p)); cleaned != "" && cleaned != "/" {
			cleanPrefixes = append(cleanPrefixes, cleaned)
		}
	}
	if len(cleanPrefixes) == 0 {
		return nil, errors.New("stateless egress proxy AllowedPathPrefixes must not be empty")
	}

	authHeader := strings.TrimSpace(cfg.UpstreamAuthHeader)
	authPrefix := cfg.UpstreamAuthPrefix
	if authHeader == "" {
		authHeader = "Authorization"
		if authPrefix == "" {
			authPrefix = "Bearer "
		}
	}
	jobIDHeader := strings.TrimSpace(cfg.JobIDHeader)
	if jobIDHeader == "" {
		jobIDHeader = defaultJobIDHeader
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	upstreamKey := strings.TrimSpace(cfg.UpstreamAPIKey)
	pauseCheck := newPausedCache(cfg.IsRunPaused, cfg.PausedCacheTTL, nowFn)

	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(cfg.UpstreamURL)
			pr.Out.Host = cfg.UpstreamURL.Host
			pr.Out.Header.Del("Authorization")
			pr.Out.Header.Del("X-Api-Key")
			pr.Out.Header.Del("X-Goog-Api-Key")
			pr.Out.Header.Del(jobIDHeader)
			for name := range pr.Out.Header {
				lowerName := strings.ToLower(name)
				for _, pref := range cfg.StripHeaderPrefixes {
					if pref != "" && strings.HasPrefix(lowerName, strings.ToLower(strings.TrimSpace(pref))) {
						pr.Out.Header.Del(name)
						break
					}
				}
			}
			if upstreamKey != "" {
				pr.Out.Header.Set(authHeader, authPrefix+upstreamKey)
			}
			if taskID, ok := pr.In.Context().Value(jobIDContextKey{}).(string); ok && taskID != "" {
				pr.Out.Header.Set(jobIDHeader, taskID)
			}
		},
	}
	if cfg.Transport != nil {
		rp.Transport = cfg.Transport
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record := func(status string) {
			if cfg.OnRequest != nil {
				cfg.OnRequest(status)
			}
		}

		isContextRoute := cfg.ContextHandler != nil && isPathAllowed(r.URL.Path, r.URL.EscapedPath(), []string{"/context/"})
		if !isContextRoute && !isPathAllowed(r.URL.Path, r.URL.EscapedPath(), cleanPrefixes) {
			record("403")
			http.Error(w, "disallowed egress path", http.StatusForbidden)
			return
		}

		tok, ok := extractNonce(r)
		if !ok {
			record("401")
			http.Error(w, "missing sandbox egress token", http.StatusUnauthorized)
			return
		}

		taskID, seq, valid := VerifySignedNonceWithSeq(signingKey, tok, nowFn().UTC())
		if !valid {
			record("401")
			http.Error(w, "invalid or expired sandbox egress token", http.StatusUnauthorized)
			return
		}
		if cfg.MinDispatchSeq != nil {
			if minSeq := cfg.MinDispatchSeq(taskID); minSeq > 0 && seq < minSeq {
				record("401")
				http.Error(w, "stale sandbox generation token", http.StatusUnauthorized)
				return
			}
		}
		if pauseCheck != nil && pauseCheck.isPaused(r.Context(), taskID) {
			w.Header().Set("Retry-After", "5")
			record("429")
			http.Error(w, ErrRunPaused.Error(), http.StatusTooManyRequests)
			return
		}

		record("200")
		ctx := context.WithValue(r.Context(), jobIDContextKey{}, taskID)
		if isContextRoute {
			cfg.ContextHandler.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		rp.ServeHTTP(w, r.WithContext(ctx))
	}), nil
}
