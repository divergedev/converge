package vcs

import (
	"context"
	"crypto/rand"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	defaultTransportRPS            = 10.0
	defaultTransportBurst          = 20
	defaultTransportMaxRetries     = 3
	defaultTransportInitialBackoff = 250 * time.Millisecond
)

// HTTPTransportConfig configures a shared token-bucket rate limiter and jittered retry
// transport for VCS HTTP REST clients.
type HTTPTransportConfig struct {
	RequestsPerSecond float64
	Burst             int
	MaxRetries        int
	InitialBackoff    time.Duration
	Base              http.RoundTripper
	OnRequest         func(statusCode int)
}

// RateLimitTransport wraps an http.RoundTripper with a shared token-bucket limiter and
// retry logic for HTTP 429 and transient 5xx responses.
type RateLimitTransport struct {
	bucket         *TokenBucket
	maxRetries     int
	initialBackoff time.Duration
	base           http.RoundTripper
	onRequest      func(statusCode int)
}

// NewRateLimitTransport constructs a rate-limited HTTP RoundTripper.
func NewRateLimitTransport(cfg HTTPTransportConfig) *RateLimitTransport {
	rps := cfg.RequestsPerSecond
	if rps <= 0 {
		rps = defaultTransportRPS
	}
	burst := cfg.Burst
	if burst <= 0 {
		burst = defaultTransportBurst
	}
	maxRetries := cfg.MaxRetries
	if maxRetries < 0 {
		maxRetries = 0
	}
	if maxRetries == 0 {
		maxRetries = defaultTransportMaxRetries
	}
	backoff := cfg.InitialBackoff
	if backoff <= 0 {
		backoff = defaultTransportInitialBackoff
	}
	base := cfg.Base
	if base == nil {
		base = http.DefaultTransport
	}
	return &RateLimitTransport{
		bucket:         NewTokenBucket(rps, burst),
		maxRetries:     maxRetries,
		initialBackoff: backoff,
		base:           base,
		onRequest:      cfg.OnRequest,
	}
}

// NewRateLimitedHTTPClient builds an *http.Client using a shared RateLimitTransport.
func NewRateLimitedHTTPClient(timeout time.Duration, cfg HTTPTransportConfig) *http.Client {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: NewRateLimitTransport(cfg),
	}
}

// RoundTrip enforces token-bucket rate limiting and bounded jittered retries on 429/5xx.
func (t *RateLimitTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var lastResp *http.Response
	var lastErr error

	for attempt := 0; attempt <= t.maxRetries; attempt++ {
		if err := t.bucket.Wait(req.Context()); err != nil {
			return nil, err
		}

		attemptReq := req
		if attempt > 0 && req.GetBody != nil {
			bodyCopy, err := req.GetBody()
			if err != nil {
				return nil, err
			}
			cloned := req.Clone(req.Context())
			cloned.Body = bodyCopy
			attemptReq = cloned
		}

		resp, err := t.base.RoundTrip(attemptReq)
		if err != nil {
			lastErr = err
			if attempt == t.maxRetries || !canRetryHTTPRequest(req) || req.Context().Err() != nil {
				return nil, err
			}
			if sleepErr := sleepWithContext(req.Context(), t.backoffDuration(attempt, "")); sleepErr != nil {
				return nil, sleepErr
			}
			continue
		}

		if t.onRequest != nil {
			t.onRequest(resp.StatusCode)
		}
		if !isRetryableHTTPStatus(resp.StatusCode) || attempt == t.maxRetries || !canRetryHTTPRequest(req) {
			return resp, nil
		}

		retryAfter := resp.Header.Get("Retry-After")
		_ = resp.Body.Close()
		lastResp = resp
		if sleepErr := sleepWithContext(req.Context(), t.backoffDuration(attempt, retryAfter)); sleepErr != nil {
			return nil, sleepErr
		}
	}

	if lastResp != nil {
		return lastResp, nil
	}
	return nil, lastErr
}

func canRetryHTTPRequest(req *http.Request) bool {
	if req.Body == nil || req.GetBody != nil {
		return true
	}
	switch req.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

func isRetryableHTTPStatus(code int) bool {
	return code == http.StatusTooManyRequests ||
		code == http.StatusBadGateway ||
		code == http.StatusServiceUnavailable ||
		code == http.StatusGatewayTimeout
}

func (t *RateLimitTransport) backoffDuration(attempt int, retryAfterHeader string) time.Duration {
	if secs, err := strconv.Atoi(strings.TrimSpace(retryAfterHeader)); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	base := t.initialBackoff << attempt
	if base > 10*time.Second {
		base = 10 * time.Second
	}
	var jitter time.Duration
	if maxJitter := int64(base/2) + 1; maxJitter > 0 {
		if n, err := rand.Int(rand.Reader, big.NewInt(maxJitter)); err == nil {
			jitter = time.Duration(n.Int64())
		}
	}
	return base + jitter
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
