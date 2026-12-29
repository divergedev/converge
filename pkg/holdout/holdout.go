package holdout

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strings"
	"time"
)

// Header represents a single HTTP header name/value pair, preserving multi-value headers.
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// IsBannedHeader reports whether name is a credential-bearing header disallowed inside holdout bundles.
func IsBannedHeader(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "authorization", "cookie", "x-api-key", "proxy-authorization":
		return true
	default:
		return false
	}
}

// Scenario defines a single out-of-repo HTTP verification check run against a deployed
// candidate or preview environment.
type Scenario struct {
	ID                string            `json:"id"`
	RepoPattern       string            `json:"repoPattern,omitempty"`
	Method            string            `json:"method,omitempty"`
	Path              string            `json:"path"`
	Headers           map[string]string `json:"headers,omitempty"`
	HeaderList        []Header          `json:"headerList,omitempty"`
	Body              string            `json:"body,omitempty"`
	ExpectStatus      int               `json:"expectStatus,omitempty"`
	RequireSubstrings []string          `json:"requireSubstrings,omitempty"`
	ForbidSubstrings  []string          `json:"forbidSubstrings,omitempty"`
	MaxLatency        time.Duration     `json:"maxLatency,omitempty"`
}

// ScenarioOutcome records the pass/fail detail of one scenario without leaking secrets.
type ScenarioOutcome struct {
	ID         string        `json:"id"`
	Passed     bool          `json:"passed"`
	StatusCode int           `json:"statusCode,omitempty"`
	Latency    time.Duration `json:"latency"`
	Reason     string        `json:"reason,omitempty"`
}

// Result aggregates all holdout scenario checks for a candidate endpoint.
type Result struct {
	Passed   bool              `json:"passed"`
	Executed int               `json:"executed"`
	Failed   int               `json:"failed"`
	Outcomes []ScenarioOutcome `json:"outcomes,omitempty"`
}

// Runner executes out-of-repo holdout scenarios against a candidate service URL.
type Runner struct {
	Scenarios    []Scenario
	Client       *http.Client
	Now          func() time.Time
	ExtraHeaders map[string]string
}

// Verify runs every Scenario matching repoPath against baseURL, failing closed if any fails.
func (r *Runner) Verify(ctx context.Context, baseURL, repoPath string) (Result, error) {
	trimmedBase := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	u, err := url.Parse(trimmedBase)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return Result{}, errors.New("holdout baseURL must be a valid HTTP(S) URL")
	}

	hc := r.Client
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	nowFn := r.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	out := Result{Passed: true}
	for _, sc := range r.Scenarios {
		if !matchesRepoPattern(sc.RepoPattern, repoPath) {
			continue
		}
		out.Executed++
		so := r.runOne(ctx, hc, nowFn, trimmedBase, sc)
		if !so.Passed {
			out.Passed = false
			out.Failed++
		}
		out.Outcomes = append(out.Outcomes, so)
	}
	return out, nil
}

func (r *Runner) runOne(ctx context.Context, hc *http.Client, nowFn func() time.Time, baseURL string, sc Scenario) ScenarioOutcome {
	method := strings.ToUpper(strings.TrimSpace(sc.Method))
	if method == "" {
		method = http.MethodGet
	}
	reqPath := "/" + strings.TrimLeft(strings.TrimSpace(sc.Path), "/")
	expectStatus := sc.ExpectStatus
	if expectStatus <= 0 {
		expectStatus = http.StatusOK
	}

	var bodyReader io.Reader
	if sc.Body != "" {
		bodyReader = strings.NewReader(sc.Body)
	}
	req, err := http.NewRequestWithContext(ctx, method, baseURL+reqPath, bodyReader)
	if err != nil {
		return ScenarioOutcome{ID: sc.ID, Passed: false, Reason: fmt.Sprintf("build request: %v", err)}
	}
	headerKeys := make([]string, 0, len(sc.Headers))
	for k := range sc.Headers {
		headerKeys = append(headerKeys, k)
	}
	sort.Strings(headerKeys)
	for _, k := range headerKeys {
		if strings.TrimSpace(k) == "" {
			continue
		}
		req.Header.Set(k, sc.Headers[k])
	}
	for _, h := range sc.HeaderList {
		if strings.TrimSpace(h.Name) == "" {
			continue
		}
		req.Header.Add(h.Name, h.Value)
	}
	extraKeys := make([]string, 0, len(r.ExtraHeaders))
	for k := range r.ExtraHeaders {
		extraKeys = append(extraKeys, k)
	}
	sort.Strings(extraKeys)
	for _, k := range extraKeys {
		if strings.TrimSpace(k) == "" {
			continue
		}
		req.Header.Set(k, r.ExtraHeaders[k])
	}

	start := nowFn()
	resp, err := hc.Do(req)
	latency := nowFn().Sub(start)
	if err != nil {
		return ScenarioOutcome{ID: sc.ID, Passed: false, Latency: latency, Reason: fmt.Sprintf("request error: %v", err)}
	}
	defer func() { _ = resp.Body.Close() }()

	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if readErr != nil {
		return ScenarioOutcome{ID: sc.ID, Passed: false, StatusCode: resp.StatusCode, Latency: latency, Reason: fmt.Sprintf("read response: %v", readErr)}
	}
	if resp.StatusCode != expectStatus {
		return ScenarioOutcome{
			ID:         sc.ID,
			Passed:     false,
			StatusCode: resp.StatusCode,
			Latency:    latency,
			Reason:     fmt.Sprintf("status %d != expected %d", resp.StatusCode, expectStatus),
		}
	}
	if sc.MaxLatency > 0 && latency > sc.MaxLatency {
		return ScenarioOutcome{
			ID:         sc.ID,
			Passed:     false,
			StatusCode: resp.StatusCode,
			Latency:    latency,
			Reason:     fmt.Sprintf("latency %s exceeded %s", latency, sc.MaxLatency),
		}
	}
	text := string(raw)
	for _, sub := range sc.RequireSubstrings {
		if !strings.Contains(text, sub) {
			return ScenarioOutcome{
				ID:         sc.ID,
				Passed:     false,
				StatusCode: resp.StatusCode,
				Latency:    latency,
				Reason:     fmt.Sprintf("missing required substring %q", sub),
			}
		}
	}
	for _, bad := range sc.ForbidSubstrings {
		if bad != "" && strings.Contains(text, bad) {
			return ScenarioOutcome{
				ID:         sc.ID,
				Passed:     false,
				StatusCode: resp.StatusCode,
				Latency:    latency,
				Reason:     fmt.Sprintf("matched forbidden substring %q", bad),
			}
		}
	}

	return ScenarioOutcome{
		ID:         sc.ID,
		Passed:     true,
		StatusCode: resp.StatusCode,
		Latency:    latency,
	}
}

func matchesRepoPattern(pattern, repoPath string) bool {
	p := strings.TrimSpace(pattern)
	if p == "" || p == "*" {
		return true
	}
	if ok, err := path.Match(p, strings.TrimSpace(repoPath)); err == nil && ok {
		return true
	}
	return path.Base(strings.TrimSpace(repoPath)) == p
}
