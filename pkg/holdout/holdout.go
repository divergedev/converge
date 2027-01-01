package holdout

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/dlp"
)

const (
	// AuthProfileNone runs holdout requests without brokered authentication.
	AuthProfileNone = "none"
	// AuthProfileCredentialBroker requires a brokered session and fails closed until wired.
	AuthProfileCredentialBroker = "credential_broker"
)

var extractedVarValueRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// Header represents a single HTTP header name/value pair, preserving multi-value headers.
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// HeaderExtraction extracts a bounded value from an allowlisted response header.
type HeaderExtraction struct {
	HeaderName      string `json:"headerName"`
	LastPathSegment bool   `json:"lastPathSegment,omitempty"`
}

// VariableExtraction extracts a scalar value into an ephemeral per-scenario variable.
type VariableExtraction struct {
	VarName  string            `json:"varName"`
	JSONPath string            `json:"jsonPath,omitempty"`
	Header   *HeaderExtraction `json:"header,omitempty"`
}

// HTTPStep describes a single HTTP request step within a multi-step scenario.
type HTTPStep struct {
	Method            string               `json:"method,omitempty"`
	Path              string               `json:"path"`
	Headers           map[string]string    `json:"headers,omitempty"`
	HeaderList        []Header             `json:"headerList,omitempty"`
	Body              string               `json:"body,omitempty"`
	ExpectStatus      int                  `json:"expectStatus,omitempty"`
	RequireSubstrings []string             `json:"requireSubstrings,omitempty"`
	ForbidSubstrings  []string             `json:"forbidSubstrings,omitempty"`
	MaxLatency        time.Duration        `json:"maxLatency,omitempty"`
	Extractions       []VariableExtraction `json:"extractions,omitempty"`
}

// WaitConditionStep repeatedly polls a read-only GET/HEAD step until assertions pass or timeout elapses.
type WaitConditionStep struct {
	Poll     HTTPStep      `json:"poll"`
	Interval time.Duration `json:"interval"`
	Timeout  time.Duration `json:"timeout"`
}

// Step represents one step in a multi-step holdout scenario.
type Step struct {
	ID            string             `json:"id"`
	HTTP          *HTTPStep          `json:"http,omitempty"`
	WaitCondition *WaitConditionStep `json:"waitCondition,omitempty"`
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

// Scenario defines a single out-of-repo HTTP verification check (legacy single request or multi-step)
// run against a deployed candidate or preview environment.
type Scenario struct {
	ID                string            `json:"id"`
	RepoPattern       string            `json:"repoPattern,omitempty"`
	AuthProfile       string            `json:"authProfile,omitempty"`
	Method            string            `json:"method,omitempty"`
	Path              string            `json:"path,omitempty"`
	Headers           map[string]string `json:"headers,omitempty"`
	HeaderList        []Header          `json:"headerList,omitempty"`
	Body              string            `json:"body,omitempty"`
	ExpectStatus      int               `json:"expectStatus,omitempty"`
	RequireSubstrings []string          `json:"requireSubstrings,omitempty"`
	ForbidSubstrings  []string          `json:"forbidSubstrings,omitempty"`
	MaxLatency        time.Duration     `json:"maxLatency,omitempty"`
	Steps             []Step            `json:"steps,omitempty"`
}

// ScenarioOutcome records the pass/fail detail of one scenario without leaking secrets.
type ScenarioOutcome struct {
	ID         string        `json:"id"`
	Passed     bool          `json:"passed"`
	StatusCode int           `json:"statusCode,omitempty"`
	Latency    time.Duration `json:"latency"`
	FailedStep int           `json:"failedStep,omitempty"`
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
	DLPInspector dlp.Inspector
	OnProgress   func(detail string)
}

func (r *Runner) reportProgress(detail string) {
	if r.OnProgress != nil {
		r.OnProgress(detail)
	}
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
		r.reportProgress("scenario=" + sc.ID)
		var so ScenarioOutcome
		if strings.EqualFold(strings.TrimSpace(sc.AuthProfile), AuthProfileCredentialBroker) {
			so = ScenarioOutcome{ID: sc.ID, Passed: false, Reason: "auth_profile_credential_broker_unconfigured"}
		} else if len(sc.Steps) > 0 {
			so = r.runMultiStep(ctx, hc, nowFn, u, trimmedBase, sc)
		} else {
			so = r.runOne(ctx, hc, nowFn, u, trimmedBase, sc)
		}
		if !so.Passed {
			out.Passed = false
			out.Failed++
		}
		out.Outcomes = append(out.Outcomes, so)
	}
	return out, nil
}

func (r *Runner) runOne(ctx context.Context, hc *http.Client, nowFn func() time.Time, baseParsed *url.URL, baseURL string, sc Scenario) ScenarioOutcome {
	step := HTTPStep{
		Method:            sc.Method,
		Path:              sc.Path,
		Headers:           sc.Headers,
		HeaderList:        sc.HeaderList,
		Body:              sc.Body,
		ExpectStatus:      sc.ExpectStatus,
		RequireSubstrings: sc.RequireSubstrings,
		ForbidSubstrings:  sc.ForbidSubstrings,
		MaxLatency:        sc.MaxLatency,
	}
	so, _ := r.runHTTPStep(ctx, hc, nowFn, baseParsed, baseURL, sc.ID, 0, step, nil)
	return so
}

func (r *Runner) runMultiStep(ctx context.Context, hc *http.Client, nowFn func() time.Time, baseParsed *url.URL, baseURL string, sc Scenario) ScenarioOutcome {
	// Fresh ephemeral variable map per scenario (never shared across scenarios).
	vars := make(map[string]string)
	defer clear(vars)

	var totalLatency time.Duration
	var lastStatus int
	for idx, st := range sc.Steps {
		stepNum := idx + 1
		r.reportProgress(fmt.Sprintf("scenario=%s step=%d", sc.ID, stepNum))
		switch {
		case st.HTTP != nil:
			so, extracted := r.runHTTPStep(ctx, hc, nowFn, baseParsed, baseURL, sc.ID, stepNum, *st.HTTP, vars)
			totalLatency += so.Latency
			lastStatus = so.StatusCode
			if !so.Passed {
				so.Latency = totalLatency
				so.FailedStep = stepNum
				return so
			}
			for k, v := range extracted {
				vars[k] = v
			}
		case st.WaitCondition != nil:
			wc := st.WaitCondition
			interval := wc.Interval
			if interval <= 0 {
				interval = MinWaitInterval
			}
			timeout := wc.Timeout
			if timeout <= 0 {
				timeout = MinWaitTimeout
			}
			deadline := nowFn().Add(timeout)
			pollCount := 0
			for {
				pollCount++
				r.reportProgress(fmt.Sprintf("scenario=%s step=%d poll=%d", sc.ID, stepNum, pollCount))
				so, extracted := r.runHTTPStep(ctx, hc, nowFn, baseParsed, baseURL, sc.ID, stepNum, wc.Poll, vars)
				totalLatency += so.Latency
				lastStatus = so.StatusCode
				if so.Passed {
					for k, v := range extracted {
						vars[k] = v
					}
					break
				}
				if strings.HasPrefix(so.Reason, "var_dlp_blocked") || strings.HasPrefix(so.Reason, "var_invalid") {
					so.Latency = totalLatency
					so.FailedStep = stepNum
					return so
				}
				if !nowFn().Before(deadline) {
					return ScenarioOutcome{
						ID:         sc.ID,
						Passed:     false,
						StatusCode: lastStatus,
						Latency:    totalLatency,
						FailedStep: stepNum,
						Reason:     fmt.Sprintf("wait_timeout: exceeded %s", timeout),
					}
				}
				timer := time.NewTimer(interval)
				select {
				case <-ctx.Done():
					timer.Stop()
					return ScenarioOutcome{
						ID:         sc.ID,
						Passed:     false,
						StatusCode: lastStatus,
						Latency:    totalLatency,
						FailedStep: stepNum,
						Reason:     "wait_timeout: context canceled",
					}
				case <-timer.C:
				}
			}
		default:
			return ScenarioOutcome{
				ID:         sc.ID,
				Passed:     false,
				Latency:    totalLatency,
				FailedStep: stepNum,
				Reason:     "build request: empty step",
			}
		}
	}
	return ScenarioOutcome{
		ID:         sc.ID,
		Passed:     true,
		StatusCode: lastStatus,
		Latency:    totalLatency,
	}
}

func (r *Runner) runHTTPStep(ctx context.Context, hc *http.Client, nowFn func() time.Time, baseParsed *url.URL, baseURL, scenarioID string, stepNum int, step HTTPStep, vars map[string]string) (ScenarioOutcome, map[string]string) {
	method := strings.ToUpper(strings.TrimSpace(step.Method))
	if method == "" {
		method = http.MethodGet
	}
	reqPath, err := renderTemplatePath(ctx, r.DLPInspector, "/"+strings.TrimLeft(strings.TrimSpace(step.Path), "/"), vars)
	if err != nil {
		return ScenarioOutcome{ID: scenarioID, Passed: false, FailedStep: stepNum, Reason: err.Error()}, nil
	}
	reqBody, err := renderTemplateBody(ctx, r.DLPInspector, step.Body, vars)
	if err != nil {
		return ScenarioOutcome{ID: scenarioID, Passed: false, FailedStep: stepNum, Reason: err.Error()}, nil
	}
	expectStatus := step.ExpectStatus
	if expectStatus <= 0 {
		expectStatus = http.StatusOK
	}

	targetURL := baseURL + reqPath
	parsedTarget, err := url.Parse(targetURL)
	if err != nil || parsedTarget.Scheme != baseParsed.Scheme || parsedTarget.Host != baseParsed.Host {
		return ScenarioOutcome{ID: scenarioID, Passed: false, FailedStep: stepNum, Reason: "build request: target URL escaped base host"}, nil
	}

	var bodyReader io.Reader
	if reqBody != "" {
		bodyReader = strings.NewReader(reqBody)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return ScenarioOutcome{ID: scenarioID, Passed: false, FailedStep: stepNum, Reason: "build request: invalid request"}, nil
	}
	headerKeys := make([]string, 0, len(step.Headers))
	for k := range step.Headers {
		headerKeys = append(headerKeys, k)
	}
	sort.Strings(headerKeys)
	for _, k := range headerKeys {
		if strings.TrimSpace(k) == "" {
			continue
		}
		if IsBannedHeader(k) {
			return ScenarioOutcome{ID: scenarioID, Passed: false, FailedStep: stepNum, Reason: "build request: banned header"}, nil
		}
		if strings.Contains(k, "{{") || strings.Contains(step.Headers[k], "{{") {
			return ScenarioOutcome{ID: scenarioID, Passed: false, FailedStep: stepNum, Reason: "var_invalid: variable substitution forbidden in headers"}, nil
		}
		req.Header.Set(k, step.Headers[k])
	}
	for _, h := range step.HeaderList {
		if strings.TrimSpace(h.Name) == "" {
			continue
		}
		if IsBannedHeader(h.Name) {
			return ScenarioOutcome{ID: scenarioID, Passed: false, FailedStep: stepNum, Reason: "build request: banned header"}, nil
		}
		if strings.Contains(h.Name, "{{") || strings.Contains(h.Value, "{{") {
			return ScenarioOutcome{ID: scenarioID, Passed: false, FailedStep: stepNum, Reason: "var_invalid: variable substitution forbidden in headers"}, nil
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
		return ScenarioOutcome{ID: scenarioID, Passed: false, Latency: latency, FailedStep: stepNum, Reason: "request error: " + sanitizeHTTPError(err)}, nil
	}
	defer func() { _ = resp.Body.Close() }()

	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if readErr != nil {
		return ScenarioOutcome{ID: scenarioID, Passed: false, StatusCode: resp.StatusCode, Latency: latency, FailedStep: stepNum, Reason: "read response: failed"}, nil
	}
	if resp.StatusCode != expectStatus {
		return ScenarioOutcome{
			ID:         scenarioID,
			Passed:     false,
			StatusCode: resp.StatusCode,
			Latency:    latency,
			FailedStep: stepNum,
			Reason:     fmt.Sprintf("status %d != expected %d", resp.StatusCode, expectStatus),
		}, nil
	}
	if step.MaxLatency > 0 && latency > step.MaxLatency {
		return ScenarioOutcome{
			ID:         scenarioID,
			Passed:     false,
			StatusCode: resp.StatusCode,
			Latency:    latency,
			FailedStep: stepNum,
			Reason:     fmt.Sprintf("latency %s exceeded %s", latency, step.MaxLatency),
		}, nil
	}
	text := string(raw)
	for _, sub := range step.RequireSubstrings {
		if !strings.Contains(text, sub) {
			return ScenarioOutcome{
				ID:         scenarioID,
				Passed:     false,
				StatusCode: resp.StatusCode,
				Latency:    latency,
				FailedStep: stepNum,
				Reason:     fmt.Sprintf("missing required substring %q", sub),
			}, nil
		}
	}
	for _, bad := range step.ForbidSubstrings {
		if bad != "" && strings.Contains(text, bad) {
			return ScenarioOutcome{
				ID:         scenarioID,
				Passed:     false,
				StatusCode: resp.StatusCode,
				Latency:    latency,
				FailedStep: stepNum,
				Reason:     fmt.Sprintf("matched forbidden substring %q", bad),
			}, nil
		}
	}

	var extracted map[string]string
	if len(step.Extractions) > 0 {
		extracted = make(map[string]string, len(step.Extractions))
		for _, ex := range step.Extractions {
			val, reason := extractVariable(ctx, r.DLPInspector, ex, raw, resp.Header)
			if reason != "" {
				return ScenarioOutcome{
					ID:         scenarioID,
					Passed:     false,
					StatusCode: resp.StatusCode,
					Latency:    latency,
					FailedStep: stepNum,
					Reason:     reason,
				}, nil
			}
			extracted[ex.VarName] = val
		}
	}

	return ScenarioOutcome{
		ID:         scenarioID,
		Passed:     true,
		StatusCode: resp.StatusCode,
		Latency:    latency,
	}, extracted
}

func extractVariable(ctx context.Context, insp dlp.Inspector, ex VariableExtraction, body []byte, hdr http.Header) (string, string) {
	var rawVal string
	switch {
	case ex.JSONPath != "":
		v, err := ExtractJSONScalar(body, ex.JSONPath)
		if err != nil {
			return "", "var_extract_failed: json_path"
		}
		rawVal = v
	case ex.Header != nil:
		hn := strings.ToLower(strings.TrimSpace(ex.Header.HeaderName))
		if !allowedExtractHeaders[hn] {
			return "", "var_extract_failed: disallowed header"
		}
		hv := strings.TrimSpace(hdr.Get(hn))
		if hv == "" {
			return "", "var_extract_failed: missing header"
		}
		if hn == "location" {
			if !ex.Header.LastPathSegment {
				return "", "var_extract_failed: location requires last_path_segment"
			}
			u, err := url.Parse(hv)
			if err != nil {
				return "", "var_extract_failed: invalid location"
			}
			trimmed := strings.TrimRight(u.Path, "/")
			if trimmed == "" || trimmed == "/" {
				return "", "var_extract_failed: empty location segment"
			}
			rawVal = path.Base(trimmed)
		} else {
			rawVal = hv
		}
	default:
		return "", "var_extract_failed: empty extraction source"
	}

	if errReason := validateExtractedVarValue(ctx, insp, rawVal); errReason != "" {
		return "", errReason
	}
	return rawVal, ""
}

func validateExtractedVarValue(ctx context.Context, insp dlp.Inspector, val string) string {
	if val == "." || val == ".." || strings.Contains(val, "..") || !extractedVarValueRe.MatchString(val) {
		return "var_invalid: extracted value rejected"
	}
	if hits, err := dlp.CheckTextWith(ctx, insp, val); err != nil || len(hits) > 0 {
		return "var_dlp_blocked: extracted value redacted"
	}
	return ""
}

func renderTemplatePath(ctx context.Context, insp dlp.Inspector, raw string, vars map[string]string) (string, error) {
	if !strings.Contains(raw, "{{") {
		return raw, nil
	}
	pathPart, queryPart, hasQuery := strings.Cut(raw, "?")
	pOut, err := replaceTemplateVars(ctx, insp, pathPart, vars, url.PathEscape)
	if err != nil {
		return "", err
	}
	if !hasQuery {
		return pOut, nil
	}
	qOut, err := replaceTemplateVars(ctx, insp, queryPart, vars, url.QueryEscape)
	if err != nil {
		return "", err
	}
	return pOut + "?" + qOut, nil
}

func renderTemplateBody(ctx context.Context, insp dlp.Inspector, raw string, vars map[string]string) (string, error) {
	if !strings.Contains(raw, "{{") {
		return raw, nil
	}
	var b strings.Builder
	rest := raw
	for {
		start := strings.Index(rest, "{{")
		if start < 0 {
			b.WriteString(rest)
			return b.String(), nil
		}
		prefix := rest[:start]
		b.WriteString(prefix)
		after := rest[start+2:]
		end := strings.Index(after, "}}")
		if end < 0 {
			return "", errors.New("var_invalid: unclosed template variable")
		}
		name := after[:end]
		val, ok := vars[name]
		if !ok {
			return "", errors.New("var_extract_failed: undefined variable")
		}
		if reason := validateExtractedVarValue(ctx, insp, val); reason != "" {
			return "", errors.New(reason)
		}
		marshaled, err := json.Marshal(val)
		if err != nil {
			return "", errors.New("var_invalid: json escape failed")
		}
		// If already wrapped inside JSON string quotes ("{{var}}"), avoid double quoting.
		if strings.HasSuffix(prefix, `"`) && strings.HasPrefix(after[end+2:], `"`) && len(marshaled) >= 2 {
			b.Write(marshaled[1 : len(marshaled)-1])
		} else {
			b.Write(marshaled)
		}
		rest = after[end+2:]
	}
}

func replaceTemplateVars(ctx context.Context, insp dlp.Inspector, raw string, vars map[string]string, escape func(string) string) (string, error) {
	var b strings.Builder
	rest := raw
	for {
		start := strings.Index(rest, "{{")
		if start < 0 {
			b.WriteString(rest)
			return b.String(), nil
		}
		b.WriteString(rest[:start])
		after := rest[start+2:]
		end := strings.Index(after, "}}")
		if end < 0 {
			return "", errors.New("var_invalid: unclosed template variable")
		}
		name := after[:end]
		val, ok := vars[name]
		if !ok {
			return "", errors.New("var_extract_failed: undefined variable")
		}
		if reason := validateExtractedVarValue(ctx, insp, val); reason != "" {
			return "", errors.New(reason)
		}
		b.WriteString(escape(val))
		rest = after[end+2:]
	}
}

func sanitizeHTTPError(err error) string {
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		msg := urlErr.Err.Error()
		if containsURLIndicator(msg) {
			return "network_error"
		}
		return msg
	}
	if containsURLIndicator(err.Error()) {
		return "network_error"
	}
	return err.Error()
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
