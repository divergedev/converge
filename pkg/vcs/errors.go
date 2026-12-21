package vcs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// ErrSHAMismatch indicates the VCS host rejected an atomic merge because the remote
// change head or base state shifted from expectedHeadSHA.
var ErrSHAMismatch = errors.New("atomic merge rejected due to head SHA mismatch")

// APIError captures an HTTP failure from a VCS provider and exposes transient retryability.
type APIError struct {
	Provider   string
	StatusCode int
	Message    string
}

func (e *APIError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("%s API error (HTTP %d)", e.Provider, e.StatusCode)
	}
	return fmt.Sprintf("%s API error (HTTP %d): %s", e.Provider, e.StatusCode, e.Message)
}

// IsRetryable returns true for rate-limit and transient gateway status codes.
func (e *APIError) IsRetryable() bool {
	switch e.StatusCode {
	case http.StatusTooManyRequests,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func doJSONRequest(
	ctx context.Context,
	client *http.Client,
	provider string,
	method string,
	endpoint string,
	headers map[string]string,
	reqBody interface{},
	respOut interface{},
) error {
	_, err := doJSONRequestWithHeaders(ctx, client, provider, method, endpoint, headers, reqBody, respOut)
	return err
}

func doJSONRequestWithHeaders(
	ctx context.Context,
	client *http.Client,
	provider string,
	method string,
	endpoint string,
	headers map[string]string,
	reqBody interface{},
	respOut interface{},
) (http.Header, error) {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return nil, fmt.Errorf("marshal %s request: %w", provider, err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("build %s request: %w", provider, err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s request failed: %w", provider, err)
	}
	defer func() { _ = resp.Body.Close() }()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("read %s response: %w", provider, err)
	}

	if resp.StatusCode == http.StatusConflict {
		return nil, &APIError{
			Provider:   provider,
			StatusCode: resp.StatusCode,
			Message:    strings.TrimSpace(string(rawResp)),
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &APIError{
			Provider:   provider,
			StatusCode: resp.StatusCode,
			Message:    strings.TrimSpace(string(rawResp)),
		}
	}
	if respOut != nil && len(bytes.TrimSpace(rawResp)) > 0 {
		if err := json.Unmarshal(rawResp, respOut); err != nil {
			return nil, fmt.Errorf("decode %s response: %w", provider, err)
		}
	}
	return resp.Header, nil
}
