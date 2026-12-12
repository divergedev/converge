package cloudauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const metadataTokenURL = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"

// TokenProvider returns a Bearer OAuth2 access token for cloud API requests.
type TokenProvider func(ctx context.Context) (string, error)

// MetadataServerTokenProvider queries the GCE/GKE Workload Identity metadata server
// for an OAuth2 access token.
func MetadataServerTokenProvider(httpClient *http.Client) TokenProvider {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Second}
	}
	return func(ctx context.Context) (string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, metadataTokenURL, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("Metadata-Flavor", "Google")

		resp, err := httpClient.Do(req)
		if err != nil {
			return "", fmt.Errorf("metadata server request failed: %w", err)
		}
		defer func() { _ = resp.Body.Close() }()

		if resp.StatusCode != http.StatusOK {
			errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			return "", fmt.Errorf("metadata server returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
		}

		var tokenResp struct {
			AccessToken string `json:"access_token"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&tokenResp); err != nil {
			return "", fmt.Errorf("decode metadata token response: %w", err)
		}
		if strings.TrimSpace(tokenResp.AccessToken) == "" {
			return "", errors.New("metadata server returned empty access_token")
		}
		return tokenResp.AccessToken, nil
	}
}

// IsInClusterAPIServer reports whether rawURL points to the local Kubernetes API service.
func IsInClusterAPIServer(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "kubernetes.default.svc" || host == "kubernetes.default.svc.cluster.local"
}

type bearerAuthTransport struct {
	base          http.RoundTripper
	tokenProvider TokenProvider
}

func (t *bearerAuthTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.tokenProvider == nil {
		return nil, errors.New("bearer auth requires token provider")
	}
	tok, err := t.tokenProvider(req.Context())
	if err != nil {
		return nil, fmt.Errorf("fetch bearer token: %w", err)
	}
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return nil, errors.New("bearer token is empty")
	}
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	cloned := req.Clone(req.Context())
	cloned.Header.Set("Authorization", "Bearer "+tok)
	return base.RoundTrip(cloned)
}

// NewBearerHTTPClient returns an HTTP client injecting per-request bearer tokens from tokenProvider.
func NewBearerHTTPClient(base http.RoundTripper, tokenProvider TokenProvider) *http.Client {
	if base == nil {
		base = http.DefaultTransport
	}
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &bearerAuthTransport{
			base:          base,
			tokenProvider: tokenProvider,
		},
	}
}

// NewWorkloadIdentityClient returns an HTTP client using system root CAs and Workload Identity bearer tokens.
func NewWorkloadIdentityClient(tokenProvider TokenProvider) *http.Client {
	return NewBearerHTTPClient(http.DefaultTransport, tokenProvider)
}
