package cloudauth

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestIsInClusterAPIServer(t *testing.T) {
	tests := []struct {
		url  string
		want bool
	}{
		{url: "https://kubernetes.default.svc", want: true},
		{url: "https://kubernetes.default.svc:443", want: true},
		{url: "https://KUBERNETES.DEFAULT.SVC.CLUSTER.LOCAL", want: true},
		{url: "https://sandbox.example.gke.goog", want: false},
		{url: "://bad", want: false},
	}
	for _, tc := range tests {
		if got := IsInClusterAPIServer(tc.url); got != tc.want {
			t.Errorf("IsInClusterAPIServer(%q) = %v, want %v", tc.url, got, tc.want)
		}
	}
}

func TestNewBearerHTTPClient(t *testing.T) {
	var seenAuth string
	client := NewBearerHTTPClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		seenAuth = req.Header.Get("Authorization")
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
		}, nil
	}), func(context.Context) (string, error) {
		return "wi-oauth-token", nil
	})

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://sandbox.example.gke.goog/apis/divergedev.com/v1alpha1", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	_ = resp.Body.Close()

	if seenAuth != "Bearer wi-oauth-token" {
		t.Fatalf("expected Authorization header %q, got %q", "Bearer wi-oauth-token", seenAuth)
	}
	if req.Header.Get("Authorization") != "" {
		t.Fatalf("expected caller request headers not to be mutated, got %q", req.Header.Get("Authorization"))
	}

	errClient := NewBearerHTTPClient(nil, func(context.Context) (string, error) {
		return "", errors.New("metadata unavailable")
	})
	if _, err := errClient.Do(req); err == nil {
		t.Fatal("expected error when token provider fails")
	}
}

func TestMetadataServerTokenProvider(t *testing.T) {
	hc := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.Header.Get("Metadata-Flavor") != "Google" {
				return &http.Response{
					StatusCode: http.StatusForbidden,
					Body:       io.NopCloser(strings.NewReader("missing flavor header")),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"access_token":"tok-123"}`)),
			}, nil
		}),
	}
	tok, err := MetadataServerTokenProvider(hc)(t.Context())
	if err != nil || tok != "tok-123" {
		t.Fatalf("expected tok-123, got %q err=%v", tok, err)
	}
}
