package holdout

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestComputeAndVerifyBundleSHA256(t *testing.T) {
	raw := []byte(`{"scenarios":[{"id":"health","path":"/healthz"}]}`)
	digest := ComputeBundleSHA256(raw)

	if len(digest) != 64 {
		t.Fatalf("expected 64-char hex digest, got %d (%q)", len(digest), digest)
	}
	if digest != strings.ToLower(digest) {
		t.Fatalf("expected lowercase hex digest, got %q", digest)
	}
	if err := VerifyBundleSHA256(raw, digest); err != nil {
		t.Fatalf("expected valid digest to verify, got %v", err)
	}
	if err := VerifyBundleSHA256(raw, strings.ToUpper(digest)); err != nil {
		t.Fatalf("expected valid uppercase hex digest to verify, got %v", err)
	}

	tampered := append([]byte(nil), raw...)
	tampered[0] = ' '
	if err := VerifyBundleSHA256(tampered, digest); !errors.Is(err, ErrBundleSHA256Mismatch) {
		t.Fatalf("expected ErrBundleSHA256Mismatch, got %v", err)
	}

	badDigests := []struct {
		name   string
		digest string
	}{
		{"empty", ""},
		{"short", digest[:63]},
		{"long", digest + "0"},
		{"prefix", "sha256:" + digest},
		{"whitespace", " " + digest},
		{"non_hex", strings.Repeat("z", 64)},
	}
	for _, tc := range badDigests {
		t.Run(tc.name, func(t *testing.T) {
			if err := VerifyBundleSHA256(raw, tc.digest); !errors.Is(err, ErrBundleSHA256Invalid) {
				t.Fatalf("VerifyBundleSHA256(%q) = %v, want ErrBundleSHA256Invalid", tc.digest, err)
			}
		})
	}

	pinned := PinnedBundle{
		Ref:           "holdout/service-v1",
		SHA256:        digest,
		ScenarioCount: 1,
	}
	if pinned.SHA256 != digest || pinned.ScenarioCount != 1 {
		t.Fatalf("unexpected PinnedBundle: %+v", pinned)
	}
}

func TestSanitizeResultForBuilder_CategoriesAndNoLeakage(t *testing.T) {
	const (
		secretURL       = "https://internal.example.invalid/secret-path?token=ultra-secret-url-val"
		secretHeader    = "X-Internal-Auth: Bearer tok_super_secret"
		secretRequired  = "EXPECTED_CANARY_TOKEN_9911"
		secretForbidden = "FORBIDDEN_SQL_LEAK_8822"
		secretBody      = "RAW_RESPONSE_BODY_7733"
	)

	res := Result{
		Passed:   false,
		Executed: 8,
		Failed:   7,
		Outcomes: []ScenarioOutcome{
			{ID: "ok-check", Passed: true, StatusCode: 200},
			{ID: "bad-status", Passed: false, StatusCode: 503, Reason: "status 503 != expected 200"},
			{ID: "slow", Passed: false, StatusCode: 200, Reason: "latency 5s exceeded 1s"},
			{ID: "req-sub", Passed: false, StatusCode: 200, Reason: fmt.Sprintf("missing required substring %q in %s", secretRequired, secretBody)},
			{ID: "forb-sub", Passed: false, StatusCode: 200, Reason: fmt.Sprintf("matched forbidden substring %q", secretForbidden)},
			{ID: "req-err", Passed: false, Reason: fmt.Sprintf("request error: Get %q (%s): timeout", secretURL, secretHeader)},
			{ID: "read-err", Passed: false, StatusCode: 200, Reason: fmt.Sprintf("read response: %s", secretBody)},
			{ID: "build-err", Passed: false, Reason: fmt.Sprintf("build request: invalid URL %q", secretURL)},
		},
	}

	out := SanitizeResultForBuilder(res, 0)
	if len(out) > DefaultMaxSanitizedFeedbackBytes {
		t.Fatalf("expected output <= %d bytes, got %d", DefaultMaxSanitizedFeedbackBytes, len(out))
	}

	wantSubstrings := []string{
		"holdout: FAIL executed=8 passed=1 failed=7",
		"id=bad-status",
		"category=status_mismatch",
		"status=503 expected=200",
		"category=latency_exceeded",
		"category=required_assertion_failed",
		"category=forbidden_assertion_failed",
		"category=request_error",
		"category=read_error",
		"category=build_error",
		"id=ok-check result=pass",
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(out, want) {
			t.Errorf("sanitized output missing %q:\n%s", want, out)
		}
	}

	forbiddenLeaks := []string{
		secretURL,
		"internal.example.invalid",
		secretHeader,
		secretRequired,
		secretForbidden,
		secretBody,
	}
	for _, leak := range forbiddenLeaks {
		if strings.Contains(out, leak) {
			t.Errorf("sanitized output leaked %q:\n%s", leak, out)
		}
	}
}

func TestSanitizeResultForBuilder_DLPScrubbingFailClosed(t *testing.T) {
	ssn := "123-45-6789"
	token := "glpat-" + "syntheticTokenValue1234"
	urlID := "https://preview.example.invalid/admin"

	res := Result{
		Passed:   false,
		Executed: 3,
		Failed:   3,
		Outcomes: []ScenarioOutcome{
			{ID: "leak-" + ssn, Passed: false, StatusCode: 500, Reason: "status 500 != expected 200"},
			{ID: "tok-" + token, Passed: false, Reason: "request error: dial failed"},
			{ID: urlID, Passed: false, Reason: "build request: bad host"},
		},
	}

	out := SanitizeResultForBuilder(res, 1024)
	for _, secret := range []string{ssn, token, urlID, "preview.example.invalid"} {
		if strings.Contains(out, secret) {
			t.Fatalf("expected %q to be redacted, got:\n%s", secret, out)
		}
	}
	if strings.Count(out, redactedIDToken) != 3 {
		t.Fatalf("expected 3 redacted IDs, got:\n%s", out)
	}

	// External DLP inspector error must fail closed to the fixed placeholder.
	failingInspector := func(_ context.Context, _ string) ([]string, error) {
		return nil, errors.New("inspector unavailable raw-data-secret")
	}
	failClosedOut := sanitizeResultForBuilder(t.Context(), failingInspectorFunc(failingInspector), res, 1024)
	if failClosedOut != redactedPlaceholder {
		t.Fatalf("expected fixed redacted placeholder on inspector error, got %q", failClosedOut)
	}

	// Secret spanning the 64-byte scenario-ID truncation boundary must be caught BEFORE truncation.
	splitSecret := strings.Repeat("a", 58) + "SPLIT_SECRET_TOKEN_999"
	splitRes := Result{
		Passed:   false,
		Executed: 1,
		Failed:   1,
		Outcomes: []ScenarioOutcome{
			{ID: splitSecret, Passed: false, StatusCode: 500, Reason: "status 500 != expected 200"},
		},
	}
	splitInspector := failingInspectorFunc(func(_ context.Context, text string) ([]string, error) {
		if strings.Contains(text, "SPLIT_SECRET_TOKEN_999") {
			return []string{"CUSTOM_SPLIT_SECRET"}, nil
		}
		return nil, nil
	})
	splitOut := SanitizeResultForBuilderWithDLP(t.Context(), splitInspector, splitRes, 1024)
	if !strings.Contains(splitOut, redactedIDToken) || strings.Contains(splitOut, "SPLIT_SECRET") {
		t.Fatalf("expected split-boundary secret ID to be redacted pre-truncation, got %q", splitOut)
	}
}

type failingInspectorFunc func(ctx context.Context, text string) ([]string, error)

func (f failingInspectorFunc) CheckText(ctx context.Context, text string) ([]string, error) {
	return f(ctx, text)
}

func TestSanitizeResultForBuilder_MaxBytesAndUTF8(t *testing.T) {
	outcomes := make([]ScenarioOutcome, 0, 80)
	for i := range 80 {
		outcomes = append(outcomes, ScenarioOutcome{
			ID:         fmt.Sprintf("scenario-日本語-%02d", i),
			Passed:     false,
			StatusCode: 502,
			Reason:     "status 502 != expected 200",
		})
	}
	res := Result{
		Passed:   false,
		Executed: len(outcomes),
		Failed:   len(outcomes),
		Outcomes: outcomes,
	}

	for _, limit := range []int{0, 1024, 256, 64, 15, 7, 1} {
		out := SanitizeResultForBuilder(res, limit)
		effectiveLimit := limit
		if effectiveLimit <= 0 {
			effectiveLimit = DefaultMaxSanitizedFeedbackBytes
		}
		if len(out) > effectiveLimit {
			t.Fatalf("limit=%d: got %d bytes > limit:\n%s", limit, len(out), out)
		}
		if !utf8.ValidString(out) {
			t.Fatalf("limit=%d: output is not valid UTF-8: %q", limit, out)
		}
	}
}
