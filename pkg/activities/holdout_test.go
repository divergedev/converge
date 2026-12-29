package activities

import (
	"context"
	"errors"
	"strings"
	"testing"

	"go.temporal.io/sdk/temporal"

	"github.com/divergedev/converge/pkg/holdout"
)

type stubHoldoutVerifier struct {
	lastReq EvaluateHoldoutRequest
	res     EvaluateHoldoutResult
	err     error
}

func (s *stubHoldoutVerifier) VerifyHoldout(_ context.Context, req EvaluateHoldoutRequest) (EvaluateHoldoutResult, error) {
	s.lastReq = req
	return s.res, s.err
}

func TestEvaluateHoldout_SkipsWhenUnset(t *testing.T) {
	acts := &Activities{}
	res, err := acts.EvaluateHoldout(t.Context(), EvaluateHoldoutRequest{
		RunID:    "r-1",
		RepoPath: "org/svc",
		PatchURI: "gs://bucket/patch.diff",
	})
	if err != nil {
		t.Fatalf("EvaluateHoldout empty ref: %v", err)
	}
	if !res.Skipped || !res.Passed {
		t.Fatalf("expected skipped & passed, got %+v", res)
	}

	acts.HoldoutVerifier = &stubHoldoutVerifier{}
	res, err = acts.EvaluateHoldout(t.Context(), EvaluateHoldoutRequest{
		RunID:               "r-1",
		RepoPath:            "org/svc",
		HoldoutBundleRef:    "gs://bucket/holdout.tar.gz",
		HoldoutBundleSHA256: strings.Repeat("a", 64),
	})
	if err != nil {
		t.Fatalf("EvaluateHoldout empty patchURI: %v", err)
	}
	if !res.Skipped || !res.Passed {
		t.Fatalf("expected skipped & passed on empty PatchURI, got %+v", res)
	}
}

func TestEvaluateHoldout_FailsClosedOnInvalidSHA256AndMissingVerifier(t *testing.T) {
	acts := &Activities{}

	for _, bad := range []string{"", "not-hex", strings.Repeat("z", 64), strings.Repeat("a", 63)} {
		_, err := acts.EvaluateHoldout(t.Context(), EvaluateHoldoutRequest{
			RunID:               "r-1",
			RepoPath:            "org/svc",
			PatchURI:            "gs://bucket/patch.diff",
			HoldoutBundleRef:    "gs://bucket/holdout.tar.gz",
			HoldoutBundleSHA256: bad,
		})
		var appErr *temporal.ApplicationError
		if !errors.As(err, &appErr) || !appErr.NonRetryable() || appErr.Type() != "HoldoutBundleSHA256Invalid" {
			t.Fatalf("expected non-retryable HoldoutBundleSHA256Invalid for %q, got %v", bad, err)
		}
	}

	_, err := acts.EvaluateHoldout(t.Context(), EvaluateHoldoutRequest{
		RunID:               "r-1",
		RepoPath:            "org/svc",
		PatchURI:            "gs://bucket/patch.diff",
		HoldoutBundleRef:    "gs://bucket/holdout.tar.gz",
		HoldoutBundleSHA256: strings.Repeat("a", 64),
	})
	var appErr *temporal.ApplicationError
	if !errors.As(err, &appErr) || !appErr.NonRetryable() || appErr.Type() != "HoldoutVerifierUnconfigured" {
		t.Fatalf("expected non-retryable HoldoutVerifierUnconfigured, got %v", err)
	}
}

func TestEvaluateHoldout_RedactsDLPFeedbackCapsSizeAndVerifiesBundleDigest(t *testing.T) {
	validSHA := strings.Repeat("b", 64)
	verifier := &stubHoldoutVerifier{
		res: EvaluateHoldoutResult{
			Passed:       false,
			Executed:     2,
			Failed:       1,
			Feedback:     "holdout: FAIL leaked SSN 123-45-6789",
			BundleSHA256: validSHA,
		},
	}
	acts := &Activities{HoldoutVerifier: verifier}

	res, err := acts.EvaluateHoldout(t.Context(), EvaluateHoldoutRequest{
		RunID:               "r-1",
		RepoPath:            "org/svc",
		PatchURI:            "gs://bucket/patch.diff",
		HoldoutBundleRef:    "gs://bucket/holdout.tar.gz",
		HoldoutBundleSHA256: validSHA,
		MaxFeedbackBytes:    4096,
	})
	if err != nil {
		t.Fatalf("EvaluateHoldout DLP case: %v", err)
	}
	if verifier.lastReq.MaxFeedbackBytes != holdout.DefaultMaxSanitizedFeedbackBytes {
		t.Fatalf("expected MaxFeedbackBytes clamped to %d, got %d", holdout.DefaultMaxSanitizedFeedbackBytes, verifier.lastReq.MaxFeedbackBytes)
	}
	if res.Feedback != "holdout: FAIL feedback_redacted_by_dlp" {
		t.Fatalf("expected DLP redaction placeholder, got %q", res.Feedback)
	}

	// Verify UTF-8-safe truncation to <= 1024 bytes.
	verifier.res = EvaluateHoldoutResult{
		Passed:       false,
		Executed:     1,
		Failed:       1,
		Feedback:     strings.Repeat("x", 1500),
		BundleSHA256: validSHA,
	}
	res, err = acts.EvaluateHoldout(t.Context(), EvaluateHoldoutRequest{
		RunID:               "r-1",
		RepoPath:            "org/svc",
		PatchURI:            "gs://bucket/patch.diff",
		HoldoutBundleRef:    "gs://bucket/holdout.tar.gz",
		HoldoutBundleSHA256: validSHA,
	})
	if err != nil {
		t.Fatalf("EvaluateHoldout truncation case: %v", err)
	}
	if len(res.Feedback) != holdout.DefaultMaxSanitizedFeedbackBytes {
		t.Fatalf("expected truncated feedback length %d, got %d", holdout.DefaultMaxSanitizedFeedbackBytes, len(res.Feedback))
	}

	// Verify mismatched returned BundleSHA256 fails closed.
	verifier.res = EvaluateHoldoutResult{
		Passed:       true,
		BundleSHA256: strings.Repeat("c", 64),
	}
	_, err = acts.EvaluateHoldout(t.Context(), EvaluateHoldoutRequest{
		RunID:               "r-1",
		RepoPath:            "org/svc",
		PatchURI:            "gs://bucket/patch.diff",
		HoldoutBundleRef:    "gs://bucket/holdout.tar.gz",
		HoldoutBundleSHA256: validSHA,
	})
	var appErr *temporal.ApplicationError
	if !errors.As(err, &appErr) || !appErr.NonRetryable() || appErr.Type() != "HoldoutBundleSHA256Mismatch" {
		t.Fatalf("expected non-retryable HoldoutBundleSHA256Mismatch, got %v", err)
	}

	// Empty returned BundleSHA256 must also fail closed when !Skipped.
	verifier.res = EvaluateHoldoutResult{
		Passed:       true,
		BundleSHA256: "",
	}
	_, err = acts.EvaluateHoldout(t.Context(), EvaluateHoldoutRequest{
		RunID:               "r-1",
		RepoPath:            "org/svc",
		PatchURI:            "gs://bucket/patch.diff",
		HoldoutBundleRef:    "gs://bucket/holdout.pb",
		HoldoutBundleSHA256: validSHA,
	})
	if !errors.As(err, &appErr) || !appErr.NonRetryable() || appErr.Type() != "HoldoutBundleSHA256Mismatch" {
		t.Fatalf("expected non-retryable HoldoutBundleSHA256Mismatch on empty digest, got %v", err)
	}

	// Post-preview stage runs without PatchURI and forwards TargetURL + PreviewEnvHeader.
	verifier.res = EvaluateHoldoutResult{
		Passed:       true,
		Executed:     1,
		BundleSHA256: validSHA,
	}
	res, err = acts.EvaluateHoldout(t.Context(), EvaluateHoldoutRequest{
		RunID:               "r-2",
		RepoPath:            "acme/platform/shell-bff",
		HoldoutBundleRef:    "gs://bucket/holdout.pb",
		HoldoutBundleSHA256: validSHA,
		Stage:               "post_preview",
		TargetURL:           "https://previews.example.com",
		PreviewEnvHeader:    "factory-pg-r2",
	})
	if err != nil || !res.Passed || res.Skipped {
		t.Fatalf("expected post_preview holdout pass, got res=%+v err=%v", res, err)
	}
	if verifier.lastReq.TargetURL != "https://previews.example.com" || verifier.lastReq.PreviewEnvHeader != "factory-pg-r2" {
		t.Fatalf("unexpected forwarded target fields: %+v", verifier.lastReq)
	}
}

type fakePreviewProvisioner struct {
	lastEnsure EnsurePreviewRequest
	ensureRes  EnsurePreviewResult
	deleted    []string
}

func (f *fakePreviewProvisioner) EnsurePreview(_ context.Context, req EnsurePreviewRequest) (EnsurePreviewResult, error) {
	f.lastEnsure = req
	return f.ensureRes, nil
}

func (f *fakePreviewProvisioner) DeletePreview(_ context.Context, name string) error {
	f.deleted = append(f.deleted, name)
	return nil
}

func TestPreviewProvisionerActivities(t *testing.T) {
	var empty Activities
	skipped, err := empty.EnsurePreview(t.Context(), EnsurePreviewRequest{RunID: "r-1", RepoPath: "acme/shell-bff"})
	if err != nil || !skipped.Skipped {
		t.Fatalf("expected skipped when unconfigured, got res=%+v err=%v", skipped, err)
	}
	if err := empty.DeletePreview(t.Context(), "pg-1"); err != nil {
		t.Fatalf("expected nil error on unconfigured DeletePreview, got %v", err)
	}

	prov := &fakePreviewProvisioner{
		ensureRes: EnsurePreviewResult{
			Name:             "factory-pg-r1",
			TargetURL:        "https://previews.example.com",
			PreviewEnvHeader: "factory-pg-r1",
		},
	}
	acts := &Activities{PreviewProvisioner: prov}
	res, err := acts.EnsurePreview(t.Context(), EnsurePreviewRequest{
		RunID:     "r-1",
		RepoPath:  "acme/shell-bff",
		Branch:    "factory/r-1",
		CommitSHA: "abc123",
		ChangeID:  "42",
	})
	if err != nil || res.Skipped || res.Name != "factory-pg-r1" || res.PreviewEnvHeader != "factory-pg-r1" {
		t.Fatalf("unexpected EnsurePreview result: res=%+v err=%v", res, err)
	}
	if prov.lastEnsure.ChangeID != "42" || prov.lastEnsure.CommitSHA != "abc123" {
		t.Fatalf("unexpected EnsurePreviewRequest: %+v", prov.lastEnsure)
	}
	if err := acts.DeletePreview(t.Context(), " factory-pg-r1 "); err != nil {
		t.Fatalf("DeletePreview: %v", err)
	}
	if len(prov.deleted) != 1 || prov.deleted[0] != "factory-pg-r1" {
		t.Fatalf("expected [factory-pg-r1] deleted, got %v", prov.deleted)
	}
}
