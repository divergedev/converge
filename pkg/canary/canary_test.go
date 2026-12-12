package canary

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/divergedev/converge/pkg/activities"
)

type spyReverter struct {
	repo   string
	sha    string
	branch string
	reason string
}

func (s *spyReverter) CreateRevertChange(_ context.Context, repoPath, commitSHA, targetBranch, reason string) (string, error) {
	s.repo = repoPath
	s.sha = commitSHA
	s.branch = targetBranch
	s.reason = reason
	return "rev-91", nil
}

func TestWebhookHandler_TripsCircuitBreakerAndReverts(t *testing.T) {
	breaker := &CircuitBreakerFlags{}
	rev := &spyReverter{}
	handler := NewWebhookHandler(WebhookConfig{
		AuthToken: "canary-secret",
		Breaker:   breaker,
		Reverter:  rev,
	})

	body, _ := json.Marshal(Event{
		RepoPath:     "org/payments",
		MergedSHA:    "badcommit99",
		TargetBranch: "main",
		Environment:  "staging",
		Severity:     "degraded",
		Reason:       "error_rate_spike",
	})

	// Unauthorized returns 401.
	unauthReq := httptest.NewRequest(http.MethodPost, "/webhooks/canary", bytes.NewReader(body))
	unauthRec := httptest.NewRecorder()
	handler.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", unauthRec.Code)
	}

	req := httptest.NewRequest(http.MethodPost, "/webhooks/canary", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer canary-secret")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d (%s)", rec.Code, rec.Body.String())
	}

	flags, err := breaker.GetControlFlags(t.Context())
	if err != nil || !flags.AutoMergePaused {
		t.Fatalf("expected AutoMergePaused=true after canary alert, got %+v err=%v", flags, err)
	}
	if rev.sha != "badcommit99" || rev.repo != "org/payments" {
		t.Fatalf("expected revert triggered for badcommit99, got %+v", rev)
	}

	breaker.Reset()
	flagsAfter, err := (&CircuitBreakerFlags{
		Inner: staticFlags(activities.ControlFlags{Paused: false, AutoMergePaused: false}),
	}).GetControlFlags(t.Context())
	if err != nil || flagsAfter.AutoMergePaused {
		t.Fatalf("expected clean flags after reset, got %+v err=%v", flagsAfter, err)
	}
}

type staticFlags activities.ControlFlags

func (s staticFlags) GetControlFlags(context.Context) (activities.ControlFlags, error) {
	return activities.ControlFlags(s), nil
}
