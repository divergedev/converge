package holdout

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRunner_VerifyHoldoutScenarios(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case "/api/orders":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"error":"internal_sql_leak"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	runner := &Runner{
		Scenarios: []Scenario{
			{
				ID:                "health",
				RepoPattern:       "org/*",
				Method:            http.MethodGet,
				Path:              "/healthz",
				ExpectStatus:      http.StatusOK,
				RequireSubstrings: []string{`"status":"ok"`},
				MaxLatency:        2 * time.Second,
			},
			{
				ID:               "no-sql-leak",
				RepoPattern:      "org/*",
				Method:           http.MethodPost,
				Path:             "/api/orders",
				ExpectStatus:     http.StatusOK,
				ForbidSubstrings: []string{"sql_leak"},
			},
			{
				ID:           "other-repo-ignored",
				RepoPattern:  "other/*",
				Path:         "/nonexistent",
				ExpectStatus: http.StatusOK,
			},
		},
	}

	res, err := runner.Verify(t.Context(), srv.URL, "org/svc")
	if err != nil {
		t.Fatal(err)
	}
	if res.Passed || res.Executed != 2 || res.Failed != 1 {
		t.Fatalf("expected 2 executed with 1 forbidden-substring failure, got %+v", res)
	}

	passRunner := &Runner{Scenarios: runner.Scenarios[:1]}
	passRes, err := passRunner.Verify(t.Context(), srv.URL, "org/svc")
	if err != nil {
		t.Fatal(err)
	}
	if !passRes.Passed || passRes.Executed != 1 || passRes.Failed != 0 {
		t.Fatalf("expected passing holdout result, got %+v", passRes)
	}
}
