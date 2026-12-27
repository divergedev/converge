package canary

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
)

func TestGuardRevertCommit(t *testing.T) {
	positives := []string{
		"migrations/0001_init.sql",
		"services/api/migrations/20261226_add_col.go",
		"db/migrate/20261226010101_create_orders.rb",
		"backend/alembic/versions/abc123_initial.py",
		"web/prisma/migrations/20261226_init/migration.sql",
		"atlas.hcl",
		"infra/atlas.sum",
		"schema.sql",
		"db/schema.sql",
		"sql/db_migrations/002_idx.sql",
		"app/migrate_v2/patch.sql",
		"db/schemas/core.sql",
		`DB\Migrate\001_AddUser.SQL`,
		"foo/../migrations/003.sql",
		"./MIGRATIONS/004.SQL",
	}
	for _, p := range positives {
		if err := GuardRevertCommit([]string{"pkg/service/handler.go", p}); !errors.Is(err, ErrSchemaMigrationPresent) {
			t.Fatalf("GuardRevertCommit(%q) = %v, want ErrSchemaMigrationPresent", p, err)
		}
	}

	negatives := [][]string{
		nil,
		{},
		{"", "   ", "."},
		{"pkg/service/handler.go", "pkg/service/handler_test.go"},
		{"docs/migration-guide.md"},
		{"pkg/schema/validator.go"},
		{"queries/users.sql"},
		{"internal/migrations_notes.txt"},
	}
	for _, files := range negatives {
		if err := GuardRevertCommit(files); err != nil {
			t.Fatalf("GuardRevertCommit(%v) unexpected error: %v", files, err)
		}
	}
}

func TestScopedBreaker_IsolationAndWildcard(t *testing.T) {
	var b ScopedBreaker // zero value must be safe
	if b.IsScopeTripped("org/svc-a") || b.TrippedScopes() != nil {
		t.Fatalf("expected clean initial breaker")
	}

	b.TripScope("org/svc-a", "error spike")
	if !b.IsScopeTripped("org/svc-a") {
		t.Fatalf("expected org/svc-a tripped")
	}
	if b.IsScopeTripped("org/svc-b") {
		t.Fatalf("expected org/svc-b unaffected by org/svc-a trip")
	}
	if got := b.TrippedScopes(); !slices.Equal(got, []string{"org/svc-a"}) {
		t.Fatalf("TrippedScopes = %v, want [org/svc-a]", got)
	}

	// Wildcard trips unrelated scopes too.
	b.TripScope(GlobalScopeKey, "fleet outage")
	if !b.IsScopeTripped("org/svc-b") || !b.IsScopeTripped("pod-7") {
		t.Fatalf("expected wildcard trip to halt all scopes")
	}
	if got := b.TrippedScopes(); !slices.Equal(got, []string{"*", "org/svc-a"}) {
		t.Fatalf("TrippedScopes = %v, want [* org/svc-a]", got)
	}

	b.ResetScope(GlobalScopeKey)
	if !b.IsScopeTripped("org/svc-a") {
		t.Fatalf("expected org/svc-a to remain tripped after clearing wildcard")
	}
	if b.IsScopeTripped("org/svc-b") {
		t.Fatalf("expected org/svc-b open after clearing wildcard")
	}

	b.ResetScope("org/svc-a")
	if b.IsScopeTripped("org/svc-a") || b.TrippedScopes() != nil {
		t.Fatalf("expected breaker clean after resetting all scopes")
	}

	// Concurrent safety smoke test.
	var wg sync.WaitGroup
	sb := NewScopedBreaker()
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			key := "pod-" + string(rune('a'+(id%8)))
			sb.TripScope(key, "probe")
			_ = sb.IsScopeTripped(key)
			_ = sb.TrippedScopes()
			sb.ResetScope(key)
		}(i)
	}
	wg.Wait()
}

func TestPlanBinaryBisect_ConvergenceAndBudget(t *testing.T) {
	// Empty input is inconclusive.
	empty := PlanBinaryBisect(nil, 0)
	if empty.Status != BisectInconclusive || empty.MaxSteps != DefaultBisectMaxSteps {
		t.Fatalf("unexpected empty plan: %+v", empty)
	}

	// Single commit isolates immediately in 0 steps.
	single := PlanBinaryBisect([]string{"sha-only"}, 3)
	if single.Status != BisectComplete || single.CulpritSHA != "sha-only" || single.StepsTaken != 0 {
		t.Fatalf("unexpected single-commit plan: %+v", single)
	}

	// 8 commits: every possible first-bad index isolates deterministically in <= 3 steps.
	commits := []string{"c0", "c1", "c2", "c3", "c4", "c5", "c6", "c7"}
	for culpritIdx := range commits {
		plan := PlanBinaryBisect(commits, 0) // defaults to 3
		if plan.MaxSteps != 3 {
			t.Fatalf("expected default MaxSteps=3, got %d", plan.MaxSteps)
		}
		for plan.Status == BisectInProgress {
			verdict := BisectGood
			if plan.NextIndex >= culpritIdx {
				verdict = BisectBad
			}
			plan.Step(verdict)
		}
		if plan.Status != BisectComplete {
			t.Fatalf("culpritIdx=%d expected BisectComplete, got %s (steps=%d)", culpritIdx, plan.Status, plan.StepsTaken)
		}
		if plan.CulpritSHA != commits[culpritIdx] {
			t.Fatalf("culpritIdx=%d got culprit %q, want %q", culpritIdx, plan.CulpritSHA, commits[culpritIdx])
		}
		if plan.StepsTaken > 3 {
			t.Fatalf("culpritIdx=%d exceeded max steps: %d", culpritIdx, plan.StepsTaken)
		}
		// Terminal Step call is idempotent.
		if got := plan.Step(BisectGood); got != BisectComplete {
			t.Fatalf("expected idempotent BisectComplete, got %s", got)
		}
	}

	// 16 commits cannot always isolate in 3 steps -> BisectInconclusive.
	many := make([]string, 16)
	for i := range many {
		many[i] = "sha-" + string(rune('a'+i))
	}
	plan := PlanBinaryBisect(many, 3)
	for plan.Status == BisectInProgress {
		plan.Step(BisectGood)
	}
	if plan.Status != BisectInconclusive || plan.StepsTaken != 3 {
		t.Fatalf("expected BisectInconclusive after 3 steps on 16 commits, got %+v", plan)
	}

	// Invalid verdict fails closed to inconclusive.
	inv := PlanBinaryBisect([]string{"c0", "c1"}, 3)
	if st := inv.Step(BisectVerdict("unknown")); st != BisectInconclusive {
		t.Fatalf("expected BisectInconclusive on invalid verdict, got %s", st)
	}
}

func TestWebhookHandler_BlocksRevertOnSchemaMigrationButTripsBreaker(t *testing.T) {
	breaker := &CircuitBreakerFlags{}
	rev := &spyReverter{}
	handler := NewWebhookHandler(WebhookConfig{
		AuthToken: "canary-secret",
		Breaker:   breaker,
		Reverter:  rev,
		ChangedFilesProvider: func(_ context.Context, repoPath, commitSHA string) ([]string, error) {
			return []string{"pkg/api/handler.go", "db/migrate/20261226_add_idx.sql"}, nil
		},
	})

	body, _ := json.Marshal(Event{
		RepoPath:  "org/orders",
		MergedSHA: "migsha123",
		Severity:  "critical",
		Reason:    "latency_spike",
	})
	req := httptest.NewRequest(http.MethodPost, "/webhooks/canary", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer canary-secret")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d (%s)", rec.Code, rec.Body.String())
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp["reverted"] != false {
		t.Fatalf("expected reverted=false, got %+v", resp)
	}
	if resp["revertBlockedReason"] != RevertBlockedReasonSchemaMigration {
		t.Fatalf("expected revertBlockedReason=%s, got %+v", RevertBlockedReasonSchemaMigration, resp)
	}
	if resp["circuitTripped"] != true {
		t.Fatalf("expected circuitTripped=true, got %+v", resp)
	}
	if rev.sha != "" {
		t.Fatalf("reverter must not be called when schema migration is present, got %+v", rev)
	}
	if !breaker.Status().Tripped {
		t.Fatalf("expected breaker tripped even when revert is blocked")
	}
}

func TestWebhookHandler_FailClosedWhenChangedFilesProviderErrors(t *testing.T) {
	breaker := &CircuitBreakerFlags{}
	rev := &spyReverter{}
	handler := NewWebhookHandler(WebhookConfig{
		AuthToken: "canary-secret",
		Breaker:   breaker,
		Reverter:  rev,
		ChangedFilesProvider: func(_ context.Context, _, _ string) ([]string, error) {
			return nil, errors.New("forge diff unavailable")
		},
	})

	body, _ := json.Marshal(Event{
		RepoPath:  "org/orders",
		MergedSHA: "sha456",
		Severity:  "degraded",
		Reason:    "oom",
	})
	req := httptest.NewRequest(http.MethodPost, "/webhooks/canary", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer canary-secret")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on ChangedFilesProvider error, got %d (%s)", rec.Code, rec.Body.String())
	}
	if rev.sha != "" {
		t.Fatalf("reverter must not be called when ChangedFilesProvider fails, got %+v", rev)
	}
	if !breaker.Status().Tripped {
		t.Fatalf("expected breaker tripped fail-closed when ChangedFilesProvider fails")
	}
}
