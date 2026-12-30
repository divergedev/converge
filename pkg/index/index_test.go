package index

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/auth"
	"github.com/jackc/pgx/v5/pgconn"
)

func runStoreConformanceTests(t *testing.T, newStore func(t *testing.T) RunIndex) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	t.Run("upsert_monotonic_and_pagination", func(t *testing.T) {
		store := newStore(t)
		t.Cleanup(func() { _ = store.Close() })

		r1 := RunRecord{
			WorkflowID:          "wf-1",
			RunID:               "run-1",
			MissionID:           "mission-1",
			Kind:                "repo_task",
			DataRegion:          "us-central1",
			Team:                "platform",
			Environment:         "prod",
			TenantID:            "",
			RepoPath:            "github.com/org/svc-a",
			Visibility:          auth.VisibilityTeamScoped,
			Tier:                "tier_1_scoped",
			Priority:            "p1_fleet",
			State:               "RUNNING",
			WaitingOn:           "",
			Attempts:            1,
			MaxAttempts:         3,
			SpendCentsUSD:       120,
			IntentSummarySHA256: "abc123",
			SnapshotJSON:        []byte(`{"step":"implement"}`),
			StateVersion:        2,
			CreatedAt:           now.Add(-10 * time.Minute),
			UpdatedAt:           now.Add(-5 * time.Minute),
		}
		if err := store.UpsertRun(ctx, r1); err != nil {
			t.Fatalf("UpsertRun(r1): %v", err)
		}

		// Older state_version must be ignored.
		stale := r1
		stale.State = "QUEUED"
		stale.StateVersion = 1
		stale.UpdatedAt = now
		if err := store.UpsertRun(ctx, stale); err != nil {
			t.Fatalf("UpsertRun(stale): %v", err)
		}
		scope := auth.ReadScope{GlobalRead: true}
		got, err := store.GetRun(ctx, scope, "wf-1")
		if err != nil {
			t.Fatalf("GetRun(wf-1): %v", err)
		}
		if got.State != "RUNNING" || got.StateVersion != 2 {
			t.Fatalf("expected RUNNING v2 after stale upsert, got %q v%d", got.State, got.StateVersion)
		}

		// Seed two more runs to verify filtering & pagination.
		r2 := r1
		r2.WorkflowID = "wf-2"
		r2.RunID = "run-2"
		r2.State = "WAITING_APPROVAL"
		r2.WaitingOn = "platform-lead"
		r2.SpendCentsUSD = 300
		r2.Attempts = 3
		r2.StateVersion = 1
		r2.UpdatedAt = now.Add(-2 * time.Minute)
		if err := store.UpsertRun(ctx, r2); err != nil {
			t.Fatalf("UpsertRun(r2): %v", err)
		}

		r3 := r1
		r3.WorkflowID = "wf-3"
		r3.RunID = "run-3"
		r3.Team = "payments"
		r3.Visibility = auth.VisibilityOrgWide
		r3.State = "MERGED"
		r3.SpendCentsUSD = 80
		r3.Attempts = 2
		r3.StateVersion = 1
		r3.UpdatedAt = now.Add(-1 * time.Minute)
		if err := store.UpsertRun(ctx, r3); err != nil {
			t.Fatalf("UpsertRun(r3): %v", err)
		}

		page1, err := store.ListRuns(ctx, scope, ListRunsFilter{PageSize: 2})
		if err != nil {
			t.Fatalf("ListRuns page1: %v", err)
		}
		if page1.TotalCount != 3 || len(page1.Runs) != 2 || page1.NextPageToken == "" {
			t.Fatalf("unexpected page1: total=%d len=%d next=%q", page1.TotalCount, len(page1.Runs), page1.NextPageToken)
		}
		page2, err := store.ListRuns(ctx, scope, ListRunsFilter{PageSize: 2, PageToken: page1.NextPageToken})
		if err != nil {
			t.Fatalf("ListRuns page2: %v", err)
		}
		if len(page2.Runs) != 1 || page2.NextPageToken != "" {
			t.Fatalf("unexpected page2: len=%d next=%q", len(page2.Runs), page2.NextPageToken)
		}

		inbox, err := store.ListActionInbox(ctx, scope, 10)
		if err != nil {
			t.Fatalf("ListActionInbox: %v", err)
		}
		if len(inbox) != 1 || inbox[0].Run.WorkflowID != "wf-2" || inbox[0].RequiredAction != "approve" {
			t.Fatalf("unexpected action inbox: %+v", inbox)
		}

		summary, err := store.GetFactorySummary(ctx, scope, 24*time.Hour)
		if err != nil {
			t.Fatalf("GetFactorySummary: %v", err)
		}
		if summary.TotalRuns != 3 || summary.WaitingApprovalRuns != 1 || summary.MergedRuns != 1 || summary.ActiveRuns != 1 {
			t.Fatalf("unexpected summary counts: %+v", summary)
		}
		if summary.SpendCentsUSD != 500 || summary.AvgAttempts != 2.0 {
			t.Fatalf("unexpected spend/avg: spend=%d avg=%v", summary.SpendCentsUSD, summary.AvgAttempts)
		}
	})

	t.Run("tenant_region_visibility_and_404_masking", func(t *testing.T) {
		store := newStore(t)
		t.Cleanup(func() { _ = store.Close() })

		runs := []RunRecord{
			{
				WorkflowID: "wf-tenant-a", RunID: "r1", DataRegion: "us-central1",
				Team: "platform", TenantID: "tenant-a", RepoPath: "github.com/org/a",
				Visibility: auth.VisibilityTeamScoped, State: "ESCALATED", WaitingOn: "eng",
				SpendCentsUSD: 100, Attempts: 1, StateVersion: 1, UpdatedAt: now,
			},
			{
				WorkflowID: "wf-tenant-b", RunID: "r2", DataRegion: "us-central1",
				Team: "platform", TenantID: "tenant-b", RepoPath: "github.com/org/b",
				Visibility: auth.VisibilityOrgWide, State: "ESCALATED", WaitingOn: "eng",
				SpendCentsUSD: 999, Attempts: 4, StateVersion: 1, UpdatedAt: now,
			},
			{
				WorkflowID: "wf-eu", RunID: "r3", DataRegion: "eu-west1",
				Team: "platform", TenantID: "tenant-a", RepoPath: "github.com/org/eu",
				Visibility: auth.VisibilityOrgWide, State: "RUNNING",
				SpendCentsUSD: 50, Attempts: 1, StateVersion: 1, UpdatedAt: now,
			},
			{
				WorkflowID: "wf-restricted", RunID: "r4", DataRegion: "us-central1",
				Team: "platform", TenantID: "", RepoPath: "github.com/org/sec",
				Visibility: auth.VisibilityRestricted, State: "RUNNING",
				SpendCentsUSD: 50, Attempts: 1, StateVersion: 1, UpdatedAt: now,
			},
			{
				WorkflowID: "wf-org", RunID: "r5", DataRegion: "us-central1",
				Team: "payments", TenantID: "", RepoPath: "github.com/org/shared",
				Visibility: auth.VisibilityOrgWide, State: "MERGED",
				SpendCentsUSD: 25, Attempts: 1, StateVersion: 1, UpdatedAt: now,
			},
		}
		for _, r := range runs {
			if err := store.UpsertRun(ctx, r); err != nil {
				t.Fatalf("UpsertRun(%s): %v", r.WorkflowID, err)
			}
			if _, err := store.AppendRunEvent(ctx, r.WorkflowID, "run.started", []byte(`{"ok":true}`)); err != nil {
				t.Fatalf("AppendRunEvent(%s): %v", r.WorkflowID, err)
			}
		}

		hospAScope := auth.ReadScope{
			ReadableTeams:   []string{"platform"},
			ReadableTenants: []string{"tenant-a"},
			AllowedRegions:  []string{"us-central1"},
		}

		// Should see wf-tenant-a and wf-org; MUST NOT see tenant-b, eu-west1, or restricted.
		page, err := store.ListRuns(ctx, hospAScope, ListRunsFilter{})
		if err != nil {
			t.Fatalf("ListRuns: %v", err)
		}
		if page.TotalCount != 2 {
			t.Fatalf("expected 2 scoped runs, got %d (%+v)", page.TotalCount, page.Runs)
		}
		for _, deniedID := range []string{"wf-tenant-b", "wf-eu", "wf-restricted"} {
			if _, err := store.GetRun(ctx, hospAScope, deniedID); !errors.Is(err, ErrNotFound) {
				t.Fatalf("GetRun(%s) expected ErrNotFound, got %v", deniedID, err)
			}
			if _, err := store.ListRunEvents(ctx, hospAScope, deniedID, 0, 10); !errors.Is(err, ErrNotFound) {
				t.Fatalf("ListRunEvents(%s) expected ErrNotFound, got %v", deniedID, err)
			}
			if _, err := store.RedactMissionContent(ctx, hospAScope, deniedID, "alice", "test"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("RedactMissionContent(%s) expected ErrNotFound, got %v", deniedID, err)
			}
		}

		inbox, err := store.ListActionInbox(ctx, hospAScope, 10)
		if err != nil {
			t.Fatalf("ListActionInbox: %v", err)
		}
		if len(inbox) != 1 || inbox[0].Run.WorkflowID != "wf-tenant-a" {
			t.Fatalf("expected only wf-tenant-a in inbox, got %+v", inbox)
		}

		summary, err := store.GetFactorySummary(ctx, hospAScope, time.Hour)
		if err != nil {
			t.Fatalf("GetFactorySummary: %v", err)
		}
		if summary.TotalRuns != 2 || summary.SpendCentsUSD != 125 {
			t.Fatalf("summary leaked out-of-scope runs: %+v", summary)
		}

		// GlobalRead in us-central1 still cannot see eu-west1!
		usAdminScope := auth.ReadScope{GlobalRead: true, AllowedRegions: []string{"us-central1"}}
		usPage, err := store.ListRuns(ctx, usAdminScope, ListRunsFilter{})
		if err != nil {
			t.Fatalf("ListRuns(usAdmin): %v", err)
		}
		if usPage.TotalCount != 4 {
			t.Fatalf("expected 4 us-central1 runs for GlobalRead, got %d", usPage.TotalCount)
		}
		if _, err := store.GetRun(ctx, usAdminScope, "wf-eu"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expected eu run hidden from us-central1 admin, got %v", err)
		}
	})

	t.Run("events_audit_redaction_and_ttl_purge", func(t *testing.T) {
		store := newStore(t)
		t.Cleanup(func() { _ = store.Close() })

		expiredAt := now.Add(-1 * time.Minute)
		futureAt := now.Add(24 * time.Hour)

		if err := store.UpsertRun(ctx, RunRecord{
			WorkflowID: "wf-redact", RunID: "r-redact", MissionID: "m-redact",
			DataRegion: "us-central1", Team: "platform", Visibility: auth.VisibilityTeamScoped,
			RepoPath: "github.com/org/repo", State: "WAITING_APPROVAL", WaitingOn: "sensitive-user-prompt",
			IntentSummarySHA256: "deadbeef", SnapshotJSON: []byte(`{"secret":"prompt"}`),
			ContentExpiresAt: &futureAt, StateVersion: 1, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("UpsertRun(wf-redact): %v", err)
		}
		if err := store.UpsertRun(ctx, RunRecord{
			WorkflowID: "wf-ttl", RunID: "r-ttl", MissionID: "m-ttl",
			DataRegion: "us-central1", Team: "platform", Visibility: auth.VisibilityTeamScoped,
			RepoPath: "github.com/org/repo", State: "MERGED", WaitingOn: "expired-note",
			IntentSummarySHA256: "cafebabe", SnapshotJSON: []byte(`{"secret":"expired"}`),
			ContentExpiresAt: &expiredAt, StateVersion: 1, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("UpsertRun(wf-ttl): %v", err)
		}

		ev1, err := store.AppendRunEvent(ctx, "wf-redact", "plan.proposed", []byte(`{"prompt":"secret"}`))
		if err != nil || ev1.Seq != 1 {
			t.Fatalf("AppendRunEvent 1: %+v err=%v", ev1, err)
		}
		ev2, err := store.AppendRunEvent(ctx, "wf-redact", "verify.passed", []byte(`{"logs":"raw"}`))
		if err != nil || ev2.Seq != 2 {
			t.Fatalf("AppendRunEvent 2: %+v err=%v", ev2, err)
		}
		if _, err := store.AppendRunEvent(ctx, "wf-ttl", "verify.passed", []byte(`{"logs":"expired"}`)); err != nil {
			t.Fatalf("AppendRunEvent ttl: %v", err)
		}

		if err := store.AppendAuthzAudit(ctx, AuthzAuditEvent{
			ID: "aud-1", DataRegion: "us-central1", PrincipalID: "alice",
			PrincipalKind: "HUMAN", CallerChannel: "WEB_INTERACTIVE",
			Action: "mission:redact", ResourceRef: "m-redact",
			Allowed: true, RuleMatched: "role:platform-admin", Reason: "ok",
		}); err != nil {
			t.Fatalf("AppendAuthzAudit: %v", err)
		}

		scope := auth.ReadScope{ReadableTeams: []string{"platform"}, AllowedRegions: []string{"us-central1"}}
		evsAfter1, err := store.ListRunEvents(ctx, scope, "wf-redact", 1, 10)
		if err != nil || len(evsAfter1) != 1 || evsAfter1[0].Seq != 2 {
			t.Fatalf("ListRunEvents(afterSeq=1) = %+v err=%v", evsAfter1, err)
		}

		// Redact by mission_id.
		res, err := store.RedactMissionContent(ctx, scope, "m-redact", "alice", "pii_leak")
		if err != nil || !res.Redacted || res.RowsAffected < 3 {
			t.Fatalf("RedactMissionContent = %+v err=%v", res, err)
		}
		got, err := store.GetRun(ctx, scope, "wf-redact")
		if err != nil {
			t.Fatalf("GetRun after redact: %v", err)
		}
		if !got.ContentRedacted || got.WaitingOn != "" || string(got.SnapshotJSON) != "{}" || got.IntentSummarySHA256 != "deadbeef" {
			t.Fatalf("unexpected post-redact run state: %+v", got)
		}
		evsAfterRedact, err := store.ListRunEvents(ctx, scope, "wf-redact", 0, 10)
		if err != nil || len(evsAfterRedact) != 2 {
			t.Fatalf("ListRunEvents after redact: %v", err)
		}
		for _, ev := range evsAfterRedact {
			if string(ev.PayloadJSON) != "{}" {
				t.Fatalf("expected scrubbed event payload, got %s", string(ev.PayloadJSON))
			}
		}

		// Purge expired content.
		purged, err := store.PurgeExpiredContent(ctx, now)
		if err != nil || purged < 2 {
			t.Fatalf("PurgeExpiredContent = %d err=%v", purged, err)
		}
		gotTTL, err := store.GetRun(ctx, scope, "wf-ttl")
		if err != nil || !gotTTL.ContentRedacted || string(gotTTL.SnapshotJSON) != "{}" || gotTTL.IntentSummarySHA256 != "cafebabe" {
			t.Fatalf("unexpected post-purge run: %+v err=%v", gotTTL, err)
		}
		// Ensure non-expired wf-redact wasn't counted again, and future run isn't touched.
		purgedAgain, err := store.PurgeExpiredContent(ctx, now)
		if err != nil || purgedAgain != 0 {
			t.Fatalf("second PurgeExpiredContent expected 0, got %d err=%v", purgedAgain, err)
		}
	})
}

func TestMemoryStoreConformance(t *testing.T) {
	runStoreConformanceTests(t, func(t *testing.T) RunIndex {
		return NewMemoryStore()
	})
}

func TestSQLiteStoreConformance(t *testing.T) {
	runStoreConformanceTests(t, func(t *testing.T) RunIndex {
		dsn := filepath.Join(t.TempDir(), "converge.db")
		s, err := NewSQLiteStore(context.Background(), dsn)
		if err != nil {
			t.Fatalf("NewSQLiteStore: %v", err)
		}
		return s
	})
}

func TestSQLiteRedactsMissionTables(t *testing.T) {
	ctx := context.Background()
	s, err := NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "missions.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })

	nowStr := formatSQLiteTime(time.Now().UTC())
	stmts := []string{
		`INSERT INTO missions (mission_id, data_region, team, environment, tenant_id, visibility, lane, state, tier, priority, title, target_repos, created_by, created_at, updated_at)
		 VALUES ('m-1', 'us-central1', 'platform', 'prod', 'tenant-a', 'team_scoped', 'ticket', 'DRAFT', 'tier_1_scoped', 'p1_fleet', 'Secret HIPAA title', '["org/a"]', 'alice', '` + nowStr + `', '` + nowStr + `')`,
		`INSERT INTO mission_sources (id, mission_id, kind, canonical_uri, external_revision, content_sha256, title, sanitized_summary, fetched_by, fetched_at)
		 VALUES ('src-1', 'm-1', 'doc', 'https://docs.example/1', 'v1', 'sha-src', 'Source Title', 'Raw PHI summary', 'alice', '` + nowStr + `')`,
		`INSERT INTO mission_spec_versions (mission_id, version, spec_sha256, spec_json, author_actor)
		 VALUES ('m-1', 1, 'sha-spec', '{"goal":"sensitive"}', 'alice')`,
		`INSERT INTO mission_messages (id, mission_id, seq, role, actor, body_markdown, structured_card_json, created_at)
		 VALUES ('msg-1', 'm-1', 1, 'human', 'alice', 'Patient MRN 12345', '{"card":true}', '` + nowStr + `')`,
		`INSERT INTO review_threads (id, mission_id, workflow_id, anchor_kind, anchor_ref, author_actor, body, status, created_at)
		 VALUES ('th-1', 'm-1', '', 'spec', 'line:1', 'alice', 'Sensitive review comment', 'open', '` + nowStr + `')`,
	}
	for _, q := range stmts {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			t.Fatalf("seed SQL failed: %v\n%s", err, q)
		}
	}

	// Cross-tenant redaction attempt must return ErrNotFound.
	wrongScope := auth.ReadScope{ReadableTeams: []string{"platform"}, ReadableTenants: []string{"tenant-b"}, AllowedRegions: []string{"us-central1"}}
	if _, err := s.RedactMissionContent(ctx, wrongScope, "m-1", "bob", "cross-tenant"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for wrong tenant, got %v", err)
	}

	scope := auth.ReadScope{ReadableTeams: []string{"platform"}, ReadableTenants: []string{"tenant-a"}, AllowedRegions: []string{"us-central1"}}
	res, err := s.RedactMissionContent(ctx, scope, "m-1", "alice", "cleanup")
	if err != nil || !res.Redacted || res.RowsAffected != 5 {
		t.Fatalf("unexpected redact result: %+v err=%v", res, err)
	}

	var title, specSHA, specJSON, msgBody, threadBody string
	var redacted int
	if err := s.db.QueryRowContext(ctx, "SELECT title, content_redacted FROM missions WHERE mission_id = 'm-1'").Scan(&title, &redacted); err != nil {
		t.Fatal(err)
	}
	if title != "[redacted]" || redacted != 1 {
		t.Fatalf("mission not redacted: title=%q redacted=%d", title, redacted)
	}
	if err := s.db.QueryRowContext(ctx, "SELECT spec_sha256, spec_json FROM mission_spec_versions WHERE mission_id = 'm-1'").Scan(&specSHA, &specJSON); err != nil {
		t.Fatal(err)
	}
	if specSHA != "sha-spec" || specJSON != "{}" {
		t.Fatalf("spec redaction unexpected: sha=%q json=%q", specSHA, specJSON)
	}
	if err := s.db.QueryRowContext(ctx, "SELECT body_markdown FROM mission_messages WHERE id = 'msg-1'").Scan(&msgBody); err != nil {
		t.Fatal(err)
	}
	if msgBody != "[redacted]" {
		t.Fatalf("message body not redacted: %q", msgBody)
	}
	if err := s.db.QueryRowContext(ctx, "SELECT body FROM review_threads WHERE id = 'th-1'").Scan(&threadBody); err != nil {
		t.Fatal(err)
	}
	if threadBody != "[redacted]" {
		t.Fatalf("review thread not redacted: %q", threadBody)
	}
}

func TestPostgresQueryBuilders(t *testing.T) {
	scope := auth.ReadScope{
		GlobalRead:      false,
		ReadableTeams:   []string{"platform"},
		ReadableTenants: []string{"tenant-a"},
		AllowedRegions:  []string{"us-central1"},
	}
	getSQL, getArgs := BuildPostgresGetRunQuery(scope, "wf-42")
	if !strings.Contains(getSQL, "LOWER(data_region) IN ($1)") || !strings.Contains(getSQL, "LOWER(TRIM(tenant_id)) IN ($2)") || !strings.Contains(getSQL, "LOWER(team) IN ($5)") || !strings.Contains(getSQL, "workflow_id = $7") {
		t.Fatalf("unexpected GetRun SQL: %s (args=%v)", getSQL, getArgs)
	}
	if len(getArgs) != 7 || getArgs[0] != "us-central1" || getArgs[1] != "tenant-a" || getArgs[6] != "wf-42" {
		t.Fatalf("unexpected GetRun args: %#v", getArgs)
	}

	countSQL, countArgs, pageSQL, pageArgs := BuildPostgresListRunsQuery(scope, ListRunsFilter{
		States:   []string{"RUNNING", "ESCALATED"},
		Team:     "platform",
		PageSize: 25,
	})
	if !strings.Contains(countSQL, "state IN ($7, $8)") || !strings.Contains(countSQL, "LOWER(team) = $9") || len(countArgs) != 9 {
		t.Fatalf("unexpected count SQL=%s args=%#v", countSQL, countArgs)
	}
	if !strings.Contains(pageSQL, "LIMIT $10 OFFSET $11") || len(pageArgs) != 11 || pageArgs[9] != 25 || pageArgs[10] != 0 {
		t.Fatalf("unexpected page SQL=%s args=%#v", pageSQL, pageArgs)
	}
}

func TestMemoryBrokerReplayAndLivePubSub(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	store := NewMemoryStore()
	_ = store.UpsertRun(ctx, RunRecord{WorkflowID: "wf-stream", RunID: "r1", DataRegion: "us-central1", Team: "platform", Visibility: auth.VisibilityOrgWide, State: "RUNNING"})
	ev1, err := store.AppendRunEvent(ctx, "wf-stream", "step.1", []byte(`{"n":1}`))
	if err != nil {
		t.Fatal(err)
	}
	ev2, err := store.AppendRunEvent(ctx, "wf-stream", "step.2", []byte(`{"n":2}`))
	if err != nil {
		t.Fatal(err)
	}

	broker := NewMemoryBroker(store)
	ch, unsub, err := broker.Subscribe(ctx, "wf-stream", ev1.Seq)
	if err != nil {
		t.Fatal(err)
	}
	defer unsub()

	// Should replay ev2 immediately.
	select {
	case got := <-ch:
		if got.Seq != ev2.Seq {
			t.Fatalf("expected replay seq %d, got %d", ev2.Seq, got.Seq)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for replayed event")
	}

	ev3, err := store.AppendRunEvent(ctx, "wf-stream", "step.3", []byte(`{"n":3}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := broker.Publish(ctx, "wf-stream", ev3); err != nil {
		t.Fatal(err)
	}

	select {
	case got := <-ch:
		if got.Seq != ev3.Seq {
			t.Fatalf("expected live seq %d, got %d", ev3.Seq, got.Seq)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for live event")
	}
}

type fakeListenConn struct {
	notifyCh chan *pgconn.Notification
	errAfter int
	calls    atomic.Int32
}

func (c *fakeListenConn) Exec(_ context.Context, _ string, _ ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, nil
}

func (c *fakeListenConn) WaitForNotification(ctx context.Context) (*pgconn.Notification, error) {
	n := c.calls.Add(1)
	if c.errAfter > 0 && int(n) >= c.errAfter {
		return nil, errors.New("pgbouncer transaction pool closed LISTEN")
	}
	select {
	case notif := <-c.notifyCh:
		return notif, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *fakeListenConn) Close(_ context.Context) error { return nil }

func TestPostgresBrokerListenNotifyAndPollingFallback(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	store := NewMemoryStore()
	_ = store.UpsertRun(ctx, RunRecord{WorkflowID: "wf-pg", RunID: "r1", DataRegion: "us-central1", Team: "platform", Visibility: auth.VisibilityOrgWide, State: "RUNNING"})

	conn := &fakeListenConn{
		notifyCh: make(chan *pgconn.Notification, 4),
		errAfter: 2, // first notification succeeds, second WaitForNotification simulates drop -> polling fallback
	}
	broker := NewPostgresBroker(store, "postgres://unused")
	broker.pollInterval = 25 * time.Millisecond
	broker.dialListen = func(_ context.Context, _ string) (ListenConn, error) {
		return conn, nil
	}
	broker.notifyExec = func(_ context.Context, wfID string) error {
		conn.notifyCh <- &pgconn.Notification{Channel: pgNotifyChannel, Payload: wfID}
		return nil
	}

	ch, unsub, err := broker.Subscribe(ctx, "wf-pg", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unsub()

	ev1, _ := store.AppendRunEvent(ctx, "wf-pg", "notify.wake", []byte(`{"n":1}`))
	_ = broker.Publish(ctx, "wf-pg", ev1)

	select {
	case got := <-ch:
		if got.Seq != ev1.Seq {
			t.Fatalf("expected NOTIFY event seq 1, got %d", got.Seq)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for NOTIFY event")
	}

	// Second WaitForNotification errors out, so PostgresBroker falls back to polling.
	ev2, _ := store.AppendRunEvent(ctx, "wf-pg", "poll.fallback", []byte(`{"n":2}`))
	select {
	case got := <-ch:
		if got.Seq != ev2.Seq {
			t.Fatalf("expected polling fallback event seq 2, got %d", got.Seq)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for polling fallback event")
	}
}

func runMissionIndexConformanceTests(t *testing.T, newStore func(t *testing.T) MissionIndex) {
	t.Helper()
	ctx := context.Background()
	store := newStore(t)
	if closer, ok := store.(interface{ Close() error }); ok {
		t.Cleanup(func() { _ = closer.Close() })
	}

	now := time.Now().UTC().Truncate(time.Millisecond)
	m1 := MissionRecord{
		MissionID:           "mission-a",
		DataRegion:          "us-central1",
		Team:                "platform",
		TenantID:            "tenant-a",
		Visibility:          auth.VisibilityTeamScoped,
		Lane:                "SPEC",
		State:               "PLAN_REVIEW",
		Tier:                "tier_2",
		Priority:            "p1",
		Title:               "Harden OAuth callbacks",
		TargetRepos:         []string{"github.com/org/api"},
		CreatedBy:           "alice@example.com",
		PlanningBudgetCents: 500,
		CreatedAt:           now.Add(-2 * time.Minute),
		UpdatedAt:           now.Add(-1 * time.Minute),
	}
	m2 := MissionRecord{
		MissionID:   "mission-b",
		DataRegion:  "eu-west4",
		Team:        "platform",
		TenantID:    "tenant-b",
		Visibility:  auth.VisibilityRestricted,
		Lane:        "HIGH_ASSURANCE",
		State:       "DRAFT",
		Tier:        "tier_3",
		Priority:    "p0",
		Title:       "Restricted EU mission",
		TargetRepos: []string{"github.com/org/eu"},
		CreatedBy:   "bob@example.com",
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := store.UpsertMission(ctx, m1); err != nil {
		t.Fatalf("UpsertMission m1: %v", err)
	}
	if err := store.UpsertMission(ctx, m2); err != nil {
		t.Fatalf("UpsertMission m2: %v", err)
	}

	scopeA := auth.ReadScope{
		ReadableTeams:   []string{"platform"},
		ReadableTenants: []string{"tenant-a"},
		AllowedRegions:  []string{"us-central1"},
	}
	if _, err := store.GetMission(ctx, scopeA, "mission-b"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for restricted/cross-region mission, got %v", err)
	}
	got, err := store.GetMission(ctx, scopeA, "mission-a")
	if err != nil || got.Title != "Harden OAuth callbacks" {
		t.Fatalf("GetMission m1 unexpected: %+v err=%v", got, err)
	}
	page, err := store.ListMissions(ctx, scopeA, ListMissionsFilter{})
	if err != nil || len(page.Missions) != 1 || page.Missions[0].MissionID != "mission-a" {
		t.Fatalf("ListMissions scoped unexpected: %+v err=%v", page, err)
	}

	if err := store.UpsertMissionSource(ctx, MissionSourceRecord{
		ID:               "src-1",
		MissionID:        "mission-a",
		Kind:             "design_spec",
		CanonicalURI:     "https://docs.example.com/spec/1",
		ExternalRevision: "rev-1",
		ContentSHA256:    "sha256-src",
		Title:            "Spec 1",
		SanitizedSummary: "Summary 1",
		FetchedBy:        "alice@example.com",
		FetchedAt:        now,
	}); err != nil {
		t.Fatalf("UpsertMissionSource: %v", err)
	}
	if _, err := store.ListMissionSources(ctx, auth.ReadScope{ReadableTeams: []string{"other"}}, "mission-a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for out-of-scope ListMissionSources")
	}
	srcs, err := store.ListMissionSources(ctx, scopeA, "mission-a")
	if err != nil || len(srcs) != 1 || srcs[0].ContentSHA256 != "sha256-src" {
		t.Fatalf("ListMissionSources unexpected: %+v err=%v", srcs, err)
	}

	approvedAt := now
	if err := store.SaveSpecVersion(ctx, MissionSpecVersionRecord{
		MissionID:   "mission-a",
		Version:     1,
		SpecSHA256:  "spec-sha-v1",
		SpecJSON:    []byte(`{"problemStatement":"Fix OAuth"}`),
		AuthorActor: "alice@example.com",
		ApprovedBy:  "carol@example.com",
		ApprovedAt:  &approvedAt,
	}); err != nil {
		t.Fatalf("SaveSpecVersion: %v", err)
	}
	specs, err := store.ListSpecVersions(ctx, scopeA, "mission-a")
	if err != nil || len(specs) != 1 || specs[0].SpecSHA256 != "spec-sha-v1" {
		t.Fatalf("ListSpecVersions unexpected: %+v err=%v", specs, err)
	}

	msg1, err := store.AppendMissionMessage(ctx, MissionMessageRecord{
		MissionID:    "mission-a",
		Role:         "human",
		Actor:        "alice@example.com",
		BodyMarkdown: "Please plan",
		CreatedAt:    now,
	})
	if err != nil || msg1.Seq != 1 {
		t.Fatalf("AppendMissionMessage 1 unexpected: %+v err=%v", msg1, err)
	}
	msg2, err := store.AppendMissionMessage(ctx, MissionMessageRecord{
		MissionID:          "mission-a",
		Role:               "planner",
		Actor:              "converge-planner",
		BodyMarkdown:       "Drafted plan",
		StructuredCardJSON: []byte(`[{"id":"q1"}]`),
		CreatedAt:          now.Add(time.Second),
	})
	if err != nil || msg2.Seq != 2 {
		t.Fatalf("AppendMissionMessage 2 unexpected: %+v err=%v", msg2, err)
	}
	msgs, err := store.ListMissionMessages(ctx, scopeA, "mission-a", 1, 10)
	if err != nil || len(msgs) != 1 || msgs[0].Seq != 2 {
		t.Fatalf("ListMissionMessages unexpected: %+v err=%v", msgs, err)
	}

	if err := store.UpsertReviewThread(ctx, ReviewThreadRecord{
		ID:          "th-1",
		MissionID:   "mission-a",
		WorkflowID:  "wf-1",
		AnchorKind:  "diff",
		AnchorRef:   "pkg/api/auth.go:12",
		AuthorActor: "carol@example.com",
		Body:        "Check error code",
		Status:      "open",
		CreatedAt:   now,
	}); err != nil {
		t.Fatalf("UpsertReviewThread: %v", err)
	}
	threads, err := store.ListReviewThreads(ctx, scopeA, "mission-a")
	if err != nil || len(threads) != 1 || threads[0].AnchorRef != "pkg/api/auth.go:12" {
		t.Fatalf("ListReviewThreads unexpected: %+v err=%v", threads, err)
	}

	if err := store.SaveTemplate(ctx, MissionTemplateRecord{
		ID:             "tpl-1",
		Name:           "Rotate JWT Signing Keys",
		Description:    "Automated key rotation",
		Lane:           "HIGH_ASSURANCE",
		DefaultTier:    "tier_3",
		PromptTemplate: "Rotate keys safely across services",
		TargetRepos:    []string{"github.com/org/api"},
		CreatedBy:      "alice@example.com",
		UpdatedAt:      now,
	}); err != nil {
		t.Fatalf("SaveTemplate: %v", err)
	}
	tpls, err := store.ListTemplates(ctx)
	if err != nil || len(tpls) != 1 || tpls[0].Name != "Rotate JWT Signing Keys" {
		t.Fatalf("ListTemplates unexpected: %+v err=%v", tpls, err)
	}
}

func TestMemoryMissionConformance(t *testing.T) {
	runMissionIndexConformanceTests(t, func(_ *testing.T) MissionIndex {
		return NewMemoryStore()
	})
}

func TestSQLiteMissionConformance(t *testing.T) {
	runMissionIndexConformanceTests(t, func(t *testing.T) MissionIndex {
		s, err := NewSQLiteStore(context.Background(), filepath.Join(t.TempDir(), "missions-conformance.db"))
		if err != nil {
			t.Fatalf("NewSQLiteStore: %v", err)
		}
		return s
	})
}

func TestPostgresMissionQueryBuilderAndMissionStream(t *testing.T) {
	scope := auth.ReadScope{
		ReadableTeams:   []string{"platform"},
		ReadableTenants: []string{"tenant-a"},
		AllowedRegions:  []string{"us-central1"},
	}
	where, args, nextArg := BuildListMissionsWhere(DialectPostgres, scope, ListMissionsFilter{
		States: []string{"PLAN_REVIEW"},
		Lane:   "SPEC",
	}, 1)
	if !strings.Contains(where, "LOWER(data_region) IN ($1)") || !strings.Contains(where, "lane = $") || len(args) == 0 || nextArg <= len(args) {
		t.Fatalf("unexpected BuildListMissionsWhere: %s args=%v next=%d", where, args, nextArg)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	store := NewMemoryStore()
	_ = store.UpsertMission(ctx, MissionRecord{
		MissionID:  "m-pg",
		DataRegion: "us-central1",
		Team:       "platform",
		Visibility: auth.VisibilityOrgWide,
		Title:      "Stream test",
		CreatedBy:  "alice",
	})
	conn := &fakeListenConn{
		notifyCh: make(chan *pgconn.Notification, 4),
		errAfter: 2,
	}
	broker := NewPostgresBroker(store, "postgres://unused")
	broker.pollInterval = 25 * time.Millisecond
	broker.dialListen = func(_ context.Context, _ string) (ListenConn, error) {
		return conn, nil
	}
	broker.notifyMissionExec = func(_ context.Context, mID string) error {
		conn.notifyCh <- &pgconn.Notification{Channel: pgMissionNotifyChannel, Payload: mID}
		return nil
	}

	ch, unsub, err := broker.SubscribeMission(ctx, "m-pg", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unsub()

	m1, _ := store.AppendMissionMessage(ctx, MissionMessageRecord{MissionID: "m-pg", Role: "human", Actor: "alice", BodyMarkdown: "hi"})
	_ = broker.PublishMission(ctx, "m-pg", m1)
	select {
	case got := <-ch:
		if got.Seq != m1.Seq {
			t.Fatalf("expected NOTIFY mission msg seq 1, got %d", got.Seq)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for NOTIFY mission msg")
	}

	m2, _ := store.AppendMissionMessage(ctx, MissionMessageRecord{MissionID: "m-pg", Role: "planner", Actor: "bot", BodyMarkdown: "poll fallback"})
	select {
	case got := <-ch:
		if got.Seq != m2.Seq {
			t.Fatalf("expected polling fallback mission msg seq 2, got %d", got.Seq)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for polling fallback mission msg")
	}
}

func runTokenBlobStoreConformanceTests(t *testing.T, newStore func(t *testing.T) auth.TokenBlobStore) {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	t.Run("encrypted_token_vault_roundtrip_and_isolation", func(t *testing.T) {
		rawStore := newStore(t)
		key := auth.DeriveVaultKey("index-conformance-key")
		vault, err := auth.NewEncryptedTokenVault(key, rawStore)
		if err != nil {
			t.Fatalf("NewEncryptedTokenVault: %v", err)
		}
		vault.WithClock(func() time.Time { return now })

		if err := vault.PutConnectorToken(ctx, "alice@example.com", "eu", "issue_tracker", auth.OAuthToken{
			AccessToken: "eu-token-secret",
			Scopes:      []string{"read:issues"},
			ExpiresAt:   now.Add(time.Hour),
		}); err != nil {
			t.Fatalf("PutConnectorToken eu: %v", err)
		}
		if err := vault.PutConnectorToken(ctx, "alice@example.com", "us", "wiki_doc", auth.OAuthToken{
			AccessToken: "us-token-secret",
			Scopes:      []string{"read:docs"},
			ExpiresAt:   now.Add(time.Hour),
		}); err != nil {
			t.Fatalf("PutConnectorToken us: %v", err)
		}

		euList, err := vault.ListConnected(ctx, "alice@example.com", "eu")
		if err != nil {
			t.Fatalf("ListConnected eu: %v", err)
		}
		if len(euList) != 1 || euList[0] != "issue_tracker" {
			t.Fatalf("expected eu [issue_tracker], got %v", euList)
		}

		got, err := vault.GetConnectorToken(ctx, "alice@example.com", "eu", "issue_tracker")
		if err != nil {
			t.Fatalf("GetConnectorToken eu: %v", err)
		}
		if got.AccessToken != "eu-token-secret" {
			t.Fatalf("unexpected token: %+v", got)
		}

		// Tamper test: copy EU encrypted blob under US region and ensure AES-GCM AAD fails closed.
		euBlob, err := rawStore.GetTokenBlob(ctx, "alice@example.com", "eu", "issue_tracker")
		if err != nil {
			t.Fatalf("GetTokenBlob eu: %v", err)
		}
		replayed := euBlob
		replayed.DataRegion = "us"
		if err := rawStore.PutTokenBlob(ctx, replayed); err != nil {
			t.Fatalf("PutTokenBlob replay: %v", err)
		}
		if _, err := vault.GetConnectorToken(ctx, "alice@example.com", "us", "issue_tracker"); err == nil {
			t.Fatal("expected AAD decryption failure for replayed us blob")
		}

		// Wrong key fails closed.
		wrongVault, err := auth.NewEncryptedTokenVault(auth.DeriveVaultKey("wrong-key"), rawStore)
		if err != nil {
			t.Fatalf("NewEncryptedTokenVault wrong: %v", err)
		}
		if _, err := wrongVault.GetConnectorToken(ctx, "alice@example.com", "eu", "issue_tracker"); err == nil {
			t.Fatal("expected wrong key decryption failure")
		}

		// Expiry check.
		vault.WithClock(func() time.Time { return now.Add(2 * time.Hour) })
		if _, err := vault.GetConnectorToken(ctx, "alice@example.com", "eu", "issue_tracker"); !errors.Is(err, auth.ErrTokenExpired) {
			t.Fatalf("expected ErrTokenExpired, got %v", err)
		}

		// Delete cleanup.
		if err := vault.DeleteConnectorToken(ctx, "alice@example.com", "eu", "issue_tracker"); err != nil {
			t.Fatalf("DeleteConnectorToken: %v", err)
		}
		if _, err := vault.GetConnectorToken(ctx, "alice@example.com", "eu", "issue_tracker"); !errors.Is(err, auth.ErrTokenNotFound) {
			t.Fatalf("expected ErrTokenNotFound after delete, got %v", err)
		}

		// Bulk emergency revoke (region-scoped and global).
		if bulk, ok := rawStore.(auth.BulkRevokeTokenBlobStore); ok {
			if _, err := bulk.DeleteTokenBlobsByConnector(ctx, "eu", "   "); err == nil {
				t.Fatal("expected empty connector to be rejected")
			}
			for _, e := range []struct{ p, r, c string }{
				{"alice@example.com", "eu", "design_spec"},
				{"bob@example.com", "eu", "design_spec"},
				{"alice@example.com", "us", "design_spec"},
				{"alice@example.com", "eu", "wiki_doc"},
			} {
				if err := rawStore.PutTokenBlob(ctx, auth.TokenBlobRecord{
					PrincipalID:   e.p,
					DataRegion:    e.r,
					Connector:     e.c,
					EncryptedBlob: []byte("opaque"),
					UpdatedAt:     now,
				}); err != nil {
					t.Fatalf("PutTokenBlob %+v: %v", e, err)
				}
			}
			n, err := bulk.DeleteTokenBlobsByConnector(ctx, "EU", "design_spec")
			if err != nil || n != 2 {
				t.Fatalf("expected 2 EU design_spec blobs deleted, got n=%d err=%v", n, err)
			}
			if _, err := rawStore.GetTokenBlob(ctx, "alice@example.com", "us", "design_spec"); err != nil {
				t.Fatalf("expected US design_spec preserved, got %v", err)
			}
			n, err = bulk.DeleteTokenBlobsByConnector(ctx, "", "design_spec")
			if err != nil || n != 1 {
				t.Fatalf("expected 1 global design_spec blob deleted, got n=%d err=%v", n, err)
			}
			if _, err := rawStore.GetTokenBlob(ctx, "alice@example.com", "eu", "wiki_doc"); err != nil {
				t.Fatalf("expected wiki_doc preserved, got %v", err)
			}
			n, err = bulk.DeleteTokenBlobsByConnector(ctx, "eu", "missing_connector")
			if err != nil || n != 0 {
				t.Fatalf("expected 0 deleted for absent connector, got n=%d err=%v", n, err)
			}
		} else {
			t.Fatal("expected store to implement auth.BulkRevokeTokenBlobStore")
		}
	})
}

func TestTokenVaultStoreConformance(t *testing.T) {
	t.Run("memory", func(t *testing.T) {
		runTokenBlobStoreConformanceTests(t, func(t *testing.T) auth.TokenBlobStore {
			t.Helper()
			s := NewMemoryStore()
			t.Cleanup(func() { _ = s.Close() })
			return s
		})
	})

	t.Run("sqlite", func(t *testing.T) {
		runTokenBlobStoreConformanceTests(t, func(t *testing.T) auth.TokenBlobStore {
			t.Helper()
			dbPath := filepath.Join(t.TempDir(), "vault.db")
			s, err := NewSQLiteStore(context.Background(), dbPath)
			if err != nil {
				t.Fatalf("NewSQLiteStore: %v", err)
			}
			t.Cleanup(func() { _ = s.Close() })
			return s
		})
	})
}

func runIndexHardeningTests(t *testing.T, newStore func(t *testing.T) interface {
	RunIndex
	MissionIndex
}) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	t.Run("cross_mission_source_and_thread_conflict", func(t *testing.T) {
		s := newStore(t)
		t.Cleanup(func() { _ = s.Close() })

		for _, mID := range []string{"m-1", "m-2"} {
			if err := s.UpsertMission(ctx, MissionRecord{
				MissionID:  mID,
				DataRegion: "us-central1",
				Team:       "platform",
				Visibility: auth.VisibilityTeamScoped,
				Title:      mID,
				CreatedAt:  now,
				UpdatedAt:  now,
			}); err != nil {
				t.Fatalf("UpsertMission %s: %v", mID, err)
			}
		}
		if err := s.UpsertMissionSource(ctx, MissionSourceRecord{
			ID:           "shared-src",
			MissionID:    "m-1",
			Kind:         "design_spec",
			CanonicalURI: "https://docs.example/a",
			FetchedAt:    now,
		}); err != nil {
			t.Fatalf("UpsertMissionSource m-1: %v", err)
		}
		if err := s.UpsertMissionSource(ctx, MissionSourceRecord{
			ID:           "shared-src",
			MissionID:    "m-2",
			Kind:         "design_spec",
			CanonicalURI: "https://docs.example/hijack",
			FetchedAt:    now,
		}); !errors.Is(err, ErrConflict) {
			t.Fatalf("expected ErrConflict overwriting m-1 source from m-2, got %v", err)
		}
		srcs, err := s.ListMissionSources(ctx, auth.ReadScope{GlobalRead: true}, "m-1")
		if err != nil || len(srcs) != 1 || srcs[0].CanonicalURI != "https://docs.example/a" {
			t.Fatalf("m-1 source was corrupted: %+v err=%v", srcs, err)
		}

		if err := s.UpsertReviewThread(ctx, ReviewThreadRecord{
			ID:         "shared-thr",
			MissionID:  "m-1",
			AnchorKind: "diff",
			AnchorRef:  "a.go:1",
			Body:       "original",
			Status:     "open",
			CreatedAt:  now,
		}); err != nil {
			t.Fatalf("UpsertReviewThread m-1: %v", err)
		}
		if err := s.UpsertReviewThread(ctx, ReviewThreadRecord{
			ID:         "shared-thr",
			MissionID:  "m-2",
			AnchorKind: "diff",
			AnchorRef:  "evil.go:9",
			Body:       "hijack",
			Status:     "open",
			CreatedAt:  now,
		}); !errors.Is(err, ErrConflict) {
			t.Fatalf("expected ErrConflict overwriting m-1 thread from m-2, got %v", err)
		}
	})

	t.Run("redact_scrubs_uri_anchor_reason_and_blocks_post_redaction_writes", func(t *testing.T) {
		s := newStore(t)
		t.Cleanup(func() { _ = s.Close() })

		exp := now.Add(48 * time.Hour)
		if err := s.UpsertMission(ctx, MissionRecord{
			MissionID:        "m-red",
			DataRegion:       "US-Central1",
			Team:             "Platform",
			TenantID:         "Tenant-A",
			Visibility:       auth.VisibilityTeamScoped,
			Title:            "Sensitive title",
			ContentExpiresAt: &exp,
			CreatedAt:        now,
			UpdatedAt:        now,
		}); err != nil {
			t.Fatalf("UpsertMission: %v", err)
		}
		// Subsequent UpsertMission omitting ContentExpiresAt must preserve existing TTL.
		if err := s.UpsertMission(ctx, MissionRecord{
			MissionID:  "m-red",
			DataRegion: "US-Central1",
			Team:       "Platform",
			TenantID:   "Tenant-A",
			Visibility: auth.VisibilityTeamScoped,
			Title:      "Sensitive title updated",
			CreatedAt:  now,
			UpdatedAt:  now.Add(time.Second),
		}); err != nil {
			t.Fatalf("UpsertMission update: %v", err)
		}
		// Case-insensitive ReadScope must match mixed-case Team/TenantID/DataRegion.
		ciScope := auth.ReadScope{
			ReadableTeams:   []string{"platform"},
			ReadableTenants: []string{"tenant-a"},
			AllowedRegions:  []string{"us-central1"},
		}
		gotM, err := s.GetMission(ctx, ciScope, "m-red")
		if err != nil || gotM.ContentExpiresAt == nil || !gotM.ContentExpiresAt.Equal(exp) {
			t.Fatalf("expected case-insensitive GetMission & preserved ContentExpiresAt, got %+v err=%v", gotM, err)
		}
		if page, err := s.ListMissions(ctx, ciScope, ListMissionsFilter{Team: "platform"}); err != nil || len(page.Missions) != 1 {
			t.Fatalf("expected case-insensitive ListMissions match, got %+v err=%v", page, err)
		}

		_ = s.UpsertRun(ctx, RunRecord{
			WorkflowID: "wf-red",
			RunID:      "run-red",
			MissionID:  "m-red",
			DataRegion: "us-central1",
			Team:       "platform",
			TenantID:   "tenant-a",
			Visibility: auth.VisibilityTeamScoped,
			State:      "FAILED",
			ReasonCode: "secret_reason_text",
			UpdatedAt:  now,
		})
		_ = s.UpsertMissionSource(ctx, MissionSourceRecord{
			ID:           "src-red",
			MissionID:    "m-red",
			Kind:         "design_spec",
			CanonicalURI: "https://docs.example/secret-uri?tok=1",
			Title:        "Spec",
			FetchedAt:    now,
		})
		_ = s.UpsertReviewThread(ctx, ReviewThreadRecord{
			ID:         "thr-red",
			MissionID:  "m-red",
			AnchorKind: "screenshot",
			AnchorRef:  "art-1@x=10,y=20#secret",
			Body:       "Sensitive comment",
			Status:     "open",
			CreatedAt:  now,
		})

		if _, err := s.RedactMissionContent(ctx, ciScope, "m-red", "admin@example.com", "gdpr"); err != nil {
			t.Fatalf("RedactMissionContent: %v", err)
		}
		srcs, _ := s.ListMissionSources(ctx, ciScope, "m-red")
		if len(srcs) != 1 || srcs[0].CanonicalURI != "[redacted]" {
			t.Fatalf("expected CanonicalURI scrubbed to [redacted], got %+v", srcs)
		}
		thrs, _ := s.ListReviewThreads(ctx, ciScope, "m-red")
		if len(thrs) != 1 || thrs[0].AnchorRef != "[redacted]" || thrs[0].Body != "[redacted]" {
			t.Fatalf("expected AnchorRef & Body scrubbed, got %+v", thrs)
		}
		runAfter, err := s.GetRun(ctx, ciScope, "wf-red")
		if err != nil || runAfter.ReasonCode != "" || !runAfter.ContentRedacted {
			t.Fatalf("expected run ReasonCode cleared and ContentRedacted=true, got %+v err=%v", runAfter, err)
		}

		// Post-redaction writes must fail closed with ErrContentRedacted.
		if _, err := s.AppendRunEvent(ctx, "wf-red", "late", []byte(`{"x":1}`)); !errors.Is(err, ErrContentRedacted) {
			t.Fatalf("expected ErrContentRedacted on AppendRunEvent, got %v", err)
		}
		if _, err := s.AppendMissionMessage(ctx, MissionMessageRecord{MissionID: "m-red", BodyMarkdown: "late"}); !errors.Is(err, ErrContentRedacted) {
			t.Fatalf("expected ErrContentRedacted on AppendMissionMessage, got %v", err)
		}
		if err := s.UpsertMissionSource(ctx, MissionSourceRecord{ID: "src-new", MissionID: "m-red", Kind: "upload"}); !errors.Is(err, ErrContentRedacted) {
			t.Fatalf("expected ErrContentRedacted on UpsertMissionSource, got %v", err)
		}
		if err := s.SaveSpecVersion(ctx, MissionSpecVersionRecord{MissionID: "m-red", Version: 9, SpecSHA256: "abc"}); !errors.Is(err, ErrContentRedacted) {
			t.Fatalf("expected ErrContentRedacted on SaveSpecVersion, got %v", err)
		}
		if err := s.UpsertReviewThread(ctx, ReviewThreadRecord{ID: "thr-new", MissionID: "m-red", Body: "late"}); !errors.Is(err, ErrContentRedacted) {
			t.Fatalf("expected ErrContentRedacted on UpsertReviewThread, got %v", err)
		}
	})
}

func TestIndexSecurityHardeningConformance(t *testing.T) {
	t.Run("memory", func(t *testing.T) {
		runIndexHardeningTests(t, func(t *testing.T) interface {
			RunIndex
			MissionIndex
		} {
			t.Helper()
			return NewMemoryStore()
		})
	})

	t.Run("sqlite", func(t *testing.T) {
		runIndexHardeningTests(t, func(t *testing.T) interface {
			RunIndex
			MissionIndex
		} {
			t.Helper()
			s, err := NewSQLiteStore(context.Background(), filepath.Join(t.TempDir(), "hardening.db"))
			if err != nil {
				t.Fatalf("NewSQLiteStore: %v", err)
			}
			return s
		})
	})
}

func TestPostgresMigrationFilesExistAndOrdered(t *testing.T) {
	if postgresMigrationsAdvisoryLockID == 0 {
		t.Fatal("expected non-zero postgresMigrationsAdvisoryLockID")
	}
	if len(postgresMigrationFiles) < 3 {
		t.Fatalf("expected at least 3 postgres migrations, got %v", postgresMigrationFiles)
	}
	seen := make(map[string]bool, len(postgresMigrationFiles))
	for i, mig := range postgresMigrationFiles {
		if seen[mig] {
			t.Fatalf("duplicate migration entry %q", mig)
		}
		seen[mig] = true
		if i > 0 && mig <= postgresMigrationFiles[i-1] {
			t.Fatalf("migrations out of lexical order: %q after %q", mig, postgresMigrationFiles[i-1])
		}
		ddl, err := migrationsFS.ReadFile(mig)
		if err != nil || len(ddl) == 0 {
			t.Fatalf("expected embedded non-empty migration %q, got len=%d err=%v", mig, len(ddl), err)
		}
	}
}

func TestPausedStateInboxAndSummaryParity(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	scope := auth.ReadScope{GlobalRead: true}

	for _, tc := range []struct {
		name     string
		newStore func(t *testing.T) RunIndex
	}{
		{name: "memory", newStore: func(t *testing.T) RunIndex { return NewMemoryStore() }},
		{name: "sqlite", newStore: func(t *testing.T) RunIndex {
			s, err := NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "paused.db"))
			if err != nil {
				t.Fatalf("NewSQLiteStore: %v", err)
			}
			return s
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := tc.newStore(t)
			t.Cleanup(func() { _ = store.Close() })

			rec := RunRecord{
				WorkflowID: "wf-paused-1",
				RunID:      "paused-1",
				Team:       "platform",
				DataRegion: "us",
				Visibility: auth.VisibilityTeamScoped,
				State:      "PAUSED",
				CreatedAt:  now,
				UpdatedAt:  now,
			}
			if err := store.UpsertRun(ctx, rec); err != nil {
				t.Fatal(err)
			}
			inbox, err := store.ListActionInbox(ctx, scope, 10)
			if err != nil {
				t.Fatal(err)
			}
			if len(inbox) != 1 || inbox[0].Run.WorkflowID != "wf-paused-1" || inbox[0].RequiredAction != "resume_or_abort" {
				t.Fatalf("unexpected PAUSED inbox: %+v", inbox)
			}
			sum, err := store.GetFactorySummary(ctx, scope, 24*time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			if sum.PausedRuns != 1 || sum.ActiveRuns != 0 {
				t.Fatalf("unexpected FactorySummary: %+v", sum)
			}
		})
	}
}

func TestExternalAdoptionMigrationAndShadowInboxExclusion(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	reevalAt := now.Add(2 * time.Hour)
	scope := auth.ReadScope{GlobalRead: true}

	for _, tc := range []struct {
		name     string
		newStore func(t *testing.T) RunIndex
	}{
		{name: "memory", newStore: func(t *testing.T) RunIndex { return NewMemoryStore() }},
		{name: "sqlite", newStore: func(t *testing.T) RunIndex {
			s, err := NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "adoption.db"))
			if err != nil {
				t.Fatalf("NewSQLiteStore: %v", err)
			}
			return s
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := tc.newStore(t)
			t.Cleanup(func() { _ = store.Close() })

			extRec := RunRecord{
				WorkflowID:           "wf-ext-1",
				RunID:                "ext-1",
				DataRegion:           "us",
				Team:                 "platform",
				RepoPath:             "org/svc",
				ChangeID:             "55",
				Visibility:           auth.VisibilityTeamScoped,
				State:                "SHADOW_EVALUATED",
				WaitingOn:            "shadow-note",
				Origin:               "external",
				LastEvaluatedHeadSHA: "sha-eval-1",
				ReevaluateAfter:      &reevalAt,
				StateVersion:         1,
				CreatedAt:            now,
				UpdatedAt:            now,
			}
			if err := store.UpsertRun(ctx, extRec); err != nil {
				t.Fatalf("UpsertRun(ext): %v", err)
			}
			factRec := RunRecord{
				WorkflowID:   "wf-fact-1",
				RunID:        "fact-1",
				DataRegion:   "us",
				Team:         "platform",
				RepoPath:     "org/svc",
				ChangeID:     "56",
				Visibility:   auth.VisibilityTeamScoped,
				State:        "WAITING_APPROVAL",
				WaitingOn:    "lead",
				StateVersion: 1,
				CreatedAt:    now,
				UpdatedAt:    now,
			}
			if err := store.UpsertRun(ctx, factRec); err != nil {
				t.Fatalf("UpsertRun(factory): %v", err)
			}

			gotExt, err := store.GetRun(ctx, scope, "wf-ext-1")
			if err != nil {
				t.Fatalf("GetRun(ext): %v", err)
			}
			if gotExt.Origin != "external" || gotExt.LastEvaluatedHeadSHA != "sha-eval-1" || gotExt.ReevaluateAfter == nil || !gotExt.ReevaluateAfter.Equal(reevalAt) {
				t.Fatalf("unexpected external run fields: %+v", gotExt)
			}
			gotFact, err := store.GetRun(ctx, scope, "wf-fact-1")
			if err != nil || gotFact.Origin != "factory" {
				t.Fatalf("expected default origin=factory, got %+v err=%v", gotFact, err)
			}

			page, err := store.ListRuns(ctx, scope, ListRunsFilter{Origin: "external", ChangeID: "55"})
			if err != nil || page.TotalCount != 1 || page.Runs[0].WorkflowID != "wf-ext-1" {
				t.Fatalf("unexpected filtered runs: %+v err=%v", page, err)
			}

			inbox, err := store.ListActionInbox(ctx, scope, 10)
			if err != nil {
				t.Fatalf("ListActionInbox: %v", err)
			}
			if len(inbox) != 1 || inbox[0].Run.WorkflowID != "wf-fact-1" {
				t.Fatalf("expected SHADOW_EVALUATED excluded from inbox, got %+v", inbox)
			}
		})
	}
}

func TestSQLiteStoreReopenIdempotent(t *testing.T) {
	ctx := context.Background()
	dsn := filepath.Join(t.TempDir(), "reopen.db")
	now := time.Now().UTC().Truncate(time.Second)
	scope := auth.ReadScope{GlobalRead: true}

	s1, err := NewSQLiteStore(ctx, dsn)
	if err != nil {
		t.Fatalf("first NewSQLiteStore: %v", err)
	}
	want := RunRecord{
		WorkflowID:           "wf-reopen-1",
		RunID:                "run-reopen-1",
		DataRegion:           "us",
		Team:                 "platform",
		RepoPath:             "org/svc",
		ChangeID:             "101",
		Visibility:           auth.VisibilityTeamScoped,
		State:                "RUNNING",
		Origin:               "external",
		LastEvaluatedHeadSHA: "sha-reopen-1",
		StateVersion:         1,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	if err := s1.UpsertRun(ctx, want); err != nil {
		t.Fatalf("UpsertRun: %v", err)
	}
	if err := s1.Close(); err != nil {
		t.Fatalf("Close s1: %v", err)
	}

	// Reopening with schema_migrations populated skips already-applied migrations cleanly.
	s2, err := NewSQLiteStore(ctx, dsn)
	if err != nil {
		t.Fatalf("second NewSQLiteStore: %v", err)
	}
	got, err := s2.GetRun(ctx, scope, want.WorkflowID)
	if err != nil {
		t.Fatalf("GetRun after reopen: %v", err)
	}
	if got.RunID != want.RunID || got.Origin != "external" || got.LastEvaluatedHeadSHA != "sha-reopen-1" {
		t.Fatalf("unexpected run after reopen: %+v", got)
	}
	if err := s2.Close(); err != nil {
		t.Fatalf("Close s2: %v", err)
	}

	// Simulate legacy pre-tracking DB where 0003 columns already exist without schema_migrations.
	rawDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("sql.Open raw: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx, "DROP TABLE schema_migrations;"); err != nil {
		_ = rawDB.Close()
		t.Fatalf("drop schema_migrations: %v", err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatalf("close rawDB: %v", err)
	}

	s3, err := NewSQLiteStore(ctx, dsn)
	if err != nil {
		t.Fatalf("third NewSQLiteStore (legacy upgrade): %v", err)
	}
	defer func() { _ = s3.Close() }()

	gotLegacy, err := s3.GetRun(ctx, scope, want.WorkflowID)
	if err != nil {
		t.Fatalf("GetRun after legacy upgrade: %v", err)
	}
	if gotLegacy.RunID != want.RunID || gotLegacy.Origin != "external" || gotLegacy.LastEvaluatedHeadSHA != "sha-reopen-1" {
		t.Fatalf("unexpected run after legacy upgrade: %+v", gotLegacy)
	}
	var migCount int
	if err := s3.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM schema_migrations").Scan(&migCount); err != nil {
		t.Fatalf("count schema_migrations: %v", err)
	}
	if migCount != len(sqliteMigrationFiles) {
		t.Fatalf("expected %d recorded migrations, got %d", len(sqliteMigrationFiles), migCount)
	}
}

func TestScopeAllowsAndSQLite_RestrictedExplicitTenantGrant(t *testing.T) {
	ctx := t.Context()
	store, err := NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "restricted.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	now := time.Now().UTC().Truncate(time.Second)
	for _, r := range []RunRecord{
		{WorkflowID: "wf-tenant-a-restricted", RunID: "r1", DataRegion: "us", Team: "platform", TenantID: "tenant-a", Visibility: auth.VisibilityRestricted, State: "RUNNING", UpdatedAt: now},
		{WorkflowID: "wf-tenant-b-restricted", RunID: "r2", DataRegion: "us", Team: "platform", TenantID: "tenant-b", Visibility: auth.VisibilityRestricted, State: "RUNNING", UpdatedAt: now},
		{WorkflowID: "wf-notenant-restricted", RunID: "r3", DataRegion: "us", Team: "platform", TenantID: "", Visibility: auth.VisibilityRestricted, State: "RUNNING", UpdatedAt: now},
	} {
		if err := store.UpsertRun(ctx, r); err != nil {
			t.Fatal(err)
		}
	}

	scope := auth.ReadScope{
		GlobalRead:      false,
		ReadableTeams:   []string{"*"},
		ReadableTenants: []string{"tenant-a"},
		AllowedRegions:  []string{"us"},
	}
	page, err := store.ListRuns(ctx, scope, ListRunsFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Runs) != 1 || page.Runs[0].WorkflowID != "wf-tenant-a-restricted" {
		t.Fatalf("expected only wf-tenant-a-restricted, got %+v", page.Runs)
	}
	if !ScopeAllows(scope, RunRecord{DataRegion: "us", Team: "platform", TenantID: "tenant-a", Visibility: auth.VisibilityRestricted}) {
		t.Fatal("expected ScopeAllows true for explicit tenant grant on restricted record")
	}
	if ScopeAllows(scope, RunRecord{DataRegion: "us", Team: "platform", TenantID: "tenant-b", Visibility: auth.VisibilityRestricted}) {
		t.Fatal("expected ScopeAllows false for ungranted tenant restricted record")
	}
	if ScopeAllows(scope, RunRecord{DataRegion: "us", Team: "platform", TenantID: "", Visibility: auth.VisibilityRestricted}) {
		t.Fatal("expected ScopeAllows false for non-tenant restricted record when GlobalRead=false")
	}

	// Whitespace-only tenant ID must be treated identically to empty in both ScopeAllows and SQL pushdown.
	if err := store.UpsertRun(ctx, RunRecord{
		WorkflowID: "wf-ws-tenant-restricted", RunID: "r4", DataRegion: "us",
		Team: "platform", TenantID: "   ", Visibility: auth.VisibilityRestricted, State: "RUNNING", UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, `UPDATE runs SET tenant_id = '   ' WHERE workflow_id = 'wf-ws-tenant-restricted'`); err != nil {
		t.Fatal(err)
	}
	if ScopeAllows(scope, RunRecord{DataRegion: "us", Team: "platform", TenantID: "   ", Visibility: auth.VisibilityRestricted}) {
		t.Fatal("expected ScopeAllows false for whitespace-only tenant restricted record when GlobalRead=false")
	}
	wsPage, err := store.ListRuns(ctx, scope, ListRunsFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(wsPage.Runs) != 1 || wsPage.Runs[0].WorkflowID != "wf-tenant-a-restricted" {
		t.Fatalf("expected SQL pushdown to exclude whitespace-only tenant restricted record, got %+v", wsPage.Runs)
	}
	pgWhere, _, _ := BuildRunScopeWhere(DialectPostgres, scope, 1)
	if !strings.Contains(pgWhere, "TRIM(tenant_id)") {
		t.Fatalf("expected Postgres BuildRunScopeWhere to use TRIM(tenant_id), got %s", pgWhere)
	}

	// NonRestrictedTenants grants access to non-restricted records in that tenant while denying restricted ones.
	if err := store.UpsertRun(ctx, RunRecord{
		WorkflowID: "wf-tenant-a-nonrestricted", RunID: "r5", DataRegion: "us",
		Team: "payments", TenantID: "tenant-a", Visibility: auth.VisibilityTeamScoped, State: "RUNNING", UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertRun(ctx, RunRecord{
		WorkflowID: "wf-tenant-b-nonrestricted", RunID: "r6", DataRegion: "us",
		Team: "payments", TenantID: "tenant-b", Visibility: auth.VisibilityTeamScoped, State: "RUNNING", UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	nrScope := auth.ReadScope{
		GlobalRead:           false,
		ReadableTeams:        []string{"*"},
		NonRestrictedTenants: []string{"tenant-a"},
		AllowedRegions:       []string{"us"},
	}
	nrPage, err := store.ListRuns(ctx, nrScope, ListRunsFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(nrPage.Runs) != 1 || nrPage.Runs[0].WorkflowID != "wf-tenant-a-nonrestricted" {
		t.Fatalf("expected only wf-tenant-a-nonrestricted, got %+v", nrPage.Runs)
	}
	if !ScopeAllows(nrScope, RunRecord{DataRegion: "us", Team: "payments", TenantID: "tenant-a", Visibility: auth.VisibilityTeamScoped}) {
		t.Fatal("expected ScopeAllows true for non-restricted tenant-a under NonRestrictedTenants")
	}
	if ScopeAllows(nrScope, RunRecord{DataRegion: "us", Team: "payments", TenantID: "tenant-a", Visibility: auth.VisibilityRestricted}) {
		t.Fatal("expected ScopeAllows false for restricted tenant-a under NonRestrictedTenants only")
	}
	if ScopeAllows(nrScope, RunRecord{DataRegion: "us", Team: "payments", TenantID: "tenant-b", Visibility: auth.VisibilityTeamScoped}) {
		t.Fatal("expected ScopeAllows false for ungranted tenant-b")
	}
}

func TestActionInboxPaginationSummaryAndFiltering(t *testing.T) {
	ctx := context.Background()
	baseTime := time.Date(2026, 12, 29, 5, 0, 0, 0, time.UTC)
	oldestExpected := baseTime.Add(-24 * time.Hour)
	scope := auth.ReadScope{GlobalRead: false, ReadableTeams: []string{"platform"}, AllowedRegions: []string{"us"}}

	for _, tc := range []struct {
		name     string
		newStore func(t *testing.T) ActionInboxPager
		seed     func(t *testing.T, s ActionInboxPager, r RunRecord)
	}{
		{
			name: "memory",
			newStore: func(t *testing.T) ActionInboxPager {
				return NewMemoryStore()
			},
			seed: func(t *testing.T, s ActionInboxPager, r RunRecord) {
				if err := s.(*MemoryStore).UpsertRun(ctx, r); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "sqlite",
			newStore: func(t *testing.T) ActionInboxPager {
				s, err := NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "inbox.db"))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = s.Close() })
				return s
			},
			seed: func(t *testing.T, s ActionInboxPager, r RunRecord) {
				if err := s.(*SQLiteStore).UpsertRun(ctx, r); err != nil {
					t.Fatal(err)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := tc.newStore(t)

			// 55 exited external adoption ESCALATED runs (newest timestamps, with ties on UpdatedAt).
			for i := 1; i <= 55; i++ {
				ts := baseTime.Add(time.Duration(i/2) * time.Minute)
				tc.seed(t, store, RunRecord{
					WorkflowID: fmt.Sprintf("adopt-org-svc-mr-%03d", i),
					RunID:      fmt.Sprintf("ext-%03d", i),
					Kind:       "adopt_external_change",
					Origin:     "external",
					DataRegion: "us",
					Team:       "platform",
					RepoPath:   "org/svc",
					Visibility: auth.VisibilityTeamScoped,
					State:      "ESCALATED",
					ReasonCode: "ci_failed",
					ChangeURL:  fmt.Sprintf("https://example.com/org/svc/-/merge_requests/%d", i),
					UpdatedAt:  ts,
				})
			}

			// 1 older PAUSED factory run (oldest in-scope run).
			tc.seed(t, store, RunRecord{
				WorkflowID: "wf-factory-paused",
				RunID:      "run-fp",
				Kind:       "repo_task",
				Origin:     "factory",
				DataRegion: "us",
				Team:       "platform",
				RepoPath:   "org/api",
				Visibility: auth.VisibilityTeamScoped,
				State:      "PAUSED",
				UpdatedAt:  oldestExpected,
			})
			// 1 older WAITING_APPROVAL factory run.
			tc.seed(t, store, RunRecord{
				WorkflowID: "wf-factory-approval",
				RunID:      "run-fa",
				Kind:       "repo_task",
				Origin:     "factory",
				DataRegion: "us",
				Team:       "platform",
				RepoPath:   "org/api",
				Visibility: auth.VisibilityTeamScoped,
				State:      "WAITING_APPROVAL",
				WaitingOn:  "lead",
				UpdatedAt:  baseTime.Add(-12 * time.Hour),
			})
			// 1 factory ESCALATED run.
			tc.seed(t, store, RunRecord{
				WorkflowID: "wf-factory-escalated",
				RunID:      "run-fe",
				Kind:       "repo_task",
				Origin:     "factory",
				DataRegion: "us",
				Team:       "platform",
				RepoPath:   "org/api",
				Visibility: auth.VisibilityTeamScoped,
				State:      "ESCALATED",
				ReasonCode: "tests_failed",
				UpdatedAt:  baseTime.Add(-6 * time.Hour),
			})
			// 1 live PAUSED external run (counts in both external and paused).
			tc.seed(t, store, RunRecord{
				WorkflowID: "adopt-org-svc-mr-900",
				RunID:      "ext-900",
				Kind:       "adopt_external_change",
				Origin:     "external",
				DataRegion: "us",
				Team:       "platform",
				RepoPath:   "org/svc",
				Visibility: auth.VisibilityTeamScoped,
				State:      "PAUSED",
				UpdatedAt:  baseTime.Add(-2 * time.Hour),
			})
			// Out-of-scope run (different team + older timestamp) must NOT affect counts or OldestSince.
			tc.seed(t, store, RunRecord{
				WorkflowID: "wf-other-team",
				RunID:      "run-other",
				Kind:       "repo_task",
				Origin:     "factory",
				DataRegion: "us",
				Team:       "billing",
				RepoPath:   "org/billing",
				Visibility: auth.VisibilityTeamScoped,
				State:      "ESCALATED",
				UpdatedAt:  oldestExpected.Add(-48 * time.Hour),
			})

			page, err := store.ListActionInboxPage(ctx, scope, ActionInboxFilter{Limit: 10})
			if err != nil {
				t.Fatalf("ListActionInboxPage(all): %v", err)
			}
			if len(page.Items) != 10 || page.TotalCount != 59 || page.NextPageToken != "10" {
				t.Fatalf("unexpected all page: len=%d total=%d next=%q", len(page.Items), page.TotalCount, page.NextPageToken)
			}
			wantSum := ActionInboxSummary{
				TotalCount:     59,
				EscalatedCount: 1,
				ApprovalsCount: 1,
				PausedCount:    2,
				ExternalCount:  56,
				OldestSince:    oldestExpected,
			}
			if page.Summary != wantSum {
				t.Fatalf("summary mismatch: got %+v want %+v", page.Summary, wantSum)
			}

			// Paginate through all 56 external runs with limit 25 -> 25 + 25 + 6, no duplicates.
			seen := make(map[string]struct{})
			var counts []int
			token := ""
			for {
				p, err := store.ListActionInboxPage(ctx, scope, ActionInboxFilter{Filter: "external", Limit: 25, PageToken: token})
				if err != nil {
					t.Fatalf("ListActionInboxPage(external, token=%q): %v", token, err)
				}
				if p.TotalCount != 56 {
					t.Fatalf("expected external TotalCount=56, got %d", p.TotalCount)
				}
				if p.Summary != wantSum {
					t.Fatalf("external filter summary mismatch: got %+v want %+v", p.Summary, wantSum)
				}
				counts = append(counts, len(p.Items))
				for _, it := range p.Items {
					if _, dup := seen[it.Run.WorkflowID]; dup {
						t.Fatalf("duplicate workflow across pages: %s", it.Run.WorkflowID)
					}
					seen[it.Run.WorkflowID] = struct{}{}
					if it.Run.State == "ESCALATED" && it.RequiredAction != "review_mr" {
						t.Fatalf("expected review_mr for escalated external %s, got %q", it.Run.WorkflowID, it.RequiredAction)
					}
					if it.Run.State == "PAUSED" && it.RequiredAction != "resume_or_abort" {
						t.Fatalf("expected resume_or_abort for paused external %s, got %q", it.Run.WorkflowID, it.RequiredAction)
					}
				}
				if p.NextPageToken == "" {
					break
				}
				token = p.NextPageToken
			}
			if len(seen) != 56 || len(counts) != 3 || counts[0] != 25 || counts[1] != 25 || counts[2] != 6 {
				t.Fatalf("unexpected external pagination: seen=%d counts=%v", len(seen), counts)
			}

			escPage, err := store.ListActionInboxPage(ctx, scope, ActionInboxFilter{Filter: "escalated", Limit: 10})
			if err != nil {
				t.Fatalf("ListActionInboxPage(escalated): %v", err)
			}
			if len(escPage.Items) != 1 || escPage.Items[0].Run.WorkflowID != "wf-factory-escalated" || escPage.Items[0].RequiredAction != "steer_or_abort" {
				t.Fatalf("unexpected escalated page: %+v", escPage.Items)
			}

			pausedPage, err := store.ListActionInboxPage(ctx, scope, ActionInboxFilter{Filter: "paused", Limit: 10})
			if err != nil {
				t.Fatalf("ListActionInboxPage(paused): %v", err)
			}
			if len(pausedPage.Items) != 2 || pausedPage.TotalCount != 2 {
				t.Fatalf("expected 2 paused items, got %+v", pausedPage)
			}

			appPage, err := store.ListActionInboxPage(ctx, scope, ActionInboxFilter{Filter: "approvals", Limit: 10})
			if err != nil {
				t.Fatalf("ListActionInboxPage(approvals): %v", err)
			}
			if len(appPage.Items) != 1 || appPage.Items[0].Run.WorkflowID != "wf-factory-approval" {
				t.Fatalf("expected wf-factory-approval, got %+v", appPage.Items)
			}

			if _, err := store.ListActionInboxPage(ctx, scope, ActionInboxFilter{Filter: "bogus"}); err == nil {
				t.Fatal("expected error for unsupported filter")
			}
		})
	}

	t.Run("postgres_query_builder", func(t *testing.T) {
		sumSQL, sumArgs, pageSQL, pageArgs, norm, err := BuildPostgresListActionInboxQuery(scope, ActionInboxFilter{
			Filter:    "external",
			Limit:     25,
			PageToken: "50",
		})
		if err != nil {
			t.Fatalf("BuildPostgresListActionInboxQuery: %v", err)
		}
		if norm != "external" {
			t.Fatalf("expected norm=external, got %q", norm)
		}
		if !strings.Contains(sumSQL, "MIN(updated_at)") || !strings.Contains(sumSQL, "LOWER(TRIM(origin)) = 'external'") {
			t.Fatalf("unexpected summary SQL: %s", sumSQL)
		}
		if !strings.Contains(pageSQL, "ORDER BY updated_at DESC, workflow_id DESC LIMIT") || !strings.Contains(pageSQL, "OFFSET") {
			t.Fatalf("unexpected page SQL: %s", pageSQL)
		}
		if len(pageArgs) != len(sumArgs)+2 {
			t.Fatalf("expected pageArgs=%d (sumArgs+2), got %d", len(sumArgs)+2, len(pageArgs))
		}
		if pageArgs[len(pageArgs)-2] != 25 || pageArgs[len(pageArgs)-1] != 50 {
			t.Fatalf("unexpected limit/offset args: %v", pageArgs[len(pageArgs)-2:])
		}
		if _, _, _, _, _, err := BuildPostgresListActionInboxQuery(scope, ActionInboxFilter{Filter: "unknown"}); err == nil {
			t.Fatal("expected error for unknown postgres inbox filter")
		}
		_, _, _, cappedArgs, _, err := BuildPostgresListActionInboxQuery(scope, ActionInboxFilter{Limit: 500})
		if err != nil || cappedArgs[len(cappedArgs)-2] != 200 {
			t.Fatalf("expected pager query limit capped at 200, got %v err=%v", cappedArgs, err)
		}
		_, _, _, legacyArgs, _, err := buildPostgresListActionInboxQuery(scope, ActionInboxFilter{Limit: 500}, false)
		if err != nil || legacyArgs[len(legacyArgs)-2] != 500 {
			t.Fatalf("expected legacy query limit preserved at 500, got %v err=%v", legacyArgs, err)
		}
	})

	t.Run("legacy_limit_over_200_and_pager_cap", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			newStore func(t *testing.T) RunIndex
		}{
			{name: "memory", newStore: func(t *testing.T) RunIndex { return NewMemoryStore() }},
			{name: "sqlite", newStore: func(t *testing.T) RunIndex {
				s, err := NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "legacy-limit.db"))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = s.Close() })
				return s
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				store := tc.newStore(t)
				for i := 1; i <= 205; i++ {
					if err := store.UpsertRun(ctx, RunRecord{
						WorkflowID: fmt.Sprintf("wf-cap-%03d", i),
						RunID:      fmt.Sprintf("run-cap-%03d", i),
						Kind:       "repo_task",
						Origin:     "factory",
						DataRegion: "us",
						Team:       "platform",
						RepoPath:   "org/api",
						Visibility: auth.VisibilityTeamScoped,
						State:      "WAITING_APPROVAL",
						WaitingOn:  "lead",
						UpdatedAt:  baseTime.Add(time.Duration(i) * time.Second),
					}); err != nil {
						t.Fatal(err)
					}
				}
				legacyItems, err := store.ListActionInbox(ctx, scope, 250)
				if err != nil {
					t.Fatalf("ListActionInbox(250): %v", err)
				}
				if len(legacyItems) != 205 {
					t.Fatalf("expected legacy ListActionInbox(250) to return 205 items, got %d", len(legacyItems))
				}
				pager := store.(ActionInboxPager)
				page, err := pager.ListActionInboxPage(ctx, scope, ActionInboxFilter{Limit: 250})
				if err != nil {
					t.Fatalf("ListActionInboxPage(250): %v", err)
				}
				if len(page.Items) != 200 || page.TotalCount != 205 || page.NextPageToken != "200" {
					t.Fatalf("expected pager capped at 200/205 next=200, got len=%d total=%d next=%q", len(page.Items), page.TotalCount, page.NextPageToken)
				}
			})
		}
	})
}
