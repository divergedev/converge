package activities

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/index"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/converter"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/workflow"
)

type fakeVCS struct {
	mainSHA string
	state   converge.MergeState
	opened  int
	merged  string
}

func (f *fakeVCS) GetMainHeadSHA(ctx context.Context, repoPath string) (string, error) {
	return f.mainSHA, nil
}
func (f *fakeVCS) GetLiveMergeState(ctx context.Context, repoPath, changeID string) (converge.MergeState, error) {
	return f.state, nil
}
func (f *fakeVCS) OpenDraftChange(ctx context.Context, repoPath, branch, title, body string) (string, error) {
	f.opened++
	return "chg-42", nil
}
func (f *fakeVCS) MarkChangeReady(ctx context.Context, repoPath, changeID string, reviewerIDs []string) error {
	return nil
}
func (f *fakeVCS) AtomicMerge(ctx context.Context, repoPath, changeID, expectedHeadSHA string) error {
	f.merged = changeID + "@" + expectedHeadSHA
	return nil
}

type fakeStore struct{}

func (fakeStore) MintTarballDownloadURL(ctx context.Context, runID, repoPath, baseSHA string) (string, error) {
	return "https://store.example/src/" + runID + "/" + baseSHA, nil
}
func (fakeStore) MintArtifactUploadURLs(ctx context.Context, runID string) (string, string, error) {
	return "https://store.example/up/" + runID + "/patch", "https://store.example/up/" + runID + "/meta", nil
}

type fakeSandbox struct {
	exitCode int
	err      error
}

func (f fakeSandbox) Execute(ctx context.Context, req converge.SandboxRequest) (converge.SandboxResult, error) {
	return converge.SandboxResult{ExitCode: f.exitCode, PatchURI: "p://1", MetaURI: "m://1"}, f.err
}

type fakePolicy struct{}

func (fakePolicy) ResolveRepoPolicy(ctx context.Context, repoPath string) (converge.RepoPolicy, error) {
	return converge.RepoPolicy{RepoPath: repoPath, AllowAutoMerge: true, MinConfidence: 4}, nil
}
func (fakePolicy) ListTargetRepos(ctx context.Context, team string) ([]string, error) {
	return []string{team + "/svc-a", team + "/svc-b"}, nil
}

type fakeBudget struct {
	created []string
	deleted []string
}

func (f *fakeBudget) CreateTaskBudget(ctx context.Context, runID string, cents int) error {
	f.created = append(f.created, runID)
	return nil
}
func (f *fakeBudget) DeleteTaskBudget(ctx context.Context, runID string) error {
	f.deleted = append(f.deleted, runID)
	return nil
}

type fakeControl struct{ flags ControlFlags }

func (f fakeControl) GetControlFlags(ctx context.Context) (ControlFlags, error) { return f.flags, nil }

type fakeInspector struct{}

func (fakeInspector) InspectAndPush(ctx context.Context, req DiffInspectAndPushRequest) (DiffInspectAndPushResult, error) {
	return DiffInspectAndPushResult{HeadSHA: "head-99", ChangedFilesCount: 2}, nil
}

type fakePoller struct{ closed []string }

func (f *fakePoller) PollChangeStatus(ctx context.Context, repoPath, changeID string) (ChangeStatusResult, error) {
	return ChangeStatusResult{CIFinished: true, CIGreen: true}, nil
}
func (f *fakePoller) CloseChange(ctx context.Context, repoPath, changeID, branch, reason string) error {
	f.closed = append(f.closed, changeID+":"+reason)
	return nil
}
func (f *fakePoller) CountOpenHumanReviews(ctx context.Context, team string) (int, error) {
	return 2, nil
}

type fakeDigest struct{}

func (fakeDigest) PublishWaveDigest(ctx context.Context, req DigestRequest) (string, error) {
	return "https://vcs.example/issues/101", nil
}

type fakeAuditor struct{ records []AuditRecord }

func (f *fakeAuditor) Archive(ctx context.Context, rec AuditRecord) error {
	f.records = append(f.records, rec)
	return nil
}

type fakeBodyUpdater struct{ updates []string }

func (f *fakeBodyUpdater) UpdateChangeBody(_ context.Context, repoPath, changeID, body string) error {
	f.updates = append(f.updates, repoPath+"#"+changeID+":"+body)
	return nil
}

type fakeProofCollector struct{ proofs []converge.CriterionProof }

func (f fakeProofCollector) CollectCIProofs(_ context.Context, repoPath, changeID, headSHA string) ([]converge.CriterionProof, error) {
	return f.proofs, nil
}

type fakeJanitor struct{ calls []string }

func (f *fakeJanitor) SweepOrphanDrafts(ctx context.Context, req JanitorSweepRequest) (JanitorSweepResult, error) {
	f.calls = append(f.calls, "drafts")
	return JanitorSweepResult{Scanned: 3, Cleaned: 1}, nil
}
func (f *fakeJanitor) SweepOrphanSandboxes(ctx context.Context, req JanitorSweepRequest) (JanitorSweepResult, error) {
	f.calls = append(f.calls, "sandboxes")
	return JanitorSweepResult{Scanned: 2, Cleaned: 2}, nil
}
func (f *fakeJanitor) SweepAbandonedChanges(ctx context.Context, req JanitorSweepRequest) (JanitorSweepResult, error) {
	f.calls = append(f.calls, "changes")
	return JanitorSweepResult{Scanned: 1, Cleaned: 1}, nil
}
func (f *fakeJanitor) SweepResolvedDigests(ctx context.Context, req JanitorSweepRequest) (JanitorSweepResult, error) {
	f.calls = append(f.calls, "digests")
	return JanitorSweepResult{Scanned: 4, Cleaned: 2}, nil
}

type fakePreviewJanitor struct {
	fakeJanitor
}

func (f *fakePreviewJanitor) SweepStalePreviews(ctx context.Context, req JanitorSweepRequest) (JanitorSweepResult, error) {
	f.calls = append(f.calls, "previews")
	return JanitorSweepResult{Scanned: 3, Cleaned: 2, Targets: []string{"preview-1"}}, nil
}

func assertErrConfig(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected ERR_CONFIG non-retryable error, got nil")
	}
	var appErr *temporal.ApplicationError
	if !errors.As(err, &appErr) {
		t.Fatalf("expected *temporal.ApplicationError, got %T (%v)", err, err)
	}
	if appErr.Type() != "ERR_CONFIG" || !appErr.NonRetryable() {
		t.Fatalf("expected non-retryable ERR_CONFIG, got type=%q nonRetryable=%v", appErr.Type(), appErr.NonRetryable())
	}
}

func TestActivities_MissingRequiredConfigAndNilOptionalDefaults(t *testing.T) {
	ctx := t.Context()
	empty := &Activities{}

	_, err := empty.ResolveRepoPolicy(ctx, ResolveRepoPolicyRequest{RepoPath: "org/repo"})
	assertErrConfig(t, err)
	_, err = empty.ResolveTeamRepos(ctx, ResolveTeamReposRequest{Team: "org"})
	assertErrConfig(t, err)
	_, err = empty.PrepareWorkspace(ctx, PrepareWorkspaceRequest{RunID: "r1", RepoPath: "org/repo"})
	assertErrConfig(t, err)
	_, err = empty.ExecuteSandbox(ctx, converge.SandboxRequest{RunID: "r1"})
	assertErrConfig(t, err)
	_, err = empty.InspectDiffAndPush(ctx, DiffInspectAndPushRequest{RunID: "r1"})
	assertErrConfig(t, err)
	_, err = empty.OpenDraftChange(ctx, OpenDraftChangeRequest{RepoPath: "org/repo"})
	assertErrConfig(t, err)
	assertErrConfig(t, empty.MarkChangeReady(ctx, MarkChangeReadyRequest{RepoPath: "org/repo"}))
	_, err = empty.GetLiveMergeState(ctx, PollChangeStatusRequest{RepoPath: "org/repo"})
	assertErrConfig(t, err)
	assertErrConfig(t, empty.AtomicMerge(ctx, AtomicMergeRequest{RepoPath: "org/repo"}))
	assertErrConfig(t, empty.CloseChangeAndCleanup(ctx, CloseChangeRequest{RepoPath: "org/repo", ChangeID: "1"}))
	_, err = empty.SweepOrphanDrafts(ctx, JanitorSweepRequest{})
	assertErrConfig(t, err)
	_, err = empty.SweepOrphanSandboxes(ctx, JanitorSweepRequest{})
	assertErrConfig(t, err)
	_, err = empty.SweepAbandonedChanges(ctx, JanitorSweepRequest{})
	assertErrConfig(t, err)
	_, err = empty.SweepResolvedDigests(ctx, JanitorSweepRequest{})
	assertErrConfig(t, err)
	_, err = empty.SweepStalePreviews(ctx, JanitorSweepRequest{})
	assertErrConfig(t, err)

	// Optional dependencies must degrade cleanly as zero-cost no-ops.
	if flags, err := empty.CheckControlFlags(ctx); err != nil || flags.Paused || flags.AutoMergePaused {
		t.Fatalf("unexpected flags/err: %+v %v", flags, err)
	}
	if n, err := empty.CountOpenHumanReviews(ctx, CountOpenHumanReviewsRequest{Team: "org"}); err != nil || n != 0 {
		t.Fatalf("unexpected review count: %d %v", n, err)
	}
	if err := empty.CreateTaskBudget(ctx, TaskBudgetRequest{RunID: "r1", BudgetCentsUSD: 100}); err != nil {
		t.Fatal(err)
	}
	if err := empty.DeleteTaskBudget(ctx, TaskBudgetRequest{RunID: "r1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := empty.PollChangeStatus(ctx, PollChangeStatusRequest{}); err != nil {
		t.Fatal(err)
	}
	if err := empty.UpdateChangeBody(ctx, UpdateChangeBodyRequest{RepoPath: "org/repo", ChangeID: "1", Body: "x"}); err != nil {
		t.Fatal(err)
	}
	if proofs, err := empty.CollectCIProofs(ctx, CollectCIProofsRequest{RepoPath: "org/repo", ChangeID: "1", HeadSHA: "abc"}); err != nil || proofs != nil {
		t.Fatalf("unexpected CollectCIProofs nil default: proofs=%v err=%v", proofs, err)
	}
	if url, err := empty.PublishWaveDigest(ctx, DigestRequest{}); err != nil || url != "" {
		t.Fatalf("unexpected digest output: %q %v", url, err)
	}
	if err := empty.RecordAudit(ctx, AuditRecord{}); err != nil {
		t.Fatal(err)
	}
	if err := empty.RecordTraceEvent(ctx, converge.TraceEvent{}); err != nil {
		t.Fatal(err)
	}
}

func TestActivities_ExecuteSandboxWithTemporalTestEnv(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestActivityEnvironment()

	heartbeats := 0
	env.SetOnActivityHeartbeatListener(func(activityInfo *activity.Info, details converter.EncodedValues) {
		heartbeats++
	})

	acts := &Activities{Sandbox: fakeSandbox{exitCode: 0}}
	env.RegisterActivity(acts)

	val, err := env.ExecuteActivity(acts.ExecuteSandbox, converge.SandboxRequest{RunID: "r1", RepoPath: "team/app"})
	if err != nil {
		t.Fatalf("expected sandbox success, got %v", err)
	}
	var res converge.SandboxResult
	if err := val.Get(&res); err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || heartbeats == 0 {
		t.Fatalf("unexpected result=%+v heartbeats=%d", res, heartbeats)
	}

	// Non-zero exit code must surface as an error.
	failEnv := ts.NewTestActivityEnvironment()
	failActs := &Activities{Sandbox: fakeSandbox{exitCode: 2}}
	failEnv.RegisterActivity(failActs)
	if _, err := failEnv.ExecuteActivity(failActs.ExecuteSandbox, converge.SandboxRequest{RunID: "r2", RepoPath: "team/app"}); err == nil || !strings.Contains(err.Error(), "code 2") {
		t.Fatalf("expected exit code error, got %v", err)
	}
}

type slowSandbox struct {
	delay time.Duration
}

func (s slowSandbox) Execute(ctx context.Context, _ converge.SandboxRequest) (converge.SandboxResult, error) {
	timer := time.NewTimer(s.delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return converge.SandboxResult{}, ctx.Err()
	case <-timer.C:
		return converge.SandboxResult{ExitCode: 0, PatchURI: "p://slow", MetaURI: "m://slow"}, nil
	}
}

func TestActivities_ExecuteSandboxPeriodicHeartbeat(t *testing.T) {
	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()

	var heartbeats atomic.Int32
	env.SetOnActivityHeartbeatListener(func(_ *activity.Info, _ converter.EncodedValues) {
		heartbeats.Add(1)
	})

	acts := &Activities{
		Sandbox:                  slowSandbox{delay: 120 * time.Millisecond},
		SandboxHeartbeatInterval: 10 * time.Millisecond,
	}
	env.RegisterActivity(acts)

	wf := func(ctx workflow.Context) (converge.SandboxResult, error) {
		actCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
			StartToCloseTimeout: 5 * time.Second,
			HeartbeatTimeout:    35 * time.Millisecond,
		})
		var res converge.SandboxResult
		err := workflow.ExecuteActivity(actCtx, acts.ExecuteSandbox, converge.SandboxRequest{RunID: "r-slow", RepoPath: "team/app"}).Get(ctx, &res)
		return res, err
	}

	env.ExecuteWorkflow(wf)
	if !env.IsWorkflowCompleted() {
		t.Fatal("expected workflow to complete")
	}
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("expected sandbox activity to stay alive across HeartbeatTimeout via periodic heartbeats, got: %v", err)
	}
	var res converge.SandboxResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || heartbeats.Load() < 3 {
		t.Fatalf("expected ExitCode=0 and >= 3 heartbeats during long sandbox wait, got res=%+v heartbeats=%d", res, heartbeats.Load())
	}
}

func TestActivities_EndToEndDelegation(t *testing.T) {
	ctx := t.Context()
	vcs := &fakeVCS{mainSHA: "main-sha-1", state: converge.MergeState{ChangeHeadSHA: "head-99", CISourceSHA: "head-99", LiveMainHeadSHA: "main-sha-1"}}
	budget := &fakeBudget{}
	poller := &fakePoller{}
	auditor := &fakeAuditor{}
	janitor := &fakeJanitor{}
	bodyUpdater := &fakeBodyUpdater{}
	proofCollector := fakeProofCollector{
		proofs: []converge.CriterionProof{
			{CriterionID: "ci-unit", ProofKind: "ci", Status: converge.ProofProven, Summary: "go test passed"},
		},
	}
	var traceBuf bytes.Buffer

	var auditOutcomes []string
	var openedDrafts []string
	acts := &Activities{
		VCS:            vcs,
		Policy:         fakePolicy{},
		Store:          fakeStore{},
		Budget:         budget,
		Control:        fakeControl{flags: ControlFlags{AutoMergePaused: true}},
		Inspector:      fakeInspector{},
		Poller:         poller,
		Digest:         fakeDigest{},
		Auditor:        auditor,
		BodyUpdater:    bodyUpdater,
		ProofCollector: proofCollector,
		TraceSink:      converge.NewNDJSONTraceSink(&traceBuf),
		Janitor:        janitor,
		OnAudit: func(rec AuditRecord) {
			auditOutcomes = append(auditOutcomes, rec.Outcome)
		},
		OnDraftOpened: func(repoPath, changeID, workflowID string) {
			openedDrafts = append(openedDrafts, repoPath+"#"+changeID)
		},
	}

	flags, err := acts.CheckControlFlags(ctx)
	if err != nil || !flags.AutoMergePaused {
		t.Fatalf("unexpected flags: %+v %v", flags, err)
	}
	pol, err := acts.ResolveRepoPolicy(ctx, ResolveRepoPolicyRequest{RepoPath: "team/app"})
	if err != nil || pol.MinConfidence != 4 {
		t.Fatalf("unexpected policy: %+v %v", pol, err)
	}
	repos, err := acts.ResolveTeamRepos(ctx, ResolveTeamReposRequest{Team: "team"})
	if err != nil || len(repos) != 2 {
		t.Fatalf("unexpected repos: %v %v", repos, err)
	}
	prep, err := acts.PrepareWorkspace(ctx, PrepareWorkspaceRequest{RunID: "r1", RepoPath: "team/app"})
	if err != nil || prep.BaseSHA != "main-sha-1" || prep.MainBaseSHA != "main-sha-1" ||
		!strings.HasSuffix(prep.UploadPatchURL, "/up/r1/patch") ||
		!strings.HasSuffix(prep.UploadMetaURL, "/up/r1/meta") {
		t.Fatalf("unexpected prepare result: %+v %v", prep, err)
	}
	prep2, err := acts.PrepareWorkspace(ctx, PrepareWorkspaceRequest{RunID: "r1", Attempt: 2, RepoPath: "team/app", BaseSHA: "mr-sha-1"})
	if err != nil || prep2.BaseSHA != "mr-sha-1" || prep2.MainBaseSHA != "main-sha-1" ||
		!strings.HasSuffix(prep2.TarballURL, "/src/r1/mr-sha-1") ||
		!strings.HasSuffix(prep2.UploadPatchURL, "/up/r1-a2/patch") ||
		!strings.HasSuffix(prep2.UploadMetaURL, "/up/r1-a2/meta") {
		t.Fatalf("unexpected attempt-2 prepare result: %+v %v", prep2, err)
	}
	if err := acts.CreateTaskBudget(ctx, TaskBudgetRequest{RunID: "r1", BudgetCentsUSD: 0}); err != nil {
		t.Fatal(err)
	}
	if err := acts.CreateTaskBudget(ctx, TaskBudgetRequest{RunID: "r1", BudgetCentsUSD: 500}); err != nil {
		t.Fatal(err)
	}
	if err := acts.DeleteTaskBudget(ctx, TaskBudgetRequest{RunID: "r1"}); err != nil {
		t.Fatal(err)
	}
	if len(budget.created) != 1 || len(budget.deleted) != 1 {
		t.Fatalf("unexpected budget tracking: created=%v deleted=%v", budget.created, budget.deleted)
	}
	if diff, err := acts.InspectDiffAndPush(ctx, DiffInspectAndPushRequest{RunID: "r1"}); err != nil || diff.HeadSHA != "head-99" {
		t.Fatalf("unexpected inspect result: %+v %v", diff, err)
	}
	opened, err := acts.OpenDraftChange(ctx, OpenDraftChangeRequest{RepoPath: "team/app", Branch: "feat/1"})
	if err != nil || opened.ChangeID != "chg-42" {
		t.Fatalf("unexpected open result: %+v %v", opened, err)
	}
	if len(openedDrafts) != 1 || openedDrafts[0] != "team/app#chg-42" {
		t.Fatalf("expected OnDraftOpened callback, got %v", openedDrafts)
	}
	if err := acts.MarkChangeReady(ctx, MarkChangeReadyRequest{RepoPath: "team/app", ChangeID: "chg-42"}); err != nil {
		t.Fatal(err)
	}
	if _, err := acts.GetLiveMergeState(ctx, PollChangeStatusRequest{RepoPath: "team/app", ChangeID: "chg-42"}); err != nil {
		t.Fatal(err)
	}
	if err := acts.AtomicMerge(ctx, AtomicMergeRequest{RepoPath: "team/app", ChangeID: "chg-42", ExpectedHeadSHA: "head-99"}); err != nil || vcs.merged != "chg-42@head-99" {
		t.Fatalf("unexpected atomic merge: merged=%q err=%v", vcs.merged, err)
	}
	if st, err := acts.PollChangeStatus(ctx, PollChangeStatusRequest{RepoPath: "team/app", ChangeID: "chg-42"}); err != nil || !st.CIGreen {
		t.Fatalf("unexpected poll status: %+v %v", st, err)
	}
	if cnt, err := acts.CountOpenHumanReviews(ctx, CountOpenHumanReviewsRequest{Team: "team"}); err != nil || cnt != 2 {
		t.Fatalf("unexpected open reviews count: %d %v", cnt, err)
	}
	if err := acts.CloseChangeAndCleanup(ctx, CloseChangeRequest{RepoPath: "team/app", ChangeID: "chg-42", Reason: "done"}); err != nil || len(poller.closed) != 1 {
		t.Fatalf("unexpected close cleanup: closed=%v err=%v", poller.closed, err)
	}
	if err := acts.UpdateChangeBody(ctx, UpdateChangeBodyRequest{RepoPath: "team/app", ChangeID: "chg-42", Body: "## Intent"}); err != nil || len(bodyUpdater.updates) != 1 || bodyUpdater.updates[0] != "team/app#chg-42:## Intent" {
		t.Fatalf("unexpected body update: updates=%v err=%v", bodyUpdater.updates, err)
	}
	if proofs, err := acts.CollectCIProofs(ctx, CollectCIProofsRequest{RepoPath: "team/app", ChangeID: "chg-42", HeadSHA: "head-99"}); err != nil || len(proofs) != 1 || proofs[0].CriterionID != "ci-unit" {
		t.Fatalf("unexpected CollectCIProofs: proofs=%+v err=%v", proofs, err)
	}
	if url, err := acts.PublishWaveDigest(ctx, DigestRequest{WaveID: "w1"}); err != nil || url == "" {
		t.Fatalf("unexpected digest url: %q %v", url, err)
	}
	if err := acts.RecordAudit(ctx, AuditRecord{Outcome: "MERGED"}); err != nil || len(auditor.records) != 1 || len(auditOutcomes) != 1 || auditOutcomes[0] != "MERGED" {
		t.Fatalf("unexpected audit state: records=%v outcomes=%v err=%v", auditor.records, auditOutcomes, err)
	}
	if err := acts.RecordTraceEvent(ctx, converge.TraceEvent{Action: "StartBuild", State: "BUILDING"}); err != nil || traceBuf.Len() == 0 {
		t.Fatalf("unexpected trace event result: len=%d err=%v", traceBuf.Len(), err)
	}

	if _, err := acts.SweepOrphanDrafts(ctx, JanitorSweepRequest{MaxAge: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if _, err := acts.SweepOrphanSandboxes(ctx, JanitorSweepRequest{MaxAge: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if _, err := acts.SweepAbandonedChanges(ctx, JanitorSweepRequest{MaxAge: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if _, err := acts.SweepResolvedDigests(ctx, JanitorSweepRequest{MaxAge: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if r, err := acts.SweepStalePreviews(ctx, JanitorSweepRequest{MaxAge: 4 * time.Hour}); err != nil || r.Cleaned != 0 {
		t.Fatalf("expected empty no-op when Janitor does not implement PreviewSweeper, got %+v err=%v", r, err)
	}
	if len(janitor.calls) != 4 {
		t.Fatalf("expected 4 janitor passes, got %v", janitor.calls)
	}

	previewJanitor := &fakePreviewJanitor{}
	acts.Janitor = previewJanitor
	if r, err := acts.SweepStalePreviews(ctx, JanitorSweepRequest{MaxAge: 4 * time.Hour}); err != nil || r.Cleaned != 2 {
		t.Fatalf("expected delegated SweepStalePreviews result, got %+v err=%v", r, err)
	}
}

type phaseReportingSandbox struct {
	phase  string
	delay  time.Duration
	res    converge.SandboxResult
	err    error
}

func (p phaseReportingSandbox) Execute(ctx context.Context, _ converge.SandboxRequest) (converge.SandboxResult, error) {
	converge.RecordSandboxPhase(ctx, p.phase)
	if p.delay > 0 {
		time.Sleep(p.delay)
	}
	return p.res, p.err
}

type failingJanitor struct {
	fakePreviewJanitor
}

func (f *failingJanitor) SweepOrphanDrafts(context.Context, JanitorSweepRequest) (JanitorSweepResult, error) {
	return JanitorSweepResult{Scanned: 1}, errors.New("boom")
}

func TestActivities_ObservabilityCallbacksAndPhaseHeartbeats(t *testing.T) {
	t.Run("OnAutoMergeDenial filters escalated denials only", func(t *testing.T) {
		var denials []string
		acts := &Activities{
			OnAutoMergeDenial: func(reason string) {
				denials = append(denials, reason)
			},
		}
		ctx := t.Context()
		_ = acts.RecordAudit(ctx, AuditRecord{Outcome: "MERGED", Reason: "main_branch_drifted"})
		_ = acts.RecordAudit(ctx, AuditRecord{Outcome: "ESCALATED", Reason: "auto_merge_paused"})
		_ = acts.RecordAudit(ctx, AuditRecord{Outcome: "ESCALATED", Reason: "confidence_below_threshold:2<5"})
		_ = acts.RecordAudit(ctx, AuditRecord{Outcome: "ESCALATED", Reason: "main_branch_drifted"})
		if !slices.Equal(denials, []string{"confidence_below_threshold", "main_branch_drifted"}) {
			t.Fatalf("denials = %v, want [confidence_below_threshold main_branch_drifted]", denials)
		}
	})

	t.Run("ExecuteSandbox propagates phase heartbeat and OnSandboxComplete", func(t *testing.T) {
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()

		var mu sync.Mutex
		var hbDetails []string
		env.SetOnActivityHeartbeatListener(func(_ *activity.Info, details converter.EncodedValues) {
			var s string
			if err := details.Get(&s); err == nil {
				mu.Lock()
				hbDetails = append(hbDetails, s)
				mu.Unlock()
			}
		})

		var completed []error
		acts := &Activities{
			Sandbox: phaseReportingSandbox{
				phase: "Running",
				delay: 80 * time.Millisecond,
				res:   converge.SandboxResult{ExitCode: 0, DurationMS: 80},
			},
			SandboxHeartbeatInterval: 10 * time.Millisecond,
			OnSandboxComplete: func(_ converge.SandboxResult, err error) {
				completed = append(completed, err)
			},
		}
		env.RegisterActivity(acts)
		wf := func(ctx workflow.Context) (converge.SandboxResult, error) {
			actCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
				StartToCloseTimeout: 5 * time.Second,
				HeartbeatTimeout:    35 * time.Millisecond,
			})
			var res converge.SandboxResult
			err := workflow.ExecuteActivity(actCtx, acts.ExecuteSandbox, converge.SandboxRequest{RunID: "r-hb", RepoPath: "team/app"}).Get(ctx, &res)
			return res, err
		}
		env.ExecuteWorkflow(wf)
		if !env.IsWorkflowCompleted() {
			t.Fatal("expected workflow to complete")
		}
		if err := env.GetWorkflowError(); err != nil {
			t.Fatalf("ExecuteSandbox failed: %v", err)
		}
		mu.Lock()
		gotHB := append([]string(nil), hbDetails...)
		mu.Unlock()
		foundPhase := false
		for _, msg := range gotHB {
			if strings.Contains(msg, "(Running)") {
				foundPhase = true
				break
			}
		}
		if !foundPhase {
			t.Fatalf("expected heartbeat detail containing (Running), got %v", gotHB)
		}
		if len(completed) != 1 || completed[0] != nil {
			t.Fatalf("OnSandboxComplete = %v, want [nil]", completed)
		}

		// Non-zero exit code & executor error must also trigger OnSandboxComplete with error.
		errActs := &Activities{
			Sandbox: fakeSandbox{exitCode: 3},
			OnSandboxComplete: func(_ converge.SandboxResult, err error) {
				completed = append(completed, err)
			},
		}
		errEnv := ts.NewTestActivityEnvironment()
		errEnv.RegisterActivity(errActs)
		_, _ = errEnv.ExecuteActivity(errActs.ExecuteSandbox, converge.SandboxRequest{RunID: "r-fail", RepoPath: "team/app"})
		if len(completed) != 2 || completed[1] == nil || !strings.Contains(completed[1].Error(), "code 3") {
			t.Fatalf("expected non-zero exit error in OnSandboxComplete, got %v", completed)
		}
	})

	t.Run("OnJanitorSweep records success and error", func(t *testing.T) {
		var sweeps []string
		acts := &Activities{
			Janitor: &failingJanitor{},
			OnJanitorSweep: func(sweep string, res JanitorSweepResult, err error) {
				status := "ok"
				if err != nil {
					status = "error"
				}
				sweeps = append(sweeps, sweep+":"+status)
			},
		}
		ctx := t.Context()
		_, _ = acts.SweepOrphanDrafts(ctx, JanitorSweepRequest{})
		_, _ = acts.SweepStalePreviews(ctx, JanitorSweepRequest{})
		if !slices.Equal(sweeps, []string{"orphan_drafts:error", "stale_previews:ok"}) {
			t.Fatalf("sweeps = %v, want [orphan_drafts:error stale_previews:ok]", sweeps)
		}
	})

	t.Run("SweepExpiredContent purges expired Class A rows and respects DryRun", func(t *testing.T) {
		ctx := t.Context()
		// Nil RunIndex is a safe no-op.
		emptyActs := &Activities{}
		if r, err := emptyActs.SweepExpiredContent(ctx, JanitorSweepRequest{}); err != nil || r.Cleaned != 0 {
			t.Fatalf("expected nil RunIndex no-op, got %+v err=%v", r, err)
		}

		store := index.NewMemoryStore()
		past := time.Now().UTC().Add(-2 * time.Hour)
		if err := store.UpsertRun(ctx, index.RunRecord{
			WorkflowID:       "wf-expired-janitor",
			RunID:            "r-expired",
			DataRegion:       "eu",
			Team:             "platform",
			State:            "COMPLETED",
			SnapshotJSON:     []byte(`{"prompt":"secret"}`),
			ContentExpiresAt: &past,
		}); err != nil {
			t.Fatal(err)
		}
		acts := &Activities{RunIndex: store}
		if r, err := acts.SweepExpiredContent(ctx, JanitorSweepRequest{DryRun: true}); err != nil || r.Cleaned != 0 {
			t.Fatalf("expected DryRun no-op, got %+v err=%v", r, err)
		}
		r, err := acts.SweepExpiredContent(ctx, JanitorSweepRequest{})
		if err != nil || r.Cleaned != 1 || r.Scanned != 1 {
			t.Fatalf("expected 1 purged record, got %+v err=%v", r, err)
		}
		got, err := store.GetRun(ctx, auth.ReadScope{GlobalRead: true}, "wf-expired-janitor")
		if err != nil || !got.ContentRedacted {
			t.Fatalf("expected ContentRedacted=true after sweep, got %+v err=%v", got, err)
		}
	})

	t.Run("SweepDailyAuditManifest fails ERR_CONFIG when unset and delegates when wired", func(t *testing.T) {
		ctx := t.Context()
		var nilSweep string
		var nilErr error
		emptyActs := &Activities{
			OnJanitorSweep: func(sweep string, _ JanitorSweepResult, err error) {
				nilSweep, nilErr = sweep, err
			},
		}
		if _, err := emptyActs.SweepDailyAuditManifest(ctx, JanitorSweepRequest{}); err == nil || nilSweep != "daily_audit_manifest" || nilErr == nil {
			t.Fatalf("expected ERR_CONFIG when AuditManifestEmitter is nil, got err=%v sweep=%q recordedErr=%v", err, nilSweep, nilErr)
		} else {
			var appErr *temporal.ApplicationError
			if !errors.As(err, &appErr) || appErr.Type() != "ERR_CONFIG" || !appErr.NonRetryable() {
				t.Fatalf("expected non-retryable ERR_CONFIG ApplicationError, got %v", err)
			}
		}

		var recordedSweep string
		acts := &Activities{
			AuditManifestEmitter: stubManifestEmitter{
				res: JanitorSweepResult{Scanned: 4, Cleaned: 1, Targets: []string{"audit/2026/12/18/_manifest.json"}},
			},
			OnJanitorSweep: func(sweep string, _ JanitorSweepResult, _ error) {
				recordedSweep = sweep
			},
		}
		r, err := acts.SweepDailyAuditManifest(ctx, JanitorSweepRequest{})
		if err != nil || r.Scanned != 4 || r.Cleaned != 1 || recordedSweep != "daily_audit_manifest" {
			t.Fatalf("unexpected SweepDailyAuditManifest result=%+v sweep=%q err=%v", r, recordedSweep, err)
		}
	})
}

type stubManifestEmitter struct {
	res JanitorSweepResult
	err error
}

func (s stubManifestEmitter) EmitDailyAuditManifest(context.Context, JanitorSweepRequest) (JanitorSweepResult, error) {
	return s.res, s.err
}

type stubCodeGraph struct {
	res converge.GraphQueryResult
	err error
}

func (s stubCodeGraph) ResolveDependencies(context.Context, []string) ([]converge.RepoDependency, error) {
	return nil, s.err
}

func (s stubCodeGraph) Query(context.Context, converge.GraphQuery) (converge.GraphQueryResult, error) {
	return s.res, s.err
}

func TestActivities_PrepareWorkspaceGraphProvenance(t *testing.T) {
	ctx := t.Context()
	genAt := time.Date(2026, 12, 20, 11, 30, 0, 0, time.UTC)

	acts := &Activities{
		VCS:   &fakeVCS{mainSHA: "abc123"},
		Store: fakeStore{},
		CodeGraph: stubCodeGraph{
			res: converge.GraphQueryResult{
				Provenance: map[string]string{
					"sha256":       "deadbeef",
					"generated_at": genAt.Format(time.RFC3339),
					"stale":        "true",
				},
			},
		},
	}
	res, err := acts.PrepareWorkspace(ctx, PrepareWorkspaceRequest{RunID: "r1", RepoPath: "team/app"})
	if err != nil {
		t.Fatalf("PrepareWorkspace: %v", err)
	}
	if res.GraphSHA256 != "deadbeef" || !res.GraphGeneratedAt.Equal(genAt) || !res.GraphStale {
		t.Fatalf("unexpected graph provenance: %+v", res)
	}

	// CodeGraph errors must fail open so workspace preparation still succeeds.
	acts.CodeGraph = stubCodeGraph{err: errors.New("graph unavailable")}
	res, err = acts.PrepareWorkspace(ctx, PrepareWorkspaceRequest{RunID: "r2", RepoPath: "team/app"})
	if err != nil {
		t.Fatalf("expected fail-open PrepareWorkspace, got err: %v", err)
	}
	if res.MainBaseSHA != "abc123" || res.GraphSHA256 != "" || !res.GraphGeneratedAt.IsZero() || res.GraphStale {
		t.Fatalf("unexpected fail-open result: %+v", res)
	}
}

type fakeParentPatchStore struct {
	fakeStore
	gotURI    string
	gotDigest string
	gotBase   string
}

func (f *fakeParentPatchStore) MintPatchedTarballDownloadURL(_ context.Context, runID, _, baseSHA, uri, digest string) (string, error) {
	f.gotURI = uri
	f.gotDigest = digest
	f.gotBase = baseSHA
	return "https://store.example/patched/" + runID + "/" + baseSHA, nil
}

func TestActivities_PrepareWorkspaceParentPatchStager(t *testing.T) {
	ctx := t.Context()

	// Store without ParentPatchStager fails closed with ERR_UNSUPPORTED.
	actsUnsupported := &Activities{
		VCS:   &fakeVCS{mainSHA: "main-1"},
		Store: fakeStore{},
	}
	_, err := actsUnsupported.PrepareWorkspace(ctx, PrepareWorkspaceRequest{
		RunID:             "r1",
		RepoPath:          "team/app",
		ParentPatchURI:    "gs://bkt/r1/patch.diff",
		ParentPatchSHA256: strings.Repeat("a", 64),
	})
	var appErr *temporal.ApplicationError
	if !errors.As(err, &appErr) || appErr.Type() != "ERR_UNSUPPORTED" || !appErr.NonRetryable() {
		t.Fatalf("expected non-retryable ERR_UNSUPPORTED, got %v", err)
	}

	// Store implementing ParentPatchStager mints patched tarball URL.
	ps := &fakeParentPatchStore{}
	acts := &Activities{
		VCS:   &fakeVCS{mainSHA: "main-1"},
		Store: ps,
	}
	res, err := acts.PrepareWorkspace(ctx, PrepareWorkspaceRequest{
		RunID:             "r1",
		RepoPath:          "team/app",
		BaseSHA:           "base-1",
		ParentPatchURI:    "gs://bkt/r1/patch.diff",
		ParentPatchSHA256: strings.Repeat("a", 64),
	})
	if err != nil {
		t.Fatalf("PrepareWorkspace with ParentPatchStager failed: %v", err)
	}
	if res.TarballURL != "https://store.example/patched/r1/base-1" || ps.gotBase != "base-1" || ps.gotURI != "gs://bkt/r1/patch.diff" {
		t.Fatalf("unexpected patched workspace result: res=%+v ps=%+v", res, ps)
	}
}
