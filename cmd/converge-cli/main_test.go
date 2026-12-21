package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/audit"
	convergeclient "github.com/divergedev/converge/pkg/client"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/workflows"
	sdkclient "go.temporal.io/sdk/client"
	"go.temporal.io/sdk/converter"
)

func TestCLI_VersionAndErrors(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"version"}, &out, &errBuf); code != 0 || strings.TrimSpace(out.String()) != "converge dev" {
		t.Fatalf("unexpected version result code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run(nil, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on empty args, got %d", code)
	}
	if code := run([]string{"nope"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on unknown command, got %d", code)
	}
}

func TestCLI_ValidateTrace(t *testing.T) {
	tmp := t.TempDir()
	validPath := filepath.Join(tmp, "valid.ndjson")
	validContent := strings.Join([]string{
		`{"action":"StartBuild","state":"BUILDING","attempt":1}`,
		`{"action":"FinishBuildAndTriggerCI","state":"VERIFYING","attempt":1}`,
		`{"action":"BeginPublishMR","state":"PUBLISHING","epoch":1}`,
		`{"action":"CommitPublishMR","state":"PUBLISHED","epoch":1}`,
		`{"action":"RecordReview","state":"PUBLISHED"}`,
		`{"action":"BeginAutoMerge","state":"MERGING","epoch":2}`,
		`{"action":"CommitAutoMerge","state":"MERGED","epoch":2}`,
	}, "\n")
	if err := os.WriteFile(validPath, []byte(validContent), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if code := run([]string{"validate-trace", validPath}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "valid trace (7 events)") {
		t.Fatalf("expected valid trace code=0, got %d out=%q err=%q", code, out.String(), errBuf.String())
	}

	badPath := filepath.Join(tmp, "invalid.ndjson")
	if err := os.WriteFile(badPath, []byte(`{"action":"CommitAutoMerge","state":"MERGED","epoch":1}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"validate-trace", badPath}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on invalid trace, got %d", code)
	}
}

func TestCLI_CheckGuard(t *testing.T) {
	tmp := t.TempDir()

	cleanDiff := filepath.Join(tmp, "clean.diff")
	if err := os.WriteFile(cleanDiff, []byte("diff --git a/pkg/foo.go b/pkg/foo.go\n--- a/pkg/foo.go\n+++ b/pkg/foo.go\n@@ -1 +1 @@\n-a\n+b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if code := run([]string{"check-guard", cleanDiff}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 on clean diff, got %d err=%q", code, errBuf.String())
	}

	violationDiff := filepath.Join(tmp, "bad.diff")
	if err := os.WriteFile(violationDiff, []byte("diff --git a/specs/foo.go b/specs/foo.go\n--- a/specs/foo.go\n+++ b/specs/foo.go\n@@ -1 +1 @@\n-a\n+b //nolint\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check-guard", violationDiff, "--extra-protected=specs/"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on policy violations, got %d out=%q", code, out.String())
	}
	if !strings.Contains(out.String(), `"clean": false`) {
		t.Fatalf("expected clean:false JSON report, got %s", out.String())
	}
}

func TestCLI_CheckDAG(t *testing.T) {
	tmp := t.TempDir()
	planPath := filepath.Join(tmp, "plan.json")
	steps := []converge.RepoStep{
		{RepoPath: "org/lib"},
		{RepoPath: "org/app", DependsOn: []string{"org/lib"}},
	}
	data, _ := json.Marshal(steps)
	if err := os.WriteFile(planPath, data, 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if code := run([]string{"check-dag", planPath}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 on valid DAG, got %d err=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "org/lib") || !strings.Contains(out.String(), "org/app") {
		t.Fatalf("expected sorted levels JSON, got %s", out.String())
	}

	badPlan := filepath.Join(tmp, "cycle.json")
	if err := os.WriteFile(badPlan, []byte(`[{"RepoPath":"a","DependsOn":["b"]},{"RepoPath":"b","DependsOn":["a"]}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check-dag", badPlan}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on cyclic DAG, got %d", code)
	}
}

func TestCLI_VerifyAudit(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "audit.ndjson")
	arch, closer, err := audit.NewFileArchiver(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := arch.Archive(t.Context(), activities.AuditRecord{Outcome: "MERGED"}); err != nil {
		t.Fatal(err)
	}
	_ = closer.Close()

	var out, errBuf bytes.Buffer
	if code := run([]string{"verify-audit", auditPath}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "valid audit chain (1 records)") {
		t.Fatalf("expected exit 0 on valid audit log, got code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), `"MERGED"`, `"ESCALATED"`, 1)
	if err := os.WriteFile(auditPath, []byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"verify-audit", auditPath}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on tampered audit log, got %d", code)
	}
}

type fakeWorkflowRun struct {
	sdkclient.WorkflowRun
	id    string
	runID string
}

func (f fakeWorkflowRun) GetID() string    { return f.id }
func (f fakeWorkflowRun) GetRunID() string { return f.runID }

type fakeEncoded struct{ raw []byte }

func (e fakeEncoded) HasValue() bool { return len(e.raw) > 0 }
func (e fakeEncoded) Get(ptr interface{}) error {
	return json.Unmarshal(e.raw, ptr)
}

type fakeCLITemporal struct {
	started []string
	aborted []string
	snap    interface{}
}

func (f *fakeCLITemporal) ExecuteWorkflow(ctx context.Context, opts sdkclient.StartWorkflowOptions, wf interface{}, args ...interface{}) (sdkclient.WorkflowRun, error) {
	f.started = append(f.started, opts.ID)
	return fakeWorkflowRun{id: opts.ID, runID: "run-xyz"}, nil
}

func (f *fakeCLITemporal) QueryWorkflow(ctx context.Context, workflowID, runID, queryType string, args ...interface{}) (converter.EncodedValue, error) {
	raw, err := json.Marshal(f.snap)
	if err != nil {
		return nil, err
	}
	return fakeEncoded{raw: raw}, nil
}

func (f *fakeCLITemporal) SignalWorkflow(ctx context.Context, workflowID, runID, signalName string, arg interface{}) error {
	f.aborted = append(f.aborted, workflowID+":"+signalName)
	return nil
}

func TestCLI_SubmitStatusAbort(t *testing.T) {
	ft := &fakeCLITemporal{}
	origDial := dialClient
	dialClient = func(address, namespace, taskQueue string) (*convergeclient.Client, func(), error) {
		cc, err := convergeclient.New(ft, taskQueue)
		return cc, func() {}, err
	}
	defer func() { dialClient = origDial }()

	tmp := t.TempDir()
	taskFile := filepath.Join(tmp, "task.json")
	taskBytes, _ := json.Marshal(workflows.RepoTaskInput{
		Order:    converge.WorkOrder{RunID: "cli-1"},
		RepoPath: "team/svc",
	})
	if err := os.WriteFile(taskFile, taskBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if code := run([]string{"submit"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on missing --input, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"submit", "--input", taskFile, "--kind", "task"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "converge-task-cli-1") {
		t.Fatalf("expected submit task success, code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	fleetFile := filepath.Join(tmp, "fleet.json")
	fleetBytes, _ := json.Marshal(workflows.FleetRolloutInput{
		Order: converge.WorkOrder{RunID: "wave-9"},
	})
	if err := os.WriteFile(fleetFile, fleetBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"submit", "--input", fleetFile, "--kind", "fleet"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "converge-fleet-wave-9") {
		t.Fatalf("expected submit fleet success, code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// Status task + rollout
	ft.snap = workflows.TaskStateSnapshot{RunID: "cli-1", RepoPath: "team/svc", State: "BUILDING"}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"status", "--workflow-id", "converge-task-cli-1"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "BUILDING") {
		t.Fatalf("expected task status output, code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	ft.snap = workflows.RolloutStateSnapshot{RunID: "wave-9", TotalRepos: 4, Merged: 2}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"status", "--workflow-id", "converge-fleet-wave-9", "--kind", "rollout"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), `"merged": 2`) {
		t.Fatalf("expected rollout status output, code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// Abort
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"abort", "--workflow-id", "converge-task-cli-1", "--reason", "halt"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "aborted converge-task-cli-1") {
		t.Fatalf("expected abort success, code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	if len(ft.aborted) != 1 || !strings.HasSuffix(ft.aborted[0], workflows.SignalAbort) {
		t.Fatalf("unexpected aborted signals: %+v", ft.aborted)
	}
}

type fakeCLIScheduleClient struct {
	created  []string
	lastOpts sdkclient.ScheduleOptions
}

func (f *fakeCLIScheduleClient) Create(ctx context.Context, opts sdkclient.ScheduleOptions) (sdkclient.ScheduleHandle, error) {
	f.created = append(f.created, opts.ID)
	f.lastOpts = opts
	return nil, nil
}

func TestCLI_ScheduleJanitor(t *testing.T) {
	fsc := &fakeCLIScheduleClient{}
	origDial := dialScheduleClient
	dialScheduleClient = func(address, namespace string) (convergeclient.ScheduleClient, func(), error) {
		return fsc, func() {}, nil
	}
	defer func() { dialScheduleClient = origDial }()

	var out, errBuf bytes.Buffer
	if code := run([]string{"schedule-janitor", "--schedule-id", "janitor-test", "--interval", "2h", "--enable-expired-content-purge", "--enable-daily-audit-manifest"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0, got %d out=%q err=%q", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "scheduled janitor-test every 2h0m0s") || len(fsc.created) != 1 {
		t.Fatalf("unexpected schedule output=%q created=%v", out.String(), fsc.created)
	}
	act, ok := fsc.lastOpts.Action.(*sdkclient.ScheduleWorkflowAction)
	if !ok || len(act.Args) != 1 {
		t.Fatalf("unexpected schedule action: %#v", fsc.lastOpts.Action)
	}
	gotIn, ok := act.Args[0].(workflows.JanitorInput)
	if !ok || !gotIn.EnableExpiredContentPurge || !gotIn.EnableDailyAuditManifest {
		t.Fatalf("expected opt-in janitor flags propagated, got %#v", act.Args[0])
	}
}

func TestExamples_PlanDAGAndWorkOrderParseCleanly(t *testing.T) {
	var out, errBuf bytes.Buffer
	planFile := filepath.Join("..", "..", "examples", "plan-dag.json")
	if code := run([]string{"check-dag", planFile}, &out, &errBuf); code != 0 {
		t.Fatalf("expected examples/plan-dag.json to pass check-dag, code=%d err=%q", code, errBuf.String())
	}

	raw, err := os.ReadFile(filepath.Join("..", "..", "examples", "workorder-task.json"))
	if err != nil {
		t.Fatal(err)
	}
	var in workflows.RepoTaskInput
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatalf("failed decoding examples/workorder-task.json: %v", err)
	}
	if in.Order.RunID == "" || in.RepoPath == "" {
		t.Fatalf("expected non-empty RunID and RepoPath in example workorder: %+v", in)
	}
}

func TestCLI_Judge(t *testing.T) {
	tmp := t.TempDir()
	cleanDiff := filepath.Join(tmp, "clean.diff")
	if err := os.WriteFile(cleanDiff, []byte("diff --git a/hello.txt b/hello.txt\n--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1 @@\n-old\n+new\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	badDiff := filepath.Join(tmp, "bad.diff")
	if err := os.WriteFile(badDiff, []byte("diff --git a/a.go b/a.go\n--- a/a.go\n+++ b/a.go\n@@ -1 +1 @@\n-func f() {}\n+func f() {} //nolint:errcheck\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var gotSig string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-Converge-Signature-256")
		buf := new(bytes.Buffer)
		_, _ = buf.ReadFrom(r.Body)
		gotBody = buf.Bytes()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	t.Setenv("CONVERGE_WEBHOOK_SECRET", "test-cli-secret")

	var out, errBuf bytes.Buffer
	code := run([]string{
		"judge",
		"--diff", cleanDiff,
		"--head-sha", "abc123",
		"--author", "converge-bot",
		"--approver", "independent-judge",
		"--webhook-url", srv.URL,
		"--workflow-id", "wf-1",
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d err=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"Verdict": "APPROVED"`) || !strings.Contains(out.String(), `"MergeConfidence": 5`) {
		t.Fatalf("unexpected clean judge JSON output: %s", out.String())
	}
	if !strings.HasPrefix(gotSig, "sha256=") || !strings.Contains(string(gotBody), `"wf-1"`) {
		t.Fatalf("expected signed webhook payload, sig=%q body=%s", gotSig, string(gotBody))
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"judge", "--diff", badDiff, "--head-sha", "abc123"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0 for suppression evaluation, got %d err=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"Verdict": "CHANGES_REQUESTED"`) {
		t.Fatalf("expected CHANGES_REQUESTED for suppression diff, got %s", out.String())
	}
}

func TestCLI_VerifyAuditProtoAndEvalAndAbortChange(t *testing.T) {
	// Verify proto-encoded audit NDJSON using both --format=auto and --format=proto.
	protoAuditPath := filepath.Join(t.TempDir(), "proto-audit.ndjson")
	pArch, pCloser, err := audit.NewProtoFileArchiver(protoAuditPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := pArch.Archive(t.Context(), activities.AuditRecord{
		Order:   converge.WorkOrder{RunID: "proto-run-1"},
		Outcome: "MERGED",
	}); err != nil {
		t.Fatal(err)
	}
	_ = pCloser.Close()

	var out, errBuf bytes.Buffer
	if code := run([]string{"verify-audit", protoAuditPath}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "valid audit chain (1 records)") {
		t.Fatalf("expected exit 0 on proto audit auto-detect, code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"verify-audit", "--format=proto", protoAuditPath}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "valid audit chain (1 records)") {
		t.Fatalf("expected exit 0 on explicit --format=proto, code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"verify-audit", "--format=invalid", protoAuditPath}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on invalid --format, got %d", code)
	}

	// Eval suite.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"eval"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected eval exit 0, got %d out=%q err=%q", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), `"failed": 0`) || strings.Contains(out.String(), `"total": 0`) {
		t.Fatalf("unexpected eval output: %s", out.String())
	}

	// Abort-change subcommand (flags + --input + missing args validation).
	ft := &fakeCLITemporal{}
	origDial := dialClient
	dialClient = func(address, namespace, taskQueue string) (*convergeclient.Client, func(), error) {
		cc, err := convergeclient.New(ft, taskQueue)
		return cc, func() {}, err
	}
	defer func() { dialClient = origDial }()

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"abort-change", "--repo", "team/svc"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 when --change-id missing, got %d", code)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{
		"abort-change",
		"--repo", "team/svc",
		"--change-id", "77",
		"--branch", "converge/run-77",
		"--run-id", "run-77",
		"--reason", "cleanup",
	}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), `"workflowId"`) {
		t.Fatalf("expected abort-change flag success, code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	inputPath := filepath.Join(t.TempDir(), "abort-change.json")
	rawInput, _ := json.Marshal(workflows.AbortChangeInput{
		Order:    converge.WorkOrder{RunID: "run-88"},
		RepoPath: "team/svc",
		ChangeID: "88",
		Branch:   "converge/run-88",
		Reason:   "stale",
		Actor:    "operator",
	})
	if err := os.WriteFile(inputPath, rawInput, 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"abort-change", "--input", inputPath}, &out, &errBuf); code != 0 || len(ft.started) != 2 {
		t.Fatalf("expected abort-change --input success, code=%d started=%v out=%q err=%q", code, ft.started, out.String(), errBuf.String())
	}
}

func TestCLI_PauseResumeSteer(t *testing.T) {
	ft := &fakeCLITemporal{}
	origDial := dialClient
	dialClient = func(address, namespace, taskQueue string) (*convergeclient.Client, func(), error) {
		cc, err := convergeclient.New(ft, taskQueue)
		return cc, func() {}, err
	}
	defer func() { dialClient = origDial }()

	var out, errBuf bytes.Buffer
	if code := run([]string{"pause"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on missing --workflow-id for pause, got %d", code)
	}
	if code := run([]string{"resume"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on missing --workflow-id for resume, got %d", code)
	}
	if code := run([]string{"steer", "--workflow-id", "wf-1"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on missing --instructions for steer, got %d", code)
	}
	if code := run([]string{"promote-cell", "--workflow-id", "wf-1"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on missing --cell-id for promote-cell, got %d", code)
	}
	if code := run([]string{"promote-cell", "--cell-id", "c1"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on missing --workflow-id for promote-cell, got %d", code)
	}

	cases := []struct {
		args       []string
		wantOut    string
		wantSignal string
	}{
		{
			args:       []string{"pause", "--workflow-id", "wf-t1", "--reason", "operator_pause"},
			wantOut:    "paused wf-t1",
			wantSignal: "wf-t1:" + workflows.SignalTaskPause,
		},
		{
			args:       []string{"pause", "--workflow-id", "wf-r1", "--kind", "rollout", "--mode", "freeze_all"},
			wantOut:    "paused wf-r1",
			wantSignal: "wf-r1:" + workflows.SignalRolloutPause,
		},
		{
			args:       []string{"resume", "--workflow-id", "wf-t1", "--instructions", "keep tests passing"},
			wantOut:    "resumed wf-t1",
			wantSignal: "wf-t1:" + workflows.SignalTaskResume,
		},
		{
			args:       []string{"resume", "--workflow-id", "wf-r1", "--kind", "rollout"},
			wantOut:    "resumed wf-r1",
			wantSignal: "wf-r1:" + workflows.SignalRolloutResume,
		},
		{
			args:       []string{"steer", "--workflow-id", "wf-t1", "--instructions", "fix edge case", "--preempt", "--preserve-checkpoint", "--fork-from-cell", "cell-1"},
			wantOut:    "steered wf-t1",
			wantSignal: "wf-t1:" + workflows.SignalTaskSteer,
		},
		{
			args:       []string{"promote-cell", "--workflow-id", "wf-t1", "--cell-id", "cell-2", "--expected-head-sha", "abc123"},
			wantOut:    "promoted cell-2 on wf-t1",
			wantSignal: "wf-t1:" + workflows.SignalTaskPromoteCell,
		},
	}

	for _, tc := range cases {
		out.Reset()
		errBuf.Reset()
		ft.aborted = nil
		if code := run(tc.args, &out, &errBuf); code != 0 || !strings.Contains(out.String(), tc.wantOut) {
			t.Fatalf("args=%v: got code=%d out=%q err=%q, want %q", tc.args, code, out.String(), errBuf.String(), tc.wantOut)
		}
		if len(ft.aborted) != 1 || ft.aborted[0] != tc.wantSignal {
			t.Fatalf("args=%v: got signals=%v, want [%s]", tc.args, ft.aborted, tc.wantSignal)
		}
	}
}
