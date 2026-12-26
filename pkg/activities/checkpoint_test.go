package activities

import (
	"context"
	"strings"
	"testing"

	"github.com/divergedev/converge/pkg/converge"
)

type stubInterrupter struct {
	gotRunID string
	gotAtt   int
	gotSeq   int
	gotMode  string
}

func (s *stubInterrupter) Execute(_ context.Context, _ converge.SandboxRequest) (converge.SandboxResult, error) {
	return converge.SandboxResult{}, nil
}

func (s *stubInterrupter) Interrupt(_ context.Context, runID string, attempt, dispatchSeq int, mode string) error {
	s.gotRunID = runID
	s.gotAtt = attempt
	s.gotSeq = dispatchSeq
	s.gotMode = mode
	return nil
}

type stubCheckpointStore struct {
	gotRunID string
	withRefs bool
}

func (s *stubCheckpointStore) MintTarballDownloadURL(_ context.Context, _, _, _ string) (string, error) {
	return "https://storage.example/base.tar.gz", nil
}
func (s *stubCheckpointStore) MintArtifactUploadURLs(_ context.Context, runID string) (string, string, error) {
	if s.withRefs {
		return "http://proxy.example/staging/t/nonce/runs/" + runID + "/patch.diff",
			"http://proxy.example/staging/t/nonce/runs/" + runID + "/meta.json", nil
	}
	return "https://storage.example/patch.diff", "https://storage.example/meta.json", nil
}
func (s *stubCheckpointStore) MintCheckpointUploadURL(_ context.Context, runID string) (string, error) {
	s.gotRunID = runID
	if s.withRefs {
		return "http://proxy.example/staging/t/nonce/runs/" + runID + "/wip.patch", nil
	}
	return "https://storage.example/runs/" + runID + "/wip.patch", nil
}

type stubRefCheckpointStore struct {
	stubCheckpointStore
}

func (s *stubRefCheckpointStore) ArtifactObjectRef(runID, artifact string) (string, error) {
	return "factory/runs/" + runID + "/" + artifact, nil
}

type stubVCSMain struct{}

func (stubVCSMain) GetMainHeadSHA(_ context.Context, _ string) (string, error) { return "main1", nil }
func (stubVCSMain) GetLiveMergeState(_ context.Context, _, _ string) (converge.MergeState, error) {
	return converge.MergeState{}, nil
}
func (stubVCSMain) OpenDraftChange(_ context.Context, _, _, _, _ string) (string, error) {
	return "", nil
}
func (stubVCSMain) MarkChangeReady(_ context.Context, _, _ string, _ []string) error { return nil }
func (stubVCSMain) AtomicMerge(_ context.Context, _, _, _ string) error              { return nil }

func TestActivities_InterruptSandboxAndPrepareCheckpointURL(t *testing.T) {
	si := &stubInterrupter{}
	store := &stubCheckpointStore{}
	acts := &Activities{VCS: stubVCSMain{}, Store: store, Sandbox: si}

	ws, err := acts.PrepareWorkspace(t.Context(), PrepareWorkspaceRequest{
		RunID:       "r1",
		Attempt:     1,
		DispatchSeq: 2,
		RepoPath:    "org/repo",
	})
	if err != nil {
		t.Fatal(err)
	}
	if store.gotRunID != "r1-g2" || !strings.HasSuffix(ws.UploadCheckpointURL, "/r1-g2/wip.patch") {
		t.Fatalf("unexpected checkpoint URL: storeRunID=%q url=%q", store.gotRunID, ws.UploadCheckpointURL)
	}

	ok, err := acts.InterruptSandbox(t.Context(), InterruptSandboxRequest{
		RunID:       "r1",
		Attempt:     1,
		DispatchSeq: 2,
		Mode:        "checkpoint",
	})
	if err != nil || !ok {
		t.Fatalf("InterruptSandbox = (%v, %v), want (true, nil)", ok, err)
	}
	if si.gotRunID != "r1" || si.gotAtt != 1 || si.gotSeq != 2 || si.gotMode != "checkpoint" {
		t.Fatalf("unexpected interrupt call: %+v", si)
	}

	// Unconfigured validator fails closed.
	valRes, err := acts.ValidateCheckpoint(t.Context(), ValidateCheckpointRequest{
		CheckpointURI:  "runs/r1/wip.patch",
		ExpectedSHA256: "abc",
	})
	if err != nil || valRes.Valid {
		t.Fatalf("expected fail-closed ValidateCheckpoint, got %+v err=%v", valRes, err)
	}
}

type stubCheckpointExitSandbox struct {
	res converge.SandboxResult
}

func (s stubCheckpointExitSandbox) Execute(_ context.Context, _ converge.SandboxRequest) (converge.SandboxResult, error) {
	return s.res, nil
}

func TestExecuteSandbox_CheckpointedExitCode143Succeeds(t *testing.T) {
	chkActs := &Activities{
		Sandbox: stubCheckpointExitSandbox{res: converge.SandboxResult{
			ExitCode:         143,
			Checkpointed:     true,
			CheckpointURI:    "runs/r1/wip.patch",
			CheckpointSHA256: "deadbeef",
		}},
	}
	res, err := chkActs.ExecuteSandbox(t.Context(), converge.SandboxRequest{RepoPath: "org/repo"})
	if err != nil {
		t.Fatalf("expected Checkpointed exit 143 to succeed, got err=%v", err)
	}
	if !res.Checkpointed || res.ExitCode != 143 {
		t.Fatalf("unexpected result: %+v", res)
	}

	failActs := &Activities{
		Sandbox: stubCheckpointExitSandbox{res: converge.SandboxResult{
			ExitCode:     143,
			Checkpointed: false,
		}},
	}
	if _, err := failActs.ExecuteSandbox(t.Context(), converge.SandboxRequest{RepoPath: "org/repo"}); err == nil {
		t.Fatal("expected non-checkpointed exit 143 to fail with ERR_SANDBOX_EXIT")
	}
}

func TestPrepareWorkspace_CanonicalRefsExcludeProxyNonce(t *testing.T) {
	store := &stubRefCheckpointStore{stubCheckpointStore: stubCheckpointStore{withRefs: true}}
	acts := &Activities{VCS: stubVCSMain{}, Store: store}

	ws, err := acts.PrepareWorkspace(t.Context(), PrepareWorkspaceRequest{
		RunID:       "run-1",
		Attempt:     2,
		DispatchSeq: 2,
		RepoPath:    "org/repo",
	})
	if err != nil {
		t.Fatal(err)
	}
	if ws.UploadPatchRef != "factory/runs/run-1-a2-g2/patch.diff" {
		t.Fatalf("UploadPatchRef=%q", ws.UploadPatchRef)
	}
	if ws.UploadMetaRef != "factory/runs/run-1-a2-g2/meta.json" {
		t.Fatalf("UploadMetaRef=%q", ws.UploadMetaRef)
	}
	if ws.UploadCheckpointRef != "factory/runs/run-1-a2-g2/wip.patch" {
		t.Fatalf("UploadCheckpointRef=%q", ws.UploadCheckpointRef)
	}
	for _, ref := range []string{ws.UploadPatchRef, ws.UploadMetaRef, ws.UploadCheckpointRef} {
		if strings.Contains(ref, "/staging/t/") || strings.Contains(ref, "nonce") {
			t.Fatalf("canonical ref leaked proxy path or nonce: %q", ref)
		}
	}
}
