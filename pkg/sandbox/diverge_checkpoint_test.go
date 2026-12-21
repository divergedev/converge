package sandbox

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/divergedev/converge/pkg/converge"
)

func TestDivergeAgentTaskExecutor_CheckpointManifestAndInterrupt(t *testing.T) {
	var (
		gotMethod      string
		gotPath        string
		gotContentType string
		gotBody        string
		interruptCode  = http.StatusOK
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotContentType = r.Header.Get("Content-Type")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(interruptCode)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	exec, err := NewDivergeAgentTaskExecutor(DivergeAgentTaskConfig{
		APIServerURL: srv.URL,
		Namespace:    "sandboxes",
	})
	if err != nil {
		t.Fatal(err)
	}

	req := converge.SandboxRequest{
		RunID:               "run-chk",
		Attempt:             1,
		DispatchSeq:         2,
		Command:             "fix bug",
		UploadPatchURL:      "https://storage.example/runs/run-chk-g2/patch.diff",
		UploadCheckpointURL: "https://storage.example/runs/run-chk-g2/wip.patch",
	}
	cr, err := exec.buildManifestChecked(agentTaskNameForDispatch(req.RunID, req.Attempt, req.DispatchSeq), req)
	if err != nil {
		t.Fatal(err)
	}
	if cr.Spec.Repository.UploadCheckpointURL != req.UploadCheckpointURL {
		t.Fatalf("manifest uploadCheckpointURL = %q, want %q", cr.Spec.Repository.UploadCheckpointURL, req.UploadCheckpointURL)
	}

	// Valid checkpoint interrupt uses merge-patch.
	if err := exec.Interrupt(context.Background(), "run-chk", 1, 2, "checkpoint"); err != nil {
		t.Fatalf("Interrupt checkpoint failed: %v", err)
	}
	if gotMethod != http.MethodPatch || gotContentType != "application/merge-patch+json" {
		t.Fatalf("unexpected request: method=%s ct=%s", gotMethod, gotContentType)
	}
	if gotPath != "/apis/divergedev.com/v1alpha1/namespaces/sandboxes/agenttasks/converge-run-chk-g2" {
		t.Fatalf("unexpected path: %s", gotPath)
	}
	var payload map[string]map[string]string
	if err := json.Unmarshal([]byte(gotBody), &payload); err != nil {
		t.Fatalf("decode patch body: %v", err)
	}
	if payload["spec"]["interrupt"] != "checkpoint" {
		t.Fatalf("unexpected patch payload: %s", gotBody)
	}

	// 404 is treated as already deleted.
	interruptCode = http.StatusNotFound
	if err := exec.Interrupt(context.Background(), "run-chk", 1, 2, "checkpoint"); err != nil {
		t.Fatalf("expected 404 to be ignored, got %v", err)
	}

	// Invalid mode fails closed.
	if err := exec.Interrupt(context.Background(), "run-chk", 1, 2, "invalid"); err == nil {
		t.Fatal("expected error for invalid interrupt mode")
	}

	// Checkpointed phase resolves cleanly to Checkpointed SandboxResult.
	var termCR agentTaskManifest
	termCR.Status.Phase = "Checkpointed"
	exit143 := int32(143)
	termCR.Status.ExitCode = &exit143
	termCR.Status.Artifacts = &struct {
		PatchSHA256      string `json:"patchSha256,omitempty"`
		MetaSHA256       string `json:"metaSha256,omitempty"`
		CheckpointSHA256 string `json:"checkpointSha256,omitempty"`
	}{CheckpointSHA256: "abc123def456"}

	res, done, err := exec.evaluateTerminalState("converge-run-chk-g2", &termCR, req, exec.now())
	if err != nil || !done {
		t.Fatalf("expected done=true err=nil, got done=%v err=%v", done, err)
	}
	if !res.Checkpointed || res.ExitCode != 143 || res.CheckpointSHA256 != "abc123def456" {
		t.Fatalf("unexpected Checkpointed result: %+v", res)
	}
	if res.CheckpointURI != "runs/run-chk-g2/wip.patch" {
		t.Fatalf("unexpected CheckpointURI: %q", res.CheckpointURI)
	}
}
