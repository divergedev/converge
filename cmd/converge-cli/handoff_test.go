// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	convergeclient "github.com/divergedev/converge/pkg/client"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/workflows"
	sdkclient "go.temporal.io/sdk/client"
)

type fakeCLIUpdateHandle struct {
	sdkclient.WorkflowUpdateHandle
	getFn func(ctx context.Context, valuePtr interface{}) error
}

func (h *fakeCLIUpdateHandle) Get(ctx context.Context, valuePtr interface{}) error {
	if h.getFn != nil {
		return h.getFn(ctx, valuePtr)
	}
	return nil
}

type fakeHandbackTemporal struct {
	fakeCLITemporal
	updateOpts []sdkclient.UpdateWorkflowOptions
	updateResp workflows.TaskControlUpdateResponse
	updateErr  error
}

func (f *fakeHandbackTemporal) UpdateWorkflow(_ context.Context, opts sdkclient.UpdateWorkflowOptions) (sdkclient.WorkflowUpdateHandle, error) {
	f.updateOpts = append(f.updateOpts, opts)
	if f.updateErr != nil {
		return nil, f.updateErr
	}
	return &fakeCLIUpdateHandle{
		getFn: func(_ context.Context, valuePtr interface{}) error {
			out, ok := valuePtr.(*workflows.TaskControlUpdateResponse)
			if !ok {
				return errors.New("unexpected response pointer type")
			}
			*out = f.updateResp
			return nil
		},
	}, nil
}

func TestCLI_Handback(t *testing.T) {
	origDial := dialClient
	t.Cleanup(func() { dialClient = origDial })

	fake := &fakeHandbackTemporal{
		updateResp: workflows.TaskControlUpdateResponse{
			Accepted:    true,
			State:       "VERIFYING",
			HeadSHA:     "deadbeef1234",
			Attempt:     2,
			DispatchSeq: 4,
		},
	}
	dialClient = func(_, _, _ string) (*convergeclient.Client, func(), error) {
		cc, err := convergeclient.New(fake, "converge-control-plane")
		if err != nil {
			return nil, nil, err
		}
		return cc, func() {}, nil
	}

	var out, errBuf bytes.Buffer
	// Missing required flags.
	if code := run([]string{"handback", "--workflow-id", "wf-1"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on missing required flags, got %d err=%q", code, errBuf.String())
	}
	// Unexpected positional arg.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"handback", "--workflow-id", "wf-1", "--expected-head-sha", "abc123", "--actor", "alice", "extra"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on positional arg, got %d err=%q", code, errBuf.String())
	}

	// Happy path.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{
		"handback",
		"--workflow-id", "wf-1",
		"--expected-head-sha", "abc123",
		"--actor", "alice",
		"--reason", "manual_fix",
		"--instructions", "re-run tests",
		"--caller-channel", "terminal",
	}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 on handback, got %d err=%q", code, errBuf.String())
	}
	if len(fake.updateOpts) != 1 {
		t.Fatalf("expected 1 UpdateWorkflow call, got %d", len(fake.updateOpts))
	}
	opt := fake.updateOpts[0]
	if opt.UpdateName != workflows.UpdateTaskControl {
		t.Fatalf("UpdateName = %q, want %q", opt.UpdateName, workflows.UpdateTaskControl)
	}
	if len(opt.Args) != 1 {
		t.Fatalf("expected 1 update arg, got %d", len(opt.Args))
	}
	req, ok := opt.Args[0].(workflows.TaskControlUpdateRequest)
	if !ok {
		t.Fatalf("unexpected arg type %T", opt.Args[0])
	}
	if req.Action != "handback" || req.ExpectedHeadSHA != "abc123" || req.Actor != "alice" || req.Reason != "manual_fix" || req.Instructions != "re-run tests" || req.CallerChannel != "terminal" {
		t.Fatalf("unexpected TaskControlUpdateRequest: %+v", req)
	}
	var got workflows.TaskControlUpdateResponse
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("decode response JSON: %v\nout=%s", err, out.String())
	}
	if !got.Accepted || got.State != "VERIFYING" || got.HeadSHA != "deadbeef1234" {
		t.Fatalf("unexpected response: %+v", got)
	}

	// Write error propagation.
	errBuf.Reset()
	if code := run([]string{"handback", "--workflow-id", "wf-1", "--expected-head-sha", "abc123", "--actor", "alice"}, errWriter{}, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on write error, got %d err=%q", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "broken pipe") {
		t.Fatalf("expected broken pipe on stderr, got %q", errBuf.String())
	}

	// RPC error propagation.
	fake.updateErr = errors.New("update rejected")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"handback", "--workflow-id", "wf-1", "--expected-head-sha", "abc123", "--actor", "alice"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on RPC error, got %d err=%q", code, errBuf.String())
	}
}

func TestCLI_HandoffSummary(t *testing.T) {
	tmp := t.TempDir()

	var out, errBuf bytes.Buffer
	if code := run([]string{"handoff-summary"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on missing --input, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"handoff-summary", "--input", "a.json", "extra"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on positional arg, got %d", code)
	}

	bundlePath := filepath.Join(tmp, "bundle.json")
	raw, err := json.Marshal(converge.HandoffBundle{
		RunID:             "run-42",
		RepoPath:          "org/payments",
		Branch:            "feat/retry",
		HeadSHA:           "abc123def456",
		TrustedBaseSHA:    "000111222333",
		DeadEndSummaries:  []string{"tried approach A, failed lint"},
		LastFailureDigest: "sha256:deadbeef",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundlePath, raw, 0o644); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"handoff-summary", "--input", bundlePath}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 on handoff-summary, got %d err=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Workspace Handoff Summary") || !strings.Contains(out.String(), "org/payments") {
		t.Fatalf("unexpected handoff summary:\n%s", out.String())
	}

	// Write error propagation.
	errBuf.Reset()
	if code := run([]string{"handoff-summary", "--input", bundlePath}, errWriter{}, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on write error, got %d err=%q", code, errBuf.String())
	}

	// DLP redaction.
	secretToken := "ghp_0123456789abcdefghijklmnopqrstuvwxyz"
	secretPath := filepath.Join(tmp, "secret.json")
	secretRaw, err := json.Marshal(converge.HandoffBundle{
		RunID:             "run-99",
		RepoPath:          "org/payments",
		Branch:            "feat/secret",
		HeadSHA:           "abc123",
		LastFailureDigest: "token=" + secretToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretPath, secretRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"handoff-summary", "--input", secretPath}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 with DLP redaction, got %d err=%q", code, errBuf.String())
	}
	if strings.Contains(out.String(), secretToken) || !strings.Contains(out.String(), "[REDACTED:") {
		t.Fatalf("expected DLP redaction without leaking token, got:\n%s", out.String())
	}
}
