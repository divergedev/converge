// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/divergedev/converge/pkg/policy"
)

func TestCLI_DriftAudit(t *testing.T) {
	tmp := t.TempDir()
	writeChecks := func(name string, checks []policy.DriftCheckInput) string {
		p := filepath.Join(tmp, name)
		data, err := json.Marshal(checks)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	var out, errBuf bytes.Buffer
	if code := run([]string{"drift-audit"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on missing --input, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"drift-audit", "--input", "x.json", "extra"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on positional arg, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"drift-audit", "--input", "x.json", "--format", "xml"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on invalid --format, got %d", code)
	}

	// Clean fleet.
	cleanPath := writeChecks("clean.json", []policy.DriftCheckInput{
		{
			RepoPath:                  "org/svc",
			Language:                  "go",
			HasCodeowners:             true,
			DefaultBranchProtected:    true,
			RequiredStatusChecksCount: 2,
			ExpectedAllowAutoMerge:    true,
			ObservedAllowAutoMerge:    true,
			ExpectedPolicyDigest:      "sha256:aaa",
			ObservedPolicyDigest:      "sha256:aaa",
		},
	})
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"drift-audit", "--input", cleanPath}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 for clean fleet markdown, got %d err=%q", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"drift-audit", "--input", cleanPath, "--format", "json"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 for clean fleet json, got %d err=%q", code, errBuf.String())
	}
	var cleanReport policy.FleetDriftReport
	if err := json.Unmarshal(out.Bytes(), &cleanReport); err != nil {
		t.Fatalf("decode clean JSON: %v\nout=%s", err, out.String())
	}
	if cleanReport.DriftedRepos != 0 || cleanReport.FailClosed {
		t.Fatalf("unexpected clean report: %+v", cleanReport)
	}

	// Medium drift (stale digest): exit 0 by default, exit 1 with --fail-on-drift.
	mediumPath := writeChecks("medium.json", []policy.DriftCheckInput{
		{
			RepoPath:                  "org/svc",
			Language:                  "go",
			HasCodeowners:             true,
			DefaultBranchProtected:    true,
			RequiredStatusChecksCount: 1,
			ExpectedAllowAutoMerge:    true,
			ObservedAllowAutoMerge:    true,
			ExpectedPolicyDigest:      "sha256:aaa",
			ObservedPolicyDigest:      "sha256:bbb",
		},
	})
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"drift-audit", "--input", mediumPath}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 on medium drift without --fail-on-drift, got %d err=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), string(policy.DriftCodeStalePolicyDigest)) {
		t.Fatalf("expected STALE_POLICY_DIGEST in markdown:\n%s", out.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"drift-audit", "--input", mediumPath, "--fail-on-drift"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on medium drift with --fail-on-drift, got %d err=%q", code, errBuf.String())
	}

	// Critical / fail-closed drift: exit 1 even without --fail-on-drift.
	criticalPath := writeChecks("critical.json", []policy.DriftCheckInput{
		{
			RepoPath:                  "org/svc",
			Language:                  "go",
			HasCodeowners:             true,
			DefaultBranchProtected:    false,
			RequiredStatusChecksCount: 0,
		},
	})
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"drift-audit", "--input", criticalPath, "--format", "json"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on fail-closed drift, got %d err=%q", code, errBuf.String())
	}

	// DLP violation must fail closed for BOTH markdown and json without leaking secret.
	secretToken := "ghp_0123456789abcdefghijklmnopqrstuvwxyz"
	dlpPath := writeChecks("dlp.json", []policy.DriftCheckInput{
		{
			RepoPath:               "org/" + secretToken,
			Language:               "go",
			HasCodeowners:          true,
			DefaultBranchProtected: true,
		},
	})
	for _, format := range []string{"markdown", "json"} {
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"drift-audit", "--input", dlpPath, "--format", format}, &out, &errBuf); code != 1 {
			t.Fatalf("expected exit 1 on DLP violation (%s), got %d out=%q err=%q", format, code, out.String(), errBuf.String())
		}
		if strings.Contains(out.String(), secretToken) || strings.Contains(errBuf.String(), secretToken) {
			t.Fatalf("DLP secret leaked in %s mode: out=%q err=%q", format, out.String(), errBuf.String())
		}
	}

	// Write error propagation for both formats.
	for _, format := range []string{"markdown", "json"} {
		errBuf.Reset()
		if code := run([]string{"drift-audit", "--input", cleanPath, "--format", format}, errWriter{}, &errBuf); code != 1 {
			t.Fatalf("expected exit 1 on write error (%s), got %d err=%q", format, code, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "broken pipe") {
			t.Fatalf("expected broken pipe on stderr (%s), got %q", format, errBuf.String())
		}
	}
}
