package policy

import (
	"errors"
	"strings"
	"testing"
)

func cleanDriftInput(repoPath, lang string) DriftCheckInput {
	return DriftCheckInput{
		RepoPath:                  repoPath,
		Language:                  lang,
		EnrolledStage:             "tier-0a",
		HasCodeowners:             true,
		HasNpmrcIgnoreScripts:     true,
		DefaultBranchProtected:    true,
		RequiredStatusChecksCount: 2,
		ExpectedAllowAutoMerge:    false,
		ObservedAllowAutoMerge:    false,
		ExpectedPolicyDigest:      "sha256:aaa111",
		ObservedPolicyDigest:      "sha256:aaa111",
	}
}

func TestAuditRepoDrift_CleanRepo(t *testing.T) {
	rep := AuditRepoDrift(cleanDriftInput("org/clean-svc", "go"))
	if len(rep.Findings) != 0 {
		t.Fatalf("expected 0 findings, got %+v", rep.Findings)
	}
	if rep.FailClosed {
		t.Fatalf("expected FailClosed=false for clean repo")
	}
}

func TestAuditRepoDrift_EveryDriftCode(t *testing.T) {
	tests := []struct {
		name       string
		mutate     func(*DriftCheckInput)
		wantCode   DriftCode
		wantSev    DriftSeverity
		wantClosed bool
	}{
		{
			name:       "missing codeowners",
			mutate:     func(in *DriftCheckInput) { in.HasCodeowners = false },
			wantCode:   DriftCodeMissingCodeowners,
			wantSev:    DriftSeverityHigh,
			wantClosed: true,
		},
		{
			name: "missing npmrc ignore-scripts for node",
			mutate: func(in *DriftCheckInput) {
				in.Language = "TypeScript"
				in.HasNpmrcIgnoreScripts = false
			},
			wantCode:   DriftCodeMissingNpmrcIgnoreScripts,
			wantSev:    DriftSeverityHigh,
			wantClosed: true,
		},
		{
			name:       "unprotected default branch",
			mutate:     func(in *DriftCheckInput) { in.DefaultBranchProtected = false },
			wantCode:   DriftCodeUnprotectedDefaultBranch,
			wantSev:    DriftSeverityCritical,
			wantClosed: true,
		},
		{
			name:       "missing required checks",
			mutate:     func(in *DriftCheckInput) { in.RequiredStatusChecksCount = 0 },
			wantCode:   DriftCodeMissingRequiredChecks,
			wantSev:    DriftSeverityHigh,
			wantClosed: true,
		},
		{
			name: "allow_auto_merge mismatch fail-open",
			mutate: func(in *DriftCheckInput) {
				in.ExpectedAllowAutoMerge = false
				in.ObservedAllowAutoMerge = true
			},
			wantCode:   DriftCodeAllowAutoMergeMismatch,
			wantSev:    DriftSeverityCritical,
			wantClosed: true,
		},
		{
			name: "allow_auto_merge mismatch conservative",
			mutate: func(in *DriftCheckInput) {
				in.ExpectedAllowAutoMerge = true
				in.ObservedAllowAutoMerge = false
			},
			wantCode:   DriftCodeAllowAutoMergeMismatch,
			wantSev:    DriftSeverityHigh,
			wantClosed: true,
		},
		{
			name:       "stale policy digest",
			mutate:     func(in *DriftCheckInput) { in.ObservedPolicyDigest = "sha256:bbb222" },
			wantCode:   DriftCodeStalePolicyDigest,
			wantSev:    DriftSeverityMedium,
			wantClosed: false,
		},
		{
			name:       "missing observed policy digest",
			mutate:     func(in *DriftCheckInput) { in.ObservedPolicyDigest = "" },
			wantCode:   DriftCodeStalePolicyDigest,
			wantSev:    DriftSeverityMedium,
			wantClosed: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := cleanDriftInput("org/svc", "go")
			tc.mutate(&in)
			rep := AuditRepoDrift(in)
			if len(rep.Findings) != 1 {
				t.Fatalf("expected 1 finding, got %+v", rep.Findings)
			}
			got := rep.Findings[0]
			if got.Code != tc.wantCode || got.Severity != tc.wantSev {
				t.Fatalf("got (%s, %s), want (%s, %s)", got.Code, got.Severity, tc.wantCode, tc.wantSev)
			}
			if rep.FailClosed != tc.wantClosed {
				t.Fatalf("FailClosed=%v, want %v", rep.FailClosed, tc.wantClosed)
			}
		})
	}
}

func TestAuditRepoDrift_NodeVsGoNpmrcRule(t *testing.T) {
	for _, lang := range []string{"go", "python", "rust", ""} {
		in := cleanDriftInput("org/non-node", lang)
		in.HasNpmrcIgnoreScripts = false
		rep := AuditRepoDrift(in)
		if len(rep.Findings) != 0 {
			t.Fatalf("lang=%q should not require .npmrc, got %+v", lang, rep.Findings)
		}
	}

	for _, lang := range []string{"node", "nodejs", "node.js", "js", "javascript", "ts", "typescript"} {
		in := cleanDriftInput("org/node-svc", lang)
		in.HasNpmrcIgnoreScripts = false
		rep := AuditRepoDrift(in)
		if len(rep.Findings) != 1 || rep.Findings[0].Code != DriftCodeMissingNpmrcIgnoreScripts {
			t.Fatalf("lang=%q expected MISSING_NPMRC_IGNORE_SCRIPTS, got %+v", lang, rep.Findings)
		}
	}
}

func TestAuditFleetDrift_DeterministicOrdering(t *testing.T) {
	inB := DriftCheckInput{
		RepoPath:                  "org/zeta",
		Language:                  "node",
		EnrolledStage:             "tier-0a",
		HasCodeowners:             false,
		HasNpmrcIgnoreScripts:     false,
		DefaultBranchProtected:    false,
		RequiredStatusChecksCount: 0,
		ExpectedAllowAutoMerge:    false,
		ObservedAllowAutoMerge:    true,
		ExpectedPolicyDigest:      "sha256:expected",
		ObservedPolicyDigest:      "sha256:stale",
	}
	inA := DriftCheckInput{
		RepoPath:                  "org/alpha",
		Language:                  "go",
		EnrolledStage:             "tier-0a",
		HasCodeowners:             true,
		HasNpmrcIgnoreScripts:     false,
		DefaultBranchProtected:    true,
		RequiredStatusChecksCount: 2,
		ExpectedAllowAutoMerge:    false,
		ObservedAllowAutoMerge:    false,
		ExpectedPolicyDigest:      "sha256:expected",
		ObservedPolicyDigest:      "sha256:stale",
	}

	rep1 := AuditFleetDrift([]DriftCheckInput{inB, inA})
	rep2 := AuditFleetDrift([]DriftCheckInput{inA, inB})

	if rep1.TotalRepos != 2 || rep1.DriftedRepos != 2 {
		t.Fatalf("unexpected repo counts: %+v", rep1)
	}
	if !rep1.FailClosed {
		t.Fatalf("expected fleet FailClosed=true")
	}
	if rep1.CriticalCount != 2 || rep1.HighCount != 3 || rep1.MediumCount != 2 {
		t.Fatalf("unexpected severity counts: critical=%d high=%d medium=%d", rep1.CriticalCount, rep1.HighCount, rep1.MediumCount)
	}
	if rep1.Repos[0].RepoPath != "org/alpha" || rep1.Repos[1].RepoPath != "org/zeta" {
		t.Fatalf("expected repos sorted ascending, got %s, %s", rep1.Repos[0].RepoPath, rep1.Repos[1].RepoPath)
	}

	md1, err := FormatDriftReportMarkdown(rep1)
	if err != nil {
		t.Fatalf("FormatDriftReportMarkdown rep1: %v", err)
	}
	md2, err := FormatDriftReportMarkdown(rep2)
	if err != nil {
		t.Fatalf("FormatDriftReportMarkdown rep2: %v", err)
	}
	if md1 != md2 {
		t.Fatalf("expected deterministic markdown across input orderings:\n---1---\n%s\n---2---\n%s", md1, md2)
	}
	if len(md1) > MaxDriftReportBytes {
		t.Fatalf("markdown exceeded %d bytes: %d", MaxDriftReportBytes, len(md1))
	}

	// Verify zeta findings are sorted critical -> high (code asc) -> medium.
	zeta := rep1.Repos[1].Findings
	wantSeq := []DriftCode{
		DriftCodeAllowAutoMergeMismatch,
		DriftCodeUnprotectedDefaultBranch,
		DriftCodeMissingCodeowners,
		DriftCodeMissingNpmrcIgnoreScripts,
		DriftCodeMissingRequiredChecks,
		DriftCodeStalePolicyDigest,
	}
	if len(zeta) != len(wantSeq) {
		t.Fatalf("expected %d findings for zeta, got %d", len(wantSeq), len(zeta))
	}
	for i, want := range wantSeq {
		if zeta[i].Code != want {
			t.Fatalf("finding[%d] = %s, want %s", i, zeta[i].Code, want)
		}
	}
}

func TestFormatDriftReportMarkdown_TruncationBounded(t *testing.T) {
	var inputs []DriftCheckInput
	for i := 0; i < 60; i++ {
		in := cleanDriftInput("org/service-"+strings.Repeat("x", 60)+"-"+string(rune('a'+(i%26))), "node")
		in.DefaultBranchProtected = false
		in.HasCodeowners = false
		in.HasNpmrcIgnoreScripts = false
		inputs = append(inputs, in)
	}
	rep := AuditFleetDrift(inputs)
	md, err := FormatDriftReportMarkdown(rep)
	if err != nil {
		t.Fatalf("FormatDriftReportMarkdown failed: %v", err)
	}
	if len(md) > MaxDriftReportBytes {
		t.Fatalf("expected <= %d bytes, got %d", MaxDriftReportBytes, len(md))
	}
	if !strings.Contains(md, "_Truncated:") {
		t.Fatalf("expected truncation notice in bounded markdown:\n%s", md)
	}
}

func TestFormatDriftReportMarkdown_DLPFailClosedIncludingPaddedRepoPath(t *testing.T) {
	secret := "glpat-" + "syntheticTokenValue123456"

	// 1. Secret hidden after >4096 bytes of clean padding in RepoPath (both drifted and clean repo).
	paddedPath := "org/" + strings.Repeat("a", MaxDriftReportBytes+256) + "/" + secret
	cleanPadded := cleanDriftInput(paddedPath, "go")
	repClean := AuditFleetDrift([]DriftCheckInput{cleanPadded})
	_, err := FormatDriftReportMarkdown(repClean)
	if !errors.Is(err, ErrDriftReportDLPViolation) {
		t.Fatalf("expected ErrDriftReportDLPViolation for padded clean repo path, got %v", err)
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "aaaa") {
		t.Fatalf("error must never echo unchecked sensitive text: %v", err)
	}

	driftedPadded := cleanDriftInput(paddedPath, "go")
	driftedPadded.DefaultBranchProtected = false
	repDrifted := AuditFleetDrift([]DriftCheckInput{driftedPadded})
	_, err = FormatDriftReportMarkdown(repDrifted)
	if !errors.Is(err, ErrDriftReportDLPViolation) {
		t.Fatalf("expected ErrDriftReportDLPViolation for padded drifted repo path, got %v", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error must never echo secret: %v", err)
	}

	// 2. Secret in finding message constructed directly.
	repMsg := FleetDriftReport{
		Findings: []DriftFinding{
			{
				RepoPath: "org/svc",
				Code:     DriftCodeMissingCodeowners,
				Severity: DriftSeverityHigh,
				Message:  "leak " + secret,
			},
		},
	}
	_, err = FormatDriftReportMarkdown(repMsg)
	if !errors.Is(err, ErrDriftReportDLPViolation) {
		t.Fatalf("expected ErrDriftReportDLPViolation for finding message secret, got %v", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error must never echo secret: %v", err)
	}
}
