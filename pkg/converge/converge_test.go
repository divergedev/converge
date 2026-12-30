package converge

import (
	"context"
	"regexp"
	"slices"
	"testing"
)

func validAutoMergeInput() AutoMergeInput {
	return AutoMergeInput{
		EffectiveTier: AutonomyTier0Automated,
		Policy: RepoPolicy{
			RepoPath:       "team-a/payments-api",
			AllowAutoMerge: true,
			MinConfidence:  5,
		},
		Order: WorkOrder{
			RunID:          "run-1",
			Tier:           AutonomyTier0Automated,
			AllowAutoMerge: true,
		},
		Proof: ProofBundle{
			RepoPath:    "team-a/payments-api",
			BaseSHA:     "aaa111",
			MainBaseSHA: "main1",
			HeadSHA:     "head2",
			CISourceSHA: "head2",
			CodemodOnly: true,
			Results: []CriterionProof{
				{CriterionID: "c1", ProofKind: "ci", Status: ProofProven},
			},
		},
		Review: ReviewDecision{
			Verdict:         VerdictApproved,
			ApprovedSHA:     "head2",
			AuthorActor:     "converge-bot",
			ApproverActor:   "reviewer-bot",
			MergeConfidence: 5,
		},
		LiveChange: MergeState{
			ChangeHeadSHA:   "head2",
			CISourceSHA:     "head2",
			LiveMainHeadSHA: "main1",
		},
	}
}

func TestEvaluateAutoMerge(t *testing.T) {
	t.Run("allows clean codemod tier0", func(t *testing.T) {
		got := EvaluateAutoMerge(validAutoMergeInput())
		if !got.Allowed {
			t.Fatalf("expected allowed, got %+v", got)
		}
	})

	cases := []struct {
		name   string
		mutate func(*AutoMergeInput)
		reason string
	}{
		{
			name:   "blocks non-tier0",
			mutate: func(in *AutoMergeInput) { in.EffectiveTier = AutonomyTier1Scoped },
			reason: "effective_tier_not_tier0",
		},
		{
			name:   "blocks high-assurance exclusion",
			mutate: func(in *AutoMergeInput) { in.Policy.HighAssuranceExcluded = true },
			reason: "high_assurance_excluded",
		},
		{
			name:   "blocks invalid work order kind",
			mutate: func(in *AutoMergeInput) { in.Order.Kind = WorkOrderKind("bogus") },
			reason: "invalid_work_order_kind",
		},
		{
			name:   "blocks alert_repro work order kind",
			mutate: func(in *AutoMergeInput) { in.Order.Kind = WorkOrderKindAlertRepro },
			reason: "work_order_kind_requires_human_review",
		},
		{
			name:   "blocks review_fixup work order kind",
			mutate: func(in *AutoMergeInput) { in.Order.Kind = WorkOrderKindReviewFixup },
			reason: "work_order_kind_requires_human_review",
		},
		{
			name:   "blocks flake_quarantine work order kind",
			mutate: func(in *AutoMergeInput) { in.Order.Kind = WorkOrderKindFlakeQuarantine },
			reason: "work_order_kind_requires_human_review",
		},
		{
			name:   "fails closed when min confidence unconfigured",
			mutate: func(in *AutoMergeInput) { in.Policy.MinConfidence = 0 },
			reason: "min_confidence_unconfigured",
		},
		{
			name:   "blocks llm edits unless opted in",
			mutate: func(in *AutoMergeInput) { in.Proof.CodemodOnly = false },
			reason: "llm_edits_require_human_review",
		},
		{
			name:   "blocks protected paths",
			mutate: func(in *AutoMergeInput) { in.Proof.TouchedProtectedPaths = true },
			reason: "touched_protected_paths",
		},
		{
			name:   "blocks self approval",
			mutate: func(in *AutoMergeInput) { in.Review.ApproverActor = in.Review.AuthorActor },
			reason: "self_approval_forbidden",
		},
		{
			name:   "blocks truncated diff",
			mutate: func(in *AutoMergeInput) { in.Review.TruncatedDiff = true },
			reason: "review_diff_truncated",
		},
		{
			name:   "blocks low confidence",
			mutate: func(in *AutoMergeInput) { in.Review.MergeConfidence = 3 },
			reason: "confidence_below_threshold:3<5",
		},
		{
			name:   "blocks ci source sha mismatch",
			mutate: func(in *AutoMergeInput) { in.LiveChange.CISourceSHA = "stale-sha" },
			reason: "sha_mismatch_across_change_ci_or_review",
		},
		{
			name:   "blocks main branch drift",
			mutate: func(in *AutoMergeInput) { in.LiveChange.LiveMainHeadSHA = "main2" },
			reason: "main_branch_drifted",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := validAutoMergeInput()
			tc.mutate(&in)
			got := EvaluateAutoMerge(in)
			if got.Allowed || got.Reason != tc.reason {
				t.Fatalf("got %+v, want Allowed=false Reason=%q", got, tc.reason)
			}
		})
	}
}

func TestCheckProtectedPaths(t *testing.T) {
	files := []string{
		"internal/service/handler.go",
		".gitlab-ci.yml",
		"CODEOWNERS",
		".github/workflows/release.yml",
		"lefthook.yml",
		".trivyignore.yaml",
		".golangci.yml",
		"tsconfig.json",
		"eslint.config.js",
		"vitest.config.ts",
		"playwright.config.ts",
		"buf.yaml",
		".gitattributes",
		".gitmodules",
		".envrc",
		"flake.nix",
		"flake.lock",
		"Dockerfile",
		"Dockerfile.dev",
		".platform/suppression-ack",
		"policy/rules.rego",
		"specs/tla/safety.tla",
		"notes.md",
	}
	extra := []string{"policy/", "*.tla"}
	hits := CheckProtectedPaths(files, extra)
	want := []string{
		".gitlab-ci.yml",
		"CODEOWNERS",
		".github/workflows/release.yml",
		"lefthook.yml",
		".trivyignore.yaml",
		".golangci.yml",
		"tsconfig.json",
		"eslint.config.js",
		"vitest.config.ts",
		"playwright.config.ts",
		"buf.yaml",
		".gitattributes",
		".gitmodules",
		".envrc",
		"flake.nix",
		"flake.lock",
		"Dockerfile",
		"Dockerfile.dev",
		".platform/suppression-ack",
		"policy/rules.rego",
		"specs/tla/safety.tla",
	}
	if len(hits) != len(want) {
		t.Fatalf("got %v, want %v", hits, want)
	}
	for i := range want {
		if hits[i] != want[i] {
			t.Fatalf("hit[%d] = %q, want %q", i, hits[i], want[i])
		}
	}
}

func TestCheckDiffContent(t *testing.T) {
	rules := []DiffContentRule{
		{
			Name:             "no-go-mod-replace",
			FileGlob:         "go.mod",
			AddedLinePrefix:  "replace ",
			AddedLinePattern: regexp.MustCompile(`^replace\s*\(`),
		},
	}
	diff := []byte("+++ b/go.mod\n+replace example.com/foo => ../foo\n")
	hits := CheckDiffContent(diff, rules)
	if len(hits) != 1 || hits[0].Rule != "no-go-mod-replace" || hits[0].File != "go.mod" {
		t.Fatalf("unexpected hits: %+v", hits)
	}
	cleanDiff := []byte("+++ b/README.md\n+replace nothing\n")
	if got := CheckDiffContent(cleanDiff, rules); len(got) != 0 {
		t.Fatalf("did not expect README.md match, got %+v", got)
	}

	// Adversarial: "+++ /dev/null" injected inside a hunk comment must NOT clear currentFile.
	hunkSmuggleDiff := []byte(
		"diff --git a/go.mod b/go.mod\n" +
			"--- a/go.mod\n" +
			"+++ b/go.mod\n" +
			"@@ -1,1 +1,3 @@\n" +
			" module example.com/app\n" +
			"+++ /dev/null\n" +
			"+replace example.com/foo => ../evil\n",
	)
	smuggleHits := CheckDiffContent(hunkSmuggleDiff, rules)
	if len(smuggleHits) != 1 || smuggleHits[0].Rule != "no-go-mod-replace" || smuggleHits[0].File != "go.mod" {
		t.Fatalf("expected hunk-smuggled go.mod replace hit, got %+v", smuggleHits)
	}

	// Adversarial: TS/Go comment hunk containing "+++ /dev/null" followed by nolint directive.
	nolintRules := []DiffContentRule{
		{
			Name:             "go_nolint",
			FileGlob:         "*",
			AddedLinePattern: regexp.MustCompile(`//\s*nolint\b`),
		},
	}
	commentSmuggleDiff := []byte(
		"diff --git a/main.go b/main.go\n" +
			"--- a/main.go\n" +
			"+++ b/main.go\n" +
			"@@ -1,1 +1,3 @@\n" +
			" package main\n" +
			"+++ /dev/null\n" +
			"+//nolint:gosec\n",
	)
	commentHits := CheckDiffContent(commentSmuggleDiff, nolintRules)
	if len(commentHits) != 1 || commentHits[0].Rule != "go_nolint" || commentHits[0].File != "main.go" {
		t.Fatalf("expected hunk-smuggled go_nolint hit, got %+v", commentHits)
	}

	// Adversarial: truncated hunk hiding a later go.mod section must emit malformed_diff.
	truncatedDiff := []byte(
		"diff --git a/README.md b/README.md\n" +
			"--- a/README.md\n" +
			"+++ b/README.md\n" +
			"@@ -1,20 +1,20 @@\n" +
			" line1\n" +
			"diff --git a/go.mod b/go.mod\n" +
			"--- a/go.mod\n" +
			"+++ b/go.mod\n" +
			"+replace example.com/foo => ../evil\n",
	)
	truncHits := CheckDiffContent(truncatedDiff, rules)
	if len(truncHits) != 1 || truncHits[0].Rule != "malformed_diff" || truncHits[0].File != "<unknown>" {
		t.Fatalf("expected malformed_diff hit on truncated hunk, got %+v", truncHits)
	}
}

func TestNormalizeAutoMergeDenialReason(t *testing.T) {
	exact := []string{
		"effective_tier_not_tier0",
		"high_assurance_excluded",
		"auto_merge_disabled_by_policy",
		"min_confidence_unconfigured",
		"llm_edits_require_human_review",
		"touched_protected_paths",
		"missing_proof_results",
		"review_not_approved",
		"self_approval_forbidden",
		"review_diff_truncated",
		"sha_mismatch_across_change_ci_or_review",
		"main_branch_drifted",
	}
	for _, r := range exact {
		got, ok := NormalizeAutoMergeDenialReason(" " + r + " ")
		if !ok || got != r {
			t.Fatalf("NormalizeAutoMergeDenialReason(%q) = (%q, %v), want (%q, true)", r, got, ok, r)
		}
	}

	prefixCases := []struct {
		in   string
		want string
	}{
		{"unproven_criterion:c1", "unproven_criterion"},
		{"confidence_below_threshold:3<5", "confidence_below_threshold"},
		{"atomic_merge_failed:409 Conflict", "atomic_merge_failed"},
	}
	for _, tc := range prefixCases {
		got, ok := NormalizeAutoMergeDenialReason(tc.in)
		if !ok || got != tc.want {
			t.Fatalf("NormalizeAutoMergeDenialReason(%q) = (%q, %v), want (%q, true)", tc.in, got, ok, tc.want)
		}
	}

	for _, nonDenial := range []string{"", "allowed", "auto_merge_paused", "human_review_required", "unknown_reason"} {
		if got, ok := NormalizeAutoMergeDenialReason(nonDenial); ok || got != "" {
			t.Fatalf("NormalizeAutoMergeDenialReason(%q) = (%q, %v), want (\"\", false)", nonDenial, got, ok)
		}
	}
}

func TestSandboxHeartbeatContext(t *testing.T) {
	// Nil callback / missing callback must be safe no-ops.
	RecordSandboxPhase(nil, "Pending") //nolint:staticcheck // intentionally verifies nil-context safety
	RecordSandboxPhase(WithSandboxHeartbeat(t.Context(), nil), "Pending")

	var phases []string
	ctx := WithSandboxHeartbeat(context.Background(), func(phase string) {
		phases = append(phases, phase)
	})
	RecordSandboxPhase(ctx, "   ")
	RecordSandboxPhase(ctx, " Pending ")
	RecordSandboxPhase(ctx, "Active")
	if !slices.Equal(phases, []string{"Pending", "Active"}) {
		t.Fatalf("recorded phases = %v, want [Pending Active]", phases)
	}
}

func validExternalAutoMergeInput() AutoMergeInput {
	in := validAutoMergeInput()
	in.Policy.AllowExternalAutoMerge = true
	in.Policy.ExternalShadowMode = false
	in.Policy.AllowedExternalAuthors = []ExternalAuthorRule{
		{Username: "dep-bot", DeterministicBot: true},
		{Username: "coding-agent", DeterministicBot: false},
	}
	in.Policy.RequiredCriteria = []string{"ci"}
	in.Policy.ExternalRequiredCriteria = []string{"supply_chain_cooldown", "sbom_diff"}
	in.Proof.Origin = OriginExternal
	in.Proof.CodemodOnly = false
	in.Proof.CommitAuthors = []string{"dep-bot"}
	in.Proof.Results = []CriterionProof{
		{CriterionID: "ci", ProofKind: "ci", Status: ProofProven},
		{CriterionID: "supply_chain_cooldown", ProofKind: "depsdev", Status: ProofProven},
		{CriterionID: "sbom_diff", ProofKind: "sbom", Status: ProofProven},
	}
	in.Review.AuthorActor = "dep-bot"
	in.Review.ApproverActor = "reviewer-bot"
	return in
}

func TestEvaluateAutoMerge_ExternalAndRequiredCriteria(t *testing.T) {
	t.Run("allows deterministic external bot with required criteria", func(t *testing.T) {
		got := EvaluateAutoMerge(validExternalAutoMergeInput())
		if !got.Allowed {
			t.Fatalf("expected allowed, got %+v", got)
		}
	})

	t.Run("allows external auto-merge when general AllowAutoMerge is false", func(t *testing.T) {
		in := validExternalAutoMergeInput()
		in.Policy.AllowAutoMerge = false
		got := EvaluateAutoMerge(in)
		if !got.Allowed {
			t.Fatalf("expected allowed for external origin with AllowExternalAutoMerge=true and AllowAutoMerge=false, got %+v", got)
		}
	})

	t.Run("factory origin still blocked when general AllowAutoMerge is false even if AllowExternalAutoMerge is true", func(t *testing.T) {
		in := validExternalAutoMergeInput()
		in.Proof.Origin = OriginFactory
		in.Proof.CodemodOnly = true
		in.Policy.AllowAutoMerge = false
		in.Policy.AllowExternalAutoMerge = true
		got := EvaluateAutoMerge(in)
		if got.Allowed || got.Reason != "auto_merge_disabled_by_policy" {
			t.Fatalf("expected auto_merge_disabled_by_policy for factory origin, got %+v", got)
		}
	})

	t.Run("author match is case-insensitive", func(t *testing.T) {
		in := validExternalAutoMergeInput()
		in.Proof.CommitAuthors = []string{"DEP-BOT"}
		got := EvaluateAutoMerge(in)
		if !got.Allowed {
			t.Fatalf("expected allowed with case-insensitive author, got %+v", got)
		}
	})

	t.Run("matches commit_emails case-insensitively and rejects unknown emails", func(t *testing.T) {
		in := validExternalAutoMergeInput()
		in.Policy.AllowedExternalAuthors = []ExternalAuthorRule{
			{Username: "group_123_bot_abc", CommitEmails: []string{"dep-bot@example.com"}, DeterministicBot: true},
		}
		in.Proof.CommitAuthors = []string{"Dep-Bot@Example.com"}
		if got := EvaluateAutoMerge(in); !got.Allowed {
			t.Fatalf("expected allowed via commit_emails match, got %+v", got)
		}
		in.Proof.CommitAuthors = []string{"stranger@example.com"}
		if got := EvaluateAutoMerge(in); got.Allowed || got.Reason != "disallowed_external_author" {
			t.Fatalf("expected disallowed_external_author, got %+v", got)
		}
	})

	t.Run("allows non-deterministic external agent when AllowLLMAutoMerge enabled", func(t *testing.T) {
		in := validExternalAutoMergeInput()
		in.Proof.CommitAuthors = []string{"coding-agent"}
		in.Policy.AllowLLMAutoMerge = true
		got := EvaluateAutoMerge(in)
		if !got.Allowed {
			t.Fatalf("expected allowed with AllowLLMAutoMerge=true, got %+v", got)
		}
	})

	cases := []struct {
		name   string
		mutate func(*AutoMergeInput)
		reason string
	}{
		{
			name: "factory missing required criterion",
			mutate: func(in *AutoMergeInput) {
				in.Proof.Origin = OriginFactory
				in.Proof.CodemodOnly = true
				in.Policy.RequiredCriteria = []string{"ci", "smoke"}
			},
			reason: "missing_required_criterion",
		},
		{
			name:   "external auto merge disabled",
			mutate: func(in *AutoMergeInput) { in.Policy.AllowExternalAutoMerge = false },
			reason: "external_auto_merge_disabled",
		},
		{
			name:   "external shadow mode denies merge",
			mutate: func(in *AutoMergeInput) { in.Policy.ExternalShadowMode = true },
			reason: "shadow_mode",
		},
		{
			name:   "external missing commit authors",
			mutate: func(in *AutoMergeInput) { in.Proof.CommitAuthors = nil },
			reason: "missing_commit_authors",
		},
		{
			name:   "external disallowed author",
			mutate: func(in *AutoMergeInput) { in.Proof.CommitAuthors = []string{"dep-bot", "random-human"} },
			reason: "disallowed_external_author",
		},
		{
			name:   "external non-deterministic author blocked without AllowLLMAutoMerge",
			mutate: func(in *AutoMergeInput) { in.Proof.CommitAuthors = []string{"dep-bot", "coding-agent"} },
			reason: "llm_edits_require_human_review",
		},
		{
			name: "external missing external required criterion",
			mutate: func(in *AutoMergeInput) {
				in.Proof.Results = []CriterionProof{
					{CriterionID: "ci", ProofKind: "ci", Status: ProofProven},
					{CriterionID: "supply_chain_cooldown", ProofKind: "depsdev", Status: ProofProven},
				}
			},
			reason: "missing_required_criterion",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := validExternalAutoMergeInput()
			tc.mutate(&in)
			got := EvaluateAutoMerge(in)
			if got.Allowed || got.Reason != tc.reason {
				t.Fatalf("got %+v, want Allowed=false Reason=%q", got, tc.reason)
			}
		})
	}
}

func TestValidateSandboxPreverifyCmd(t *testing.T) {
	for _, valid := range []string{
		"",
		"   ",
		"go test -short ./... && golangci-lint run",
		"go test -run TestContextLDAP ./...",
		"go vet ./... && go build ./...",
		"govulncheck ./... && gosec ./... && staticcheck ./... && workflowcheck ./...",
		"buf lint && buf build && buf breaking --against .git#branch=main && buf format --diff",
		"pnpm test && npm run lint && yarn typecheck && npm run build && pnpm check",
		"tsc --noEmit && eslint . && prettier --check . && vitest run && jest",
		"pytest && ruff check . && mypy .",
		"cargo test && cargo check && cargo clippy && cargo fmt --check",
	} {
		if err := ValidateSandboxPreverifyCmd(valid); err != nil {
			t.Fatalf("expected valid preverify cmd %q allowed, got %v", valid, err)
		}
	}

	for _, bad := range []string{
		"env bash -c id",
		"python3 -c 'import os; os.system(\"id\")'",
		"node -e 'console.log(1)'",
		"go run ./evil",
		"go generate ./...",
		"go tool nm ./bin",
		"go install ./...",
		"go get example.com/pkg",
		"go test ./... & id",
		"/usr/bin/go test ./...",
		".\\go test ./...",
		"pnpm run deploy",
		"npm exec evil",
		"cargo run",
		"buf generate",
		"go test ./...; id",
		"go test ./... | cat",
		"go test $(id)",
		"go test `id`",
		"go test > /tmp/out",
		"go test < /etc/passwd",
		"go test ./...\nid",
		"go test ./... && ",
		"go",
		"go test -exec 'env curl https://example.invalid' ./...",
		"go test -exec=id ./...",
		"go build -toolexec /tmp/evil ./...",
		"go vet -vettool=/tmp/evil ./...",
		"go test -ldflags=-extld=/tmp/evil ./...",
		"go test '--ldflags=-extld=/tmp/evil' ./...",
		"go test -extld=/bin/sh ./...",
		"go test -extldflags=-Wl,--wrap ./...",
		"go test -gccgoflags=-Wl,--wrap ./...",
		"go build -overlay=/tmp/ov.json ./...",
		"go test -modfile=/tmp/evil.mod ./...",
		"go build -pkgdir=/tmp/pkg ./...",
	} {
		if err := ValidateSandboxPreverifyCmd(bad); err == nil {
			t.Fatalf("expected invalid preverify cmd %q rejected", bad)
		}
	}
}
