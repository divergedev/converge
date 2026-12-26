package converge

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestComputeInstructionsSHA256(t *testing.T) {
	cases := []struct {
		name string
		in   string
	}{
		{name: "empty", in: ""},
		{name: "simple", in: "rebase onto main and fix lint"},
		{name: "multiline_unicode", in: "keep API stable\nfix café parser"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sum := sha256.Sum256([]byte(tc.in))
			want := hex.EncodeToString(sum[:])
			got := ComputeInstructionsSHA256(tc.in)
			if got != want {
				t.Fatalf("got %q, want %q", got, want)
			}
			if got != strings.ToLower(got) {
				t.Fatalf("expected lowercase hex, got %q", got)
			}
			if len(got) != 64 {
				t.Fatalf("expected 64 hex chars, got %d", len(got))
			}
		})
	}
}

func TestBuildHandoffSummaryMarkdown_DeterministicOrdering(t *testing.T) {
	bundleA := HandoffBundle{
		RunID:             "run-123",
		RepoPath:          "team-a/service",
		Branch:            "converge/run-123",
		HeadSHA:           "abcdef0123456789",
		TrustedBaseSHA:    "11111112222222",
		LastFailureDigest: "sha256:deadbeef",
		DataBranchRef:     "refs/heads/data/run-123",
		DeadEndSummaries: []string{
			"attempt 2: missing import",
			"attempt 1: type mismatch",
			"attempt 2: missing import",
			"  attempt 3:\ntimeout   in test  ",
		},
	}
	bundleB := bundleA
	bundleB.DeadEndSummaries = []string{
		"attempt 3: timeout in test",
		"attempt 1: type mismatch",
		"attempt 2: missing import",
	}

	outA := BuildHandoffSummaryMarkdown(bundleA)
	outB := BuildHandoffSummaryMarkdown(bundleB)
	if outA != outB {
		t.Fatalf("expected byte-identical output:\n--- A ---\n%s\n--- B ---\n%s", outA, outB)
	}

	idx1 := strings.Index(outA, "attempt 1: type mismatch")
	idx2 := strings.Index(outA, "attempt 2: missing import")
	idx3 := strings.Index(outA, "attempt 3: timeout in test")
	if idx1 < 0 || idx2 < 0 || idx3 < 0 || idx1 >= idx2 || idx2 >= idx3 {
		t.Fatalf("expected sorted deduplicated dead-end summaries, got:\n%s", outA)
	}
	if strings.Count(outA, "attempt 2: missing import") != 1 {
		t.Fatalf("expected duplicate dead-end summary compacted, got:\n%s", outA)
	}
	for _, want := range []string{
		"run-123",
		"team-a/service",
		"converge/run-123",
		"abcdef0123456789",
		"11111112222222",
		"refs/heads/data/run-123",
		"sha256:deadbeef",
	} {
		if !strings.Contains(outA, want) {
			t.Fatalf("expected output to contain %q, got:\n%s", want, outA)
		}
	}
}

func TestBuildHandoffSummaryMarkdown_DLPScrubbing(t *testing.T) {
	secretToken := "glpat-superSecretValue123456"
	email := "alice.operator@example.org"
	ssn := "123-45-6789"
	privKey := "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"
	hl7 := "PID|1||999999^^^HOSP^MR||Doe^Jane"

	out := BuildHandoffSummaryMarkdown(HandoffBundle{
		RunID:             "run-dlp",
		RepoPath:          "team-a/service",
		Branch:            "converge/run-dlp",
		HeadSHA:           "abcdef01234567",
		LastFailureDigest: fmt.Sprintf("auth failed with %s", secretToken),
		DataBranchRef:     fmt.Sprintf("owner %s", email),
		DeadEndSummaries: []string{
			fmt.Sprintf("leak ssn %s", ssn),
			fmt.Sprintf("leak key %s", privKey),
			hl7,
			"clean dead-end summary",
		},
	})

	for _, forbidden := range []string{secretToken, email, ssn, "BEGIN RSA PRIVATE KEY", "Doe^Jane", "999999"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("output leaked sensitive value %q:\n%s", forbidden, out)
		}
	}
	for _, code := range []string{"secret_token_pattern", "pii_email_pattern", "phi_ssn_pattern", "private_key_material", "phi_hl7_pid"} {
		if !strings.Contains(out, code) {
			t.Fatalf("expected redaction marker containing %q, got:\n%s", code, out)
		}
	}
	if !strings.Contains(out, "clean dead-end summary") {
		t.Fatalf("expected clean entry preserved, got:\n%s", out)
	}
}

func TestBuildHandoffSummaryMarkdown_EmptyAndEdgeFields(t *testing.T) {
	out := BuildHandoffSummaryMarkdown(HandoffBundle{
		DeadEndSummaries: []string{"", "   ", "\n\t"},
	})
	if !strings.Contains(out, "## Workspace Handoff Summary") {
		t.Fatalf("missing header:\n%s", out)
	}
	if !strings.Contains(out, "- None") {
		t.Fatalf("expected None for empty dead-end summaries:\n%s", out)
	}
	if strings.Contains(out, "**Run ID:**") || strings.Contains(out, "**Trusted Base SHA:**") {
		t.Fatalf("expected empty optional fields omitted:\n%s", out)
	}
}

func TestBuildHandoffSummaryMarkdown_SizeBounds(t *testing.T) {
	longField := strings.Repeat("x", MaxHandoffFieldChars+150)
	deadEnds := make([]string, 0, MaxHandoffDeadEndSummaries+15)
	for i := range MaxHandoffDeadEndSummaries + 15 {
		deadEnds = append(deadEnds, fmt.Sprintf("err-%02d %s", i, strings.Repeat("é", MaxHandoffDeadEndSummaryChars)))
	}

	out := BuildHandoffSummaryMarkdown(HandoffBundle{
		RunID:             longField,
		RepoPath:          longField,
		Branch:            longField,
		HeadSHA:           longField,
		TrustedBaseSHA:    longField,
		LastFailureDigest: longField,
		DataBranchRef:     longField,
		DeadEndSummaries:  deadEnds,
	})

	if len(out) > MaxHandoffSummaryBytes {
		t.Fatalf("output exceeded MaxHandoffSummaryBytes (%d > %d)", len(out), MaxHandoffSummaryBytes)
	}
	if !utf8.ValidString(out) {
		t.Fatal("truncated output is not valid UTF-8")
	}
	if strings.Contains(out, longField) {
		t.Fatal("expected long scalar fields to be truncated")
	}

	// Verify dead-end count cap on short entries (where total byte cap is not hit first).
	shortDeadEnds := make([]string, 0, MaxHandoffDeadEndSummaries+4)
	for i := range MaxHandoffDeadEndSummaries + 4 {
		shortDeadEnds = append(shortDeadEnds, fmt.Sprintf("dead-end-%02d", i))
	}
	outShort := BuildHandoffSummaryMarkdown(HandoffBundle{
		RunID:            "run-bounds",
		DeadEndSummaries: shortDeadEnds,
	})
	if !strings.Contains(outShort, "(4 more omitted)") {
		t.Fatalf("expected omitted count marker, got:\n%s", outShort)
	}
	if len(outShort) > MaxHandoffSummaryBytes {
		t.Fatalf("short bounded output exceeded %d bytes: %d", MaxHandoffSummaryBytes, len(outShort))
	}
}
