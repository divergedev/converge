package inspector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"testing"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
)

type staticPatchFetcher struct {
	data []byte
	err  error
}

func (s staticPatchFetcher) FetchPatch(_ context.Context, _ string, _ int64) ([]byte, error) {
	return s.data, s.err
}

func TestPatchInspector_ValidateCheckpoint(t *testing.T) {
	goodDiff := []byte("diff --git a/pkg/foo.go b/pkg/foo.go\n--- a/pkg/foo.go\n+++ b/pkg/foo.go\n@@ -1 +1 @@\n-old\n+new\n")
	sum := sha256.Sum256(goodDiff)
	goodSHA := hex.EncodeToString(sum[:])

	t.Run("missing fetcher fails closed", func(t *testing.T) {
		p := &PatchInspector{}
		res, err := p.ValidateCheckpoint(t.Context(), activities.ValidateCheckpointRequest{
			CheckpointURI:  "runs/r1/wip.patch",
			ExpectedSHA256: goodSHA,
		})
		if err != nil || res.Valid {
			t.Fatalf("expected Valid=false err=nil, got %+v err=%v", res, err)
		}
	})

	t.Run("valid checkpoint passes and returns sorted metadata", func(t *testing.T) {
		p := &PatchInspector{
			Fetcher:   staticPatchFetcher{data: goodDiff},
			DiffRules: DefaultDiffContentRules(),
		}
		res, err := p.ValidateCheckpoint(t.Context(), activities.ValidateCheckpointRequest{
			CheckpointURI:  "runs/r1/wip.patch",
			ExpectedSHA256: goodSHA,
		})
		if err != nil || !res.Valid {
			t.Fatalf("expected valid checkpoint, got %+v err=%v", res, err)
		}
		if res.DiffBytes != len(goodDiff) || len(res.FilesChanged) != 1 || res.FilesChanged[0] != "pkg/foo.go" {
			t.Fatalf("unexpected metadata: %+v", res)
		}
	})

	t.Run("sha256 mismatch rejected", func(t *testing.T) {
		p := &PatchInspector{Fetcher: staticPatchFetcher{data: goodDiff}}
		res, err := p.ValidateCheckpoint(t.Context(), activities.ValidateCheckpointRequest{
			CheckpointURI:  "runs/r1/wip.patch",
			ExpectedSHA256: "0000000000000000000000000000000000000000000000000000000000000000",
		})
		if err != nil || res.Valid {
			t.Fatalf("expected mismatch rejected, got %+v err=%v", res, err)
		}
	})

	t.Run("protected path rejected", func(t *testing.T) {
		protDiff := []byte("diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n@@ -1 +1 @@\n-a\n+b\n")
		s := sha256.Sum256(protDiff)
		p := &PatchInspector{
			Fetcher:             staticPatchFetcher{data: protDiff},
			ExtraProtectedPaths: []string{".github/workflows/**"},
		}
		res, err := p.ValidateCheckpoint(t.Context(), activities.ValidateCheckpointRequest{
			CheckpointURI:  "runs/r1/wip.patch",
			ExpectedSHA256: hex.EncodeToString(s[:]),
		})
		if err != nil || res.Valid {
			t.Fatalf("expected protected path rejected, got %+v err=%v", res, err)
		}
	})

	t.Run("diff content rule hit rejected", func(t *testing.T) {
		badDiff := []byte("diff --git a/pkg/foo_test.go b/pkg/foo_test.go\n--- a/pkg/foo_test.go\n+++ b/pkg/foo_test.go\n@@ -1 +1 @@\n-func TestA(t *testing.T) {}\n+func TestA(t *testing.T) { t.Skip(\"x\") }\n")
		s := sha256.Sum256(badDiff)
		p := &PatchInspector{
			Fetcher:   staticPatchFetcher{data: badDiff},
			DiffRules: []converge.DiffContentRule{{Name: "go_test_skip", AddedLinePattern: regexp.MustCompile(`t\.Skip\(`)}},
		}
		res, err := p.ValidateCheckpoint(t.Context(), activities.ValidateCheckpointRequest{
			CheckpointURI:  "runs/r1/wip.patch",
			ExpectedSHA256: hex.EncodeToString(s[:]),
		})
		if err != nil || res.Valid {
			t.Fatalf("expected diff rule hit rejected, got %+v err=%v", res, err)
		}
	})
}
