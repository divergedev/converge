package storage

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func buildTestTarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for name, content := range files {
		hdr := &tar.Header{
			Name:     name,
			Typeflag: tar.TypeReg,
			Mode:     0o644,
			Size:     int64(len(content)),
			ModTime:  time.Unix(0, 0).UTC(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func readTestTarGz(t *testing.T, data []byte) map[string]string {
	t.Helper()
	gr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gr.Close() }()
	tr := tar.NewReader(gr)
	out := make(map[string]string)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		out[hdr.Name] = string(raw)
	}
	return out
}

func TestApplyUnifiedDiffToTarball_AddModifyDeletePreservesGitHead(t *testing.T) {
	base := buildTestTarGz(t, map[string]string{
		".git/HEAD":  "ref: refs/heads/main\n",
		"hello.txt":  "line1\nline2\n",
		"remove.txt": "bye\n",
	})
	patch := strings.Join([]string{
		"diff --git a/hello.txt b/hello.txt",
		"--- a/hello.txt",
		"+++ b/hello.txt",
		"@@ -1,2 +1,2 @@",
		" line1",
		"-line2",
		"+line2-updated",
		"diff --git a/remove.txt b/remove.txt",
		"--- a/remove.txt",
		"+++ /dev/null",
		"@@ -1 +0,0 @@",
		"-bye",
		"diff --git a/new.txt b/new.txt",
		"new file mode 100644",
		"--- /dev/null",
		"+++ b/new.txt",
		"@@ -0,0 +1 @@",
		"+created",
		"",
	}, "\n")

	patched, err := ApplyUnifiedDiffToTarball(base, []byte(patch))
	if err != nil {
		t.Fatalf("ApplyUnifiedDiffToTarball failed: %v", err)
	}
	got := readTestTarGz(t, patched)
	if got[".git/HEAD"] != "ref: refs/heads/main\n" {
		t.Fatalf("expected .git/HEAD preserved, got %q", got[".git/HEAD"])
	}
	if got["hello.txt"] != "line1\nline2-updated\n" {
		t.Fatalf("unexpected hello.txt: %q", got["hello.txt"])
	}
	if _, exists := got["remove.txt"]; exists {
		t.Fatal("expected remove.txt deleted")
	}
	if got["new.txt"] != "created\n" {
		t.Fatalf("unexpected new.txt: %q", got["new.txt"])
	}
}

func TestApplyUnifiedDiffToTarball_RejectsUnsafePaths(t *testing.T) {
	base := buildTestTarGz(t, map[string]string{"a.txt": "ok\n"})
	for _, tc := range []struct {
		name  string
		patch string
	}{
		{
			name:  "traversal",
			patch: "diff --git a/../evil b/../evil\n--- /dev/null\n+++ b/../evil\n@@ -0,0 +1 @@\n+x\n",
		},
		{
			name:  "git metadata",
			patch: "diff --git a/.git/HEAD b/.git/HEAD\n--- a/.git/HEAD\n+++ b/.git/HEAD\n@@ -1 +1 @@\n-a\n+b\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ApplyUnifiedDiffToTarball(base, []byte(tc.patch)); err == nil {
				t.Fatalf("expected %s patch to be rejected", tc.name)
			}
		})
	}
}

func TestGCSStore_MintPatchedTarballDownloadURL(t *testing.T) {
	base := buildTestTarGz(t, map[string]string{
		"main.go": "package main\n\nfunc main() {}\n",
	})
	goodPatch := []byte("diff --git a/main.go b/main.go\n--- a/main.go\n+++ b/main.go\n@@ -1,3 +1,3 @@\n package main\n \n-func main() {}\n+func main() { println(1) }\n")
	sum := sha256.Sum256(goodPatch)
	goodDigest := hex.EncodeToString(sum[:])

	var (
		mu      sync.Mutex
		objects = make(map[string][]byte)
	)
	objects["pfx/runs/r1/patch.diff"] = goodPatch

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/upload/storage/v1/b/test-bkt/o"):
			key := r.URL.Query().Get("name")
			data, _ := io.ReadAll(r.Body)
			mu.Lock()
			objects[key] = data
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/storage/v1/b/test-bkt/o/"):
			key := strings.TrimPrefix(r.URL.Path, "/storage/v1/b/test-bkt/o/")
			mu.Lock()
			_, ok := objects[key]
			mu.Unlock()
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/test-bkt/"):
			key := strings.TrimPrefix(r.URL.Path, "/test-bkt/")
			mu.Lock()
			data, ok := objects[key]
			mu.Unlock()
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(data)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	store, err := NewGCSStore(GCSConfig{
		Bucket:              "test-bkt",
		Prefix:              "pfx",
		BaseURL:             srv.URL,
		ServiceAccountEmail: "svc@test.iam.gserviceaccount.com",
		TokenProvider:       func(context.Context) (string, error) { return "tok", nil },
		SignBytes:           func(_ context.Context, _ []byte) ([]byte, error) { return []byte("sig"), nil },
		StageTarball:        func(context.Context, string, string, string) ([]byte, error) { return base, nil },
	})
	if err != nil {
		t.Fatal(err)
	}

	urlStr, err := store.MintPatchedTarballDownloadURL(t.Context(), "r1", "org/repo", "sha1", "pfx/runs/r1/patch.diff", goodDigest)
	if err != nil {
		t.Fatalf("MintPatchedTarballDownloadURL failed: %v", err)
	}
	if !strings.Contains(urlStr, "sha1-p"+goodDigest[:16]+".tar.gz") {
		t.Fatalf("expected content-addressed patched tarball key in %q", urlStr)
	}

	// Verify uploaded tarball contains applied patch.
	mu.Lock()
	uploaded := objects["pfx/tarballs/r1/sha1-p"+goodDigest[:16]+".tar.gz"]
	mu.Unlock()
	if got := readTestTarGz(t, uploaded)["main.go"]; !strings.Contains(got, "println(1)") {
		t.Fatalf("expected patched main.go in staged tarball, got %q", got)
	}

	// SHA mismatch must fail closed.
	if _, err := store.MintPatchedTarballDownloadURL(t.Context(), "r1", "org/repo", "sha1", "pfx/runs/r1/patch.diff", strings.Repeat("0", 64)); err == nil {
		t.Fatal("expected SHA-256 mismatch to fail closed")
	}

	// Diff rule violation (// nolint) must fail closed.
	badPatch := []byte("diff --git a/main.go b/main.go\n--- a/main.go\n+++ b/main.go\n@@ -1,3 +1,3 @@\n package main\n \n-func main() {}\n+func main() {} // nolint:all\n")
	badSum := sha256.Sum256(badPatch)
	objects["pfx/runs/r1/bad.diff"] = badPatch
	if _, err := store.MintPatchedTarballDownloadURL(t.Context(), "r1", "org/repo", "sha1", "pfx/runs/r1/bad.diff", hex.EncodeToString(badSum[:])); err == nil {
		t.Fatal("expected diff rule violation to fail closed")
	}
}
