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
)

func buildCheckpointTestTarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for name, body := range files {
		hdr := &tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body))}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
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

func readTarGzFile(t *testing.T, gz []byte, wantName string) string {
	t.Helper()
	gr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gr.Close() }()
	tr := tar.NewReader(gr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			t.Fatalf("file %q not found in tarball", wantName)
		}
		if err != nil {
			t.Fatal(err)
		}
		if hdr.Name == wantName {
			b, err := io.ReadAll(tr)
			if err != nil {
				t.Fatal(err)
			}
			return string(b)
		}
	}
}

func TestSignedLocalStore_MintCheckpointUploadURL(t *testing.T) {
	store, err := NewSignedLocalStore(Config{
		RootDir:       t.TempDir(),
		BaseURL:       "http://127.0.0.1:8080",
		SigningSecret: "test-signing-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	u, err := store.MintCheckpointUploadURL(t.Context(), "run-42-g2")
	if err != nil {
		t.Fatalf("MintCheckpointUploadURL: %v", err)
	}
	if !strings.Contains(u, "/artifacts/run-42-g2/wip.patch?") {
		t.Fatalf("unexpected checkpoint URL: %q", u)
	}
	if _, err := store.MintCheckpointUploadURL(t.Context(), "../evil"); err == nil {
		t.Fatal("expected error for invalid runID")
	}
}

func TestSignedLocalStore_CheckpointUploadAndStageRoundTrip(t *testing.T) {
	baseGz := buildCheckpointTestTarGz(t, map[string]string{"hello.txt": "line1\n"})
	patch := []byte("diff --git a/hello.txt b/hello.txt\n--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1,2 @@\n line1\n+line2\n")
	sum := sha256.Sum256(patch)
	patchSHA := hex.EncodeToString(sum[:])

	store, err := NewSignedLocalStore(Config{
		RootDir:       t.TempDir(),
		BaseURL:       "http://127.0.0.1:0",
		SigningSecret: "test-signing-key",
		StageTarball: func(_ context.Context, _, _, _ string) ([]byte, error) {
			return baseGz, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(store)
	defer srv.Close()
	store.SetBaseURL(srv.URL)

	putURL, err := store.MintCheckpointUploadURL(t.Context(), "run-99")
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, putURL, bytes.NewReader(patch))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT wip.patch status = %d, want 201", resp.StatusCode)
	}

	tarURL, err := store.MintPatchedTarballDownloadURL(t.Context(), "run-99", "org/repo", "base123", "/artifacts/run-99/wip.patch", patchSHA)
	if err != nil {
		t.Fatalf("MintPatchedTarballDownloadURL: %v", err)
	}
	getResp, err := srv.Client().Get(tarURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = getResp.Body.Close() }()
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET patched tarball status = %d, want 200", getResp.StatusCode)
	}
	gotGz, err := io.ReadAll(getResp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if got := readTarGzFile(t, gotGz, "hello.txt"); got != "line1\nline2\n" {
		t.Fatalf("patched hello.txt = %q, want %q", got, "line1\nline2\n")
	}
}

func TestS3Store_MintPatchedTarballDownloadURL(t *testing.T) {
	baseGz := buildCheckpointTestTarGz(t, map[string]string{"hello.txt": "line1\n"})
	patch := []byte("diff --git a/hello.txt b/hello.txt\n--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1,2 @@\n line1\n+line2\n")
	sum := sha256.Sum256(patch)
	patchSHA := hex.EncodeToString(sum[:])

	var (
		mu      sync.Mutex
		objects = map[string][]byte{
			"/test-bucket/runs/run-s3/wip.patch": patch,
		}
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodHead:
			if _, ok := objects[r.URL.Path]; !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			data, ok := objects[r.URL.Path]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data)
		case http.MethodPut:
			data, _ := io.ReadAll(r.Body)
			objects[r.URL.Path] = data
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	store, err := NewS3Store(S3Config{
		Endpoint:        srv.URL,
		Bucket:          "test-bucket",
		AccessKeyID:     "AKIAEXAMPLE",
		SecretAccessKey: "secret",
		HTTPClient:      srv.Client(),
		StageTarball: func(_ context.Context, _, _, _ string) ([]byte, error) {
			return baseGz, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	tarURL, err := store.MintPatchedTarballDownloadURL(t.Context(), "run-s3", "org/repo", "base123", "runs/run-s3/wip.patch", patchSHA)
	if err != nil {
		t.Fatalf("S3 MintPatchedTarballDownloadURL: %v", err)
	}
	if !strings.Contains(tarURL, "X-Amz-Signature=") {
		t.Fatalf("expected SigV4 signed GET URL, got %q", tarURL)
	}
	resp, err := srv.Client().Get(tarURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET S3 patched tarball status = %d, want 200", resp.StatusCode)
	}
	gotGz, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if got := readTarGzFile(t, gotGz, "hello.txt"); got != "line1\nline2\n" {
		t.Fatalf("S3 patched hello.txt = %q, want %q", got, "line1\nline2\n")
	}
}
