package sandbox

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/storage"
)

func buildTarGz(t *testing.T, entries []struct {
	name     string
	typeflag byte
	body     string
	linkname string
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     0o644,
			Size:     int64(len(e.body)),
			Typeflag: tf,
			Linkname: e.linkname,
		}
		if tf == tar.TypeDir {
			hdr.Mode = 0o755
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if len(e.body) > 0 && tf == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestScrubbedEnv(t *testing.T) {
	base := []string{
		"PATH=/usr/bin:/bin",
		"HOME=/tmp/home",
		"GITHUB_TOKEN=ghp_secret",
		"GITLAB_TOKEN=glpat_secret",
		"OPENAI_API_KEY=sk-secret",
		"MY_CUSTOM_PASSWORD=pw",
		"AWS_SECRET_ACCESS_KEY=aws-secret",
		"GIT_ASKPASS=/bin/false",
		"CONVERGE_STORAGE_SECRET=hmac-secret",
	}
	env := ScrubbedEnv(base, map[string]string{
		"CONVERGE_EGRESS_TOKEN": "opaque-nonce-1",
		"CONVERGE_RUN_ID":       "run-99",
	})
	joined := strings.Join(env, "\n")
	for _, banned := range []string{"ghp_secret", "glpat_secret", "sk-secret", "pw", "aws-secret", "hmac-secret", "GIT_ASKPASS"} {
		if strings.Contains(joined, banned) {
			t.Fatalf("scrubbed env leaked sensitive value %q:\n%s", banned, joined)
		}
	}
	if !strings.Contains(joined, "PATH=/usr/bin:/bin") || !strings.Contains(joined, "CONVERGE_EGRESS_TOKEN=opaque-nonce-1") {
		t.Fatalf("expected PATH and egress nonce preserved:\n%s", joined)
	}
}

func TestExtractTarGzSafe_SecurityGuards(t *testing.T) {
	tests := []struct {
		name    string
		archive []byte
		max     int64
		wantErr error
	}{
		{
			name: "rejects path traversal",
			archive: buildTarGz(t, []struct {
				name     string
				typeflag byte
				body     string
				linkname string
			}{{name: "../escape.txt", body: "bad"}}),
			max:     1024,
			wantErr: ErrArchiveUnsafe,
		},
		{
			name: "rejects absolute path",
			archive: buildTarGz(t, []struct {
				name     string
				typeflag byte
				body     string
				linkname string
			}{{name: "/etc/passwd", body: "bad"}}),
			max:     1024,
			wantErr: ErrArchiveUnsafe,
		},
		{
			name: "rejects symlink",
			archive: buildTarGz(t, []struct {
				name     string
				typeflag byte
				body     string
				linkname string
			}{{name: "link", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"}}),
			max:     1024,
			wantErr: ErrArchiveUnsafe,
		},
		{
			name: "rejects uncompressed size limit",
			archive: buildTarGz(t, []struct {
				name     string
				typeflag byte
				body     string
				linkname string
			}{{name: "big.txt", body: strings.Repeat("a", 128)}}),
			max:     32,
			wantErr: ErrArchiveTooLarge,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ExtractTarGzSafe(bytes.NewReader(tc.archive), t.TempDir(), tc.max)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got err=%v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestCommandSandboxExecutor_EndToEnd(t *testing.T) {
	store, err := storage.NewSignedLocalStore(storage.Config{
		RootDir:       t.TempDir(),
		SigningSecret: "test-hmac-secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(store)
	defer srv.Close()
	store.SetBaseURL(srv.URL)

	ctx := t.Context()
	tarBytes := buildTarGz(t, []struct {
		name     string
		typeflag byte
		body     string
		linkname string
	}{
		{name: "hello.txt", body: "before\n"},
	})
	if err := store.PutTarball("run-sb-1", "team/app", "base1", tarBytes); err != nil {
		t.Fatal(err)
	}
	dlURL, err := store.MintTarballDownloadURL(ctx, "run-sb-1", "team/app", "base1")
	if err != nil {
		t.Fatal(err)
	}
	putPatch, putMeta, err := store.MintArtifactUploadURLs(ctx, "run-sb-1")
	if err != nil {
		t.Fatal(err)
	}

	t.Setenv("GITHUB_TOKEN", "must-not-reach-sandbox")
	t.Setenv("OPENAI_API_KEY", "must-not-reach-sandbox")

	exec := NewCommandSandboxExecutor(CommandSandboxConfig{
		EgressBaseURL: "https://egress.example.invalid",
		NonceLookup: func(runID string) (string, bool) {
			return "nonce-" + runID, true
		},
	})

	// Fail closed if host secret reaches child env; otherwise update hello.txt.
	cmdStr := `if env | grep -q 'must-not-reach-sandbox'; then exit 42; fi; printf 'after\n' > hello.txt`
	res, err := exec.Execute(ctx, converge.SandboxRequest{
		RunID:          "run-sb-1",
		RepoPath:       "team/app",
		BaseSHA:        "base1",
		TarballURL:     dlURL,
		UploadPatchURL: putPatch,
		UploadMetaURL:  putMeta,
		CodemodOnly:    true,
		Command:        cmdStr,
	})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if res.ExitCode != 0 || res.PatchURI != "artifacts/run-sb-1/patch.diff" || res.MetaURI != "artifacts/run-sb-1/meta.json" || len(res.PatchSHA256) != 64 {
		t.Fatalf("unexpected sandbox result: %+v", res)
	}

	patchBytes, err := store.FetchPatch(ctx, res.PatchURI, 1024*1024)
	if err != nil {
		t.Fatalf("FetchPatch failed: %v", err)
	}
	wantSum := sha256.Sum256(patchBytes)
	if res.PatchSHA256 != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("PatchSHA256 = %q, want %x", res.PatchSHA256, wantSum)
	}
	if !strings.Contains(string(patchBytes), "-before") || !strings.Contains(string(patchBytes), "+after") {
		t.Fatalf("unexpected uploaded patch:\n%s", string(patchBytes))
	}

	getMetaURL, err := store.MintArtifactDownloadURL("run-sb-1", "meta.json")
	if err != nil {
		t.Fatal(err)
	}
	metaRaw, err := store.FetchPatch(ctx, getMetaURL, 1024*1024)
	if err != nil || !strings.Contains(string(metaRaw), `"run-sb-1"`) {
		t.Fatalf("unexpected meta.json: %q err=%v", string(metaRaw), err)
	}
}

func TestRemoteSandboxExecutor(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/sandboxes/execute" || r.Header.Get("Authorization") != "Bearer runner-tok" {
			http.Error(w, "bad request", http.StatusUnauthorized)
			return
		}
		var payload struct {
			PushMode string                  `json:"pushMode"`
			Request  converge.SandboxRequest `json:"request"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if payload.PushMode != "none" {
			http.Error(w, "pushMode must be none", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(converge.SandboxResult{
			ExitCode: 0,
			PatchURI: "artifacts/" + payload.Request.RunID + "/patch.diff",
		})
	}))
	defer srv.Close()

	if _, err := NewRemoteSandboxExecutor(RemoteSandboxConfig{Endpoint: "not-a-url"}); err == nil {
		t.Fatal("expected invalid endpoint error")
	}

	rem, err := NewRemoteSandboxExecutor(RemoteSandboxConfig{
		Endpoint:    srv.URL,
		BearerToken: "runner-tok",
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := rem.Execute(t.Context(), converge.SandboxRequest{RunID: "r-rem-1"})
	if err != nil || res.PatchURI != "artifacts/r-rem-1/patch.diff" {
		t.Fatalf("unexpected remote result=%+v err=%v", res, err)
	}

	// Verify server error propagation
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusBadGateway)
	}))
	defer errSrv.Close()
	badRem, _ := NewRemoteSandboxExecutor(RemoteSandboxConfig{Endpoint: errSrv.URL})
	if _, err := badRem.Execute(t.Context(), converge.SandboxRequest{RunID: "r-fail"}); err == nil {
		t.Fatal("expected error from HTTP 502 remote sandbox")
	}
	_ = io.Discard
}

func TestCommandSandboxExecutor_PrefersCanonicalArtifactRefs(t *testing.T) {
	store, err := storage.NewSignedLocalStore(storage.Config{
		RootDir:       t.TempDir(),
		SigningSecret: "sandbox-ref-secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(store)
	defer srv.Close()
	store.SetBaseURL(srv.URL)

	ctx := t.Context()
	tarBytes := buildTarGz(t, []struct {
		name     string
		typeflag byte
		body     string
		linkname string
	}{
		{name: "hello.txt", body: "before\n"},
	})
	if err := store.PutTarball("run-ref-1", "team/app", "base1", tarBytes); err != nil {
		t.Fatal(err)
	}
	dlURL, err := store.MintTarballDownloadURL(ctx, "run-ref-1", "team/app", "base1")
	if err != nil {
		t.Fatal(err)
	}
	putPatch, putMeta, err := store.MintArtifactUploadURLs(ctx, "run-ref-1")
	if err != nil {
		t.Fatal(err)
	}
	exec := NewCommandSandboxExecutor(CommandSandboxConfig{
		EgressBaseURL: "https://egress.example.invalid",
		NonceLookup:   func(runID string) (string, bool) { return "nonce-" + runID, true },
	})
	res, err := exec.Execute(ctx, converge.SandboxRequest{
		RunID:          "run-ref-1",
		RepoPath:       "team/app",
		BaseSHA:        "base1",
		TarballURL:     dlURL,
		UploadPatchURL: putPatch,
		UploadMetaURL:  putMeta,
		UploadPatchRef: "factory/runs/run-ref-1/patch.diff",
		UploadMetaRef:  "factory/runs/run-ref-1/meta.json",
		CodemodOnly:    true,
		Command:        `printf 'after\n' > hello.txt`,
	})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if res.PatchURI != "factory/runs/run-ref-1/patch.diff" || res.MetaURI != "factory/runs/run-ref-1/meta.json" {
		t.Fatalf("expected canonical refs, got PatchURI=%q MetaURI=%q", res.PatchURI, res.MetaURI)
	}
}
