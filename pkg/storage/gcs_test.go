package storage

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/inspector"
)

func TestGCSStore_WorkloadIdentitySignBlobLifecycleAndSweep(t *testing.T) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	const saEmail = "converge-worker@example-project.iam.gserviceaccount.com"
	now := time.Date(2026, 12, 12, 2, 0, 0, 0, time.UTC)

	iamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer wif-gcs-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, ":signBlob") {
			http.NotFound(w, r)
			return
		}
		var req struct {
			Payload string `json:"payload"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		raw, err := base64.StdEncoding.DecodeString(req.Payload)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		sum := sha256.Sum256(raw)
		sig, err := rsa.SignPKCS1v15(rand.Reader, privKey, crypto.SHA256, sum[:])
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"keyId":      "key-1",
			"signedBlob": base64.StdEncoding.EncodeToString(sig),
		})
	}))
	defer iamSrv.Close()

	var (
		mu      sync.Mutex
		objects = map[string]struct {
			data    []byte
			updated time.Time
		}{
			"factory/tarballs/old-run/abc.tar.gz":   {data: []byte("old"), updated: now.Add(-48 * time.Hour)},
			"factory/tarballs/fresh-run/def.tar.gz": {data: []byte("fresh"), updated: now.Add(-1 * time.Hour)},
		}
	)

	gcsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/upload/storage/v1/b/staging-bucket/o":
			if r.Header.Get("Authorization") != "Bearer wif-gcs-tok" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			name := r.URL.Query().Get("name")
			data, _ := io.ReadAll(r.Body)
			mu.Lock()
			objects[name] = struct {
				data    []byte
				updated time.Time
			}{data: data, updated: now}
			mu.Unlock()
			w.WriteHeader(http.StatusOK)

		case r.Method == http.MethodGet && r.URL.Path == "/storage/v1/b/staging-bucket/o":
			var items []gcsListItem
			mu.Lock()
			for name, obj := range objects {
				if strings.HasPrefix(name, r.URL.Query().Get("prefix")) {
					items = append(items, gcsListItem{Name: name, Updated: obj.updated.Format(time.RFC3339Nano)})
				}
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"items": items})

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/storage/v1/b/staging-bucket/o/"):
			name := strings.TrimPrefix(r.URL.Path, "/storage/v1/b/staging-bucket/o/")
			mu.Lock()
			_, ok := objects[name]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)

		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/storage/v1/b/staging-bucket/o/"):
			name := strings.TrimPrefix(r.URL.Path, "/storage/v1/b/staging-bucket/o/")
			mu.Lock()
			delete(objects, name)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/staging-bucket/"):
			if r.URL.Query().Get("X-Goog-Algorithm") != "GOOG4-RSA-SHA256" || r.URL.Query().Get("X-Goog-Signature") == "" {
				http.Error(w, "missing v4 signature", http.StatusForbidden)
				return
			}
			key := strings.TrimPrefix(r.URL.Path, "/staging-bucket/")
			mu.Lock()
			obj, ok := objects[key]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(obj.data)

		default:
			http.NotFound(w, r)
		}
	}))
	defer gcsSrv.Close()

	store, err := NewGCSStore(GCSConfig{
		Bucket:              "staging-bucket",
		Prefix:              "factory",
		BaseURL:             gcsSrv.URL,
		IAMBaseURL:          iamSrv.URL,
		ServiceAccountEmail: saEmail,
		URLTTL:              15 * time.Minute,
		TokenProvider: func(context.Context) (string, error) {
			return "wif-gcs-tok", nil
		},
		StageTarball: func(_ context.Context, _, _, _ string) ([]byte, error) {
			return []byte("tarball-gz-bytes"), nil
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	tarURL, err := store.MintTarballDownloadURL(t.Context(), "run-1", "acme/platform/directory-service", "sha123")
	if err != nil {
		t.Fatalf("MintTarballDownloadURL failed: %v", err)
	}
	verifyV4Signature(t, privKey, http.MethodGet, tarURL)

	patchURL, metaURL, err := store.MintArtifactUploadURLs(t.Context(), "run-1")
	if err != nil {
		t.Fatalf("MintArtifactUploadURLs failed: %v", err)
	}
	verifyV4Signature(t, privKey, http.MethodPut, patchURL)
	verifyV4Signature(t, privKey, http.MethodPut, metaURL)

	mu.Lock()
	objects["factory/runs/run-1/patch.diff"] = struct {
		data    []byte
		updated time.Time
	}{data: []byte("diff --git a/a b/a\n"), updated: now}
	mu.Unlock()

	gotPatch, err := store.FetchPatch(t.Context(), "factory/runs/run-1/patch.diff", 1024)
	if err != nil || string(gotPatch) != "diff --git a/a b/a\n" {
		t.Fatalf("FetchPatch failed: got=%q err=%v", string(gotPatch), err)
	}
	if _, err := store.FetchPatch(t.Context(), "factory/runs/run-1/patch.diff", 4); !errors.Is(err, inspector.ErrPatchTooLarge) {
		t.Fatalf("expected ErrPatchTooLarge, got %v", err)
	}

	sweepRes, err := store.SweepExpiredObjects(t.Context(), activities.JanitorSweepRequest{MaxAge: 24 * time.Hour})
	if err != nil {
		t.Fatalf("SweepExpiredObjects failed: %v", err)
	}
	if sweepRes.Cleaned != 1 {
		t.Fatalf("expected 1 swept object, got %+v", sweepRes)
	}
	mu.Lock()
	_, oldExists := objects["factory/tarballs/old-run/abc.tar.gz"]
	_, freshExists := objects["factory/tarballs/fresh-run/def.tar.gz"]
	mu.Unlock()
	if oldExists || !freshExists {
		t.Fatalf("expected old-run deleted and fresh-run preserved, old=%v fresh=%v", oldExists, freshExists)
	}
}

func verifyV4Signature(t *testing.T, priv *rsa.PrivateKey, method, signedURL string) {
	t.Helper()
	u, err := url.Parse(signedURL)
	if err != nil {
		t.Fatalf("parse signed URL: %v", err)
	}
	q := u.Query()
	sigHex := q.Get("X-Goog-Signature")
	if sigHex == "" {
		t.Fatalf("missing X-Goog-Signature in %s", signedURL)
	}
	sigBytes, err := hex.DecodeString(sigHex)
	if err != nil {
		t.Fatalf("decode signature hex: %v", err)
	}

	credParts := strings.SplitN(q.Get("X-Goog-Credential"), "/", 2)
	if len(credParts) != 2 {
		t.Fatalf("unexpected X-Goog-Credential %q", q.Get("X-Goog-Credential"))
	}
	params := []gcsKVParam{
		{key: "X-Goog-Algorithm", value: q.Get("X-Goog-Algorithm")},
		{key: "X-Goog-Credential", value: q.Get("X-Goog-Credential")},
		{key: "X-Goog-Date", value: q.Get("X-Goog-Date")},
		{key: "X-Goog-Expires", value: q.Get("X-Goog-Expires")},
		{key: "X-Goog-SignedHeaders", value: q.Get("X-Goog-SignedHeaders")},
	}
	canonicalReq := strings.Join([]string{
		method,
		u.EscapedPath(),
		encodeGCSCanonicalQuery(params),
		"host:" + u.Host,
		"",
		"host",
		"UNSIGNED-PAYLOAD",
	}, "\n")
	reqDigest := sha256.Sum256([]byte(canonicalReq))
	stringToSign := strings.Join([]string{
		"GOOG4-RSA-SHA256",
		q.Get("X-Goog-Date"),
		credParts[1],
		hex.EncodeToString(reqDigest[:]),
	}, "\n")
	stsDigest := sha256.Sum256([]byte(stringToSign))
	if err := rsa.VerifyPKCS1v15(&priv.PublicKey, crypto.SHA256, stsDigest[:], sigBytes); err != nil {
		t.Fatalf("GCS V4 RSA signature verification failed for %s: %v", signedURL, err)
	}
}

func TestGCSStore_StagingProxyURLs(t *testing.T) {
	// Invalid configurations must fail closed at construction time.
	for _, tc := range []struct {
		name string
		cfg  GCSConfig
	}{
		{
			name: "missing nonce provider",
			cfg:  GCSConfig{Bucket: "bkt", StagingProxyBaseURL: "http://proxy:8080/staging"},
		},
		{
			name: "userinfo rejected",
			cfg: GCSConfig{
				Bucket:              "bkt",
				StagingProxyBaseURL: "http://user:pass@proxy:8080/staging",
				StagingNonceForRun:  func(string) (string, bool) { return "cvg2.r.1.9.aa", true },
			},
		},
		{
			name: "query string rejected",
			cfg: GCSConfig{
				Bucket:              "bkt",
				StagingProxyBaseURL: "http://proxy:8080/staging?foo=bar",
				StagingNonceForRun:  func(string) (string, bool) { return "cvg2.r.1.9.aa", true },
			},
		},
		{
			name: "non-http scheme rejected",
			cfg: GCSConfig{
				Bucket:              "bkt",
				StagingProxyBaseURL: "ftp://proxy:8080/staging",
				StagingNonceForRun:  func(string) (string, bool) { return "cvg2.r.1.9.aa", true },
			},
		},
		{
			name: "single slash rejected",
			cfg: GCSConfig{
				Bucket:              "bkt",
				StagingProxyBaseURL: "/",
				StagingNonceForRun:  func(string) (string, bool) { return "cvg2.r.1.9.aa", true },
			},
		},
		{
			name: "multiple slashes rejected",
			cfg: GCSConfig{
				Bucket:              "bkt",
				StagingProxyBaseURL: "///",
				StagingNonceForRun:  func(string) (string, bool) { return "cvg2.r.1.9.aa", true },
			},
		},
		{
			name: "empty query delimiter rejected",
			cfg: GCSConfig{
				Bucket:              "bkt",
				StagingProxyBaseURL: "https://proxy.example/staging?",
				StagingNonceForRun:  func(string) (string, bool) { return "cvg2.r.1.9.aa", true },
			},
		},
		{
			name: "empty fragment delimiter rejected",
			cfg: GCSConfig{
				Bucket:              "bkt",
				StagingProxyBaseURL: "https://proxy.example/staging#",
				StagingNonceForRun:  func(string) (string, bool) { return "cvg2.r.1.9.aa", true },
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewGCSStore(tc.cfg); err == nil {
				t.Fatalf("expected NewGCSStore error for %s", tc.name)
			}
		})
	}

	signCalled := false
	nonce := "cvg2.run-1.1.1999999999.deadbeef"
	nonceFn := func(runID string) (string, bool) {
		if runID != "run-1" {
			return "", false
		}
		return nonce, true
	}
	store, err := NewGCSStore(GCSConfig{
		Bucket:              "example-factory-staging-bucket",
		Prefix:              "factory",
		StagingProxyBaseURL: "http://factory-iap-forwarder.factory-system.svc.cluster.local:8080/staging/",
		StagingNonceForRun:  func(runID string) (string, bool) { return nonceFn(runID) },
		SignBytes: func(context.Context, []byte) ([]byte, error) {
			signCalled = true
			return nil, errors.New("SignBytes must not be called when StagingProxyBaseURL is set")
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	const base = "http://factory-iap-forwarder.factory-system.svc.cluster.local:8080/staging/t/"
	tarURL, err := store.MintTarballDownloadURL(t.Context(), "run-1", "org/repo", "abc123")
	if err != nil {
		t.Fatal(err)
	}
	if want := base + nonce + "/tarballs/run-1/abc123.tar.gz"; tarURL != want {
		t.Fatalf("tarURL=%q want=%q", tarURL, want)
	}

	patchURL, metaURL, err := store.MintArtifactUploadURLs(t.Context(), "run-1")
	if err != nil {
		t.Fatal(err)
	}
	if want := base + nonce + "/runs/run-1/patch.diff"; patchURL != want {
		t.Fatalf("patchURL=%q want=%q", patchURL, want)
	}
	if want := base + nonce + "/runs/run-1/meta.json"; metaURL != want {
		t.Fatalf("metaURL=%q want=%q", metaURL, want)
	}

	wipURL, err := store.MintCheckpointUploadURL(t.Context(), "run-1")
	if err != nil {
		t.Fatal(err)
	}
	if want := base + nonce + "/runs/run-1/wip.patch"; wipURL != want {
		t.Fatalf("wipURL=%q want=%q", wipURL, want)
	}

	parentPatch := []byte("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-old\n+new\n")
	parentSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(parentPatch)
	}))
	defer parentSrv.Close()
	sum := sha256.Sum256(parentPatch)
	parentHex := hex.EncodeToString(sum[:])
	patchedURL, err := store.MintPatchedTarballDownloadURL(t.Context(), "run-1", "org/repo", "abc123", parentSrv.URL+"/p.diff", parentHex)
	if err != nil {
		t.Fatal(err)
	}
	if want := base + nonce + "/tarballs/run-1/abc123-p" + parentHex[:16] + ".tar.gz"; patchedURL != want {
		t.Fatalf("patchedURL=%q want=%q", patchedURL, want)
	}

	// Missing or invalid nonce must fail closed and never fall back to presignV4.
	if _, err := store.MintCheckpointUploadURL(t.Context(), "run-missing"); err == nil {
		t.Fatal("expected missing nonce error")
	}
	nonceFn = func(string) (string, bool) { return "bad/../nonce", true }
	if _, err := store.MintCheckpointUploadURL(t.Context(), "run-1"); err == nil {
		t.Fatal("expected invalid nonce error")
	}
	if signCalled {
		t.Fatal("SignBytes must not be called when StagingProxyBaseURL is set")
	}
}

func TestGCSStore_ArtifactObjectRefAndBearerFetchPatchInProxyMode(t *testing.T) {
	parentPatch := []byte("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-old\n+new\n")
	sum := sha256.Sum256(parentPatch)
	parentHex := hex.EncodeToString(sum[:])

	var mu sync.Mutex
	var gotAuth []string
	var gotPaths []string
	gcsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAuth = append(gotAuth, r.Header.Get("Authorization"))
		gotPaths = append(gotPaths, r.URL.RequestURI())
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer test-bearer-tok" {
			http.Error(w, "missing bearer token", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write(parentPatch)
	}))
	defer gcsSrv.Close()

	signCalled := false
	nonce := "cvg2.run-1.1.1999999999.deadbeef"
	store, err := NewGCSStore(GCSConfig{
		Bucket:              "example-factory-staging-bucket",
		Prefix:              "factory",
		BaseURL:             gcsSrv.URL,
		TokenProvider:       func(context.Context) (string, error) { return "test-bearer-tok", nil },
		StagingProxyBaseURL: "http://factory-iap-forwarder.factory-system.svc.cluster.local:8080/staging",
		StagingNonceForRun:  func(runID string) (string, bool) { return nonce, runID == "run-1" },
		SignBytes: func(context.Context, []byte) ([]byte, error) {
			signCalled = true
			return nil, errors.New("SignBytes must not be called in proxy mode")
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ref, err := store.ArtifactObjectRef("run-1-a2-g2", "patch.diff")
	if err != nil || ref != "factory/runs/run-1-a2-g2/patch.diff" {
		t.Fatalf("ArtifactObjectRef = (%q, %v), want factory/runs/run-1-a2-g2/patch.diff", ref, err)
	}
	if _, err := store.ArtifactObjectRef("../x", "patch.diff"); err == nil {
		t.Fatal("expected ArtifactObjectRef to reject unsafe runID")
	}
	if _, err := store.ArtifactObjectRef("run-1", "../secret"); err == nil {
		t.Fatal("expected ArtifactObjectRef to reject unsafe artifact")
	}

	got, err := store.FetchPatch(t.Context(), "factory/runs/run-1/patch.diff", 4096)
	if err != nil || string(got) != string(parentPatch) {
		t.Fatalf("FetchPatch = (%q, %v), want %q", string(got), err, string(parentPatch))
	}

	patchedURL, err := store.MintPatchedTarballDownloadURL(t.Context(), "run-1", "org/repo", "abc123", "factory/runs/run-1/wip.patch", parentHex)
	if err != nil {
		t.Fatalf("MintPatchedTarballDownloadURL failed: %v", err)
	}
	wantURL := "http://factory-iap-forwarder.factory-system.svc.cluster.local:8080/staging/t/" + nonce + "/tarballs/run-1/abc123-p" + parentHex[:16] + ".tar.gz"
	if patchedURL != wantURL {
		t.Fatalf("patchedURL = %q, want %q", patchedURL, wantURL)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(gotPaths) != 2 ||
		gotPaths[0] != "/storage/v1/b/example-factory-staging-bucket/o/factory%2Fruns%2Frun-1%2Fpatch.diff?alt=media" ||
		gotPaths[1] != "/storage/v1/b/example-factory-staging-bucket/o/factory%2Fruns%2Frun-1%2Fwip.patch?alt=media" {
		t.Fatalf("unexpected bearer fetch paths: %+v", gotPaths)
	}
	if len(gotAuth) != 2 || gotAuth[0] != "Bearer test-bearer-tok" || gotAuth[1] != "Bearer test-bearer-tok" {
		t.Fatalf("unexpected auth headers: %+v", gotAuth)
	}
	if signCalled {
		t.Fatal("SignBytes must not be called for bucket-relative refs in proxy mode")
	}
}
