package storage

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/inspector"
)

const (
	defaultURLTTL         = 15 * time.Minute
	defaultMaxUploadBytes = 16 << 20
)

// Config configures a local filesystem-backed signed object store and HTTP server.
type Config struct {
	BaseURL        string
	RootDir        string
	SigningSecret  string
	URLTTL         time.Duration
	MaxUploadBytes int64
	Now            func() time.Time
	HTTPClient     *http.Client
	StageTarball   TarballStager
}

// SignedLocalStore implements converge.ObjectStore, inspector.PatchFetcher, and http.Handler
// with HMAC-SHA256 URLs bound to (HTTP method, path, expiration timestamp).
type SignedLocalStore struct {
	baseURL        string
	rootDir        string
	signingSecret  []byte
	urlTTL         time.Duration
	maxUploadBytes int64
	now            func() time.Time
	client         *http.Client
	stageTarball   TarballStager
}

// NewSignedLocalStore initializes and validates a SignedLocalStore.
func NewSignedLocalStore(cfg Config) (*SignedLocalStore, error) {
	if strings.TrimSpace(cfg.RootDir) == "" {
		return nil, errors.New("storage RootDir is required")
	}
	if strings.TrimSpace(cfg.SigningSecret) == "" {
		return nil, errors.New("storage SigningSecret is required")
	}
	absRoot, err := filepath.Abs(cfg.RootDir)
	if err != nil {
		return nil, fmt.Errorf("resolve RootDir: %w", err)
	}
	if err := os.MkdirAll(absRoot, 0o755); err != nil {
		return nil, fmt.Errorf("create RootDir: %w", err)
	}
	ttl := cfg.URLTTL
	if ttl <= 0 {
		ttl = defaultURLTTL
	}
	maxBytes := cfg.MaxUploadBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxUploadBytes
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	return &SignedLocalStore{
		baseURL:        strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/"),
		rootDir:        absRoot,
		signingSecret:  []byte(cfg.SigningSecret),
		urlTTL:         ttl,
		maxUploadBytes: maxBytes,
		now:            nowFn,
		client:         hc,
		stageTarball:   cfg.StageTarball,
	}, nil
}

// SetBaseURL updates the externally reachable URL prefix (helpful with httptest servers).
func (s *SignedLocalStore) SetBaseURL(baseURL string) {
	s.baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
}

// MintTarballDownloadURL returns a short-lived signed GET URL for the staged source tarball.
func (s *SignedLocalStore) MintTarballDownloadURL(ctx context.Context, runID, repoPath, baseSHA string) (string, error) {
	rID, err := safeSegment(runID)
	if err != nil {
		return "", fmt.Errorf("invalid runID: %w", err)
	}
	sha, err := safeSegment(baseSHA)
	if err != nil {
		return "", fmt.Errorf("invalid baseSHA: %w", err)
	}
	relPath := fmt.Sprintf("/tarballs/%s/%s.tar.gz", rID, sha)
	diskPath := filepath.Join(s.rootDir, "tarballs", rID, sha+".tar.gz")
	if _, err := os.Stat(diskPath); errors.Is(err, os.ErrNotExist) && s.stageTarball != nil {
		data, err := s.stageTarball(ctx, rID, repoPath, sha)
		if err != nil {
			return "", fmt.Errorf("stage tarball: %w", err)
		}
		if err := s.PutTarball(rID, repoPath, sha, data); err != nil {
			return "", fmt.Errorf("persist staged tarball: %w", err)
		}
	}
	return s.signURL(http.MethodGet, relPath)
}

// MintArtifactUploadURLs returns short-lived signed PUT URLs for patch.diff and meta.json.
func (s *SignedLocalStore) MintArtifactUploadURLs(ctx context.Context, runID string) (patchURL, metaURL string, err error) {
	rID, err := safeSegment(runID)
	if err != nil {
		return "", "", fmt.Errorf("invalid runID: %w", err)
	}
	patchURL, err = s.signURL(http.MethodPut, fmt.Sprintf("/artifacts/%s/patch.diff", rID))
	if err != nil {
		return "", "", err
	}
	metaURL, err = s.signURL(http.MethodPut, fmt.Sprintf("/artifacts/%s/meta.json", rID))
	if err != nil {
		return "", "", err
	}
	return patchURL, metaURL, nil
}

// MintCheckpointUploadURL returns a short-lived signed PUT URL for wip.patch checkpoint uploads.
func (s *SignedLocalStore) MintCheckpointUploadURL(_ context.Context, runID string) (string, error) {
	rID, err := safeSegment(runID)
	if err != nil {
		return "", fmt.Errorf("invalid runID: %w", err)
	}
	return s.signURL(http.MethodPut, fmt.Sprintf("/artifacts/%s/wip.patch", rID))
}

// MintArtifactDownloadURL returns a short-lived signed GET URL for an uploaded artifact.
func (s *SignedLocalStore) MintArtifactDownloadURL(runID, name string) (string, error) {
	rID, err := safeSegment(runID)
	if err != nil {
		return "", fmt.Errorf("invalid runID: %w", err)
	}
	if name != "patch.diff" && name != "meta.json" && name != "wip.patch" && name != "patch-cumulative.diff" {
		return "", fmt.Errorf("unsupported artifact name %q", name)
	}
	return s.signURL(http.MethodGet, fmt.Sprintf("/artifacts/%s/%s", rID, name))
}

// PutTarball atomically stores sanitized source archive bytes under RootDir.
func (s *SignedLocalStore) PutTarball(runID, repoPath, baseSHA string, data []byte) error {
	rID, err := safeSegment(runID)
	if err != nil {
		return fmt.Errorf("invalid runID: %w", err)
	}
	sha, err := safeSegment(baseSHA)
	if err != nil {
		return fmt.Errorf("invalid baseSHA: %w", err)
	}
	dst := filepath.Join(s.rootDir, "tarballs", rID, sha+".tar.gz")
	return writeFileAtomic(dst, data)
}

// FetchPatch implements inspector.PatchFetcher for both HTTP signed URLs and RootDir-scoped files.
func (s *SignedLocalStore) FetchPatch(ctx context.Context, uri string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = s.maxUploadBytes
	}
	trimmed := strings.TrimSpace(uri)
	if strings.HasPrefix(trimmed, "http://") || strings.HasPrefix(trimmed, "https://") {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, trimmed, nil)
		if err != nil {
			return nil, fmt.Errorf("build patch download request: %w", err)
		}
		resp, err := s.client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("download patch: %w", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("download patch HTTP %d", resp.StatusCode)
		}
		return readBoundedPatch(resp.Body, maxBytes)
	}

	rel := trimmed
	if strings.HasPrefix(rel, "file://") {
		u, err := url.Parse(rel)
		if err != nil {
			return nil, fmt.Errorf("parse file URI: %w", err)
		}
		rel = u.Path
	}
	rel = strings.TrimPrefix(rel, "/")
	fullPath := filepath.Clean(filepath.Join(s.rootDir, rel))
	if !isWithinDir(s.rootDir, fullPath) {
		return nil, errors.New("patch URI escapes storage RootDir")
	}
	f, err := os.Open(fullPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return readBoundedPatch(f, maxBytes)
}

func readBoundedPatch(r io.Reader, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, inspector.ErrPatchTooLarge
	}
	return data, nil
}

// ServeHTTP verifies signed URLs, blocks traversal, enforces upload caps, and reads/writes files.
func (s *SignedLocalStore) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if hasTraversal(req.URL.Path) || hasTraversal(req.URL.EscapedPath()) {
		http.Error(w, "invalid path", http.StatusBadRequest)
		return
	}
	cleanPath := path.Clean("/" + strings.TrimPrefix(req.URL.Path, "/"))
	diskPath, allowedMethod, err := s.resolveDiskPath(cleanPath, req.Method)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if allowedMethod == "" {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.verifyRequest(req.Method, cleanPath, req.URL.Query()) {
		http.Error(w, "invalid or expired signature", http.StatusUnauthorized)
		return
	}

	switch req.Method {
	case http.MethodGet:
		data, err := os.ReadFile(diskPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			http.Error(w, "read failed", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)

	case http.MethodPut:
		req.Body = http.MaxBytesReader(w, req.Body, s.maxUploadBytes)
		data, err := io.ReadAll(req.Body)
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				http.Error(w, "upload too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "read upload failed", http.StatusBadRequest)
			return
		}
		if err := writeFileAtomic(diskPath, data); err != nil {
			http.Error(w, "persist upload failed", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusCreated)
	}
}

func (s *SignedLocalStore) resolveDiskPath(cleanPath, method string) (diskPath string, allowedMethod string, err error) {
	parts := strings.Split(strings.TrimPrefix(cleanPath, "/"), "/")
	if len(parts) != 3 {
		return "", "", errors.New("unsupported object path")
	}
	kind, runID, file := parts[0], parts[1], parts[2]
	if _, err := safeSegment(runID); err != nil {
		return "", "", err
	}
	switch kind {
	case "tarballs":
		if !strings.HasSuffix(file, ".tar.gz") || len(file) <= len(".tar.gz") {
			return "", "", errors.New("invalid tarball object name")
		}
		if _, err := safeSegment(strings.TrimSuffix(file, ".tar.gz")); err != nil {
			return "", "", err
		}
		if method != http.MethodGet {
			return "", "", nil
		}
	case "artifacts":
		if file != "patch.diff" && file != "meta.json" && file != "wip.patch" && file != "patch-cumulative.diff" {
			return "", "", errors.New("unsupported artifact object")
		}
		if method != http.MethodGet && method != http.MethodPut {
			return "", "", nil
		}
	default:
		return "", "", errors.New("unsupported bucket prefix")
	}

	fullPath := filepath.Clean(filepath.Join(s.rootDir, kind, runID, file))
	if !isWithinDir(s.rootDir, fullPath) {
		return "", "", errors.New("path escapes storage root")
	}
	return fullPath, method, nil
}

func (s *SignedLocalStore) signURL(method, cleanPath string) (string, error) {
	exp := s.now().Add(s.urlTTL).Unix()
	sig := computeMAC(s.signingSecret, method, cleanPath, exp)
	q := url.Values{}
	q.Set("exp", strconv.FormatInt(exp, 10))
	q.Set("sig", sig)
	if s.baseURL == "" {
		return cleanPath + "?" + q.Encode(), nil
	}
	return s.baseURL + cleanPath + "?" + q.Encode(), nil
}

func (s *SignedLocalStore) verifyRequest(method, cleanPath string, q url.Values) bool {
	expStr := q.Get("exp")
	sigHex := q.Get("sig")
	if expStr == "" || sigHex == "" {
		return false
	}
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil {
		return false
	}
	if s.now().Unix() > exp {
		return false
	}
	gotSig, err := hex.DecodeString(sigHex)
	if err != nil || len(gotSig) != sha256.Size {
		return false
	}
	wantSigHex := computeMAC(s.signingSecret, method, cleanPath, exp)
	wantSig, _ := hex.DecodeString(wantSigHex)
	return subtle.ConstantTimeCompare(gotSig, wantSig) == 1
}

func computeMAC(secret []byte, method, cleanPath string, exp int64) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = fmt.Fprintf(mac, "%s\n%s\n%d", method, cleanPath, exp)
	return hex.EncodeToString(mac.Sum(nil))
}

func safeSegment(seg string) (string, error) {
	s := strings.TrimSpace(seg)
	if s == "" || s == "." || s == ".." || strings.ContainsAny(s, `/\`) {
		return "", fmt.Errorf("unsafe path segment %q", seg)
	}
	return s, nil
}

func hasTraversal(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func isWithinDir(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func writeFileAtomic(dst string, data []byte) error {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}
