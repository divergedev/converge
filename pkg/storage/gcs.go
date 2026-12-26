package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/cloudauth"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/inspector"
)

const (
	defaultGCSBaseURL = "https://storage.googleapis.com"
	defaultIAMBaseURL = "https://iamcredentials.googleapis.com"
	defaultGCSURLTTL  = 15 * time.Minute
	maxGCSURLTTL      = 7 * 24 * time.Hour
	metadataEmailURL  = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/email"
)

// GCSConfig configures pure-HTTP GCS object staging, janitor sweeps, and Workload Identity
// V4 signed URL generation (GOOG4-RSA-SHA256) with zero static HMAC keys or cloud SDK deps.
type GCSConfig struct {
	Bucket              string
	Prefix              string
	BaseURL             string
	IAMBaseURL          string
	ServiceAccountEmail string
	URLTTL              time.Duration
	HTTPClient          *http.Client
	TokenProvider       cloudauth.TokenProvider
	SignBytes           func(ctx context.Context, payload []byte) ([]byte, error)
	StageTarball        TarballStager
	// StagingProxyBaseURL routes sandbox tarball GETs and artifact PUTs through an
	// authenticated proxy instead of V4 presigned GCS URLs. Plaintext http:// should
	// only be used over a NetworkPolicy-restricted in-cluster hop; otherwise use https://.
	StagingProxyBaseURL string
	// StagingNonceForRun returns the per-run proxy nonce. Upload minters pass the
	// artifact scope ID, which may be attempt-/dispatch-suffixed (e.g. "<runID>-a2-g2").
	StagingNonceForRun  func(runID string) (string, bool)
	Now                 func() time.Time
}

// GCSStore implements converge.ObjectStore, inspector.PatchFetcher, and janitor object sweeping
// backed by GCS JSON APIs and Workload Identity IAM signBlob V4 presigned URLs.
type GCSStore struct {
	bucket              string
	prefix              string
	baseURL             *url.URL
	iamBaseURL          string
	urlTTL              time.Duration
	client              *http.Client
	tokenProvider       cloudauth.TokenProvider
	signBytes           func(ctx context.Context, payload []byte) ([]byte, error)
	stageTarball        TarballStager
	stagingProxyBaseURL string
	stagingNonceForRun  func(runID string) (string, bool)
	now                 func() time.Time

	emailMu sync.Mutex
	saEmail string
}

var (
	_ converge.ObjectStore               = (*GCSStore)(nil)
	_ converge.ArtifactReferenceResolver = (*GCSStore)(nil)
	_ inspector.PatchFetcher             = (*GCSStore)(nil)
)

// NewGCSStore validates cfg and constructs a Workload Identity GCS staging store.
func NewGCSStore(cfg GCSConfig) (*GCSStore, error) {
	bucket := strings.TrimSpace(cfg.Bucket)
	if bucket == "" {
		return nil, errors.New("gcsstore Bucket is required")
	}

	rawBase := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if rawBase == "" {
		rawBase = defaultGCSBaseURL
	}
	baseURL, err := url.Parse(rawBase)
	if err != nil || (baseURL.Scheme != "http" && baseURL.Scheme != "https") || baseURL.Host == "" {
		return nil, errors.New("gcsstore BaseURL must be a valid HTTP(S) URL")
	}

	rawIAM := strings.TrimRight(strings.TrimSpace(cfg.IAMBaseURL), "/")
	if rawIAM == "" {
		rawIAM = defaultIAMBaseURL
	}
	iamURL, err := url.Parse(rawIAM)
	if err != nil || (iamURL.Scheme != "http" && iamURL.Scheme != "https") || iamURL.Host == "" {
		return nil, errors.New("gcsstore IAMBaseURL must be a valid HTTP(S) URL")
	}

	prefix := strings.Trim(strings.TrimSpace(cfg.Prefix), "/")
	if prefix != "" {
		prefix += "/"
	}

	ttl := cfg.URLTTL
	if ttl <= 0 {
		ttl = defaultGCSURLTTL
	}
	if ttl > maxGCSURLTTL {
		ttl = maxGCSURLTTL
	}

	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}

	tokProv := cfg.TokenProvider
	if tokProv == nil {
		tokProv = cloudauth.MetadataServerTokenProvider(hc)
	}

	trimmedProxy := strings.TrimSpace(cfg.StagingProxyBaseURL)
	var rawProxy string
	if trimmedProxy != "" {
		proxyURL, err := url.Parse(trimmedProxy)
		if err != nil ||
			(proxyURL.Scheme != "http" && proxyURL.Scheme != "https") ||
			proxyURL.Host == "" ||
			proxyURL.User != nil ||
			proxyURL.RawQuery != "" ||
			proxyURL.ForceQuery ||
			proxyURL.Fragment != "" ||
			strings.Contains(trimmedProxy, "#") {
			return nil, errors.New("gcsstore StagingProxyBaseURL must be a valid HTTP(S) URL without userinfo, query, or fragment")
		}
		rawProxy = strings.TrimRight(trimmedProxy, "/")
		if rawProxy == "" {
			return nil, errors.New("gcsstore StagingProxyBaseURL must be a valid HTTP(S) URL without userinfo, query, or fragment")
		}
		if cfg.StagingNonceForRun == nil {
			return nil, errors.New("gcsstore StagingNonceForRun is required when StagingProxyBaseURL is set")
		}
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	return &GCSStore{
		bucket:              bucket,
		prefix:              prefix,
		baseURL:             baseURL,
		iamBaseURL:          rawIAM,
		urlTTL:              ttl,
		client:              hc,
		tokenProvider:       tokProv,
		signBytes:           cfg.SignBytes,
		stageTarball:        cfg.StageTarball,
		stagingProxyBaseURL: rawProxy,
		stagingNonceForRun:  cfg.StagingNonceForRun,
		now:                 nowFn,
		saEmail:             strings.TrimSpace(cfg.ServiceAccountEmail),
	}, nil
}

// MintTarballDownloadURL stages the repository tarball (if absent) into GCS via JSON upload
// and returns a V4 signed GET URL for the ephemeral sandbox.
func (s *GCSStore) MintTarballDownloadURL(ctx context.Context, runID, repoPath, baseSHA string) (string, error) {
	safeRun, err := safeSegment(runID)
	if err != nil {
		return "", err
	}
	safeSHA, err := safeSegment(baseSHA)
	if err != nil {
		return "", err
	}

	key := s.objectKey("tarballs", safeRun, safeSHA+".tar.gz")

	if s.stageTarball != nil {
		exists, err := s.objectExists(ctx, key)
		if err != nil {
			return "", fmt.Errorf("check tarball existence: %w", err)
		}
		if !exists {
			data, err := s.stageTarball(ctx, runID, repoPath, baseSHA)
			if err != nil {
				return "", fmt.Errorf("stage tarball: %w", err)
			}
			if err := s.uploadObject(ctx, key, "application/gzip", data); err != nil {
				return "", fmt.Errorf("upload staged tarball: %w", err)
			}
		}
	}

	return s.mintSandboxStagingURL(ctx, http.MethodGet, "tarballs", runID, safeRun, safeSHA+".tar.gz", key)
}

// MintArtifactUploadURLs returns V4 signed PUT URLs (or staging proxy URLs) for patch.diff and meta.json.
func (s *GCSStore) MintArtifactUploadURLs(ctx context.Context, runID string) (patchURL, metaURL string, err error) {
	safeRun, err := safeSegment(runID)
	if err != nil {
		return "", "", err
	}
	patchURL, err = s.mintSandboxStagingURL(ctx, http.MethodPut, "runs", runID, safeRun, "patch.diff", s.objectKey("runs", safeRun, "patch.diff"))
	if err != nil {
		return "", "", err
	}
	metaURL, err = s.mintSandboxStagingURL(ctx, http.MethodPut, "runs", runID, safeRun, "meta.json", s.objectKey("runs", safeRun, "meta.json"))
	if err != nil {
		return "", "", err
	}
	return patchURL, metaURL, nil
}

// MintCheckpointUploadURL returns a V4 signed PUT URL (or staging proxy URL) for wip.patch checkpoint uploads.
func (s *GCSStore) MintCheckpointUploadURL(ctx context.Context, runID string) (string, error) {
	safeRun, err := safeSegment(runID)
	if err != nil {
		return "", err
	}
	return s.mintSandboxStagingURL(ctx, http.MethodPut, "runs", runID, safeRun, "wip.patch", s.objectKey("runs", safeRun, "wip.patch"))
}

// ArtifactObjectRef returns the canonical, credential-free GCS object key for a run artifact.
func (s *GCSStore) ArtifactObjectRef(runID, artifact string) (string, error) {
	safeRun, err := safeSegment(runID)
	if err != nil {
		return "", err
	}
	safeArtifact, err := safeSegment(artifact)
	if err != nil {
		return "", err
	}
	return s.objectKey("runs", safeRun, safeArtifact), nil
}

// FetchPatch downloads the candidate patch bytes bounded to maxBytes.
func (s *GCSStore) FetchPatch(ctx context.Context, uri string, maxBytes int64) ([]byte, error) {
	trimmed := strings.TrimSpace(uri)
	if trimmed == "" {
		return nil, errors.New("patch URI must not be empty")
	}

	targetURL := trimmed
	useBearer := false
	if !strings.HasPrefix(trimmed, "http://") && !strings.HasPrefix(trimmed, "https://") {
		key := strings.TrimLeft(trimmed, "/")
		key = strings.TrimPrefix(key, s.bucket+"/")
		if s.prefix != "" && !strings.HasPrefix(key, s.prefix) {
			key = s.prefix + key
		}
		if s.stagingProxyBaseURL != "" {
			targetURL = fmt.Sprintf("%s/storage/v1/b/%s/o/%s?alt=media",
				strings.TrimRight(s.baseURL.String(), "/"),
				url.PathEscape(s.bucket),
				url.PathEscape(key),
			)
			useBearer = true
		} else {
			var err error
			targetURL, err = s.presignV4(ctx, http.MethodGet, key)
			if err != nil {
				return nil, err
			}
		}
	} else {
		u, err := url.Parse(trimmed)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, errors.New("patch URI must be a valid HTTP(S) URL")
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create patch fetch request: %w", err)
	}
	if useBearer {
		if err := s.applyBearerAuth(ctx, req); err != nil {
			return nil, err
		}
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch patch: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return nil, errors.New("patch artifact not found")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("fetch patch: unexpected HTTP status %d", resp.StatusCode)
	}
	if maxBytes > 0 && resp.ContentLength > maxBytes {
		return nil, inspector.ErrPatchTooLarge
	}

	if maxBytes <= 0 {
		return io.ReadAll(resp.Body)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read patch: %w", err)
	}
	if int64(len(data)) > maxBytes {
		return nil, inspector.ErrPatchTooLarge
	}
	return data, nil
}

// SweepExpiredObjects deletes staged objects older than req.MaxAge using GCS JSON list/delete APIs.
func (s *GCSStore) SweepExpiredObjects(ctx context.Context, req activities.JanitorSweepRequest) (activities.JanitorSweepResult, error) {
	if req.MaxAge <= 0 {
		return activities.JanitorSweepResult{}, nil
	}
	cutoff := s.now().UTC().Add(-req.MaxAge)
	var (
		out       activities.JanitorSweepResult
		pageToken string
	)

	for {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		items, nextToken, err := s.listObjectsPage(ctx, pageToken)
		if err != nil {
			return out, err
		}
		for _, obj := range items {
			if err := ctx.Err(); err != nil {
				return out, err
			}
			out.Scanned++
			modTime, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(obj.Updated))
			if err != nil {
				return out, fmt.Errorf("parse updated %q for %s: %w", obj.Updated, obj.Name, err)
			}
			if !modTime.Before(cutoff) {
				out.Skipped++
				continue
			}
			out.Cleaned++
			out.Targets = append(out.Targets, obj.Name)
			if !req.DryRun {
				if err := s.deleteObject(ctx, obj.Name); err != nil {
					return out, err
				}
			}
		}
		if strings.TrimSpace(nextToken) == "" {
			break
		}
		pageToken = nextToken
	}

	return out, nil
}

type gcsListItem struct {
	Name    string `json:"name"`
	Updated string `json:"updated"`
}

func (s *GCSStore) listObjectsPage(ctx context.Context, pageToken string) ([]gcsListItem, string, error) {
	q := url.Values{}
	q.Set("fields", "items(name,updated),nextPageToken")
	if s.prefix != "" {
		q.Set("prefix", s.prefix)
	}
	if pageToken != "" {
		q.Set("pageToken", pageToken)
	}
	endpoint := fmt.Sprintf("%s/storage/v1/b/%s/o?%s",
		strings.TrimRight(s.baseURL.String(), "/"),
		url.PathEscape(s.bucket),
		q.Encode(),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, "", err
	}
	if err := s.applyBearerAuth(ctx, req); err != nil {
		return nil, "", err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("list gcs objects: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", fmt.Errorf("list gcs objects HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out struct {
		Items         []gcsListItem `json:"items"`
		NextPageToken string        `json:"nextPageToken"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, "", fmt.Errorf("decode gcs object list: %w", err)
	}
	return out.Items, out.NextPageToken, nil
}

func (s *GCSStore) deleteObject(ctx context.Context, name string) error {
	endpoint := fmt.Sprintf("%s/storage/v1/b/%s/o/%s",
		strings.TrimRight(s.baseURL.String(), "/"),
		url.PathEscape(s.bucket),
		url.PathEscape(name),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	if err != nil {
		return err
	}
	if err := s.applyBearerAuth(ctx, req); err != nil {
		return err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("delete gcs object %s: %w", name, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound || (resp.StatusCode >= 200 && resp.StatusCode < 300) {
		return nil
	}
	errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return fmt.Errorf("delete gcs object %s HTTP %d: %s", name, resp.StatusCode, strings.TrimSpace(string(errBody)))
}

func (s *GCSStore) objectExists(ctx context.Context, key string) (bool, error) {
	endpoint := fmt.Sprintf("%s/storage/v1/b/%s/o/%s",
		strings.TrimRight(s.baseURL.String(), "/"),
		url.PathEscape(s.bucket),
		url.PathEscape(key),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return false, err
	}
	if err := s.applyBearerAuth(ctx, req); err != nil {
		return false, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return false, nil
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return true, nil
	}
	errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return false, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
}

func (s *GCSStore) uploadObject(ctx context.Context, key, contentType string, data []byte) error {
	endpoint := fmt.Sprintf("%s/upload/storage/v1/b/%s/o?uploadType=media&name=%s",
		strings.TrimRight(s.baseURL.String(), "/"),
		url.PathEscape(s.bucket),
		url.QueryEscape(key),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", contentType)
	req.ContentLength = int64(len(data))
	if err := s.applyBearerAuth(ctx, req); err != nil {
		return err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
}

func (s *GCSStore) applyBearerAuth(ctx context.Context, req *http.Request) error {
	if s.tokenProvider == nil {
		return nil
	}
	tok, err := s.tokenProvider(ctx)
	if err != nil {
		return fmt.Errorf("acquire gcs oauth token: %w", err)
	}
	if strings.TrimSpace(tok) != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	return nil
}

func (s *GCSStore) resolveServiceAccountEmail(ctx context.Context) (string, error) {
	s.emailMu.Lock()
	cached := s.saEmail
	s.emailMu.Unlock()
	if cached != "" {
		return cached, nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metadataEmailURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Metadata-Flavor", "Google")
	resp, err := s.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch metadata service account email: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", fmt.Errorf("read metadata service account email: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("metadata email HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	email := strings.TrimSpace(string(body))
	if email == "" {
		return "", errors.New("metadata server returned empty service account email")
	}

	s.emailMu.Lock()
	if s.saEmail == "" {
		s.saEmail = email
	}
	cached = s.saEmail
	s.emailMu.Unlock()
	return cached, nil
}

func (s *GCSStore) signBlob(ctx context.Context, email string, payload []byte) ([]byte, error) {
	if s.signBytes != nil {
		return s.signBytes(ctx, payload)
	}
	endpoint := fmt.Sprintf("%s/v1/projects/-/serviceAccounts/%s:signBlob",
		s.iamBaseURL,
		url.PathEscape(email),
	)
	reqBody, err := json.Marshal(map[string]string{
		"payload": base64.StdEncoding.EncodeToString(payload),
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if err := s.applyBearerAuth(ctx, req); err != nil {
		return nil, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("iamcredentials signBlob: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("iamcredentials signBlob HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out struct {
		SignedBlob string `json:"signedBlob"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode signBlob response: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(out.SignedBlob)
	if err != nil {
		return nil, fmt.Errorf("decode signedBlob base64: %w", err)
	}
	return sig, nil
}

func (s *GCSStore) mintSandboxStagingURL(ctx context.Context, method, kind, runID, safeRun, artifact, key string) (string, error) {
	if s.stagingProxyBaseURL == "" {
		return s.presignV4(ctx, method, key)
	}
	if s.stagingNonceForRun == nil {
		return "", errors.New("gcsstore StagingNonceForRun is not configured")
	}
	nonce, ok := s.stagingNonceForRun(runID)
	if !ok || strings.TrimSpace(nonce) == "" {
		return "", fmt.Errorf("missing staging proxy nonce for run %q", safeRun)
	}
	if strings.ContainsAny(nonce, " \t\r\n/\\?#") || strings.Contains(nonce, "..") {
		return "", fmt.Errorf("invalid staging proxy nonce for run %q", safeRun)
	}
	return fmt.Sprintf("%s/t/%s/%s/%s/%s", s.stagingProxyBaseURL, url.PathEscape(nonce), kind, url.PathEscape(safeRun), url.PathEscape(artifact)), nil
}

func (s *GCSStore) presignV4(ctx context.Context, method, objectKey string) (string, error) {
	email, err := s.resolveServiceAccountEmail(ctx)
	if err != nil {
		return "", err
	}

	now := s.now().UTC()
	dateStamp := now.Format("20060102")
	timestamp := now.Format("20060102T150405Z")
	scope := dateStamp + "/auto/storage/goog4_request"
	expires := strconv.FormatInt(int64(s.urlTTL.Seconds()), 10)

	canonicalURI := s.gcsCanonicalURI(objectKey)
	params := []gcsKVParam{
		{key: "X-Goog-Algorithm", value: "GOOG4-RSA-SHA256"},
		{key: "X-Goog-Credential", value: email + "/" + scope},
		{key: "X-Goog-Date", value: timestamp},
		{key: "X-Goog-Expires", value: expires},
		{key: "X-Goog-SignedHeaders", value: "host"},
	}
	canonicalQuery := encodeGCSCanonicalQuery(params)

	canonicalReq := strings.Join([]string{
		method,
		canonicalURI,
		canonicalQuery,
		"host:" + s.baseURL.Host,
		"",
		"host",
		"UNSIGNED-PAYLOAD",
	}, "\n")

	reqDigest := sha256.Sum256([]byte(canonicalReq))
	stringToSign := strings.Join([]string{
		"GOOG4-RSA-SHA256",
		timestamp,
		scope,
		hex.EncodeToString(reqDigest[:]),
	}, "\n")

	sigBytes, err := s.signBlob(ctx, email, []byte(stringToSign))
	if err != nil {
		return "", err
	}

	return strings.TrimRight(s.baseURL.String(), "/") + canonicalURI + "?" + canonicalQuery + "&X-Goog-Signature=" + hex.EncodeToString(sigBytes), nil
}

func (s *GCSStore) objectKey(parts ...string) string {
	joined := path.Clean(strings.Join(parts, "/"))
	joined = strings.TrimLeft(joined, "/")
	return s.prefix + joined
}

func (s *GCSStore) gcsCanonicalURI(objectKey string) string {
	basePath := strings.TrimRight(s.baseURL.Path, "/")
	return basePath + "/" + rfc3986Escape(s.bucket) + "/" + encodeGCSObjectPath(strings.TrimLeft(objectKey, "/"))
}

type gcsKVParam struct {
	key   string
	value string
}

func encodeGCSCanonicalQuery(params []gcsKVParam) string {
	sorted := append([]gcsKVParam(nil), params...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].key == sorted[j].key {
			return sorted[i].value < sorted[j].value
		}
		return sorted[i].key < sorted[j].key
	})
	parts := make([]string, len(sorted))
	for i, p := range sorted {
		parts[i] = rfc3986Escape(p.key) + "=" + rfc3986Escape(p.value)
	}
	return strings.Join(parts, "&")
}

func encodeGCSObjectPath(key string) string {
	segs := strings.Split(key, "/")
	for i, seg := range segs {
		segs[i] = rfc3986Escape(seg)
	}
	return strings.Join(segs, "/")
}

func rfc3986Escape(raw string) string {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
