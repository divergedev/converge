package storage

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/inspector"
)

const (
	defaultS3Region   = "us-east-1"
	defaultS3URLTTL   = 15 * time.Minute
	minS3URLTTL       = time.Second
	maxS3URLTTL       = 7 * 24 * time.Hour
	sigV4Algorithm    = "AWS4-HMAC-SHA256"
	sigV4UnsignedHash = "UNSIGNED-PAYLOAD"
)

// S3Config configures an S3-compatible (AWS S3, GCS XML Interop, MinIO, R2) ObjectStore.
type S3Config struct {
	Endpoint        string
	Bucket          string
	Region          string
	Prefix          string
	AccessKeyID     string
	SecretAccessKey string
	URLTTL          time.Duration
	HTTPClient      *http.Client
	StageTarball    TarballStager
	Now             func() time.Time
}

// S3Store implements converge.ObjectStore and inspector.PatchFetcher using
// pure-stdlib AWS SigV4 query-string presigned URLs.
type S3Store struct {
	endpoint        *url.URL
	bucket          string
	region          string
	prefix          string
	accessKeyID     string
	secretAccessKey string
	urlTTL          time.Duration
	client          *http.Client
	stageTarball    TarballStager
	now             func() time.Time
}

var (
	_ converge.ObjectStore   = (*S3Store)(nil)
	_ inspector.PatchFetcher = (*S3Store)(nil)
)

// NewS3Store constructs and validates an S3-compatible ObjectStore.
func NewS3Store(cfg S3Config) (*S3Store, error) {
	rawEndpoint := strings.TrimSpace(cfg.Endpoint)
	if rawEndpoint == "" {
		return nil, errors.New("s3 endpoint must not be empty")
	}
	u, err := url.Parse(rawEndpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("s3 endpoint must be a valid HTTP(S) URL")
	}

	bucket := strings.Trim(strings.TrimSpace(cfg.Bucket), "/")
	if bucket == "" {
		return nil, errors.New("s3 bucket must not be empty")
	}
	if strings.Contains(bucket, "/") {
		return nil, errors.New("s3 bucket must be a single path segment")
	}

	accessKey := strings.TrimSpace(cfg.AccessKeyID)
	secretKey := strings.TrimSpace(cfg.SecretAccessKey)
	if accessKey == "" || secretKey == "" {
		return nil, errors.New("s3 access key id and secret access key must not be empty")
	}

	region := strings.TrimSpace(cfg.Region)
	if region == "" {
		region = defaultS3Region
	}

	ttl := cfg.URLTTL
	if ttl <= 0 {
		ttl = defaultS3URLTTL
	}
	if ttl < minS3URLTTL {
		ttl = minS3URLTTL
	}
	if ttl > maxS3URLTTL {
		ttl = maxS3URLTTL
	}

	prefix := strings.Trim(strings.TrimSpace(cfg.Prefix), "/")
	if prefix != "" {
		prefix += "/"
	}

	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &S3Store{
		endpoint:        u,
		bucket:          bucket,
		region:          region,
		prefix:          prefix,
		accessKeyID:     accessKey,
		secretAccessKey: secretKey,
		urlTTL:          ttl,
		client:          client,
		stageTarball:    cfg.StageTarball,
		now:             nowFn,
	}, nil
}

// PresignURL mints a SigV4 presigned path-style URL for method and objectKey.
func (s *S3Store) PresignURL(method, objectKey string) (string, error) {
	key := strings.TrimLeft(strings.TrimSpace(objectKey), "/")
	if key == "" {
		return "", errors.New("object key must not be empty")
	}
	return s.presign(method, key, nil)
}

func (s *S3Store) presign(method, objectKey string, extraParams []sigV4Param) (string, error) {
	method = strings.ToUpper(strings.TrimSpace(method))
	switch method {
	case http.MethodGet, http.MethodPut, http.MethodHead, http.MethodDelete:
	default:
		return "", fmt.Errorf("unsupported HTTP method for presign: %q", method)
	}

	key := strings.TrimLeft(strings.TrimSpace(objectKey), "/")
	now := s.now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, s.region)

	canonicalURI := s.canonicalURI(key)

	params := make([]sigV4Param, 0, 5+len(extraParams))
	params = append(params,
		sigV4Param{key: "X-Amz-Algorithm", value: sigV4Algorithm},
		sigV4Param{key: "X-Amz-Credential", value: s.accessKeyID + "/" + scope},
		sigV4Param{key: "X-Amz-Date", value: amzDate},
		sigV4Param{key: "X-Amz-Expires", value: strconv.FormatInt(int64(s.urlTTL.Seconds()), 10)},
		sigV4Param{key: "X-Amz-SignedHeaders", value: "host"},
	)
	params = append(params, extraParams...)
	sort.Slice(params, func(i, j int) bool {
		if params[i].key == params[j].key {
			return params[i].value < params[j].value
		}
		return params[i].key < params[j].key
	})

	var qParts []string
	for _, p := range params {
		qParts = append(qParts, encodeSigV4(p.key)+"="+encodeSigV4(p.value))
	}
	canonicalQuery := strings.Join(qParts, "&")

	canonicalHeaders := "host:" + s.endpoint.Host + "\n"
	canonicalRequest := strings.Join([]string{
		method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders,
		"host",
		sigV4UnsignedHash,
	}, "\n")

	hash := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := strings.Join([]string{
		sigV4Algorithm,
		amzDate,
		scope,
		hex.EncodeToString(hash[:]),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+s.secretAccessKey), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(s.region))
	kService := hmacSHA256(kRegion, []byte("s3"))
	kSigning := hmacSHA256(kService, []byte("aws4_request"))
	signature := hex.EncodeToString(hmacSHA256(kSigning, []byte(stringToSign)))

	return fmt.Sprintf("%s://%s%s?%s&X-Amz-Signature=%s",
		s.endpoint.Scheme,
		s.endpoint.Host,
		canonicalURI,
		canonicalQuery,
		signature,
	), nil
}

// MintTarballDownloadURL returns a short-lived GET presigned URL for the source tarball.
// When StageTarball is configured and a HEAD check returns 404, it stages the tarball
// from the repository via a presigned PUT before returning the GET URL.
func (s *S3Store) MintTarballDownloadURL(ctx context.Context, runID, repoPath, baseSHA string) (string, error) {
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
		headURL, err := s.PresignURL(http.MethodHead, key)
		if err != nil {
			return "", err
		}
		headReq, err := http.NewRequestWithContext(ctx, http.MethodHead, headURL, nil)
		if err != nil {
			return "", fmt.Errorf("create tarball HEAD request: %w", err)
		}
		headResp, err := s.client.Do(headReq)
		if err != nil {
			return "", fmt.Errorf("check tarball existence: %w", err)
		}
		_ = headResp.Body.Close()

		if headResp.StatusCode == http.StatusNotFound {
			data, err := s.stageTarball(ctx, runID, repoPath, baseSHA)
			if err != nil {
				return "", fmt.Errorf("stage tarball: %w", err)
			}
			putURL, err := s.PresignURL(http.MethodPut, key)
			if err != nil {
				return "", err
			}
			putReq, err := http.NewRequestWithContext(ctx, http.MethodPut, putURL, bytes.NewReader(data))
			if err != nil {
				return "", fmt.Errorf("create tarball PUT request: %w", err)
			}
			putReq.ContentLength = int64(len(data))
			putReq.Header.Set("Content-Type", "application/gzip")
			putResp, err := s.client.Do(putReq)
			if err != nil {
				return "", fmt.Errorf("upload staged tarball: %w", err)
			}
			defer func() { _ = putResp.Body.Close() }()
			if putResp.StatusCode < 200 || putResp.StatusCode >= 300 {
				return "", fmt.Errorf("upload staged tarball: unexpected HTTP status %d", putResp.StatusCode)
			}
		} else if headResp.StatusCode < 200 || headResp.StatusCode >= 300 {
			return "", fmt.Errorf("check tarball existence: unexpected HTTP status %d", headResp.StatusCode)
		}
	}

	return s.PresignURL(http.MethodGet, key)
}

// MintArtifactUploadURLs returns presigned PUT URLs for patch.diff and meta.json.
func (s *S3Store) MintArtifactUploadURLs(_ context.Context, runID string) (patchURL, metaURL string, err error) {
	safeRun, err := safeSegment(runID)
	if err != nil {
		return "", "", err
	}
	patchURL, err = s.PresignURL(http.MethodPut, s.objectKey("runs", safeRun, "patch.diff"))
	if err != nil {
		return "", "", err
	}
	metaURL, err = s.PresignURL(http.MethodPut, s.objectKey("runs", safeRun, "meta.json"))
	if err != nil {
		return "", "", err
	}
	return patchURL, metaURL, nil
}

// MintCheckpointUploadURL returns a presigned PUT URL for wip.patch checkpoint uploads.
func (s *S3Store) MintCheckpointUploadURL(_ context.Context, runID string) (string, error) {
	safeRun, err := safeSegment(runID)
	if err != nil {
		return "", err
	}
	return s.PresignURL(http.MethodPut, s.objectKey("runs", safeRun, "wip.patch"))
}

// FetchPatch retrieves the patch referenced by an HTTP(S) URL or bucket-relative key,
// bounding the response size to maxBytes.
func (s *S3Store) FetchPatch(ctx context.Context, uri string, maxBytes int64) ([]byte, error) {
	trimmed := strings.TrimSpace(uri)
	if trimmed == "" {
		return nil, errors.New("patch URI must not be empty")
	}

	targetURL := trimmed
	if !strings.HasPrefix(trimmed, "http://") && !strings.HasPrefix(trimmed, "https://") {
		key := strings.TrimLeft(trimmed, "/")
		key = strings.TrimPrefix(key, s.bucket+"/")
		if s.prefix != "" && !strings.HasPrefix(key, s.prefix) {
			key = s.prefix + key
		}
		var err error
		targetURL, err = s.PresignURL(http.MethodGet, key)
		if err != nil {
			return nil, err
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create patch fetch request: %w", err)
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
	if resp.ContentLength > maxBytes && maxBytes > 0 {
		return nil, inspector.ErrPatchTooLarge
	}

	return readBoundedPatch(io.LimitReader(resp.Body, maxBytes+1), maxBytes)
}

type listBucketResultXML struct {
	IsTruncated           bool   `xml:"IsTruncated"`
	NextContinuationToken string `xml:"NextContinuationToken"`
	Contents              []struct {
		Key          string `xml:"Key"`
		LastModified string `xml:"LastModified"`
	} `xml:"Contents"`
}

// SweepExpiredObjects implements janitor.SweepFunc by listing bucket objects via SigV4
// ListObjectsV2 and deleting objects modified before now - req.MaxAge (unless DryRun is set).
func (s *S3Store) SweepExpiredObjects(ctx context.Context, req activities.JanitorSweepRequest) (activities.JanitorSweepResult, error) {
	if req.MaxAge <= 0 {
		return activities.JanitorSweepResult{}, nil
	}
	cutoff := s.now().UTC().Add(-req.MaxAge)
	var (
		out   activities.JanitorSweepResult
		token string
	)

	for {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		page, err := s.listObjectsPage(ctx, token)
		if err != nil {
			return out, err
		}
		for _, obj := range page.Contents {
			if err := ctx.Err(); err != nil {
				return out, err
			}
			out.Scanned++
			modTime, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(obj.LastModified))
			if err != nil {
				return out, fmt.Errorf("parse LastModified %q for %s: %w", obj.LastModified, obj.Key, err)
			}
			if !modTime.Before(cutoff) {
				out.Skipped++
				continue
			}
			out.Cleaned++
			out.Targets = append(out.Targets, obj.Key)
			if !req.DryRun {
				if err := s.deleteObject(ctx, obj.Key); err != nil {
					return out, err
				}
			}
		}
		if !page.IsTruncated || strings.TrimSpace(page.NextContinuationToken) == "" {
			break
		}
		token = page.NextContinuationToken
	}

	return out, nil
}

func (s *S3Store) listObjectsPage(ctx context.Context, continuationToken string) (listBucketResultXML, error) {
	extra := []sigV4Param{
		{key: "list-type", value: "2"},
	}
	if s.prefix != "" {
		extra = append(extra, sigV4Param{key: "prefix", value: s.prefix})
	}
	if continuationToken != "" {
		extra = append(extra, sigV4Param{key: "continuation-token", value: continuationToken})
	}
	listURL, err := s.presign(http.MethodGet, "", extra)
	if err != nil {
		return listBucketResultXML{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, listURL, nil)
	if err != nil {
		return listBucketResultXML{}, fmt.Errorf("create list objects request: %w", err)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return listBucketResultXML{}, fmt.Errorf("list objects: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return listBucketResultXML{}, fmt.Errorf("list objects: unexpected HTTP status %d", resp.StatusCode)
	}
	var parsed listBucketResultXML
	if err := xml.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return listBucketResultXML{}, fmt.Errorf("decode list objects XML: %w", err)
	}
	return parsed, nil
}

func (s *S3Store) deleteObject(ctx context.Context, key string) error {
	delURL, err := s.PresignURL(http.MethodDelete, key)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, delURL, nil)
	if err != nil {
		return fmt.Errorf("create delete object request: %w", err)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("delete object %s: %w", key, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("delete object %s: unexpected HTTP status %d", key, resp.StatusCode)
	}
	return nil
}

func (s *S3Store) objectKey(parts ...string) string {
	joined := path.Join(parts...)
	return s.prefix + strings.TrimLeft(joined, "/")
}

func (s *S3Store) canonicalURI(objectKey string) string {
	basePath := strings.TrimRight(s.endpoint.Path, "/")
	var segments []string
	if basePath != "" {
		for _, seg := range strings.Split(strings.TrimLeft(basePath, "/"), "/") {
			if seg != "" {
				segments = append(segments, encodeSigV4(seg))
			}
		}
	}
	segments = append(segments, encodeSigV4(s.bucket))
	if trimmedKey := strings.TrimLeft(objectKey, "/"); trimmedKey != "" {
		for _, seg := range strings.Split(trimmedKey, "/") {
			segments = append(segments, encodeSigV4(seg))
		}
	}
	return "/" + strings.Join(segments, "/")
}

type sigV4Param struct {
	key   string
	value string
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

// encodeSigV4 applies RFC 3986 percent-encoding required by AWS SigV4.
func encodeSigV4(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			_ = b.WriteByte(c)
		} else {
			_, _ = fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
