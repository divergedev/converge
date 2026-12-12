package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/cloudauth"
)

const defaultGCSBaseURL = "https://storage.googleapis.com"

// ObjectPresigner mints short-lived presigned URLs for immutable audit objects.
type ObjectPresigner interface {
	PresignURL(method, objectKey string) (string, error)
}

// S3AuditArchiver implements activities.AuditArchiver by maintaining a hash-chained
// zero-snippet NDJSON stream and uploading each chained record via presigned PUT to WORM storage.
type S3AuditArchiver struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	chain     *NDJSONArchiver
	presigner ObjectPresigner
	prefix    string
	client    *http.Client
	seq       uint64
}

var _ activities.AuditArchiver = (*S3AuditArchiver)(nil)

// NewS3AuditArchiver constructs an S3/GCS WORM zero-snippet audit archiver.
func NewS3AuditArchiver(presigner ObjectPresigner, prefix string, client *http.Client) (*S3AuditArchiver, error) {
	if presigner == nil {
		return nil, errors.New("audit object presigner must not be nil")
	}
	trimmedPrefix := strings.Trim(strings.TrimSpace(prefix), "/")
	if trimmedPrefix == "" {
		trimmedPrefix = "audit"
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	arch := &S3AuditArchiver{
		presigner: presigner,
		prefix:    trimmedPrefix,
		client:    client,
	}
	arch.chain = NewNDJSONArchiver(&arch.buf)
	return arch, nil
}

// Archive computes the hash-chained zero-snippet NDJSON record and uploads it via presigned PUT.
func (a *S3AuditArchiver) Archive(ctx context.Context, rec activities.AuditRecord) error {
	ts := rec.Timestamp.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	a.mu.Lock()
	a.buf.Reset()
	if err := a.chain.Archive(ctx, rec); err != nil {
		a.mu.Unlock()
		return err
	}
	lineBytes := append([]byte(nil), a.buf.Bytes()...)
	a.seq++
	seq := a.seq
	a.mu.Unlock()

	safeRun := sanitizeKeySegment(rec.Order.RunID)
	key := fmt.Sprintf("%s/%s/%s-%s-%06d.ndjson", a.prefix, ts.Format("2006/01/02"), safeRun, recordShortDigest(rec), seq)

	putURL, err := a.presigner.PresignURL(http.MethodPut, key)
	if err != nil {
		return fmt.Errorf("presign worm audit object %s: %w", key, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, putURL, bytes.NewReader(lineBytes))
	if err != nil {
		return fmt.Errorf("create worm audit request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	req.ContentLength = int64(len(lineBytes))

	resp, err := a.client.Do(req)
	if err != nil {
		return fmt.Errorf("upload worm audit object %s: %w", key, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("upload worm audit object HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
	}
	return nil
}

// GCSWORMConfig configures create-only (ifGenerationMatch=0) GCS WORM audit uploads
// compatible with roles/storage.objectCreator.
type GCSWORMConfig struct {
	Bucket        string
	Prefix        string
	BaseURL       string
	HTTPClient    *http.Client
	TokenProvider cloudauth.TokenProvider
}

// GCSWORMArchiver implements activities.AuditArchiver by emitting self-contained
// zero-snippet hash-chained NDJSON records to a WORM-locked Cloud Storage bucket.
type GCSWORMArchiver struct {
	bucket        string
	prefix        string
	baseURL       string
	client        *http.Client
	tokenProvider cloudauth.TokenProvider
}

var _ activities.AuditArchiver = (*GCSWORMArchiver)(nil)

// NewGCSWORMArchiver validates cfg and constructs a GCSWORMArchiver.
func NewGCSWORMArchiver(cfg GCSWORMConfig) (*GCSWORMArchiver, error) {
	bucket := strings.TrimSpace(cfg.Bucket)
	if bucket == "" {
		return nil, errors.New("gcs worm audit bucket is required")
	}
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		baseURL = defaultGCSBaseURL
	} else {
		u, err := url.Parse(baseURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, errors.New("gcs worm BaseURL must be a valid HTTP(S) URL")
		}
	}
	prefix := strings.Trim(strings.TrimSpace(cfg.Prefix), "/")
	if prefix == "" {
		prefix = "audit"
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	tokProv := cfg.TokenProvider
	if tokProv == nil {
		tokProv = cloudauth.MetadataServerTokenProvider(hc)
	}
	return &GCSWORMArchiver{
		bucket:        bucket,
		prefix:        prefix,
		baseURL:       baseURL,
		client:        hc,
		tokenProvider: tokProv,
	}, nil
}

// Archive encodes rec as a self-contained zero-snippet NDJSON record and performs an
// idempotent create-only GCS upload (ifGenerationMatch=0).
func (g *GCSWORMArchiver) Archive(ctx context.Context, rec activities.AuditRecord) error {
	ts := rec.Timestamp.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	var buf bytes.Buffer
	chain := NewNDJSONArchiver(&buf)
	if err := chain.Archive(ctx, rec); err != nil {
		return err
	}
	payload := buf.Bytes()

	objectPath := fmt.Sprintf("%s/%s/%s-%s.ndjson",
		g.prefix,
		ts.Format("2006/01/02"),
		sanitizeKeySegment(rec.Order.RunID),
		recordShortDigest(rec),
	)
	uploadURL := fmt.Sprintf("%s/upload/storage/v1/b/%s/o?uploadType=media&ifGenerationMatch=0&name=%s",
		g.baseURL,
		url.PathEscape(g.bucket),
		url.QueryEscape(objectPath),
	)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uploadURL, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("create gcs worm upload request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	req.ContentLength = int64(len(payload))

	if g.tokenProvider != nil {
		tok, err := g.tokenProvider(ctx)
		if err != nil {
			return fmt.Errorf("acquire gcs token: %w", err)
		}
		if strings.TrimSpace(tok) != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	}

	resp, err := g.client.Do(req)
	if err != nil {
		return fmt.Errorf("upload gcs worm audit object %s: %w", objectPath, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated || resp.StatusCode == http.StatusPreconditionFailed {
		return nil
	}
	errBodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return fmt.Errorf("read gcs worm error HTTP %d: %w", resp.StatusCode, err)
	}
	errText := strings.TrimSpace(string(errBodyBytes))
	if (resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusBadRequest) && strings.Contains(errText, "retentionPolicyNotMet") {
		return nil
	}
	return fmt.Errorf("upload gcs worm audit object HTTP %d: %s", resp.StatusCode, errText)
}

func sanitizeKeySegment(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	if b.Len() == 0 {
		return "run"
	}
	return b.String()
}

func recordShortDigest(rec activities.AuditRecord) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{
		strings.TrimSpace(rec.Order.RunID),
		strings.TrimSpace(rec.Outcome),
		strings.TrimSpace(rec.Proof.HeadSHA),
		strings.TrimSpace(rec.ChangeID),
	}, "|")))
	return hex.EncodeToString(sum[:4])
}
