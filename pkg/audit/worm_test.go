package audit_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/audit"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/storage"
)

func TestS3AuditArchiver_ChainsAndUploadsZeroSnippetRecords(t *testing.T) {
	var (
		mu      sync.Mutex
		keys    []string
		objects [][]byte
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("X-Amz-Signature") == "" {
			http.Error(w, "missing signature", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodPut {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		keys = append(keys, r.URL.Path)
		objects = append(objects, body)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	store, err := storage.NewS3Store(storage.S3Config{
		Endpoint:        srv.URL,
		Bucket:          "converge-worm-audit",
		Region:          "us-central1",
		AccessKeyID:     "test-access-key",
		SecretAccessKey: "test-secret-key",
	})
	if err != nil {
		t.Fatal(err)
	}

	archiver, err := audit.NewS3AuditArchiver(store, "audit", nil)
	if err != nil {
		t.Fatal(err)
	}

	ts := time.Date(2026, 12, 11, 20, 0, 0, 0, time.UTC)
	ctx := t.Context()
	for _, runID := range []string{"run-1", "run-2"} {
		err := archiver.Archive(ctx, activities.AuditRecord{
			Timestamp: ts,
			Order:     converge.WorkOrder{RunID: runID, Team: "platform"},
			Proof:     converge.ProofBundle{RepoPath: "acme/platform/directory-service", HeadSHA: "abc"},
			Outcome:   "MERGED",
		})
		if err != nil {
			t.Fatalf("Archive(%s) failed: %v", runID, err)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(keys) != 2 ||
		!strings.HasPrefix(keys[0], "/converge-worm-audit/audit/2026/12/11/run-1-") ||
		!strings.HasSuffix(keys[0], "-000001.ndjson") ||
		!strings.HasPrefix(keys[1], "/converge-worm-audit/audit/2026/12/11/run-2-") ||
		!strings.HasSuffix(keys[1], "-000002.ndjson") {
		t.Fatalf("unexpected uploaded keys %v", keys)
	}

	var combined bytes.Buffer
	for _, chunk := range objects {
		combined.Write(chunk)
	}
	count, err := audit.VerifyChain(&combined)
	if err != nil || count != 2 {
		t.Fatalf("expected 2 verified chained audit records, count=%d err=%v", count, err)
	}
}

func TestGCSWORMArchiver_CreateOnlyAndIdempotency(t *testing.T) {
	var (
		mode        string
		seenQueries []string
		seenNames   []string
		seenBodies  [][]byte
		seenAuth    string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/upload/storage/v1/b/converge-worm-audit/o" {
			http.NotFound(w, r)
			return
		}
		seenAuth = r.Header.Get("Authorization")
		seenQueries = append(seenQueries, r.URL.RawQuery)
		seenNames = append(seenNames, r.URL.Query().Get("name"))
		body, _ := io.ReadAll(r.Body)
		seenBodies = append(seenBodies, body)

		switch mode {
		case "412":
			w.WriteHeader(http.StatusPreconditionFailed)
		case "retention":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"message":"retentionPolicyNotMet"}}`))
		case "403":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"message":"permission denied"}}`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	arch, err := audit.NewGCSWORMArchiver(audit.GCSWORMConfig{
		Bucket:  "converge-worm-audit",
		Prefix:  "factory-audit",
		BaseURL: srv.URL,
		TokenProvider: func(_ context.Context) (string, error) {
			return "wif-access-tok", nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ts := time.Date(2026, 12, 12, 1, 0, 0, 0, time.UTC)
	rec1 := activities.AuditRecord{
		Timestamp: ts,
		Order:     converge.WorkOrder{RunID: "run-1", Team: "platform"},
		Proof:     converge.ProofBundle{RepoPath: "acme/platform/directory-service", HeadSHA: "sha1"},
		Outcome:   "MERGED",
		ChangeID:  "42",
	}
	if err := arch.Archive(t.Context(), rec1); err != nil {
		t.Fatalf("Archive failed: %v", err)
	}
	if seenAuth != "Bearer wif-access-tok" {
		t.Fatalf("expected bearer token from TokenProvider, got %q", seenAuth)
	}
	if len(seenQueries) != 1 || !strings.Contains(seenQueries[0], "ifGenerationMatch=0") || !strings.Contains(seenQueries[0], "uploadType=media") {
		t.Fatalf("expected create-only upload query params, got %v", seenQueries)
	}
	if !strings.HasPrefix(seenNames[0], "factory-audit/2026/12/12/run-1-") || !strings.HasSuffix(seenNames[0], ".ndjson") {
		t.Fatalf("unexpected GCS object key %q", seenNames[0])
	}
	if count, err := audit.VerifyChain(bytes.NewReader(seenBodies[0])); err != nil || count != 1 {
		t.Fatalf("expected valid 1-record hash chain, count=%d err=%v", count, err)
	}

	rec2 := rec1
	rec2.Outcome = "ESCALATED"
	if err := arch.Archive(t.Context(), rec2); err != nil {
		t.Fatalf("Archive rec2 failed: %v", err)
	}
	if seenNames[0] == seenNames[1] {
		t.Fatalf("expected distinct keys for distinct outcomes, both %q", seenNames[0])
	}

	mode = "412"
	if err := arch.Archive(t.Context(), rec1); err != nil {
		t.Fatalf("expected 412 to be treated as idempotent success, got %v", err)
	}

	mode = "retention"
	if err := arch.Archive(t.Context(), rec1); err != nil {
		t.Fatalf("expected 403 retentionPolicyNotMet to succeed idempotently, got %v", err)
	}

	mode = "403"
	if err := arch.Archive(t.Context(), rec1); err == nil {
		t.Fatal("expected non-retention 403 to return error")
	}
}
