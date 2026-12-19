package audit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/divergedev/converge/pkg/activities"
)

var genesisHash = strings.Repeat("0", 64)

// ErrChainBroken indicates tamper, truncation, or reordering in a hash-chained audit log.
var ErrChainBroken = errors.New("audit hash chain verification failed")

// ChainRecord wraps an immutable zero-snippet AuditRecord with hash-chain linkage metadata.
type ChainRecord struct {
	Index        uint64                 `json:"index"`
	PrevSHA256   string                 `json:"prevSha256"`
	RecordSHA256 string                 `json:"recordSha256"`
	Record       activities.AuditRecord `json:"record"`
}

// rawChainRecord preserves the exact serialized record JSON bytes so hashing does not
// drift across schema evolution or drop unknown injected fields during re-marshaling.
type rawChainRecord struct {
	Index        uint64          `json:"index"`
	PrevSHA256   string          `json:"prevSha256"`
	RecordSHA256 string          `json:"recordSha256"`
	Record       json.RawMessage `json:"record"`
}

// NDJSONArchiver implements activities.AuditArchiver by writing append-only hash-chained
// NDJSON lines.
type NDJSONArchiver struct {
	mu       sync.Mutex
	w        io.Writer
	index    uint64
	prevHash string
}

// NewNDJSONArchiver creates a fresh NDJSONArchiver starting from the all-zero genesis hash.
func NewNDJSONArchiver(w io.Writer) *NDJSONArchiver {
	return &NDJSONArchiver{
		w:        w,
		index:    0,
		prevHash: genesisHash,
	}
}

// NewFileArchiver opens (or creates) an append-only audit file, verifies any existing chain
// tail so appended records extend it seamlessly, and returns the archiver plus file closer.
func NewFileArchiver(filePath string) (*NDJSONArchiver, io.Closer, error) {
	if strings.TrimSpace(filePath) == "" {
		return nil, nil, errors.New("audit file path is required")
	}
	if err := os.MkdirAll(filepath.Dir(filePath), 0o755); err != nil {
		return nil, nil, fmt.Errorf("create audit dir: %w", err)
	}

	var startIdx uint64
	prevHash := genesisHash
	if existing, err := os.ReadFile(filePath); err == nil && len(bytes.TrimSpace(existing)) > 0 {
		n, lastHash, verifyErr := verifyChainTail(bytes.NewReader(existing))
		if verifyErr != nil {
			return nil, nil, verifyErr
		}
		startIdx = uint64(n)
		prevHash = lastHash
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("read existing audit file: %w", err)
	}

	f, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, nil, fmt.Errorf("open audit file %q: %w", filePath, err)
	}
	return &NDJSONArchiver{
		w:        f,
		index:    startIdx,
		prevHash: prevHash,
	}, f, nil
}

// Archive appends a single hash-chained provenance record to the underlying NDJSON stream.
func (a *NDJSONArchiver) Archive(ctx context.Context, rec activities.AuditRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	rec = SanitizeForWORM(rec)
	if rec.Timestamp.IsZero() {
		rec.Timestamp = time.Now().UTC()
	} else {
		rec.Timestamp = rec.Timestamp.UTC()
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	if a.w == nil {
		return errors.New("audit writer is nil")
	}
	if a.prevHash == "" {
		a.prevHash = genesisHash
	}

	canonical, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal canonical audit record: %w", err)
	}
	recHash := computeRawRecordHash(a.index, a.prevHash, canonical)
	entry := rawChainRecord{
		Index:        a.index,
		PrevSHA256:   a.prevHash,
		RecordSHA256: recHash,
		Record:       json.RawMessage(canonical),
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal audit entry: %w", err)
	}
	line = append(line, '\n')
	if _, err := a.w.Write(line); err != nil {
		return fmt.Errorf("write audit entry: %w", err)
	}

	a.index++
	a.prevHash = recHash
	return nil
}

// VerifyChain validates sequential indices, PrevSHA256 linkage, and recomputed RecordSHA256
// hashes for every record in r, returning the verified record count.
func VerifyChain(r io.Reader) (int, error) {
	n, _, err := verifyChainTail(r)
	return n, err
}

func verifyChainTail(r io.Reader) (int, string, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	expectedPrev := genesisHash
	var expectedIndex uint64
	count := 0
	lineNo := 0

	for scanner.Scan() {
		lineNo++
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var entry rawChainRecord
		if err := json.Unmarshal(line, &entry); err != nil {
			return count, "", fmt.Errorf("%w: line %d decode: %v", ErrChainBroken, lineNo, err)
		}
		if entry.Index != expectedIndex {
			return count, "", fmt.Errorf("%w: line %d expected index %d, got %d", ErrChainBroken, lineNo, expectedIndex, entry.Index)
		}
		if entry.PrevSHA256 != expectedPrev {
			return count, "", fmt.Errorf("%w: line %d prevSha256 mismatch (got %q, want %q)", ErrChainBroken, lineNo, entry.PrevSHA256, expectedPrev)
		}
		rawRec := bytes.TrimSpace(entry.Record)
		if len(rawRec) == 0 || rawRec[0] != '{' {
			return count, "", fmt.Errorf("%w: line %d missing or non-object record", ErrChainBroken, lineNo)
		}
		var typed activities.AuditRecord
		if err := json.Unmarshal(rawRec, &typed); err != nil {
			return count, "", fmt.Errorf("%w: line %d decode record: %v", ErrChainBroken, lineNo, err)
		}
		wantHash := computeRawRecordHash(entry.Index, entry.PrevSHA256, rawRec)
		if entry.RecordSHA256 != wantHash {
			return count, "", fmt.Errorf("%w: line %d recordSha256 mismatch", ErrChainBroken, lineNo)
		}

		expectedPrev = entry.RecordSHA256
		expectedIndex++
		count++
	}
	if err := scanner.Err(); err != nil {
		return count, "", fmt.Errorf("%w: scan error: %v", ErrChainBroken, err)
	}
	return count, expectedPrev, nil
}

func computeRawRecordHash(index uint64, prevHash string, rawRecord []byte) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%d|%s|", index, prevHash)
	_, _ = h.Write(rawRecord)
	return hex.EncodeToString(h.Sum(nil))
}
