package audit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// ProtoAuditSchemaVersion identifies the protobuf-backed hash-chained NDJSON schema.
const ProtoAuditSchemaVersion = "converge.v1.AuditChainRecord"

var (
	deterministicProtoMarshal = proto.MarshalOptions{Deterministic: true}
	protoAuditMarshal         = protojson.MarshalOptions{UseProtoNames: false}
	protoAuditUnmarshal       = protojson.UnmarshalOptions{DiscardUnknown: false}
)

// AuditRecordToProto converts an activities.AuditRecord into a *convergev1.AuditRecord.
func AuditRecordToProto(rec activities.AuditRecord) *convergev1.AuditRecord {
	var ts *timestamppb.Timestamp
	if !rec.Timestamp.IsZero() {
		ts = timestamppb.New(rec.Timestamp.UTC())
	}
	return &convergev1.AuditRecord{
		Order:     converge.WorkOrderToProto(rec.Order),
		Proof:     converge.ProofBundleToProto(rec.Proof),
		Outcome:   rec.Outcome,
		Reason:    rec.Reason,
		ChangeId:  rec.ChangeID,
		Timestamp: ts,
	}
}

// AuditRecordFromProto converts a *convergev1.AuditRecord into an activities.AuditRecord.
func AuditRecordFromProto(p *convergev1.AuditRecord) activities.AuditRecord {
	if p == nil {
		return activities.AuditRecord{}
	}
	out := activities.AuditRecord{
		Order:    converge.WorkOrderFromProto(p.GetOrder()),
		Proof:    converge.ProofBundleFromProto(p.GetProof()),
		Outcome:  p.GetOutcome(),
		Reason:   p.GetReason(),
		ChangeID: p.GetChangeId(),
	}
	if p.GetTimestamp() != nil {
		out.Timestamp = p.GetTimestamp().AsTime().UTC()
	}
	return out
}

// ProtoNDJSONArchiver implements activities.AuditArchiver by serializing schema-versioned
// protojson AuditChainRecord NDJSON lines hashed over deterministic Protobuf wire bytes.
type ProtoNDJSONArchiver struct {
	mu       sync.Mutex
	w        io.Writer
	index    uint64
	prevHash string
}

var _ activities.AuditArchiver = (*ProtoNDJSONArchiver)(nil)

// NewProtoNDJSONArchiver constructs a ProtoNDJSONArchiver starting from the all-zero genesis hash.
func NewProtoNDJSONArchiver(w io.Writer) *ProtoNDJSONArchiver {
	return &ProtoNDJSONArchiver{
		w:        w,
		index:    0,
		prevHash: genesisHash,
	}
}

// NewProtoFileArchiver opens (or creates) an append-only protojson audit file, verifies any existing
// hash chain tail, and returns the archiver plus file closer.
func NewProtoFileArchiver(filePath string) (*ProtoNDJSONArchiver, io.Closer, error) {
	if strings.TrimSpace(filePath) == "" {
		return nil, nil, errors.New("audit file path is required")
	}
	if err := os.MkdirAll(filepath.Dir(filePath), 0o755); err != nil {
		return nil, nil, fmt.Errorf("create audit dir: %w", err)
	}

	var startIdx uint64
	prevHash := genesisHash
	if existing, err := os.ReadFile(filePath); err == nil && len(bytes.TrimSpace(existing)) > 0 {
		n, lastHash, verifyErr := verifyProtoChainTail(bytes.NewReader(existing))
		if verifyErr != nil {
			return nil, nil, verifyErr
		}
		startIdx = uint64(n)
		prevHash = lastHash
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("read existing proto audit file: %w", err)
	}

	f, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, nil, fmt.Errorf("open proto audit file %q: %w", filePath, err)
	}
	return &ProtoNDJSONArchiver{
		w:        f,
		index:    startIdx,
		prevHash: prevHash,
	}, f, nil
}

// Archive appends a single hash-chained AuditChainRecord protojson NDJSON line.
func (a *ProtoNDJSONArchiver) Archive(ctx context.Context, rec activities.AuditRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if rec.Timestamp.IsZero() {
		rec.Timestamp = time.Now().UTC()
	} else {
		rec.Timestamp = rec.Timestamp.UTC()
	}
	pbRec := AuditRecordToProto(rec)

	a.mu.Lock()
	defer a.mu.Unlock()

	if a.w == nil {
		return errors.New("audit writer is nil")
	}
	if a.prevHash == "" {
		a.prevHash = genesisHash
	}

	recHash, err := computeProtoRecordHash(a.index, a.prevHash, pbRec)
	if err != nil {
		return err
	}
	pbRec.PrevHash = a.prevHash
	pbRec.RecordHash = recHash

	entry := &convergev1.AuditChainRecord{
		Index:         a.index,
		PrevSha256:    a.prevHash,
		RecordSha256:  recHash,
		Record:        pbRec,
		SchemaVersion: ProtoAuditSchemaVersion,
	}
	line, err := protoAuditMarshal.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal proto audit entry: %w", err)
	}
	line = append(line, '\n')
	if _, err := a.w.Write(line); err != nil {
		return fmt.Errorf("write proto audit entry: %w", err)
	}

	a.index++
	a.prevHash = recHash
	return nil
}

// VerifyProtoChain validates sequential indices, schema version, PrevSha256 linkage, and
// recomputed deterministic-protobuf RecordSha256 hashes for every NDJSON line in r.
func VerifyProtoChain(r io.Reader) (int, error) {
	n, _, err := verifyProtoChainTail(r)
	return n, err
}

func verifyProtoChainTail(r io.Reader) (int, string, error) {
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
		entry := &convergev1.AuditChainRecord{}
		if err := protoAuditUnmarshal.Unmarshal(line, entry); err != nil {
			return count, "", fmt.Errorf("%w: line %d decode: %v", ErrChainBroken, lineNo, err)
		}
		if entry.GetSchemaVersion() != ProtoAuditSchemaVersion {
			return count, "", fmt.Errorf("%w: line %d unexpected schema version %q", ErrChainBroken, lineNo, entry.GetSchemaVersion())
		}
		if entry.GetIndex() != expectedIndex {
			return count, "", fmt.Errorf("%w: line %d expected index %d, got %d", ErrChainBroken, lineNo, expectedIndex, entry.GetIndex())
		}
		if entry.GetPrevSha256() != expectedPrev {
			return count, "", fmt.Errorf("%w: line %d prevSha256 mismatch (got %q, want %q)", ErrChainBroken, lineNo, entry.GetPrevSha256(), expectedPrev)
		}
		pbRec := entry.GetRecord()
		if pbRec == nil {
			return count, "", fmt.Errorf("%w: line %d missing record", ErrChainBroken, lineNo)
		}
		// Hash is computed over the unsigned AuditRecord payload before PrevHash/RecordHash are attached.
		unsignedRec := proto.CloneOf(pbRec)
		unsignedRec.PrevHash = ""
		unsignedRec.RecordHash = ""

		wantHash, err := computeProtoRecordHash(entry.GetIndex(), entry.GetPrevSha256(), unsignedRec)
		if err != nil {
			return count, "", fmt.Errorf("%w: line %d compute hash: %v", ErrChainBroken, lineNo, err)
		}
		if entry.GetRecordSha256() != wantHash {
			return count, "", fmt.Errorf("%w: line %d recordSha256 mismatch", ErrChainBroken, lineNo)
		}

		expectedPrev = entry.GetRecordSha256()
		expectedIndex++
		count++
	}
	if err := scanner.Err(); err != nil {
		return count, "", fmt.Errorf("%w: scan error: %v", ErrChainBroken, err)
	}
	return count, expectedPrev, nil
}

func computeProtoRecordHash(index uint64, prevHash string, rec *convergev1.AuditRecord) (string, error) {
	canonical, err := deterministicProtoMarshal.Marshal(rec)
	if err != nil {
		return "", fmt.Errorf("marshal canonical proto audit record: %w", err)
	}
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%d|%s|", index, prevHash)
	_, _ = h.Write(canonical)
	return hex.EncodeToString(h.Sum(nil)), nil
}
