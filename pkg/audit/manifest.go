package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	// ManifestFilename is the canonical daily WORM manifest object name within a YYYY/MM/DD prefix.
	ManifestFilename = "_manifest.json"
	// ManifestSchemaVersion identifies the DailyManifest canonical hash format.
	ManifestSchemaVersion = "converge.v1.AuditDailyManifest.v1"
)

// ErrManifestInvalid indicates tamper, deletion, reordering, or unexpected objects relative to a DailyManifest.
var ErrManifestInvalid = errors.New("audit daily manifest verification failed")

// ManifestEntry records the exact key, SHA-256 digest, and byte length of one WORM audit object.
type ManifestEntry struct {
	Key       string `json:"key"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"sizeBytes"`
}

// DailyManifest binds all audit objects for a UTC date into a day-over-day SHA-256 chain.
type DailyManifest struct {
	SchemaVersion      string          `json:"schemaVersion"`
	Date               string          `json:"date"`
	PrevManifestSHA256 string          `json:"prevManifestSha256"`
	Entries            []ManifestEntry `json:"entries"`
	ManifestSHA256     string          `json:"manifestSha256"`
}

// BuildDailyManifest constructs a canonical, hash-chained DailyManifest covering objects for date (YYYY-MM-DD).
func BuildDailyManifest(date, prevManifestSHA256 string, objects map[string][]byte) (DailyManifest, error) {
	if err := validateManifestDate(date); err != nil {
		return DailyManifest{}, err
	}
	prev := strings.TrimSpace(prevManifestSHA256)
	if prev == "" {
		prev = genesisHash
	}
	if !isLowerHexSHA256(prev) {
		return DailyManifest{}, fmt.Errorf("%w: invalid prevManifestSha256 %q", ErrManifestInvalid, prevManifestSHA256)
	}

	keys := make([]string, 0, len(objects))
	for k := range objects {
		if err := validateManifestObjectKey(k); err != nil {
			return DailyManifest{}, err
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	entries := make([]ManifestEntry, 0, len(keys))
	for _, k := range keys {
		body := objects[k]
		entries = append(entries, ManifestEntry{
			Key:       k,
			SHA256:    sha256Hex(body),
			SizeBytes: int64(len(body)),
		})
	}

	m := DailyManifest{
		SchemaVersion:      ManifestSchemaVersion,
		Date:               date,
		PrevManifestSHA256: prev,
		Entries:            entries,
	}
	m.ManifestSHA256 = computeDailyManifestSHA256(m)
	return m, nil
}

// VerifyDailyManifest checks manifest schema, canonical hash, optional previous-day linkage,
// strict key ordering, and exact key-set + digest + size equality against objects.
func VerifyDailyManifest(manifest DailyManifest, objects map[string][]byte, expectedPrevSHA256 string) error {
	if manifest.SchemaVersion != ManifestSchemaVersion {
		return fmt.Errorf("%w: unexpected schemaVersion %q", ErrManifestInvalid, manifest.SchemaVersion)
	}
	if err := validateManifestDate(manifest.Date); err != nil {
		return err
	}
	if !isLowerHexSHA256(manifest.PrevManifestSHA256) {
		return fmt.Errorf("%w: invalid prevManifestSha256 %q", ErrManifestInvalid, manifest.PrevManifestSHA256)
	}
	if expected := strings.TrimSpace(expectedPrevSHA256); expected != "" && manifest.PrevManifestSHA256 != expected {
		return fmt.Errorf("%w: prevManifestSha256 mismatch (got %s, want %s)", ErrManifestInvalid, manifest.PrevManifestSHA256, expected)
	}

	for i, entry := range manifest.Entries {
		if err := validateManifestObjectKey(entry.Key); err != nil {
			return err
		}
		if i > 0 && manifest.Entries[i-1].Key >= entry.Key {
			return fmt.Errorf("%w: entries are not strictly sorted at %q", ErrManifestInvalid, entry.Key)
		}
		if !isLowerHexSHA256(entry.SHA256) {
			return fmt.Errorf("%w: invalid entry sha256 for %q", ErrManifestInvalid, entry.Key)
		}
		if entry.SizeBytes < 0 {
			return fmt.Errorf("%w: negative sizeBytes for %q", ErrManifestInvalid, entry.Key)
		}
	}

	expectedHash := computeDailyManifestSHA256(manifest)
	if !isLowerHexSHA256(manifest.ManifestSHA256) || manifest.ManifestSHA256 != expectedHash {
		return fmt.Errorf("%w: manifestSha256 mismatch (got %s, want %s)", ErrManifestInvalid, manifest.ManifestSHA256, expectedHash)
	}

	if len(objects) != len(manifest.Entries) {
		return fmt.Errorf("%w: object count mismatch (got %d, want %d)", ErrManifestInvalid, len(objects), len(manifest.Entries))
	}
	for _, entry := range manifest.Entries {
		body, ok := objects[entry.Key]
		if !ok {
			return fmt.Errorf("%w: missing object %q", ErrManifestInvalid, entry.Key)
		}
		if int64(len(body)) != entry.SizeBytes {
			return fmt.Errorf("%w: size mismatch for %q (got %d, want %d)", ErrManifestInvalid, entry.Key, len(body), entry.SizeBytes)
		}
		if got := sha256Hex(body); got != entry.SHA256 {
			return fmt.Errorf("%w: sha256 mismatch for %q (got %s, want %s)", ErrManifestInvalid, entry.Key, got, entry.SHA256)
		}
	}
	return nil
}

func computeDailyManifestSHA256(m DailyManifest) string {
	entries := m.Entries
	if entries == nil {
		entries = []ManifestEntry{}
	}
	payload, _ := json.Marshal(struct {
		SchemaVersion      string          `json:"schemaVersion"`
		Date               string          `json:"date"`
		PrevManifestSHA256 string          `json:"prevManifestSha256"`
		Entries            []ManifestEntry `json:"entries"`
	}{
		SchemaVersion:      m.SchemaVersion,
		Date:               m.Date,
		PrevManifestSHA256: m.PrevManifestSHA256,
		Entries:            entries,
	})
	return sha256Hex(payload)
}

func validateManifestDate(date string) error {
	parsed, err := time.Parse("2006-01-02", date)
	if err != nil || parsed.Format("2006-01-02") != date {
		return fmt.Errorf("%w: invalid date %q (expected canonical YYYY-MM-DD)", ErrManifestInvalid, date)
	}
	return nil
}

func validateManifestObjectKey(key string) error {
	if key == "" || strings.TrimSpace(key) != key || strings.Contains(key, "..") {
		return fmt.Errorf("%w: invalid object key %q", ErrManifestInvalid, key)
	}
	return nil
}

func isLowerHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
