package storage

import (
	"strings"
	"testing"
)

func TestSignedLocalStore_MintCheckpointUploadURL(t *testing.T) {
	store, err := NewSignedLocalStore(Config{
		RootDir:       t.TempDir(),
		BaseURL:       "http://127.0.0.1:8080",
		SigningSecret: "test-signing-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	u, err := store.MintCheckpointUploadURL(t.Context(), "run-42-g2")
	if err != nil {
		t.Fatalf("MintCheckpointUploadURL: %v", err)
	}
	if !strings.Contains(u, "/artifacts/run-42-g2/wip.patch?") {
		t.Fatalf("unexpected checkpoint URL: %q", u)
	}
	if _, err := store.MintCheckpointUploadURL(t.Context(), "../evil"); err == nil {
		t.Fatal("expected error for invalid runID")
	}
}
