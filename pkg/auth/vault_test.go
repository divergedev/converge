package auth

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

type memBlobStore struct {
	mu    sync.Mutex
	items map[string]TokenBlobRecord
}

func newMemBlobStore() *memBlobStore {
	return &memBlobStore{items: make(map[string]TokenBlobRecord)}
}

func (m *memBlobStore) key(p, r, c string) string {
	return p + "\x00" + r + "\x00" + c
}

func (m *memBlobStore) GetTokenBlob(_ context.Context, principalID, dataRegion, connector string) (TokenBlobRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.items[m.key(principalID, dataRegion, connector)]
	if !ok {
		return TokenBlobRecord{}, ErrTokenNotFound
	}
	return rec, nil
}

func (m *memBlobStore) PutTokenBlob(_ context.Context, rec TokenBlobRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.items[m.key(rec.PrincipalID, rec.DataRegion, rec.Connector)] = rec
	return nil
}

func (m *memBlobStore) DeleteTokenBlob(_ context.Context, principalID, dataRegion, connector string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := m.key(principalID, dataRegion, connector)
	if _, ok := m.items[k]; !ok {
		return ErrTokenNotFound
	}
	delete(m.items, k)
	return nil
}

func (m *memBlobStore) ListTokenBlobs(_ context.Context, principalID, dataRegion string) ([]TokenBlobRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []TokenBlobRecord
	for _, rec := range m.items {
		if rec.PrincipalID == principalID && rec.DataRegion == dataRegion {
			out = append(out, rec)
		}
	}
	return out, nil
}

func TestEncryptedTokenVaultIsolationAndExpiry(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	store := newMemBlobStore()
	key := DeriveVaultKey("phase5-test-vault-secret")
	vault, err := NewEncryptedTokenVault(key, store)
	if err != nil {
		t.Fatalf("NewEncryptedTokenVault: %v", err)
	}
	vault.WithClock(func() time.Time { return now })

	tok := OAuthToken{
		AccessToken:  "secret-oauth-token-123",
		RefreshToken: "refresh-456",
		TokenType:    "Bearer",
		Scopes:       []string{"read:wiki_doc", "read:issue_tracker"},
		ExpiresAt:    now.Add(2 * time.Hour),
	}
	if err := vault.PutConnectorToken(ctx, "alice@example.com", "eu", "wiki_doc", tok); err != nil {
		t.Fatalf("PutConnectorToken: %v", err)
	}

	got, err := vault.GetConnectorToken(ctx, "alice@example.com", "eu", "wiki_doc")
	if err != nil {
		t.Fatalf("GetConnectorToken: %v", err)
	}
	if got.AccessToken != tok.AccessToken || got.RefreshToken != tok.RefreshToken {
		t.Fatalf("unexpected decrypted token: %+v", got)
	}

	// Wrong key must fail closed.
	wrongVault, err := NewEncryptedTokenVault(DeriveVaultKey("wrong-secret"), store)
	if err != nil {
		t.Fatalf("NewEncryptedTokenVault wrong key: %v", err)
	}
	if _, err := wrongVault.GetConnectorToken(ctx, "alice@example.com", "eu", "wiki_doc"); err == nil {
		t.Fatal("expected decryption failure with wrong key")
	}

	// Replaying US blob under EU AAD (or copying ciphertext across regions/principals) must fail closed.
	rec, err := store.GetTokenBlob(ctx, "alice@example.com", "eu", "wiki_doc")
	if err != nil {
		t.Fatalf("GetTokenBlob: %v", err)
	}
	crossRegion := rec
	crossRegion.DataRegion = "us"
	if err := store.PutTokenBlob(ctx, crossRegion); err != nil {
		t.Fatalf("PutTokenBlob crossRegion: %v", err)
	}
	if _, err := vault.GetConnectorToken(ctx, "alice@example.com", "us", "wiki_doc"); err == nil {
		t.Fatal("expected AAD authentication failure when replaying eu blob in us region")
	}
	crossPrincipal := rec
	crossPrincipal.PrincipalID = "bob@example.com"
	if err := store.PutTokenBlob(ctx, crossPrincipal); err != nil {
		t.Fatalf("PutTokenBlob crossPrincipal: %v", err)
	}
	if _, err := vault.GetConnectorToken(ctx, "bob@example.com", "eu", "wiki_doc"); err == nil {
		t.Fatal("expected AAD authentication failure when replaying alice blob as bob")
	}

	// Metadata and active list before expiry.
	list, err := vault.ListConnected(ctx, "alice@example.com", "eu")
	if err != nil {
		t.Fatalf("ListConnected: %v", err)
	}
	if len(list) != 1 || list[0] != "wiki_doc" {
		t.Fatalf("expected [wiki_doc], got %v", list)
	}

	// Advance past expiration: GetConnectorToken returns ErrTokenExpired, ListConnected omits it.
	now = now.Add(3 * time.Hour)
	if _, err := vault.GetConnectorToken(ctx, "alice@example.com", "eu", "wiki_doc"); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired, got %v", err)
	}
	listAfterExpiry, err := vault.ListConnected(ctx, "alice@example.com", "eu")
	if err != nil {
		t.Fatalf("ListConnected after expiry: %v", err)
	}
	if len(listAfterExpiry) != 0 {
		t.Fatalf("expected expired connector omitted from ListConnected, got %v", listAfterExpiry)
	}

	// Metadata still surfaces expired connector so user can revoke it explicitly.
	meta, err := vault.ListConnectedMetadata(ctx, "alice@example.com", "eu")
	if err != nil {
		t.Fatalf("ListConnectedMetadata: %v", err)
	}
	if len(meta) != 1 || meta[0].Connector != "wiki_doc" || !meta[0].ExpiresAt.Equal(tok.ExpiresAt) {
		t.Fatalf("unexpected metadata: %+v", meta)
	}

	if err := vault.DeleteConnectorToken(ctx, "alice@example.com", "eu", "wiki_doc"); err != nil {
		t.Fatalf("DeleteConnectorToken: %v", err)
	}
	if _, err := vault.GetConnectorToken(ctx, "alice@example.com", "eu", "wiki_doc"); !errors.Is(err, TokenVaultErrNotFound) {
		t.Fatalf("expected TokenVaultErrNotFound after delete, got %v", err)
	}
}

func TestEncryptedTokenVault_KeyDerivationNULRejectionAndRegionNormalization(t *testing.T) {
	// Reject short passphrases (<16 chars), accept valid strict base64, and reject non-canonical base64 padding as raw key.
	if _, err := ParseOrDeriveVaultKey("short-key"); err == nil {
		t.Fatal("expected short passphrase (<16 chars) to be rejected")
	}
	b64Zero, err := ParseOrDeriveVaultKey("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	if err != nil || len(b64Zero) != 32 || b64Zero[0] != 0 || b64Zero[31] != 0 {
		t.Fatalf("expected valid strict base64 32-byte zero key, got %x err=%v", b64Zero, err)
	}
	nonCanon, err := ParseOrDeriveVaultKey("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB=")
	if err != nil || (nonCanon[0] == 0 && nonCanon[31] == 0) {
		t.Fatalf("expected non-canonical base64 padding NOT to decode via base64 branch, got %x err=%v", nonCanon, err)
	}
	key, err := ParseOrDeriveVaultKey("  0123456789abcdef0123456789abcdef  ")
	if err != nil || len(key) != 32 {
		t.Fatalf("expected trimmed 32-byte key to parse cleanly, got len=%d err=%v", len(key), err)
	}

	store := newMemBlobStore()
	vault, err := NewEncryptedTokenVault(key, store)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Embedded NUL bytes in principalID, dataRegion, or connector MUST be rejected.
	if err := vault.PutConnectorToken(ctx, "alice\x00evil", "eu", "wiki_doc", OAuthToken{AccessToken: "tok"}); err == nil {
		t.Fatal("expected NUL byte in principalID to be rejected")
	}
	if err := vault.PutConnectorToken(ctx, "alice@example.com", "eu\x00us", "wiki_doc", OAuthToken{AccessToken: "tok"}); err == nil {
		t.Fatal("expected NUL byte in dataRegion to be rejected")
	}
	if err := vault.PutConnectorToken(ctx, "alice@example.com", "eu", "wiki\x00doc", OAuthToken{AccessToken: "tok"}); err == nil {
		t.Fatal("expected NUL byte in connector to be rejected")
	}

	// Lowercase dataRegion normalization: storing under "EU" must open cleanly under "eu".
	if err := vault.PutConnectorToken(ctx, "alice@example.com", "EU", "wiki_doc", OAuthToken{
		AccessToken: "eu-tok-norm",
		ExpiresAt:   time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatalf("PutConnectorToken uppercase EU: %v", err)
	}
	got, err := vault.GetConnectorToken(ctx, "alice@example.com", "eu", "wiki_doc")
	if err != nil || got.AccessToken != "eu-tok-norm" {
		t.Fatalf("expected normalized lowercase region lookup to succeed, got %+v err=%v", got, err)
	}
	meta, err := vault.ListConnectedMetadata(ctx, "alice@example.com", "EU")
	if err != nil || len(meta) != 1 || meta[0].DataRegion != "eu" {
		t.Fatalf("expected normalized metadata region eu, got %+v err=%v", meta, err)
	}
}

func TestEncryptedTokenVault_KeyringRotationAndV2AAD(t *testing.T) {
	ctx := context.Background()
	store := newMemBlobStore()
	k1 := DeriveVaultKey("rotation-key-one-secret")
	k2 := DeriveVaultKey("rotation-key-two-secret")

	// 1. Legacy v1 blob written by NewEncryptedTokenVault decrypts via keyring vault containing k1.
	legacyVault, err := NewEncryptedTokenVault(k1, store)
	if err != nil {
		t.Fatal(err)
	}
	if err := legacyVault.PutConnectorToken(ctx, "alice", "eu", "issue_tracker", OAuthToken{AccessToken: "tok-v1"}); err != nil {
		t.Fatal(err)
	}

	// 2. Rotate active key to k2 while retaining k1 for read compatibility.
	rotatedVault, err := NewKeyringTokenVault("k2", map[string][]byte{"k1": k1, "k2": k2}, store)
	if err != nil {
		t.Fatal(err)
	}
	gotLegacy, err := rotatedVault.GetConnectorToken(ctx, "alice", "eu", "issue_tracker")
	if err != nil || gotLegacy.AccessToken != "tok-v1" {
		t.Fatalf("expected legacy v1 blob to decrypt after rotation to k2, got %+v err=%v", gotLegacy, err)
	}

	// 3. New write uses v2 envelope with key_id="k2".
	if err := rotatedVault.PutConnectorToken(ctx, "alice", "eu", "design_spec", OAuthToken{AccessToken: "tok-v2"}); err != nil {
		t.Fatal(err)
	}
	recV2, err := store.GetTokenBlob(ctx, "alice", "eu", "design_spec")
	if err != nil {
		t.Fatal(err)
	}
	if len(recV2.EncryptedBlob) < 4 || recV2.EncryptedBlob[0] != vaultEnvelopeVersionV2 || recV2.EncryptedBlob[1] != 2 || string(recV2.EncryptedBlob[2:4]) != "k2" {
		t.Fatalf("expected v2 envelope header with key_id=k2, got %x", recV2.EncryptedBlob[:min(len(recV2.EncryptedBlob), 8)])
	}

	// 4. Tampering with key_id byte in v2 envelope fails authentication (AAD binding).
	tampered := append([]byte(nil), recV2.EncryptedBlob...)
	tampered[3] = '1'
	if err := store.PutTokenBlob(ctx, TokenBlobRecord{
		PrincipalID:   "alice",
		DataRegion:    "eu",
		Connector:     "design_spec",
		EncryptedBlob: tampered,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := rotatedVault.GetConnectorToken(ctx, "alice", "eu", "design_spec"); err == nil {
		t.Fatal("expected AAD failure when v2 key_id header is tampered")
	}

	// 5. Dropping k1 from keyring fails closed on v1 blob encrypted with k1.
	k2OnlyVault, err := NewKeyringTokenVault("k2", map[string][]byte{"k2": k2}, store)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k2OnlyVault.GetConnectorToken(ctx, "alice", "eu", "issue_tracker"); err == nil {
		t.Fatal("expected decryption failure once k1 is removed from keyring")
	}

	// 6. ParseKeyringSpec single-key, multi-key, and malformed inputs.
	active, keys, err := ParseKeyringSpec("legacy-single-secret-123456")
	if err != nil || active != "v1" || len(keys) != 1 {
		t.Fatalf("unexpected single-key ParseKeyringSpec: active=%q len=%d err=%v", active, len(keys), err)
	}
	active, keys, err = ParseKeyringSpec("k2=rotation-key-two-secret,k1=rotation-key-one-secret")
	if err != nil || active != "k2" || len(keys) != 2 {
		t.Fatalf("unexpected multi-key ParseKeyringSpec: active=%q len=%d err=%v", active, len(keys), err)
	}
	// Padded standard base64 32-byte key parses as legacy single key "v1", not as keyID=secret.
	active, keys, err = ParseKeyringSpec("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	if err != nil || active != "v1" || len(keys) != 1 || keys["v1"][0] != 0 || keys["v1"][31] != 0 {
		t.Fatalf("expected padded base64 key parsed as v1 zero key, got active=%q len=%d err=%v", active, len(keys), err)
	}
	// Explicit single-entry keyring retains its declared activeKeyID.
	active, keys, err = ParseKeyringSpec("k2=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil || active != "k2" || len(keys) != 1 {
		t.Fatalf("expected single-entry keyring active=k2, got active=%q len=%d err=%v", active, len(keys), err)
	}
	// Malformed keyring errors MUST NOT echo secret values or key IDs.
	for _, tc := range []struct {
		spec   string
		secret string
	}{
		{"", ""},
		{"k1=short", "short"},
		{"k1=secret-value-1234,k1=secret-value-5678", "secret-value"},
		{"k2=secret-alpha-123456,SUPER_SECRET_DO_NOT_LEAK", "SUPER_SECRET_DO_NOT_LEAK"},
		{"SUPER_SECRET_ID=short", "SUPER_SECRET_ID"},
		{"=SUPER_SECRET_VALUE", "SUPER_SECRET_VALUE"},
	} {
		_, _, err := ParseKeyringSpec(tc.spec)
		if err == nil {
			t.Fatalf("expected ParseKeyringSpec to fail for malformed spec")
		}
		if tc.secret != "" && strings.Contains(err.Error(), tc.secret) {
			t.Fatalf("ParseKeyringSpec error leaked secret material: %v", err)
		}
	}
}

type bulkMemBlobStore struct {
	*memBlobStore
}

func (s *bulkMemBlobStore) DeleteTokenBlobsByConnector(_ context.Context, dataRegion, connector string) (int64, error) {
	connector = strings.TrimSpace(connector)
	normRegion := strings.ToLower(strings.TrimSpace(dataRegion))
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int64
	for k, rec := range s.items {
		if rec.Connector != connector {
			continue
		}
		if normRegion != "" && strings.ToLower(strings.TrimSpace(rec.DataRegion)) != normRegion {
			continue
		}
		delete(s.items, k)
		n++
	}
	return n, nil
}

func TestEncryptedTokenVault_RevokeConnectorTokens(t *testing.T) {
	ctx := context.Background()
	key := DeriveVaultKey("bulk-revoke-vault-key-secret")

	// Unsupported store fails closed with ErrBulkRevokeUnsupported.
	plainStore := newMemBlobStore()
	plainVault, err := NewEncryptedTokenVault(key, plainStore)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plainVault.RevokeConnectorTokens(ctx, "eu", "issue_tracker"); !errors.Is(err, ErrBulkRevokeUnsupported) {
		t.Fatalf("expected ErrBulkRevokeUnsupported, got %v", err)
	}
	if _, err := plainVault.RevokeConnectorTokens(ctx, "eu", "   "); err == nil {
		t.Fatal("expected empty connector to be rejected")
	}

	// Bulk-capable store revokes region-scoped tokens and preserves other regions/connectors.
	bulkStore := &bulkMemBlobStore{memBlobStore: newMemBlobStore()}
	vault, err := NewEncryptedTokenVault(key, bulkStore)
	if err != nil {
		t.Fatal(err)
	}
	future := time.Now().UTC().Add(time.Hour)
	for _, entry := range []struct{ principal, region, connector string }{
		{"alice", "eu", "issue_tracker"},
		{"bob", "eu", "issue_tracker"},
		{"alice", "us", "issue_tracker"},
		{"alice", "eu", "wiki_doc"},
	} {
		if err := vault.PutConnectorToken(ctx, entry.principal, entry.region, entry.connector, OAuthToken{
			AccessToken: "tok-" + entry.principal + "-" + entry.region + "-" + entry.connector,
			ExpiresAt:   future,
		}); err != nil {
			t.Fatal(err)
		}
	}

	deleted, err := vault.RevokeConnectorTokens(ctx, "EU", "issue_tracker")
	if err != nil || deleted != 2 {
		t.Fatalf("expected 2 EU issue_tracker tokens revoked, got deleted=%d err=%v", deleted, err)
	}
	if _, err := vault.GetConnectorToken(ctx, "alice", "eu", "issue_tracker"); !errors.Is(err, ErrTokenNotFound) {
		t.Fatalf("expected alice eu issue_tracker deleted, got %v", err)
	}
	if _, err := vault.GetConnectorToken(ctx, "bob", "eu", "issue_tracker"); !errors.Is(err, ErrTokenNotFound) {
		t.Fatalf("expected bob eu issue_tracker deleted, got %v", err)
	}
	if _, err := vault.GetConnectorToken(ctx, "alice", "us", "issue_tracker"); err != nil {
		t.Fatalf("expected alice us issue_tracker preserved, got %v", err)
	}
	if _, err := vault.GetConnectorToken(ctx, "alice", "eu", "wiki_doc"); err != nil {
		t.Fatalf("expected alice eu wiki_doc preserved, got %v", err)
	}

	// Global revoke (empty region) removes remaining issue_tracker tokens across all regions.
	deleted, err = vault.RevokeConnectorTokens(ctx, "", "issue_tracker")
	if err != nil || deleted != 1 {
		t.Fatalf("expected 1 global issue_tracker token revoked, got deleted=%d err=%v", deleted, err)
	}
	if _, err := vault.GetConnectorToken(ctx, "alice", "eu", "wiki_doc"); err != nil {
		t.Fatalf("expected wiki_doc preserved after global issue_tracker revoke, got %v", err)
	}
}
