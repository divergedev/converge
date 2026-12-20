package auth

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type stubTokenRefresher struct {
	calls atomic.Int32
	fn    func(ctx context.Context, dataRegion, connector, refreshToken string) (OAuthToken, error)
}

func (s *stubTokenRefresher) RefreshToken(ctx context.Context, dataRegion, connector, refreshToken string) (OAuthToken, error) {
	s.calls.Add(1)
	return s.fn(ctx, dataRegion, connector, refreshToken)
}

func TestRefreshingTokenVault_FreshLeewayExpiredAndSingleflight(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC)
	store := newMemBlobStore()
	base, err := NewEncryptedTokenVault(DeriveVaultKey("refresh-vault-test-key"), store)
	if err != nil {
		t.Fatal(err)
	}
	base.WithClock(func() time.Time { return now })

	refresher := &stubTokenRefresher{
		fn: func(_ context.Context, _, _ string, rt string) (OAuthToken, error) {
			time.Sleep(25 * time.Millisecond)
			return OAuthToken{
				AccessToken:  "rotated-access",
				RefreshToken: "rotated-refresh",
				ExpiresAt:    now.Add(time.Hour),
			}, nil
		},
	}

	rv, err := NewRefreshingTokenVault(RefreshingTokenVaultConfig{
		Vault:         base,
		Refresher:     refresher,
		RefreshLeeway: 5 * time.Minute,
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Fresh token skips refresher entirely.
	if err := rv.PutConnectorToken(ctx, "alice", "us", "tracker", OAuthToken{
		AccessToken:  "fresh-tok",
		RefreshToken: "rt-1",
		Scopes:       []string{"read"},
		ExpiresAt:    now.Add(30 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	got, err := rv.GetConnectorToken(ctx, "alice", "us", "tracker")
	if err != nil || got.AccessToken != "fresh-tok" || refresher.calls.Load() != 0 {
		t.Fatalf("expected fresh token with 0 refresh calls, got tok=%+v err=%v calls=%d", got, err, refresher.calls.Load())
	}

	// 2. Expiring within leeway coalesces 5 concurrent reads into exactly 1 refresh.
	now = now.Add(27 * time.Minute) // 3m remaining (< 5m leeway)
	var wg sync.WaitGroup
	errs := make(chan error, 5)
	toks := make(chan string, 5)
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok, e := rv.GetConnectorToken(ctx, "alice", "us", "tracker")
			errs <- e
			toks <- tok.AccessToken
		}()
	}
	wg.Wait()
	close(errs)
	close(toks)
	for e := range errs {
		if e != nil {
			t.Fatalf("concurrent GetConnectorToken failed: %v", e)
		}
	}
	for at := range toks {
		if at != "rotated-access" {
			t.Fatalf("expected rotated-access, got %q", at)
		}
	}
	if refresher.calls.Load() != 1 {
		t.Fatalf("expected exactly 1 coalesced refresh call, got %d", refresher.calls.Load())
	}

	// Persisted token carries rotated refresh_token and preserved scopes.
	stored, err := base.GetConnectorTokenAllowExpired(ctx, "alice", "us", "tracker")
	if err != nil || stored.RefreshToken != "rotated-refresh" || len(stored.Scopes) != 1 || stored.Scopes[0] != "read" {
		t.Fatalf("unexpected persisted rotated token: %+v err=%v", stored, err)
	}

	// 3. Expired token with valid refresh_token refreshes cleanly.
	now = now.Add(2 * time.Hour)
	refresher.fn = func(_ context.Context, _, _, rt string) (OAuthToken, error) {
		return OAuthToken{AccessToken: "after-expiry-access", ExpiresAt: now.Add(time.Hour)}, nil
	}
	got2, err := rv.GetConnectorToken(ctx, "alice", "us", "tracker")
	if err != nil || got2.AccessToken != "after-expiry-access" || got2.RefreshToken != "rotated-refresh" {
		t.Fatalf("expected refresh after expiry preserving refresh_token, got %+v err=%v", got2, err)
	}
}

func TestRefreshingTokenVault_ErrorPoliciesAndMissingRefresh(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC)
	store := newMemBlobStore()
	base, err := NewEncryptedTokenVault(DeriveVaultKey("refresh-vault-err-key"), store)
	if err != nil {
		t.Fatal(err)
	}
	base.WithClock(func() time.Time { return now })

	refresher := &stubTokenRefresher{
		fn: func(_ context.Context, _, _, _ string) (OAuthToken, error) {
			return OAuthToken{}, fmt.Errorf("%w: HTTP 503", ErrOAuthRefreshFailed)
		},
	}
	rv, err := NewRefreshingTokenVault(RefreshingTokenVaultConfig{
		Vault:         base,
		Refresher:     refresher,
		RefreshLeeway: 5 * time.Minute,
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Transient error within leeway keeps serving valid access token.
	_ = rv.PutConnectorToken(ctx, "bob", "us", "tracker", OAuthToken{
		AccessToken:  "still-valid",
		RefreshToken: "rt-bob",
		ExpiresAt:    now.Add(2 * time.Minute),
	})
	tok, err := rv.GetConnectorToken(ctx, "bob", "us", "tracker")
	if err != nil || tok.AccessToken != "still-valid" {
		t.Fatalf("expected valid token returned on transient leeway error, got %+v err=%v", tok, err)
	}

	// invalid_grant fails closed even during leeway.
	refresher.fn = func(_ context.Context, _, _, _ string) (OAuthToken, error) {
		return OAuthToken{}, ErrOAuthRefreshInvalidGrant
	}
	if _, err := rv.GetConnectorToken(ctx, "bob", "us", "tracker"); !errors.Is(err, ErrTokenExpired) || !errors.Is(err, ErrOAuthRefreshInvalidGrant) {
		t.Fatalf("expected ErrTokenExpired + ErrOAuthRefreshInvalidGrant, got %v", err)
	}

	// Transient error after expiry fails closed.
	now = now.Add(10 * time.Minute)
	refresher.fn = func(_ context.Context, _, _, _ string) (OAuthToken, error) {
		return OAuthToken{}, ErrOAuthRefreshFailed
	}
	if _, err := rv.GetConnectorToken(ctx, "bob", "us", "tracker"); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired after expiry on failed refresh, got %v", err)
	}

	// Missing refresh token: succeeds inside leeway, fails closed after expiry.
	_ = rv.PutConnectorToken(ctx, "carol", "us", "design", OAuthToken{
		AccessToken: "manual-tok",
		ExpiresAt:   now.Add(2 * time.Minute),
	})
	tok, err = rv.GetConnectorToken(ctx, "carol", "us", "design")
	if err != nil || tok.AccessToken != "manual-tok" {
		t.Fatalf("expected manual token inside leeway, got %+v err=%v", tok, err)
	}
	now = now.Add(3 * time.Minute)
	if _, err := rv.GetConnectorToken(ctx, "carol", "us", "design"); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired for expired manual token, got %v", err)
	}
}
