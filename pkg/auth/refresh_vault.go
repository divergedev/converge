package auth

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	defaultRefreshLeeway  = 5 * time.Minute
	defaultRefreshTimeout = 30 * time.Second
)

// OAuthTokenRefresher exchanges a refresh token for a fresh OAuthToken within a cell region.
type OAuthTokenRefresher interface {
	RefreshToken(ctx context.Context, dataRegion, connector, refreshToken string) (OAuthToken, error)
}

var _ OAuthTokenRefresher = (*OAuthBroker)(nil)

// RefreshingTokenVaultConfig configures a singleflight RefreshingTokenVault wrapper.
type RefreshingTokenVaultConfig struct {
	Vault         TokenVault
	Refresher     OAuthTokenRefresher
	RefreshLeeway time.Duration
	Now           func() time.Time
}

type refreshFlight struct {
	done chan struct{}
	tok  OAuthToken
	err  error
}

// RefreshingTokenVault wraps a TokenVault and transparently refreshes expiring or
// expired delegated OAuth tokens using singleflight deduplication per (principal, region, connector).
type RefreshingTokenVault struct {
	inner     TokenVault
	refresher OAuthTokenRefresher
	leeway    time.Duration
	now       func() time.Time

	mu      sync.Mutex
	flights map[string]*refreshFlight
}

var (
	_ TokenVault           = (*RefreshingTokenVault)(nil)
	_ MetadataTokenVault   = (*RefreshingTokenVault)(nil)
	_ BulkRevokeTokenVault = (*RefreshingTokenVault)(nil)
	_ RawTokenVault        = (*RefreshingTokenVault)(nil)
)

// NewRefreshingTokenVault constructs a validated RefreshingTokenVault wrapping cfg.Vault.
func NewRefreshingTokenVault(cfg RefreshingTokenVaultConfig) (*RefreshingTokenVault, error) {
	if cfg.Vault == nil {
		return nil, errors.New("auth: refreshing token vault requires backing Vault")
	}
	if cfg.Refresher == nil {
		return nil, errors.New("auth: refreshing token vault requires Refresher")
	}
	leeway := cfg.RefreshLeeway
	if leeway <= 0 {
		leeway = defaultRefreshLeeway
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &RefreshingTokenVault{
		inner:     cfg.Vault,
		refresher: cfg.Refresher,
		leeway:    leeway,
		now:       nowFn,
		flights:   make(map[string]*refreshFlight),
	}, nil
}

// GetConnectorToken returns a valid delegated OAuth token, transparently refreshing and
// persisting a rotated token when expiring within RefreshLeeway or already expired.
func (v *RefreshingTokenVault) GetConnectorToken(ctx context.Context, principalID, dataRegion, connector string) (OAuthToken, error) {
	tok, err := v.getRaw(ctx, principalID, dataRegion, connector)
	if err != nil {
		return OAuthToken{}, err
	}
	now := v.now().UTC()
	if tok.ExpiresAt.IsZero() || now.Add(v.leeway).Before(tok.ExpiresAt) {
		return tok, nil
	}
	if strings.TrimSpace(tok.RefreshToken) == "" {
		if !now.Before(tok.ExpiresAt) {
			return OAuthToken{}, ErrTokenExpired
		}
		return tok, nil
	}
	return v.refreshSingleflight(ctx, principalID, dataRegion, connector)
}

func (v *RefreshingTokenVault) getRaw(ctx context.Context, principalID, dataRegion, connector string) (OAuthToken, error) {
	if raw, ok := v.inner.(RawTokenVault); ok {
		return raw.GetConnectorTokenAllowExpired(ctx, principalID, dataRegion, connector)
	}
	return v.inner.GetConnectorToken(ctx, principalID, dataRegion, connector)
}

func (v *RefreshingTokenVault) refreshSingleflight(ctx context.Context, principalID, dataRegion, connector string) (OAuthToken, error) {
	key := strings.TrimSpace(principalID) + "\x00" + strings.ToLower(strings.TrimSpace(dataRegion)) + "\x00" + strings.TrimSpace(connector)

	v.mu.Lock()
	if existing, ok := v.flights[key]; ok {
		v.mu.Unlock()
		select {
		case <-existing.done:
			return existing.tok, existing.err
		case <-ctx.Done():
			return OAuthToken{}, ctx.Err()
		}
	}
	flight := &refreshFlight{done: make(chan struct{})}
	v.flights[key] = flight
	v.mu.Unlock()

	defer func() {
		v.mu.Lock()
		delete(v.flights, key)
		close(flight.done)
		v.mu.Unlock()
	}()

	// Re-read inside the leader so concurrent replicas/goroutines don't double-rotate.
	latest, err := v.getRaw(ctx, principalID, dataRegion, connector)
	if err != nil {
		flight.err = err
		return OAuthToken{}, err
	}
	now := v.now().UTC()
	if latest.ExpiresAt.IsZero() || now.Add(v.leeway).Before(latest.ExpiresAt) {
		flight.tok = latest
		return latest, nil
	}
	if strings.TrimSpace(latest.RefreshToken) == "" {
		if !now.Before(latest.ExpiresAt) {
			flight.err = ErrTokenExpired
			return OAuthToken{}, ErrTokenExpired
		}
		flight.tok = latest
		return latest, nil
	}

	// Detach cancellation so an inbound client disconnect cannot lose a rotated refresh token.
	refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultRefreshTimeout)
	defer cancel()

	refreshed, refreshErr := v.refresher.RefreshToken(refreshCtx, dataRegion, connector, latest.RefreshToken)
	if refreshErr != nil {
		if !now.Before(latest.ExpiresAt) || errors.Is(refreshErr, ErrOAuthRefreshInvalidGrant) {
			flight.err = fmt.Errorf("%w: %w", ErrTokenExpired, refreshErr)
			return OAuthToken{}, flight.err
		}
		// Still within leeway and upstream failed transiently: keep serving valid access token.
		flight.tok = latest
		return latest, nil
	}
	if strings.TrimSpace(refreshed.RefreshToken) == "" {
		refreshed.RefreshToken = latest.RefreshToken
	}
	if len(refreshed.Scopes) == 0 && len(latest.Scopes) > 0 {
		refreshed.Scopes = slices.Clone(latest.Scopes)
	}
	if putErr := v.inner.PutConnectorToken(refreshCtx, principalID, dataRegion, connector, refreshed); putErr != nil {
		flight.err = fmt.Errorf("auth: persist refreshed token: %w", putErr)
		return OAuthToken{}, flight.err
	}
	flight.tok = refreshed
	return refreshed, nil
}

// GetConnectorTokenAllowExpired delegates to the backing vault when supported.
func (v *RefreshingTokenVault) GetConnectorTokenAllowExpired(ctx context.Context, principalID, dataRegion, connector string) (OAuthToken, error) {
	return v.getRaw(ctx, principalID, dataRegion, connector)
}

// PutConnectorToken delegates to the backing vault.
func (v *RefreshingTokenVault) PutConnectorToken(ctx context.Context, principalID, dataRegion, connector string, tok OAuthToken) error {
	return v.inner.PutConnectorToken(ctx, principalID, dataRegion, connector, tok)
}

// DeleteConnectorToken delegates to the backing vault.
func (v *RefreshingTokenVault) DeleteConnectorToken(ctx context.Context, principalID, dataRegion, connector string) error {
	return v.inner.DeleteConnectorToken(ctx, principalID, dataRegion, connector)
}

// ListConnected delegates to the backing vault.
func (v *RefreshingTokenVault) ListConnected(ctx context.Context, principalID, dataRegion string) ([]string, error) {
	return v.inner.ListConnected(ctx, principalID, dataRegion)
}

// ListConnectedMetadata delegates to the backing MetadataTokenVault when supported.
func (v *RefreshingTokenVault) ListConnectedMetadata(ctx context.Context, principalID, dataRegion string) ([]ConnectedTokenMetadata, error) {
	if mv, ok := v.inner.(MetadataTokenVault); ok {
		return mv.ListConnectedMetadata(ctx, principalID, dataRegion)
	}
	names, err := v.inner.ListConnected(ctx, principalID, dataRegion)
	if err != nil {
		return nil, err
	}
	out := make([]ConnectedTokenMetadata, 0, len(names))
	for _, n := range names {
		out = append(out, ConnectedTokenMetadata{Connector: n, DataRegion: strings.ToLower(strings.TrimSpace(dataRegion))})
	}
	return out, nil
}

// RevokeConnectorTokens delegates to the backing BulkRevokeTokenVault when supported.
func (v *RefreshingTokenVault) RevokeConnectorTokens(ctx context.Context, dataRegion, connector string) (int64, error) {
	if bv, ok := v.inner.(BulkRevokeTokenVault); ok {
		return bv.RevokeConnectorTokens(ctx, dataRegion, connector)
	}
	return 0, ErrBulkRevokeUnsupported
}
