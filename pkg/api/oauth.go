package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"connectrpc.com/connect"
	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/residency"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	oauthTxCookieName       = "converge_oauth_tx"
	oauthCallbackPath       = "/api/v1/oauth/callback"
	maxOAuthErrorLength     = 64
	oauthExpiringSoonWindow = 10 * time.Minute
)

func oauthAccountStatus(now, expiresAt time.Time, hasRefreshToken, expired bool) string {
	if expiresAt.IsZero() {
		return "connected"
	}
	if expired || !now.Before(expiresAt) {
		if hasRefreshToken {
			return "refreshable"
		}
		return "needs_reconnect"
	}
	if !now.Add(oauthExpiringSoonWindow).Before(expiresAt) && !hasRefreshToken {
		return "expiring_soon"
	}
	return "connected"
}

func (s *Server) cellRegion() string {
	if s.cfg.Residency == nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(s.cfg.Residency.CellRegion))
}

func (s *Server) vaultRegion() (string, error) {
	if s.cfg.Residency != nil && s.cfg.Residency.Mode == residency.ModeSovereignCell {
		r := s.cellRegion()
		if r == "" {
			return "", errors.New("sovereign_cell residency requires cell_region")
		}
		return r, nil
	}
	if r := s.cellRegion(); r != "" {
		return r, nil
	}
	return "default", nil
}

// ListConnectedOAuth lists non-secret metadata for the caller's cell-scoped delegated OAuth accounts.
func (s *Server) ListConnectedOAuth(ctx context.Context, req *connect.Request[convergev1.ListConnectedOAuthRequest]) (*connect.Response[convergev1.ListConnectedOAuthResponse], error) {
	var hdr http.Header
	if req != nil {
		hdr = req.Header()
	}
	p, err := s.authenticateConnect(ctx, hdr)
	if err != nil {
		return nil, err
	}
	dataRegion, regErr := s.vaultRegion()
	if regErr != nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, regErr)
	}
	resp := &convergev1.ListConnectedOAuthResponse{
		DataRegion: s.cellRegion(),
	}
	now := time.Now().UTC()
	if s.cfg.OAuthBroker != nil {
		now = s.cfg.OAuthBroker.Now()
	}
	statusByConnector := make(map[string]string)
	if s.cfg.TokenVault != nil && strings.TrimSpace(p.ID) != "" {
		if metaVault, ok := s.cfg.TokenVault.(auth.MetadataTokenVault); ok {
			items, err := metaVault.ListConnectedMetadata(ctx, p.ID, dataRegion)
			if err != nil {
				return nil, connect.NewError(connect.CodeInternal, err)
			}
			resp.Accounts = make([]*convergev1.ConnectedOAuthAccount, 0, len(items))
			for _, item := range items {
				st := oauthAccountStatus(now, item.ExpiresAt, item.HasRefreshToken, item.Expired)
				statusByConnector[item.Connector] = st
				acct := &convergev1.ConnectedOAuthAccount{
					Connector:       item.Connector,
					DataRegion:      item.DataRegion,
					Scopes:          slices.Clone(item.Scopes),
					HasRefreshToken: item.HasRefreshToken,
					Status:          st,
				}
				if !item.UpdatedAt.IsZero() {
					acct.UpdatedAt = timestamppb.New(item.UpdatedAt.UTC())
				}
				if !item.ExpiresAt.IsZero() {
					acct.ExpiresAt = timestamppb.New(item.ExpiresAt.UTC())
				}
				resp.Accounts = append(resp.Accounts, acct)
			}
		} else {
			names, err := s.cfg.TokenVault.ListConnected(ctx, p.ID, dataRegion)
			if err != nil {
				return nil, connect.NewError(connect.CodeInternal, err)
			}
			sort.Strings(names)
			resp.Accounts = make([]*convergev1.ConnectedOAuthAccount, 0, len(names))
			for _, name := range names {
				statusByConnector[name] = "connected"
				resp.Accounts = append(resp.Accounts, &convergev1.ConnectedOAuthAccount{
					Connector:  name,
					DataRegion: dataRegion,
					Status:     "connected",
				})
			}
		}
	}
	if s.cfg.OAuthBroker != nil {
		avail := s.cfg.OAuthBroker.AvailableForRegion(dataRegion)
		resp.AvailableConnectors = make([]*convergev1.AvailableOAuthConnector, 0, len(avail))
		for _, cfg := range avail {
			st, exists := statusByConnector[cfg.ConnectorID]
			if !exists {
				st = "not_connected"
			}
			resp.AvailableConnectors = append(resp.AvailableConnectors, &convergev1.AvailableOAuthConnector{
				Connector:   cfg.ConnectorID,
				DisplayName: cfg.DisplayName,
				Kind:        cfg.Kind,
				Scopes:      slices.Clone(cfg.Scopes),
				Connected:   exists && st != "needs_reconnect",
				Status:      st,
			})
		}
	}
	return connect.NewResponse(resp), nil
}

// StartOAuthConnect initiates a stateless PKCE (S256) delegated OAuth2 authorization flow.
// Requires an interactive human web session and sets an HttpOnly encrypted transaction cookie.
func (s *Server) StartOAuthConnect(ctx context.Context, req *connect.Request[convergev1.StartOAuthConnectRequest]) (*connect.Response[convergev1.StartOAuthConnectResponse], error) {
	var hdr http.Header
	if req != nil {
		hdr = req.Header()
	}
	p, err := s.authenticateConnect(ctx, hdr)
	if err != nil {
		return nil, err
	}
	connector := strings.TrimSpace(req.Msg.GetConnector())
	if p.Kind != auth.PrincipalHuman || p.Channel != auth.ChannelWebInteractive {
		msg := "HUMAN_CONFIRMATION_REQUIRED: connecting delegated OAuth accounts requires an interactive human web session"
		if base := strings.TrimSpace(s.cfg.ConfirmationBaseURL); base != "" {
			msg = fmt.Sprintf("%s (confirm at: %s)", msg, base)
		}
		s.recordAuthzAudit(ctx, p, "oauth:start", connector, &authFailure{
			httpStatus:  http.StatusForbidden,
			connectCode: connect.CodePermissionDenied,
			code:        "HUMAN_CONFIRMATION_REQUIRED",
			err:         errors.New(msg),
		})
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New(msg))
	}
	if connector == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("connector is required"))
	}
	if s.cfg.OAuthBroker == nil || s.cfg.TokenVault == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("oauth connect flow is not configured"))
	}
	dataRegion, regErr := s.vaultRegion()
	if regErr != nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, regErr)
	}
	authURL, txCookie, err := s.cfg.OAuthBroker.BeginConnect(p.ID, dataRegion, connector, req.Msg.GetReturnPath())
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrOAuthProviderNotFound):
			return nil, connect.NewError(connect.CodeNotFound, err)
		case errors.Is(err, auth.ErrOAuthRegionDenied):
			return nil, connect.NewError(connect.CodePermissionDenied, err)
		default:
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		}
	}
	s.recordAuthzAudit(ctx, p, "oauth:start", connector, nil)

	resp := connect.NewResponse(&convergev1.StartOAuthConnectResponse{
		AuthorizationUrl: authURL,
		Connector:        connector,
		DataRegion:       dataRegion,
	})
	cookie := &http.Cookie{
		Name:     oauthTxCookieName,
		Value:    txCookie,
		Path:     oauthCallbackPath,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(s.cfg.OAuthBroker.TxTTL().Seconds()),
		Secure:   s.cfg.OAuthBroker.CallbackIsHTTPS(),
	}
	resp.Header().Add("Set-Cookie", cookie.String())
	return resp, nil
}

// OAuthCallbackHandler completes a stateless PKCE OAuth2 authorization callback and stores
// the exchanged token inside the cell-scoped TokenVault.
func (s *Server) OAuthCallbackHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if s == nil || !s.isAuthConfigured() || s.cfg.OAuthBroker == nil || s.cfg.TokenVault == nil {
			http.Error(w, "oauth connect flow is not configured", http.StatusServiceUnavailable)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     oauthTxCookieName,
			Value:    "",
			Path:     oauthCallbackPath,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   -1,
			Secure:   s.cfg.OAuthBroker.CallbackIsHTTPS(),
		})

		p, fail := s.authenticateHTTPRequest(r.Context(), r)
		if fail != nil {
			http.Error(w, fail.err.Error(), fail.httpStatus)
			return
		}
		if p.Kind != auth.PrincipalHuman || p.Channel != auth.ChannelWebInteractive {
			s.recordAuthzAudit(r.Context(), p, "oauth:connect", "", &authFailure{
				httpStatus:  http.StatusForbidden,
				connectCode: connect.CodePermissionDenied,
				code:        "HUMAN_CONFIRMATION_REQUIRED",
				err:         errors.New("interactive human web session required"),
			})
			http.Error(w, "interactive human web session required", http.StatusForbidden)
			return
		}
		dataRegion, regErr := s.vaultRegion()
		if regErr != nil {
			http.Error(w, regErr.Error(), http.StatusPreconditionFailed)
			return
		}

		q := r.URL.Query()
		if rawErr := strings.TrimSpace(q.Get("error")); rawErr != "" {
			code := sanitizeOAuthErrorCode(rawErr)
			s.recordAuthzAudit(r.Context(), p, "oauth:connect", "", &authFailure{
				httpStatus:  http.StatusBadRequest,
				connectCode: connect.CodePermissionDenied,
				code:        "OAUTH_PROVIDER_ERROR",
				err:         errors.New(code),
			})
			http.Redirect(w, r, "/ui/?oauth_error="+url.QueryEscape(code), http.StatusSeeOther)
			return
		}

		txCookie, cErr := r.Cookie(oauthTxCookieName)
		if cErr != nil || strings.TrimSpace(txCookie.Value) == "" {
			s.recordAuthzAudit(r.Context(), p, "oauth:connect", "", &authFailure{
				httpStatus:  http.StatusBadRequest,
				connectCode: connect.CodeInvalidArgument,
				code:        "OAUTH_TX_MISSING",
				err:         errors.New("missing oauth transaction cookie"),
			})
			http.Redirect(w, r, "/ui/?oauth_error=oauth_connect_failed", http.StatusSeeOther)
			return
		}

		connectorID, returnTo, tok, err := s.cfg.OAuthBroker.CompleteCallback(
			r.Context(),
			p.ID,
			dataRegion,
			q.Get("state"),
			q.Get("code"),
			txCookie.Value,
		)
		if err != nil {
			s.recordAuthzAudit(r.Context(), p, "oauth:connect", "", &authFailure{
				httpStatus:  http.StatusBadRequest,
				connectCode: connect.CodePermissionDenied,
				code:        "OAUTH_CALLBACK_FAILED",
				err:         errors.New("oauth callback failed"),
			})
			http.Redirect(w, r, "/ui/?oauth_error=oauth_connect_failed", http.StatusSeeOther)
			return
		}
		if err := s.cfg.TokenVault.PutConnectorToken(r.Context(), p.ID, dataRegion, connectorID, tok); err != nil {
			s.recordAuthzAudit(r.Context(), p, "oauth:connect", connectorID, &authFailure{
				httpStatus:  http.StatusInternalServerError,
				connectCode: connect.CodeInternal,
				code:        "OAUTH_VAULT_WRITE_FAILED",
				err:         errors.New("failed to persist oauth token"),
			})
			http.Redirect(w, r, "/ui/?oauth_error=oauth_connect_failed", http.StatusSeeOther)
			return
		}
		s.recordAuthzAudit(r.Context(), p, "oauth:connect", connectorID, nil)
		http.Redirect(w, r, returnTo+"?oauth_connected="+url.QueryEscape(connectorID), http.StatusSeeOther)
	})
}

func sanitizeOAuthErrorCode(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if b.Len() >= maxOAuthErrorLength {
			break
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-' {
			b.WriteRune(unicode.ToLower(r))
		}
	}
	if b.Len() == 0 {
		return "oauth_connect_failed"
	}
	return b.String()
}

// RevokeConnectedOAuth deletes the caller's cell-scoped delegated OAuth token.
// Requires an interactive human web session (plus same-origin CSRF enforcement on WEB_INTERACTIVE).
func (s *Server) RevokeConnectedOAuth(ctx context.Context, req *connect.Request[convergev1.RevokeConnectedOAuthRequest]) (*connect.Response[convergev1.RevokeConnectedOAuthResponse], error) {
	var hdr http.Header
	if req != nil {
		hdr = req.Header()
	}
	p, err := s.authenticateConnect(ctx, hdr)
	if err != nil {
		return nil, err
	}
	if p.Kind != auth.PrincipalHuman || p.Channel != auth.ChannelWebInteractive {
		msg := "HUMAN_CONFIRMATION_REQUIRED: revoking delegated OAuth connections requires an interactive human web session"
		if base := strings.TrimSpace(s.cfg.ConfirmationBaseURL); base != "" {
			msg = fmt.Sprintf("%s (confirm at: %s)", msg, base)
		}
		s.recordAuthzAudit(ctx, p, "oauth:revoke", strings.TrimSpace(req.Msg.GetConnector()), &authFailure{
			httpStatus:  http.StatusForbidden,
			connectCode: connect.CodePermissionDenied,
			code:        "HUMAN_CONFIRMATION_REQUIRED",
			err:         errors.New(msg),
		})
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New(msg))
	}

	connector := strings.TrimSpace(req.Msg.GetConnector())
	if connector == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("connector is required"))
	}
	if s.cfg.TokenVault == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("token vault not configured"))
	}

	dataRegion, regErr := s.vaultRegion()
	if regErr != nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, regErr)
	}
	if err := s.cfg.TokenVault.DeleteConnectorToken(ctx, p.ID, dataRegion, connector); err != nil {
		if errors.Is(err, auth.ErrTokenNotFound) {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("connected oauth account not found"))
		}
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	s.recordAuthzAudit(ctx, p, "oauth:revoke", connector, nil)

	return connect.NewResponse(&convergev1.RevokeConnectedOAuthResponse{
		Revoked:    true,
		Connector:  connector,
		DataRegion: dataRegion,
	}), nil
}
