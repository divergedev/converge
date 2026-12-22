package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect"
	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/gen/converge/v1/convergev1connect"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/index"
	"github.com/divergedev/converge/pkg/residency"
)

type pushTokenAuth struct {
	byToken map[string]auth.Principal
}

func (a pushTokenAuth) Authenticate(_ context.Context, r *http.Request) (auth.Principal, error) {
	hdr := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	p, ok := a.byToken[hdr]
	if !ok {
		return auth.Principal{}, errors.New("unauthorized")
	}
	return p, nil
}

func TestPushDeviceRPCs_SecurityIsolationAndNoTokenAuditLeak(t *testing.T) {
	ctx := context.Background()
	store := index.NewMemoryStore()
	srv := NewServer(Config{
		Authenticator: pushTokenAuth{
			byToken: map[string]auth.Principal{
				"tok-alice": {ID: "alice", Kind: auth.PrincipalHuman, Channel: auth.ChannelMobileInteractive, GlobalRoles: []string{"engineer"}, AllowedRegions: []string{"eu"}},
				"tok-bob":   {ID: "bob", Kind: auth.PrincipalHuman, Channel: auth.ChannelMobileInteractive, GlobalRoles: []string{"engineer"}, AllowedRegions: []string{"eu"}},
				"tok-us":    {ID: "us-user", Kind: auth.PrincipalHuman, Channel: auth.ChannelMobileInteractive, GlobalRoles: []string{"engineer"}, AllowedRegions: []string{"us"}},
				"tok-svc":   {ID: "ci-bot", Kind: auth.PrincipalService, Channel: auth.ChannelService, GlobalRoles: []string{"factory-service"}, AllowedRegions: []string{"eu"}},
				"tok-obo":   {ID: "alice", Kind: auth.PrincipalHuman, Channel: auth.ChannelAgentOBO, DelegatedByAgent: "ide-agent", GlobalRoles: []string{"engineer"}, AllowedRegions: []string{"eu"}},
			},
		},
		Residency: &residency.Config{
			Mode:       residency.ModeSovereignCell,
			CellRegion: "eu",
			Auth:       residency.AuthResidencyConfig{RequirePrincipalRegionClaim: true, AllowedPrincipalRegions: []string{"eu"}},
		},
		RunIndex: store,
	})

	mux := http.NewServeMux()
	srv.Register(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()
	client := convergev1connect.NewConvergeServiceClient(ts.Client(), ts.URL)

	withToken := func(tok string, req *connect.Request[convergev1.RegisterPushDeviceRequest]) *connect.Request[convergev1.RegisterPushDeviceRequest] {
		req.Header().Set("Authorization", "Bearer "+tok)
		return req
	}

	const secretPushToken = "secret-apns-token-0123456789abcdef"

	// Reject service and OBO principals.
	for _, tok := range []string{"tok-svc", "tok-obo"} {
		_, err := client.RegisterPushDevice(ctx, withToken(tok, connect.NewRequest(&convergev1.RegisterPushDeviceRequest{
			DeviceId:  "dev-1",
			Platform:  convergev1.PushPlatform_PUSH_PLATFORM_IOS,
			PushToken: secretPushToken,
		})))
		if connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Fatalf("token %s: expected PermissionDenied, got %v", tok, err)
		}
	}

	// Reject cross-region US caller against EU cell.
	_, err := client.RegisterPushDevice(ctx, withToken("tok-us", connect.NewRequest(&convergev1.RegisterPushDeviceRequest{
		DeviceId:  "dev-1",
		Platform:  convergev1.PushPlatform_PUSH_PLATFORM_IOS,
		PushToken: secretPushToken,
	})))
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected region access denied for us caller, got %v", err)
	}

	// Reject invalid inputs.
	_, err = client.RegisterPushDevice(ctx, withToken("tok-alice", connect.NewRequest(&convergev1.RegisterPushDeviceRequest{
		DeviceId:  "../bad",
		Platform:  convergev1.PushPlatform_PUSH_PLATFORM_IOS,
		PushToken: secretPushToken,
	})))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument for traversal device_id, got %v", err)
	}

	// Valid registration succeeds and stores under eu region.
	regRes, err := client.RegisterPushDevice(ctx, withToken("tok-alice", connect.NewRequest(&convergev1.RegisterPushDeviceRequest{
		DeviceId:   "dev-alice-1",
		Platform:   convergev1.PushPlatform_PUSH_PLATFORM_IOS,
		PushToken:  secretPushToken,
		AppVersion: "0.1.0",
	})))
	if err != nil {
		t.Fatalf("register alice: %v", err)
	}
	if !regRes.Msg.GetRegistered() || regRes.Msg.GetDataRegion() != "eu" {
		t.Fatalf("unexpected register response: %+v", regRes.Msg)
	}

	// Bob cannot unregister alice's device or token.
	unregBob := connect.NewRequest(&convergev1.UnregisterPushDeviceRequest{DeviceId: "dev-alice-1"})
	unregBob.Header().Set("Authorization", "Bearer tok-bob")
	resBob, err := client.UnregisterPushDevice(ctx, unregBob)
	if err != nil || resBob.Msg.GetUnregistered() {
		t.Fatalf("expected bob unregister=false, got res=%+v err=%v", resBob, err)
	}

	// Alice unregisters cleanly by push token.
	unregAlice := connect.NewRequest(&convergev1.UnregisterPushDeviceRequest{PushToken: secretPushToken})
	unregAlice.Header().Set("Authorization", "Bearer tok-alice")
	resAlice, err := client.UnregisterPushDevice(ctx, unregAlice)
	if err != nil || !resAlice.Msg.GetUnregistered() {
		t.Fatalf("expected alice unregister=true, got res=%+v err=%v", resAlice, err)
	}

	// Confirm secretPushToken never appears in AuthzAuditEvent entries.
	for _, ev := range store.AuthzAuditEvents() {
		if strings.Contains(ev.ResourceRef, secretPushToken) || strings.Contains(ev.Reason, secretPushToken) {
			t.Fatalf("push token leaked into audit event: %+v", ev)
		}
	}
}
