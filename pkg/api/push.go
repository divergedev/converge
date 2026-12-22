package api

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"connectrpc.com/connect"
	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/index"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var (
	pushDeviceIDRe = regexp.MustCompile(`^[a-zA-Z0-9._:-]{1,128}$`)
)

func validatePushToken(raw string) (string, error) {
	tok := strings.TrimSpace(raw)
	if len(tok) < 16 || len(tok) > 512 {
		return "", errors.New("push_token must be between 16 and 512 characters")
	}
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if c <= 0x20 || c >= 0x7f {
			return "", errors.New("push_token must contain printable non-whitespace ASCII characters only")
		}
	}
	return tok, nil
}

func pushPlatformString(p convergev1.PushPlatform) (string, error) {
	switch p {
	case convergev1.PushPlatform_PUSH_PLATFORM_IOS:
		return "ios", nil
	case convergev1.PushPlatform_PUSH_PLATFORM_ANDROID:
		return "android", nil
	default:
		return "", errors.New("platform must be PUSH_PLATFORM_IOS or PUSH_PLATFORM_ANDROID")
	}
}

func (s *Server) pushCellRegion() string {
	if s.cfg.Residency != nil {
		if r := strings.ToLower(strings.TrimSpace(s.cfg.Residency.CellRegion)); r != "" {
			return r
		}
	}
	return "default"
}

func requireHumanNonOBO(p auth.Principal) *authFailure {
	if p.Kind != auth.PrincipalHuman || p.Channel == auth.ChannelAgentOBO || strings.TrimSpace(p.DelegatedByAgent) != "" {
		return &authFailure{
			connectCode: connect.CodePermissionDenied,
			code:        "HUMAN_PRINCIPAL_REQUIRED",
			err:         errors.New("push device registration requires a non-delegated human principal"),
		}
	}
	return nil
}

// RegisterPushDevice registers or rotates a residency-scoped mobile push token for the authenticated human caller.
// Push tokens are never logged or stored inside audit metadata.
func (s *Server) RegisterPushDevice(ctx context.Context, req *connect.Request[convergev1.RegisterPushDeviceRequest]) (*connect.Response[convergev1.RegisterPushDeviceResponse], error) {
	p, err := s.authenticateConnect(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if fail := requireHumanNonOBO(p); fail != nil {
		s.recordAuthzAudit(ctx, p, auth.Action("push:register"), "", fail)
		return nil, connect.NewError(fail.connectCode, fail.err)
	}
	if s.cfg.PushDevices == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("push device registry not configured"))
	}

	deviceID := strings.TrimSpace(req.Msg.GetDeviceId())
	if !pushDeviceIDRe.MatchString(deviceID) || strings.Contains(deviceID, "..") {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid device_id"))
	}
	platform, err := pushPlatformString(req.Msg.GetPlatform())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	token, err := validatePushToken(req.Msg.GetPushToken())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	appVersion := strings.TrimSpace(req.Msg.GetAppVersion())
	if len(appVersion) > 64 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("app_version exceeds 64 characters"))
	}

	region := s.pushCellRegion()
	now := time.Now().UTC()
	if err := s.cfg.PushDevices.UpsertPushDevice(ctx, index.PushDeviceRecord{
		PrincipalID: p.ID,
		DataRegion:  region,
		DeviceID:    deviceID,
		Platform:    platform,
		PushToken:   token,
		AppVersion:  appVersion,
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("register push device: %w", err))
	}

	// Never include push_token in audit metadata.
	s.recordAuthzAudit(ctx, p, auth.Action("push:register"), fmt.Sprintf("device:%s:%s", platform, deviceID), nil)
	return connect.NewResponse(&convergev1.RegisterPushDeviceResponse{
		Registered: true,
		DeviceId:   deviceID,
		DataRegion: region,
		UpdatedAt:  timestamppb.New(now),
	}), nil
}

// UnregisterPushDevice removes a registered push token owned by the authenticated human caller in the current cell.
func (s *Server) UnregisterPushDevice(ctx context.Context, req *connect.Request[convergev1.UnregisterPushDeviceRequest]) (*connect.Response[convergev1.UnregisterPushDeviceResponse], error) {
	p, err := s.authenticateConnect(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if fail := requireHumanNonOBO(p); fail != nil {
		s.recordAuthzAudit(ctx, p, auth.Action("push:unregister"), "", fail)
		return nil, connect.NewError(fail.connectCode, fail.err)
	}
	if s.cfg.PushDevices == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("push device registry not configured"))
	}

	deviceID := strings.TrimSpace(req.Msg.GetDeviceId())
	rawToken := strings.TrimSpace(req.Msg.GetPushToken())
	if deviceID == "" && rawToken == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("device_id or push_token is required"))
	}

	region := s.pushCellRegion()
	var unregistered bool
	var auditRef string
	if deviceID != "" {
		if !pushDeviceIDRe.MatchString(deviceID) || strings.Contains(deviceID, "..") {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid device_id"))
		}
		unregistered, err = s.cfg.PushDevices.DeletePushDevice(ctx, p.ID, region, deviceID)
		auditRef = "device:" + deviceID
	} else {
		token, tokErr := validatePushToken(rawToken)
		if tokErr != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, tokErr)
		}
		unregistered, err = s.cfg.PushDevices.DeletePushDeviceByToken(ctx, p.ID, region, token)
		auditRef = "token"
	}
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("unregister push device: %w", err))
	}

	s.recordAuthzAudit(ctx, p, auth.Action("push:unregister"), auditRef, nil)
	return connect.NewResponse(&convergev1.UnregisterPushDeviceResponse{
		Unregistered: unregistered,
	}), nil
}
