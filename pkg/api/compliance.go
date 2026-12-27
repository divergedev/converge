package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect"
	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/lockdown"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	maxComplianceProofDays = 31
	defaultProofWindowDays = 7
)

// ComplianceReporter reports the cell's active lockdown posture and policy digests.
type ComplianceReporter interface {
	GetPosture(ctx context.Context) (lockdown.PostureReport, error)
}

// StaticComplianceReporter evaluates a fixed ProfileSpec against a PostureInput snapshot.
type StaticComplianceReporter struct {
	Spec  lockdown.ProfileSpec
	Input lockdown.PostureInput
}

var _ ComplianceReporter = (*StaticComplianceReporter)(nil)

// GetPosture deterministically evaluates Spec against Input.
func (r *StaticComplianceReporter) GetPosture(_ context.Context) (lockdown.PostureReport, error) {
	if r == nil {
		return lockdown.PostureReport{}, errors.New("compliance reporter not configured")
	}
	return lockdown.Evaluate(r.Spec, r.Input), nil
}

func complianceControlsToProto(controls []lockdown.ControlCheck) []*convergev1.ComplianceControlCheck {
	out := make([]*convergev1.ComplianceControlCheck, 0, len(controls))
	for _, c := range controls {
		out = append(out, &convergev1.ComplianceControlCheck{
			Id:       c.ID,
			Category: c.Category,
			Required: c.Required,
			Passed:   c.Passed,
			Summary:  c.Summary,
		})
	}
	return out
}

func (s *Server) authorizeAuditRead(ctx context.Context, hdr http.Header) (auth.Principal, error) {
	p, err := s.authenticateConnect(ctx, hdr)
	if err != nil {
		return auth.Principal{}, err
	}
	scope, err := s.scopedReadScopeForAction(ctx, p, auth.ActionAuditRead)
	if err != nil {
		return auth.Principal{}, connect.NewError(connect.CodeInternal, err)
	}
	var team, tenant, region string
	if len(scope.ReadableTeams) > 0 {
		team = scope.ReadableTeams[0]
	}
	if len(scope.ReadableTenants) > 0 {
		tenant = scope.ReadableTenants[0]
	}
	if len(scope.AllowedRegions) > 0 {
		region = scope.AllowedRegions[0]
	}
	if fail := s.authorizeStrict(ctx, p, auth.AuthzRequest{
		Action:     auth.ActionAuditRead,
		Team:       team,
		TenantID:   tenant,
		DataRegion: region,
	}); fail != nil {
		return auth.Principal{}, connect.NewError(fail.connectCode, fail.err)
	}
	return p, nil
}

// GetCompliancePosture returns the active lockdown profile, control-by-control matrix, and policy digest.
func (s *Server) GetCompliancePosture(ctx context.Context, req *connect.Request[convergev1.GetCompliancePostureRequest]) (*connect.Response[convergev1.GetCompliancePostureResponse], error) {
	var hdr http.Header
	if req != nil {
		hdr = req.Header()
	}
	if _, err := s.authorizeAuditRead(ctx, hdr); err != nil {
		return nil, err
	}
	if s.cfg.ComplianceProvider == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("compliance provider not configured"))
	}
	report, err := s.cfg.ComplianceProvider.GetPosture(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&convergev1.GetCompliancePostureResponse{
		Profile:            report.Profile,
		OverallPassed:      report.Passed,
		PolicyDigestSha256: report.PolicyDigestSHA256,
		DataRegion:         report.DataRegion,
		Controls:           complianceControlsToProto(report.Controls),
	}), nil
}

// ExportComplianceProof verifies the WORM audit chain across a bounded UTC date range (<=31d)
// and returns a canonical SHA-256-sealed zero-PII ComplianceProofBundle.
func (s *Server) ExportComplianceProof(ctx context.Context, req *connect.Request[convergev1.ExportComplianceProofRequest]) (*connect.Response[convergev1.ExportComplianceProofResponse], error) {
	var hdr http.Header
	if req != nil {
		hdr = req.Header()
	}
	if _, err := s.authorizeAuditRead(ctx, hdr); err != nil {
		return nil, err
	}
	if s.cfg.ComplianceProvider == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("compliance provider not configured"))
	}

	msg := req.Msg
	if msg == nil {
		msg = &convergev1.ExportComplianceProofRequest{}
	}
	now := time.Now().UTC()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)

	startDate := today.AddDate(0, 0, -(defaultProofWindowDays - 1))
	endDate := today
	if raw := strings.TrimSpace(msg.GetStartDate()); raw != "" {
		parsed, err := time.Parse("2006-01-02", raw)
		if err != nil || parsed.Format("2006-01-02") != raw {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("start_date must be YYYY-MM-DD"))
		}
		startDate = parsed.UTC()
	}
	if raw := strings.TrimSpace(msg.GetEndDate()); raw != "" {
		parsed, err := time.Parse("2006-01-02", raw)
		if err != nil || parsed.Format("2006-01-02") != raw {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("end_date must be YYYY-MM-DD"))
		}
		endDate = parsed.UTC()
	}
	if endDate.Before(startDate) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("end_date must not precede start_date"))
	}
	if int(endDate.Sub(startDate)/(24*time.Hour))+1 > maxComplianceProofDays {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("date range exceeds max %d days", maxComplianceProofDays))
	}

	maxPerDay := int(msg.GetMaxRecordsPerDay())
	if maxPerDay <= 0 {
		maxPerDay = 1000
	}
	if maxPerDay > 10000 {
		maxPerDay = 10000
	}

	report, err := s.cfg.ComplianceProvider.GetPosture(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	wormRequired := false
	for _, c := range report.Controls {
		if c.ID == "audit.worm" && c.Required {
			wormRequired = true
			break
		}
	}

	summary := lockdown.AuditWindowSummary{
		StartDate: startDate.Format("2006-01-02"),
		EndDate:   endDate.Format("2006-01-02"),
		AllValid:  true,
	}
	if s.cfg.AuditVerifier == nil {
		if wormRequired {
			summary.AllValid = false
			summary.FirstError = "audit verifier not configured"
		}
	} else {
		for day := startDate; !day.After(endDate); day = day.AddDate(0, 0, 1) {
			res, verErr := s.cfg.AuditVerifier.VerifyAuditChain(ctx, AuditVerifyRequest{
				Date:       day.Format("2006-01-02"),
				MaxRecords: maxPerDay,
			})
			summary.DaysChecked++
			if verErr != nil {
				summary.AllValid = false
				if summary.FirstError == "" {
					summary.FirstError = fmt.Sprintf("%s: %s", day.Format("2006-01-02"), verErr.Error())
				}
				break
			}
			summary.RecordsChecked += res.RecordsChecked
			if res.LatestRecordHash != "" {
				summary.LatestRecordHash = res.LatestRecordHash
			}
			if res.SchemaVersion != "" {
				summary.SchemaVersion = res.SchemaVersion
			}
			if !res.Valid {
				summary.AllValid = false
				if summary.FirstError == "" {
					summary.FirstError = fmt.Sprintf("%s: %s", day.Format("2006-01-02"), res.FirstError)
				}
			}
		}
	}

	bundle, err := lockdown.BuildComplianceProofBundle(report, summary, now)
	if err != nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, err)
	}
	bundleBytes, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	return connect.NewResponse(&convergev1.ExportComplianceProofResponse{
		SchemaVersion:      bundle.SchemaVersion,
		Profile:            bundle.Profile,
		DataRegion:         bundle.DataRegion,
		PolicyDigestSha256: bundle.PolicyDigestSHA256,
		GeneratedAt:        timestamppb.New(bundle.GeneratedAt),
		OverallPassed:      bundle.OverallPassed,
		Controls:           complianceControlsToProto(bundle.Controls),
		AuditSummary: &convergev1.AuditWindowSummary{
			StartDate:        bundle.AuditSummary.StartDate,
			EndDate:          bundle.AuditSummary.EndDate,
			DaysChecked:      int32(bundle.AuditSummary.DaysChecked),
			RecordsChecked:   int32(bundle.AuditSummary.RecordsChecked),
			AllValid:         bundle.AuditSummary.AllValid,
			FirstError:       bundle.AuditSummary.FirstError,
			LatestRecordHash: bundle.AuditSummary.LatestRecordHash,
			SchemaVersion:    bundle.AuditSummary.SchemaVersion,
		},
		BundleSha256: bundle.BundleSHA256,
		BundleJson:   string(bundleBytes),
	}), nil
}
