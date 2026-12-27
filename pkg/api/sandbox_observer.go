// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/pkg/auth"
)

const (
	defaultSandboxTailLines = 200
	maxSandboxTailLines     = 500
	maxSandboxLogBytes      = 64 * 1024
	maxSandboxSummaryBytes  = 512
	redactedSandboxText     = "[REDACTED: sensitive content detected]"
)

// SandboxStatus holds read-only status metadata for an isolated run sandbox.
type SandboxStatus struct {
	SandboxName  string
	Namespace    string
	Phase        string
	Attempt      int32
	Iteration    int32
	PoolRef      string
	CostCentsUSD int64
	StartedAt    time.Time
	UpdatedAt    time.Time
	Active       bool
	Summary      string
}

// SandboxLogLine represents a single line streamed from an isolated run sandbox.
type SandboxLogLine struct {
	Line      string
	Timestamp time.Time
	Stream    string
}

// SandboxObserver exposes read-only sandbox status and log streaming for runs
// executing in an isolated sandbox cluster or runtime.
type SandboxObserver interface {
	GetRunSandboxStatus(ctx context.Context, runID string) (SandboxStatus, error)
	StreamRunSandboxLogs(ctx context.Context, runID string, tailLines int, follow bool) (<-chan SandboxLogLine, func(), error)
}

func clampSandboxTailLines(reqLines int32) int {
	if reqLines <= 0 {
		return defaultSandboxTailLines
	}
	if reqLines > maxSandboxTailLines {
		return maxSandboxTailLines
	}
	return int(reqLines)
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func (s *Server) scrubSandboxText(ctx context.Context, raw string) string {
	if raw == "" {
		return ""
	}
	hits, err := s.checkDLPText(ctx, raw)
	if err != nil || len(hits) > 0 {
		return redactedSandboxText
	}
	return raw
}

// GetRunSandboxStatus returns read-only status for a run's active or latest sandbox.
func (s *Server) GetRunSandboxStatus(ctx context.Context, req *connect.Request[convergev1.GetRunSandboxStatusRequest]) (*connect.Response[convergev1.GetRunSandboxStatusResponse], error) {
	var hdr http.Header
	if req != nil {
		hdr = req.Header()
	}
	wfID := strings.TrimSpace(req.Msg.GetWorkflowId())
	if wfID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("workflow_id is required"))
	}
	_, _, rec, err := s.getScopedRunAndAuthorize(ctx, hdr, wfID, auth.ActionRunRead)
	if err != nil {
		return nil, err
	}
	if s.cfg.SandboxObserver == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("sandbox observer is not configured"))
	}

	runID := strings.TrimSpace(rec.RunID)
	if runID == "" {
		runID = rec.WorkflowID
	}
	st, err := s.cfg.SandboxObserver.GetRunSandboxStatus(ctx, runID)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	summary := st.Summary
	if rec.ContentRedacted {
		summary = redactedSandboxText
	} else {
		summary = truncateUTF8(s.scrubSandboxText(ctx, summary), maxSandboxSummaryBytes)
	}

	resp := &convergev1.GetRunSandboxStatusResponse{
		WorkflowId:   rec.WorkflowID,
		RunId:        runID,
		SandboxName:  strings.TrimSpace(st.SandboxName),
		Namespace:    strings.TrimSpace(st.Namespace),
		Phase:        strings.TrimSpace(st.Phase),
		Attempt:      st.Attempt,
		Iteration:    st.Iteration,
		PoolRef:      strings.TrimSpace(st.PoolRef),
		CostCentsUsd: st.CostCentsUSD,
		Active:       st.Active,
		Summary:      summary,
	}
	if !st.StartedAt.IsZero() {
		resp.StartedAt = timestamppb.New(st.StartedAt.UTC())
	}
	if !st.UpdatedAt.IsZero() {
		resp.UpdatedAt = timestamppb.New(st.UpdatedAt.UTC())
	}
	return connect.NewResponse(resp), nil
}

// StreamRunSandboxLogs streams DLP-scrubbed, byte-capped logs from a run's sandbox.
func (s *Server) StreamRunSandboxLogs(ctx context.Context, req *connect.Request[convergev1.StreamRunSandboxLogsRequest], stream *connect.ServerStream[convergev1.StreamRunSandboxLogsResponse]) error {
	var hdr http.Header
	if req != nil {
		hdr = req.Header()
	}
	wfID := strings.TrimSpace(req.Msg.GetWorkflowId())
	if wfID == "" {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("workflow_id is required"))
	}
	_, _, rec, err := s.getScopedRunAndAuthorize(ctx, hdr, wfID, auth.ActionRunRead)
	if err != nil {
		return err
	}
	if s.cfg.SandboxObserver == nil {
		return connect.NewError(connect.CodeUnimplemented, errors.New("sandbox observer is not configured"))
	}
	if rec.ContentRedacted {
		return stream.Send(&convergev1.StreamRunSandboxLogsResponse{
			Line:      redactedSandboxText,
			Timestamp: timestamppb.Now(),
			Stream:    "system",
			Truncated: false,
		})
	}

	runID := strings.TrimSpace(rec.RunID)
	if runID == "" {
		runID = rec.WorkflowID
	}
	tailLines := clampSandboxTailLines(req.Msg.GetTailLines())
	ch, cleanup, err := s.cfg.SandboxObserver.StreamRunSandboxLogs(ctx, runID, tailLines, req.Msg.GetFollow())
	if err != nil {
		return connect.NewError(connect.CodeInternal, err)
	}
	if cleanup != nil {
		defer cleanup()
	}

	interval := s.keepaliveInterval()
	keepalive := time.NewTicker(interval)
	defer keepalive.Stop()

	bytesSent := 0
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-keepalive.C:
			if err := stream.Send(&convergev1.StreamRunSandboxLogsResponse{Heartbeat: true}); err != nil {
				return err
			}
		case entry, ok := <-ch:
			if !ok {
				return nil
			}
			line := s.scrubSandboxText(ctx, entry.Line)
			if bytesSent+len(line) > maxSandboxLogBytes {
				rem := maxSandboxLogBytes - bytesSent
				if rem > 0 {
					line = truncateUTF8(line, rem)
				} else {
					line = ""
				}
				msg := &convergev1.StreamRunSandboxLogsResponse{
					Line:      line,
					Stream:    strings.TrimSpace(entry.Stream),
					Truncated: true,
				}
				if !entry.Timestamp.IsZero() {
					msg.Timestamp = timestamppb.New(entry.Timestamp.UTC())
				}
				return stream.Send(msg)
			}
			bytesSent += len(line)
			msg := &convergev1.StreamRunSandboxLogsResponse{
				Line:   line,
				Stream: strings.TrimSpace(entry.Stream),
			}
			if !entry.Timestamp.IsZero() {
				msg.Timestamp = timestamppb.New(entry.Timestamp.UTC())
			}
			if err := stream.Send(msg); err != nil {
				return err
			}
			keepalive.Reset(interval)
		}
	}
}
