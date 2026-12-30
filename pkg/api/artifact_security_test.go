package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/gen/converge/v1/convergev1connect"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/index"
)

type trackingArtifactReader struct {
	called int
	art    RunArtifact
	err    error
}

func (r *trackingArtifactReader) ReadRunArtifact(_ context.Context, _ index.RunRecord, _ string) (RunArtifact, error) {
	r.called++
	if r.err != nil {
		return RunArtifact{}, r.err
	}
	return r.art, nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestGetRunArtifactSecurityHardening(t *testing.T) {
	now := time.Now().UTC()
	validPNG := []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01")
	validWebP := []byte("RIFF\x18\x00\x00\x00WEBPVP8 \x0c\x00\x00\x00")
	oversizedPNG := append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, MaxRunArtifactBytes+1-8)...)

	withHeaders := func(hdr http.Header) {
		hdr.Set("X-Auth-Request-Email", "eng@example.com")
		hdr.Set("Origin", "https://studio.example.com")
	}

	t.Run("content_redacted_returns_not_found_without_calling_reader", func(t *testing.T) {
		srv, store, _, _, httpSrv := newStudioTestServer(t, now)
		reader := &trackingArtifactReader{
			art: RunArtifact{
				WorkflowID:  "wf-tenant-a",
				ArtifactID:  "shot-png",
				ContentType: "image/png",
				Data:        validPNG,
			},
		}
		srv.cfg.ArtifactReader = reader
		rec, err := store.GetRun(context.Background(), auth.ReadScope{GlobalRead: true}, "wf-tenant-a")
		if err != nil {
			t.Fatal(err)
		}
		rec.ContentRedacted = true
		if err := store.UpsertRun(context.Background(), rec); err != nil {
			t.Fatal(err)
		}

		client := convergev1connect.NewConvergeServiceClient(httpSrv.Client(), httpSrv.URL)
		req := connect.NewRequest(&convergev1.GetRunArtifactRequest{WorkflowId: "wf-tenant-a", ArtifactId: "shot-png"})
		withHeaders(req.Header())
		_, err = client.GetRunArtifact(context.Background(), req)
		if connect.CodeOf(err) != connect.CodeNotFound {
			t.Fatalf("expected CodeNotFound for redacted run, got %v (%v)", connect.CodeOf(err), err)
		}
		if reader.called != 0 {
			t.Fatalf("expected ArtifactReader not called for redacted run, called %d times", reader.called)
		}
	})

	t.Run("invalid_artifact_id_rejected", func(t *testing.T) {
		srv, _, _, _, httpSrv := newStudioTestServer(t, now)
		reader := &trackingArtifactReader{}
		srv.cfg.ArtifactReader = reader
		client := convergev1connect.NewConvergeServiceClient(httpSrv.Client(), httpSrv.URL)

		badIDs := []string{
			"",
			"../secret",
			"a..b",
			".hidden",
			"-dash",
			"a/b",
			strings.Repeat("a", 129),
		}
		for _, id := range badIDs {
			req := connect.NewRequest(&convergev1.GetRunArtifactRequest{WorkflowId: "wf-tenant-a", ArtifactId: id})
			withHeaders(req.Header())
			_, err := client.GetRunArtifact(context.Background(), req)
			if connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Fatalf("artifact_id=%q: expected CodeInvalidArgument, got %v (%v)", id, connect.CodeOf(err), err)
			}
		}
		if reader.called != 0 {
			t.Fatalf("expected ArtifactReader not called on invalid artifact IDs, called %d times", reader.called)
		}
	})

	t.Run("size_magic_and_integrity_checks", func(t *testing.T) {
		cases := []struct {
			name     string
			art      RunArtifact
			wantCode connect.Code
			wantSHA  string
			wantSize int64
		}{
			{
				name: "valid_png_recomputes_sha_and_size",
				art: RunArtifact{
					WorkflowID:  "wf-tenant-a",
					ArtifactID:  "shot-1",
					Name:        "shot.png",
					ContentType: "image/png",
					Data:        validPNG,
				},
				wantSHA:  sha256Hex(validPNG),
				wantSize: int64(len(validPNG)),
			},
			{
				name: "valid_webp_uppercase_sha_accepted_and_normalized",
				art: RunArtifact{
					WorkflowID:  "wf-tenant-a",
					ArtifactID:  "shot-2",
					Name:        "shot.webp",
					ContentType: "image/webp",
					Data:        validWebP,
					SHA256:      strings.ToUpper(sha256Hex(validWebP)),
					SizeBytes:   int64(len(validWebP)),
				},
				wantSHA:  sha256Hex(validWebP),
				wantSize: int64(len(validWebP)),
			},
			{
				name: "empty_data_rejected",
				art: RunArtifact{
					WorkflowID:  "wf-tenant-a",
					ArtifactID:  "empty",
					ContentType: "image/png",
					Data:        nil,
				},
				wantCode: connect.CodeFailedPrecondition,
			},
			{
				name: "oversized_data_rejected",
				art: RunArtifact{
					WorkflowID:  "wf-tenant-a",
					ArtifactID:  "big",
					ContentType: "image/png",
					Data:        oversizedPNG,
				},
				wantCode: connect.CodeFailedPrecondition,
			},
			{
				name: "png_bytes_with_webp_content_type_rejected",
				art: RunArtifact{
					WorkflowID:  "wf-tenant-a",
					ArtifactID:  "mismatch-1",
					ContentType: "image/webp",
					Data:        validPNG,
				},
				wantCode: connect.CodeFailedPrecondition,
			},
			{
				name: "webp_bytes_with_png_content_type_rejected",
				art: RunArtifact{
					WorkflowID:  "wf-tenant-a",
					ArtifactID:  "mismatch-2",
					ContentType: "image/png",
					Data:        validWebP,
				},
				wantCode: connect.CodeFailedPrecondition,
			},
			{
				name: "html_disguised_as_png_rejected",
				art: RunArtifact{
					WorkflowID:  "wf-tenant-a",
					ArtifactID:  "html-png",
					ContentType: "image/png",
					Data:        []byte("<script>alert(1)</script>"),
				},
				wantCode: connect.CodeFailedPrecondition,
			},
			{
				name: "svg_disguised_as_png_rejected",
				art: RunArtifact{
					WorkflowID:  "wf-tenant-a",
					ArtifactID:  "svg-png",
					ContentType: "image/png",
					Data:        []byte("<svg xmlns='http://www.w3.org/2000/svg'/>"),
				},
				wantCode: connect.CodeFailedPrecondition,
			},
			{
				name: "wrong_sha256_rejected",
				art: RunArtifact{
					WorkflowID:  "wf-tenant-a",
					ArtifactID:  "bad-sha",
					ContentType: "image/png",
					Data:        validPNG,
					SHA256:      strings.Repeat("0", 64),
				},
				wantCode: connect.CodeFailedPrecondition,
			},
			{
				name: "wrong_size_bytes_rejected",
				art: RunArtifact{
					WorkflowID:  "wf-tenant-a",
					ArtifactID:  "bad-size",
					ContentType: "image/png",
					Data:        validPNG,
					SizeBytes:   int64(len(validPNG) + 1),
				},
				wantCode: connect.CodeFailedPrecondition,
			},
			{
				name: "negative_size_bytes_rejected",
				art: RunArtifact{
					WorkflowID:  "wf-tenant-a",
					ArtifactID:  "neg-size",
					ContentType: "image/png",
					Data:        validPNG,
					SizeBytes:   -1,
				},
				wantCode: connect.CodeFailedPrecondition,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				srv, _, _, _, httpSrv := newStudioTestServer(t, now)
				srv.cfg.ArtifactReader = &trackingArtifactReader{art: tc.art}
				client := convergev1connect.NewConvergeServiceClient(httpSrv.Client(), httpSrv.URL)

				req := connect.NewRequest(&convergev1.GetRunArtifactRequest{
					WorkflowId: "wf-tenant-a",
					ArtifactId: tc.art.ArtifactID,
				})
				withHeaders(req.Header())
				resp, err := client.GetRunArtifact(context.Background(), req)
				if tc.wantCode != 0 {
					if connect.CodeOf(err) != tc.wantCode {
						t.Fatalf("expected %v, got %v (%v)", tc.wantCode, connect.CodeOf(err), err)
					}
					return
				}
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if gotCC := resp.Header().Get("Cache-Control"); gotCC != "no-store" {
					t.Fatalf("expected Cache-Control=no-store, got %q", gotCC)
				}
				art := resp.Msg.GetArtifact()
				if art.GetSha256() != tc.wantSHA {
					t.Fatalf("sha256 = %q, want %q", art.GetSha256(), tc.wantSHA)
				}
				if art.GetSizeBytes() != tc.wantSize {
					t.Fatalf("size_bytes = %d, want %d", art.GetSizeBytes(), tc.wantSize)
				}
				if !bytes.Equal(art.GetData(), tc.art.Data) {
					t.Fatalf("artifact data mismatch")
				}
			})
		}
	})

	t.Run("cache_control_no_store_on_error_http_response", func(t *testing.T) {
		_, _, _, _, httpSrv := newStudioTestServer(t, now)
		body, _ := json.Marshal(map[string]string{
			"workflowId": "wf-tenant-a",
			"artifactId": "../escape",
		})
		httpReq, err := http.NewRequest(http.MethodPost, httpSrv.URL+convergev1connect.ConvergeServiceGetRunArtifactProcedure, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		httpReq.Header.Set("Content-Type", "application/json")
		withHeaders(httpReq.Header)
		httpResp, err := httpSrv.Client().Do(httpReq)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = httpResp.Body.Close() }()
		if httpResp.StatusCode == http.StatusOK {
			t.Fatalf("expected error HTTP status, got %d", httpResp.StatusCode)
		}
		if gotCC := httpResp.Header.Get("Cache-Control"); gotCC != "no-store" {
			t.Fatalf("expected Cache-Control=no-store on error response, got %q", gotCC)
		}
	})

	t.Run("mcp_strips_raw_artifact_bytes", func(t *testing.T) {
		_, _, _, _, httpSrv := newStudioTestServer(t, now)
		rpcBody, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "tools/call",
			"params": map[string]any{
				"name": "ConvergeService_GetRunArtifact",
				"arguments": map[string]any{
					"workflowId": "wf-tenant-a",
					"artifactId": "shot-png",
				},
			},
		})
		httpReq, err := http.NewRequest(http.MethodPost, httpSrv.URL+"/mcp", bytes.NewReader(rpcBody))
		if err != nil {
			t.Fatal(err)
		}
		httpReq.Header.Set("Content-Type", "application/json")
		httpReq.Header.Set("Authorization", "Bearer svc-token")
		httpResp, err := httpSrv.Client().Do(httpReq)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = httpResp.Body.Close() }()
		if httpResp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 OK from /mcp, got %d", httpResp.StatusCode)
		}
		var rpcResp mcpRPCResponse
		if err := json.NewDecoder(httpResp.Body).Decode(&rpcResp); err != nil {
			t.Fatalf("decode rpc response: %v", err)
		}
		if rpcResp.Error != nil {
			t.Fatalf("unexpected rpc error: %+v", rpcResp.Error)
		}
		rawRes, _ := json.Marshal(rpcResp.Result)
		var callRes mcpToolCallResultPayload
		if err := json.Unmarshal(rawRes, &callRes); err != nil {
			t.Fatalf("decode tool call result: %v", err)
		}
		if callRes.IsError {
			t.Fatalf("unexpected MCP tool error: %+v", callRes.Content)
		}
		var rawMap map[string]any
		if err := json.Unmarshal(callRes.StructuredContent, &rawMap); err != nil {
			t.Fatalf("unmarshal structuredContent: %v (%s)", err, string(callRes.StructuredContent))
		}
		artMap, ok := rawMap["artifact"].(map[string]any)
		if !ok {
			t.Fatalf("missing artifact object in structuredContent: %s", string(callRes.StructuredContent))
		}
		if _, hasData := artMap["data"]; hasData && artMap["data"] != "" && artMap["data"] != nil {
			t.Fatalf("expected MCP artifact response to omit raw data bytes, got %v", artMap["data"])
		}
		if artMap["artifact_id"] != "shot-png" {
			t.Fatalf("artifact_id = %v, want shot-png (raw=%s)", artMap["artifact_id"], string(callRes.StructuredContent))
		}
		if artMap["content_type"] != "image/png" {
			t.Fatalf("content_type = %v, want image/png", artMap["content_type"])
		}
		if sha, _ := artMap["sha256"].(string); len(sha) != 64 {
			t.Fatalf("expected 64-char hex sha256, got %v", artMap["sha256"])
		}
		if artMap["size_bytes"] == nil {
			t.Fatalf("expected size_bytes present, got %+v", artMap)
		}
	})
}
