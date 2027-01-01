package api

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/index"
)

type stubArtifactLister struct {
	calls int
	items []RunArtifactSummary
	err   error
}

func (s *stubArtifactLister) ReadRunArtifact(_ context.Context, _ index.RunRecord, _ string) (RunArtifact, error) {
	return RunArtifact{}, errors.New("unused")
}

func (s *stubArtifactLister) ListRunArtifacts(_ context.Context, _ index.RunRecord) ([]RunArtifactSummary, error) {
	s.calls++
	if s.err != nil {
		return nil, s.err
	}
	return s.items, nil
}

type roleScopedAuthz struct {
	denyArtifactRead bool
}

func (a roleScopedAuthz) Authorize(_ context.Context, req auth.AuthzRequest) (auth.Decision, error) {
	if a.denyArtifactRead && req.Action == auth.ActionArtifactRead {
		return auth.Decision{Allowed: false, Code: "FORBIDDEN", Reason: "artifact:read denied"}, nil
	}
	return auth.Decision{Allowed: true}, nil
}

func (roleScopedAuthz) ReadScope(_ context.Context, _ auth.Principal) (auth.ReadScope, error) {
	return auth.ReadScope{GlobalRead: true}, nil
}

func (roleScopedAuthz) Capabilities(_ context.Context, _ auth.Principal) (auth.Capabilities, error) {
	return auth.Capabilities{}, nil
}

func (roleScopedAuthz) Explain(_ context.Context, _ auth.AuthzRequest) (auth.ExplainResult, error) {
	return auth.ExplainResult{}, nil
}

func TestGetRunDetail_ArtifactListerGatingSortingAndCap(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	store := index.NewMemoryStore()
	if err := store.UpsertRun(context.Background(), index.RunRecord{
		WorkflowID: "wf-art-1",
		RunID:      "run-art-1",
		RepoPath:   "acme/svc",
		Team:       "platform",
		DataRegion: "us",
		State:      "PUBLISHED",
		Visibility: "internal",
		CreatedAt:  now,
		UpdatedAt:  now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertRun(context.Background(), index.RunRecord{
		WorkflowID:      "wf-art-redacted",
		RunID:           "run-art-redacted",
		RepoPath:        "acme/svc",
		Team:            "platform",
		DataRegion:      "us",
		State:           "PUBLISHED",
		Visibility:      "internal",
		ContentRedacted: true,
		CreatedAt:       now,
		UpdatedAt:       now,
	}); err != nil {
		t.Fatal(err)
	}

	items := []RunArtifactSummary{
		{ArtifactID: "b-frame", Name: "b", ContentType: "image/webp", SHA256: "ABCD", SizeBytes: 100, Kind: "preview_keyframe", ScenarioID: "s2", StepIndex: 2, CreatedAt: now},
		{ArtifactID: "a-frame", Name: "a", ContentType: "image/png", SHA256: "EF01", SizeBytes: 200, Kind: "design_spec", ScenarioID: "s1", StepIndex: 1, CreatedAt: now},
		{ArtifactID: "../escape", Name: "bad-id", ContentType: "image/png", SHA256: "1234", SizeBytes: 10, Kind: "design_spec", ScenarioID: "s0", StepIndex: 0},
		{ArtifactID: "svg-bad", Name: "bad-ct", ContentType: "image/svg+xml", SHA256: "1234", SizeBytes: 10, Kind: "design_spec", ScenarioID: "s0", StepIndex: 0},
		{ArtifactID: "huge-bad", Name: "bad-sz", ContentType: "image/png", SHA256: "1234", SizeBytes: MaxRunArtifactBytes + 1, Kind: "design_spec", ScenarioID: "s0", StepIndex: 0},
	}
	for i := 0; i < 35; i++ {
		items = append(items, RunArtifactSummary{
			ArtifactID:  fmt.Sprintf("frame-%02d", i),
			Name:        fmt.Sprintf("f%d", i),
			ContentType: "image/webp",
			SHA256:      "00",
			SizeBytes:   50,
			Kind:        "holdout_proof",
			ScenarioID:  "sc-a",
			StepIndex:   int32(i),
		})
	}

	lister := &stubArtifactLister{items: items}
	srv := NewServer(Config{
		RunIndex:       store,
		ArtifactReader: lister,
		Authenticator: fixedPrincipalAuthenticator{principal: auth.Principal{
			ID:             "user-1",
			Kind:           auth.PrincipalHuman,
			GlobalRoles:    []string{"viewer"},
			AllowedRegions: []string{"us"},
			ScopedRoles:    map[string]string{"team:platform": "viewer"},
		}},
		Authorizer: roleScopedAuthz{},
	})

	resp, err := srv.GetRunDetail(context.Background(), optionsRequest(&convergev1.GetRunDetailRequest{
		WorkflowId: "wf-art-1",
	}))
	if err != nil {
		t.Fatalf("GetRunDetail: %v", err)
	}
	arts := resp.Msg.GetDetail().GetArtifacts()
	if len(arts) != MaxRunArtifactSummaries {
		t.Fatalf("expected %d capped artifacts, got %d", MaxRunArtifactSummaries, len(arts))
	}
	if arts[0].GetArtifactId() != "a-frame" || arts[0].GetSha256() != "ef01" {
		t.Fatalf("unexpected first sorted artifact: %+v", arts[0])
	}
	if arts[1].GetArtifactId() != "frame-00" || arts[1].GetKind() != "holdout_proof" {
		t.Fatalf("unexpected second sorted artifact: %+v", arts[1])
	}
	if arts[0].GetCreatedAt() == nil || !arts[0].GetCreatedAt().AsTime().Equal(now) {
		t.Fatalf("expected created_at=%v, got %v", now, arts[0].GetCreatedAt())
	}

	// ContentRedacted runs must never invoke ListRunArtifacts or return artifact summaries.
	callsBefore := lister.calls
	redResp, err := srv.GetRunDetail(context.Background(), optionsRequest(&convergev1.GetRunDetailRequest{
		WorkflowId: "wf-art-redacted",
	}))
	if err != nil {
		t.Fatalf("GetRunDetail(redacted): %v", err)
	}
	if lister.calls != callsBefore || len(redResp.Msg.GetDetail().GetArtifacts()) != 0 {
		t.Fatalf("redacted run leaked or listed artifacts: calls=%d->%d arts=%d", callsBefore, lister.calls, len(redResp.Msg.GetDetail().GetArtifacts()))
	}

	// Callers with run:read but without artifact:read must not invoke ListRunArtifacts.
	srvNoArt := NewServer(Config{
		RunIndex:       store,
		ArtifactReader: lister,
		Authenticator: fixedPrincipalAuthenticator{principal: auth.Principal{
			ID:             "factory-service",
			Kind:           auth.PrincipalService,
			AllowedRegions: []string{"us"},
			ScopedRoles:    map[string]string{"team:platform": "viewer"},
		}},
		Authorizer: roleScopedAuthz{denyArtifactRead: true},
	})
	noArtResp, err := srvNoArt.GetRunDetail(context.Background(), optionsRequest(&convergev1.GetRunDetailRequest{
		WorkflowId: "wf-art-1",
	}))
	if err != nil {
		t.Fatalf("GetRunDetail(no artifact:read): %v", err)
	}
	if lister.calls != callsBefore || len(noArtResp.Msg.GetDetail().GetArtifacts()) != 0 {
		t.Fatalf("caller without artifact:read listed artifacts: calls=%d->%d arts=%d", callsBefore, lister.calls, len(noArtResp.Msg.GetDetail().GetArtifacts()))
	}
}
