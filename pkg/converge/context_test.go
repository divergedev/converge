package converge

import (
	"context"
	"reflect"
	"testing"
)

type stubRepoContextProvider struct {
	bundle RepoContextBundle
	err    error
	last   RepoContextRequest
}

func (s *stubRepoContextProvider) BuildRepoContext(_ context.Context, req RepoContextRequest) (RepoContextBundle, error) {
	s.last = req
	return s.bundle, s.err
}

func TestRepoContextProviderContract(t *testing.T) {
	prov := &stubRepoContextProvider{
		bundle: RepoContextBundle{
			Files: []ContextFile{
				{RelPath: "architecture.md", Data: []byte("# Architecture\n")},
			},
			PlannerSummary: "Service exposes HTTP RPC endpoints.",
			PromptPreamble: "Read-only context snapshot.",
			Provenance:     map[string]string{"generator": "unit-test"},
		},
	}

	req := RepoContextRequest{
		RepoPath:   "org/service-a",
		BaseSHA:    "abc123",
		DataRegion: "us",
		Team:       "platform",
		TenantID:   "tenant-1",
	}
	bundle, err := prov.BuildRepoContext(context.Background(), req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(prov.last, req) {
		t.Fatalf("request mismatch: got %+v want %+v", prov.last, req)
	}
	if len(bundle.Files) != 1 || bundle.Files[0].RelPath != "architecture.md" {
		t.Fatalf("unexpected bundle files: %+v", bundle.Files)
	}
	if bundle.PlannerSummary == "" || bundle.PromptPreamble == "" || bundle.Provenance["generator"] != "unit-test" {
		t.Fatalf("unexpected bundle metadata: %+v", bundle)
	}
}
