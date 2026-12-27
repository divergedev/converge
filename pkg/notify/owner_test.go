package notify

import (
	"context"
	"testing"

	"github.com/divergedev/converge/pkg/converge"
)

type fakeBlobReader map[string][]byte

func (f fakeBlobReader) GetFileAtRef(_ context.Context, repoPath, _, filePath string) ([]byte, error) {
	if raw, ok := f[repoPath+":"+filePath]; ok {
		return raw, nil
	}
	return nil, converge.ErrBlobNotFound
}

func TestChainOwnerResolver(t *testing.T) {
	blobs := fakeBlobReader{
		"org/cat-svc:catalog-info.yaml": []byte("spec:\n  owner: group:default/octane\n"),
		"org/pod-svc:catalog-info.yaml": []byte("spec:\n  pod: automation\n"),
		"org/co-svc:.gitlab/CODEOWNERS": []byte("* @org/platform/dependency-mergers @org/pai\ninternal/auth/ @org/security\n"),
	}
	chain := &ChainOwnerResolver{
		Resolvers: []OwnerResolver{
			&StaticOwnerResolver{Rules: []StaticOwnerRule{
				{Pattern: "org/static-*", Team: "platform", Leads: []string{"alice"}},
			}},
			&CatalogInfoOwnerResolver{Reader: blobs},
			&CodeownersOwnerResolver{Reader: blobs, Exclude: []string{"@org/platform/dependency-mergers"}},
		},
		DefaultTeam: "platform-fallback",
	}

	ctx := context.Background()
	ref, _ := chain.Resolve(ctx, "org/static-api", nil)
	if ref.Team != "platform" || len(ref.Leads) != 1 || ref.Leads[0] != "alice" {
		t.Fatalf("unexpected static owner: %+v", ref)
	}
	ref, _ = chain.Resolve(ctx, "org/cat-svc", nil)
	if ref.Team != "octane" {
		t.Fatalf("expected octane from catalog-info, got %+v", ref)
	}
	ref, _ = chain.Resolve(ctx, "org/pod-svc", nil)
	if ref.Team != "automation" {
		t.Fatalf("expected automation from catalog-info pod, got %+v", ref)
	}
	ref, _ = chain.Resolve(ctx, "org/co-svc", []string{"go.mod"})
	if ref.Team != "pai" {
		t.Fatalf("expected pai (dependency-mergers excluded), got %+v", ref)
	}
	ref, _ = chain.Resolve(ctx, "org/co-svc", []string{"internal/auth/token.go"})
	if ref.Team != "security" {
		t.Fatalf("expected security for path match, got %+v", ref)
	}
	ref, _ = chain.Resolve(ctx, "org/unknown", nil)
	if ref.Team != "platform-fallback" {
		t.Fatalf("expected fallback team, got %+v", ref)
	}
}
