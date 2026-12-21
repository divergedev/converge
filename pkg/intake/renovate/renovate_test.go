package renovate

import (
	"slices"
	"testing"

	"github.com/divergedev/converge/pkg/converge"
)

func TestParse(t *testing.T) {
	t.Run("grouped go patch update", func(t *testing.T) {
		desc := "| Package | Change |\n|---|---|\n| [golang.org/x/net](https://example.com) | `v0.20.0 -> v0.20.1` |\n| [golang.org/x/text](https://example.com) | `v0.14.0 -> v0.14.1` |"
		got := Parse("chore(deps): update go-patches group (patch)", "renovate/go-patches", []string{"gomod", "patch"}, desc)
		if got.Provider != "renovate" || got.Ecosystem != "go" || got.UpdateType != "patch" || got.GroupSlug != "go-patches" || got.IsSecurity || got.Priority != converge.PriorityP1Fleet {
			t.Fatalf("unexpected proposal: %+v", got)
		}
		if !slices.Equal(got.Packages, []string{"golang.org/x/net", "golang.org/x/text"}) {
			t.Fatalf("unexpected packages: %v", got.Packages)
		}
	})

	t.Run("security update promoted to P0", func(t *testing.T) {
		got := Parse("Update dependency axios to 1.7.4 [SECURITY]", "renovate/npm-axios-1.x", []string{"security", "npm"}, "Fixes CVE-2024-9999")
		if !got.IsSecurity || got.Priority != converge.PriorityP0Security || got.Ecosystem != "npm" {
			t.Fatalf("unexpected security proposal: %+v", got)
		}
		if !slices.Equal(got.Packages, []string{"axios"}) {
			t.Fatalf("unexpected packages: %v", got.Packages)
		}
	})

	t.Run("minor update defaults to P2", func(t *testing.T) {
		got := Parse("Update dependency react to 19.1.0 (minor)", "renovate/react-19.x", []string{"npm"}, "")
		if got.UpdateType != "minor" || got.Priority != converge.PriorityP2Product {
			t.Fatalf("unexpected minor proposal: %+v", got)
		}
	})
}
