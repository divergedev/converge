package dependabot

import (
	"slices"
	"testing"

	"github.com/divergedev/converge/pkg/converge"
)

func TestParse(t *testing.T) {
	t.Run("patch bump classified as P1", func(t *testing.T) {
		got := Parse("Bump golang.org/x/crypto from 0.21.0 to 0.21.1", "dependabot/go_modules/golang.org/x/crypto-0.21.1", []string{"dependencies"}, "")
		if got.Provider != "dependabot" || got.Ecosystem != "go" || got.UpdateType != "patch" || got.Priority != converge.PriorityP1Fleet || got.IsSecurity {
			t.Fatalf("unexpected proposal: %+v", got)
		}
		if !slices.Equal(got.Packages, []string{"golang.org/x/crypto"}) {
			t.Fatalf("unexpected packages: %v", got.Packages)
		}
	})

	t.Run("grouped security bump promoted to P0", func(t *testing.T) {
		got := Parse("Bump the npm-sec group with 2 updates", "dependabot/npm_and_yarn/npm-sec-123", []string{"security"}, "GHSA-aaaa-bbbb-cccc")
		if got.Ecosystem != "npm" || got.GroupSlug != "npm-sec" || !got.IsSecurity || got.Priority != converge.PriorityP0Security {
			t.Fatalf("unexpected proposal: %+v", got)
		}
	})

	t.Run("major bump classified as P2", func(t *testing.T) {
		got := Parse("Bump vite from 5.4.0 to 6.0.0", "dependabot/npm_and_yarn/vite-6.0.0", nil, "")
		if got.UpdateType != "major" || got.Priority != converge.PriorityP2Product {
			t.Fatalf("unexpected major proposal: %+v", got)
		}
	})
}
