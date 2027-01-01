package converge

import (
	"errors"
	"path"
	"strings"
	"testing"
)

func TestMatchGlobDoublestarAndProtectedPaths(t *testing.T) {
	cases := []struct {
		pattern   string
		matches   []string
		noMatches []string
	}{
		{
			pattern: "**/*.tla",
			matches: []string{
				"safety.tla",
				"a/safety.tla",
				"a/b/safety.tla",
				"a/b/c/d/safety.tla",
			},
			noMatches: []string{
				"safety.tla.bak",
				"a/b/safety.go",
				"tla/safety.txt",
			},
		},
		{
			pattern: "**/authz.yaml",
			matches: []string{
				"authz.yaml",
				"a/authz.yaml",
				"a/b/authz.yaml",
				"a/b/c/d/authz.yaml",
			},
			noMatches: []string{
				"myauthz.yaml",
				"a/authz.yml",
				"a/authz.yaml.bak",
			},
		},
		{
			pattern: "**/migrations/**",
			matches: []string{
				"migrations/001.sql",
				"a/migrations/001.sql",
				"a/b/migrations/sub/001.sql",
				"a/b/c/d/migrations/x/y/001.sql",
			},
			noMatches: []string{
				"a/migrations_bak/001.sql",
				"a/notmigrations/001.sql",
				"pkg/service/handler.go",
			},
		},
		{
			pattern: "**/validatingadmissionpolicy*.yaml",
			matches: []string{
				"validatingadmissionpolicy.yaml",
				"a/validatingadmissionpolicy-deny.yaml",
				"a/b/validatingadmissionpolicy_v1.yaml",
				"a/b/c/d/validatingadmissionpolicy-strict.yaml",
			},
			noMatches: []string{
				"a/mutatingadmissionpolicy.yaml",
				"a/validatingadmissionpolicy.yml",
				"a/my-validatingadmissionpolicy.yaml",
			},
		},
		{
			pattern: "**/networkpolicy*.yaml",
			matches: []string{
				"networkpolicy.yaml",
				"a/networkpolicy-egress.yaml",
				"a/b/networkpolicy_default.yaml",
				"a/b/c/d/networkpolicy-deny.yaml",
			},
			noMatches: []string{
				"a/networkpolicies.yaml",
				"a/networkpolicy.json",
				"a/my-networkpolicy.yaml",
			},
		},
		{
			pattern: "**/.npmrc",
			matches: []string{
				".npmrc",
				"a/.npmrc",
				"a/b/.npmrc",
				"a/b/c/d/.npmrc",
			},
			noMatches: []string{
				"npmrc",
				"a/.npmrc.example",
				"a/sub.npmrc",
			},
		},
	}

	allPatterns := make([]string, 0, len(cases))
	for _, tc := range cases {
		allPatterns = append(allPatterns, tc.pattern)
		for _, m := range tc.matches {
			ok, err := MatchGlob(tc.pattern, m)
			if err != nil {
				t.Fatalf("MatchGlob(%q, %q) error: %v", tc.pattern, m, err)
			}
			if !ok {
				t.Fatalf("MatchGlob(%q, %q) = false, want true", tc.pattern, m)
			}
			hits := CheckProtectedPaths([]string{m}, []string{tc.pattern})
			if len(hits) != 1 || hits[0] != m {
				t.Fatalf("CheckProtectedPaths(%q, [%q]) = %v, want [%q]", m, tc.pattern, hits, m)
			}
		}
		for _, nm := range tc.noMatches {
			ok, err := MatchGlob(tc.pattern, nm)
			if err != nil {
				t.Fatalf("MatchGlob(%q, %q) error: %v", tc.pattern, nm, err)
			}
			if ok {
				t.Fatalf("MatchGlob(%q, %q) = true, want false", tc.pattern, nm)
			}
			hits := CheckProtectedPaths([]string{nm}, []string{tc.pattern})
			if len(hits) != 0 {
				t.Fatalf("CheckProtectedPaths(%q, [%q]) = %v, want empty", nm, tc.pattern, hits)
			}
		}
	}

	// Verify combined extra pattern list catches nested files and leaves clean paths alone.
	hits := CheckProtectedPaths([]string{"cmd/app/main.go", "svc/db/migrations/0001_init.sql"}, allPatterns)
	if len(hits) != 1 || hits[0] != "svc/db/migrations/0001_init.sql" {
		t.Fatalf("combined CheckProtectedPaths hits = %v", hits)
	}
}

func TestMatchGlobEdgeCases(t *testing.T) {
	if ok, err := MatchGlob("", ""); err != nil || !ok {
		t.Fatalf("empty pattern/name: ok=%v err=%v", ok, err)
	}
	if ok, err := MatchGlob("", "a"); err != nil || ok {
		t.Fatalf("empty pattern non-empty name: ok=%v err=%v", ok, err)
	}
	if _, err := MatchGlob("**/[unclosed", "a/b"); !errors.Is(err, path.ErrBadPattern) {
		t.Fatalf("expected ErrBadPattern, got %v", err)
	}
	// Multiple consecutive ** must complete quickly without exponential backtracking.
	deepPat := strings.Repeat("**/", 20) + "needle.yaml"
	deepPath := strings.Repeat("dir/", 40) + "haystack.yaml"
	if ok, err := MatchGlob(deepPat, deepPath); err != nil || ok {
		t.Fatalf("deep non-match: ok=%v err=%v", ok, err)
	}
	deepMatch := strings.Repeat("dir/", 40) + "needle.yaml"
	if ok, err := MatchGlob(deepPat, deepMatch); err != nil || !ok {
		t.Fatalf("deep match: ok=%v err=%v", ok, err)
	}
}

func TestMatchGlobCharacterClassAndEscapedSlash(t *testing.T) {
	cases := []struct {
		pattern string
		name    string
		want    bool
	}{
		{pattern: "config/*.yaml", name: "config/app.yaml", want: true},
		{pattern: "config/*.yaml", name: "config/sub/app.yaml", want: false},
		{pattern: "config/[^/]*.yaml", name: "config/app.yaml", want: true},
		{pattern: "config/[^/]*.yaml", name: "config/sub/app.yaml", want: false},
		{pattern: `config\/*.yaml`, name: "config/app.yaml", want: true},
		{pattern: `config\/*.yaml`, name: "other/app.yaml", want: false},
		{pattern: "**/[^/]*.yaml", name: "a/b/app.yaml", want: true},
		{pattern: "**/[^/]*.yaml", name: "app.yaml", want: true},
		{pattern: "**/[^/]*.yaml", name: "a/b/app.json", want: false},
		{pattern: `**/[^\]/]*.yaml`, name: "a/b/app.yaml", want: true},
	}
	for _, tc := range cases {
		ok, err := MatchGlob(tc.pattern, tc.name)
		if err != nil {
			t.Fatalf("MatchGlob(%q, %q) unexpected error: %v", tc.pattern, tc.name, err)
		}
		if ok != tc.want {
			t.Fatalf("MatchGlob(%q, %q) = %v, want %v", tc.pattern, tc.name, ok, tc.want)
		}
	}
	if hits := CheckProtectedPaths([]string{"config/prod.yaml"}, []string{"config/[^/]*.yaml"}); len(hits) != 1 {
		t.Fatalf("CheckProtectedPaths with [^/] class = %v, want [config/prod.yaml]", hits)
	}
	if hits := CheckProtectedPaths([]string{"config/prod.yaml"}, []string{`config\/*.yaml`}); len(hits) != 1 {
		t.Fatalf("CheckProtectedPaths with escaped slash = %v, want [config/prod.yaml]", hits)
	}
}
