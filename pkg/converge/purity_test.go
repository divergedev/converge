package converge

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNoProprietaryImportsOrLiterals(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}

	forbidden := []string{
		"gitlab.com/invenero",
		"invenero",
		"azra",
		"azratransfer",
		"austin-azra",
		"openbao",
		"jira",
		"oneleet",
		"openwiki",
		"harbor.gbl",
		"zitadel",
		"graphify",
		"platform-sdk",
		"hosp-a",
		"hosp-b",
	}

	// Upstream embedded remote-web v0.6.1 under pkg/api/ui/dist/ contains legacy
	// "candela" bundle references; keep it forbidden everywhere else while still
	// scanning dist text assets for all proprietary tokens above.
	forbiddenOutsideDist := []string{
		"candela",
	}

	scanExts := map[string]bool{
		".go":          true,
		".md":          true,
		".yaml":        true,
		".yml":         true,
		".proto":       true,
		".tla":         true,
		".js":          true,
		".html":        true,
		".css":         true,
		".webmanifest": true,
	}

	err = filepath.WalkDir(root, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "vendor":
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if !scanExts[ext] {
			return nil
		}
		if filepath.Base(p) == "purity_test.go" {
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		slashRel := filepath.ToSlash(rel)
		inUIDist := strings.HasPrefix(slashRel, "pkg/api/ui/dist/")

		lower := strings.ToLower(string(raw))
		for _, tok := range forbidden {
			if strings.Contains(lower, tok) {
				t.Errorf("%s contains forbidden proprietary token %q", slashRel, tok)
			}
		}
		if !inUIDist {
			for _, tok := range forbiddenOutsideDist {
				if strings.Contains(lower, tok) {
					t.Errorf("%s contains forbidden proprietary token %q", slashRel, tok)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo: %v", err)
	}
}
