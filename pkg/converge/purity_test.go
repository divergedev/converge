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
	}

	err = filepath.WalkDir(root, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "vendor", "specs":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") {
			return nil
		}
		if filepath.Base(p) == "purity_test.go" {
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		lower := strings.ToLower(string(raw))
		for _, tok := range forbidden {
			if strings.Contains(lower, tok) {
				t.Errorf("%s contains forbidden proprietary token %q", p, tok)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo: %v", err)
	}
}
