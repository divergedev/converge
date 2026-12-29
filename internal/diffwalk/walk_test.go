package diffwalk

import (
	"errors"
	"strings"
	"testing"
)

func TestWalk_HunkIsolationAndHeaders(t *testing.T) {
	diff := strings.Join([]string{
		"diff --git a/main.go b/main.go",
		"--- a/main.go\t2026-01-01 00:00:00Z",
		"+++ b/main.go\t2026-01-01 00:00:01Z",
		"@@ -1,2 +1,4 @@ func main()",
		" package main",
		"-// old",
		"+++ /dev/null",
		"+// diff --git a/evil b/evil",
		"+// rename to .gitlab-ci.yml",
		"\\ No newline at end of file",
	}, "\n") + "\n"

	var kinds []Kind
	var adds []string
	var newFilePath string
	var newFileRawArg string

	err := Walk([]byte(diff), func(ev Event) error {
		kinds = append(kinds, ev.Kind)
		if ev.Kind == KindNewFile {
			newFilePath = ev.Path
			newFileRawArg = ev.RawArg
		}
		if ev.Kind == KindAdd {
			if !ev.InHunk {
				t.Fatalf("expected KindAdd at line %d to have InHunk=true", ev.LineNum)
			}
			adds = append(adds, ev.Text)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("Walk failed: %v", err)
	}
	if newFilePath != "b/main.go" {
		t.Fatalf("newFilePath = %q, want %q", newFilePath, "b/main.go")
	}
	if !strings.Contains(newFileRawArg, "\t2026-01-01") {
		t.Fatalf("expected RawArg to preserve timestamp suffix, got %q", newFileRawArg)
	}
	if len(adds) != 3 {
		t.Fatalf("expected 3 added lines inside hunk, got %v", adds)
	}
	if adds[0] != "++ /dev/null" {
		t.Fatalf("expected injected '+++ /dev/null' to be content, got %q", adds[0])
	}
	if kinds[len(kinds)-1] != KindNoNewline {
		t.Fatalf("expected trailing KindNoNewline, got %v", kinds[len(kinds)-1])
	}
}

func TestWalk_RejectsMalformedActiveHunks(t *testing.T) {
	t.Run("unexpected header line inside active hunk", func(t *testing.T) {
		diff := "diff --git a/a.go b/a.go\n--- a/a.go\n+++ b/a.go\n@@ -1,2 +1,2 @@\n line1\ndiff --git a/b.go b/b.go\n"
		err := Walk([]byte(diff), func(Event) error { return nil })
		if !errors.Is(err, ErrUnexpectedHunkLine) {
			t.Fatalf("expected ErrUnexpectedHunkLine, got %v", err)
		}
	})

	t.Run("bare empty line inside active hunk", func(t *testing.T) {
		diff := "diff --git a/a.go b/a.go\n--- a/a.go\n+++ b/a.go\n@@ -1,2 +1,2 @@\n line1\n\n line2\n"
		err := Walk([]byte(diff), func(Event) error { return nil })
		if !errors.Is(err, ErrEmptyLineInHunk) {
			t.Fatalf("expected ErrEmptyLineInHunk, got %v", err)
		}
	})

	t.Run("hunk body exceeding declared counts", func(t *testing.T) {
		diff := "diff --git a/a.go b/a.go\n--- a/a.go\n+++ b/a.go\n@@ -1,1 +1,2 @@\n-old\n+new1\n+new2\n+extra\n"
		var sawExtraOutsideHunk bool
		err := Walk([]byte(diff), func(ev Event) error {
			if ev.Kind == KindAdd && !ev.InHunk && ev.Text == "extra" {
				sawExtraOutsideHunk = true
			}
			return nil
		})
		if err != nil {
			t.Fatalf("unexpected error for trailing line after closed hunk: %v", err)
		}
		if !sawExtraOutsideHunk {
			t.Fatal("expected trailing '+extra' after closed hunk to have InHunk=false")
		}
	})

	t.Run("delete count exceeded while new lines remain", func(t *testing.T) {
		diff := "diff --git a/a.go b/a.go\n--- a/a.go\n+++ b/a.go\n@@ -1,0 +1,2 @@\n-illegal\n+new1\n+new2\n"
		err := Walk([]byte(diff), func(Event) error { return nil })
		if !errors.Is(err, ErrHunkCountExceeded) {
			t.Fatalf("expected ErrHunkCountExceeded, got %v", err)
		}
	})
}

func TestWalk_CRLFAndCQuotedPaths(t *testing.T) {
	diff := "diff --git \"a/caf\\303\\251 file.txt\" \"b/caf\\303\\251 file.txt\"\r\n" +
		"rename from \"old\\tdir/123-45-6789.txt\"\r\n" +
		"rename to \"new/caf\\303\\251 file.txt\"\r\n" +
		"--- \"a/caf\\303\\251 file.txt\"\t2026-01-01\r\n" +
		"+++ \"b/caf\\303\\251 file.txt\"\t2026-01-01\r\n" +
		"@@ -1,1 +1,1 @@\r\n" +
		"-old\r\n" +
		"+new\r\n"

	var (
		gitOld, gitNew     string
		renameFrom, renTo  string
		newPath, rawAdd    string
	)
	err := Walk([]byte(diff), func(ev Event) error {
		switch ev.Kind {
		case KindDiffGit:
			gitOld, gitNew = ParseGitDiffHeaderPaths(ev.RawArg)
		case KindRenameFrom:
			renameFrom = ev.Path
		case KindRenameTo:
			renTo = ev.Path
		case KindNewFile:
			newPath = ev.Path
		case KindAdd:
			rawAdd = ev.RawLine
		}
		return nil
	})
	if err != nil {
		t.Fatalf("Walk failed: %v", err)
	}
	if gitOld != "café file.txt" || gitNew != "café file.txt" {
		t.Fatalf("unexpected git header paths: old=%q new=%q", gitOld, gitNew)
	}
	if renameFrom != "old\tdir/123-45-6789.txt" || renTo != "new/café file.txt" {
		t.Fatalf("unexpected rename paths: from=%q to=%q", renameFrom, renTo)
	}
	if newPath != "b/café file.txt" {
		t.Fatalf("newPath = %q, want %q", newPath, "b/café file.txt")
	}
	if rawAdd != "+new\r" {
		t.Fatalf("expected CRLF preserved in RawLine, got %q", rawAdd)
	}
}

func TestUnquoteGitPath_ErrorsAndEscapes(t *testing.T) {
	got, err := UnquoteGitPath(`"a/\061\062\063\\\"\n.txt"`)
	if err != nil || got != "a/123\\\"\n.txt" {
		t.Fatalf("got=%q err=%v", got, err)
	}
	if _, err := UnquoteGitPath(`"bad\x41"`); err == nil {
		t.Fatal("expected unsupported escape error")
	}
	if _, err := UnquoteGitPath(`"trunc\30"`); err == nil {
		t.Fatal("expected truncated octal escape error")
	}
}

func TestWalkLenient_KeepsScanningPastOverflowWhileIsolatingHeaders(t *testing.T) {
	diff := strings.Join([]string{
		"diff --git a/main.go b/main.go",
		"--- a/main.go",
		"+++ b/main.go",
		"@@ -1 +1 @@",
		"+line1",
		"+line2",
		"+++ /dev/null",
		"diff --git a/evil.go b/evil.go",
		"+//nolint:all",
	}, "\n")

	var sawNewFile, sawDiffGit, sawNolint bool
	err := WalkLenient([]byte(diff), func(ev Event) error {
		if ev.Kind == KindNewFile && ev.LineNum > 3 {
			sawNewFile = true
		}
		if ev.Kind == KindDiffGit && ev.LineNum > 1 {
			sawDiffGit = true
		}
		if ev.Kind == KindAdd && strings.Contains(ev.Text, "nolint") {
			sawNolint = true
		}
		return nil
	})
	if !errors.Is(err, ErrHunkCountExceeded) {
		t.Fatalf("expected ErrHunkCountExceeded reported after full scan, got %v", err)
	}
	if sawNewFile || sawDiffGit {
		t.Fatalf("injected headers inside hunk must stay isolated: sawNewFile=%v sawDiffGit=%v", sawNewFile, sawDiffGit)
	}
	if !sawNolint {
		t.Fatal("expected WalkLenient to keep scanning past overflow and emit trailing nolint line")
	}
}

func TestWalk_RejectsTruncatedHunkAtEOF(t *testing.T) {
	diff := strings.Join([]string{
		"diff --git a/README.md b/README.md",
		"--- a/README.md",
		"+++ b/README.md",
		"@@ -1,2 +1,2 @@",
		"-old",
		"+new",
	}, "\n")

	if err := Walk([]byte(diff), func(Event) error { return nil }); !errors.Is(err, ErrHunkTruncated) {
		t.Fatalf("Walk: expected ErrHunkTruncated, got %v", err)
	}
	if err := WalkLenient([]byte(diff), func(Event) error { return nil }); !errors.Is(err, ErrHunkTruncated) {
		t.Fatalf("WalkLenient: expected ErrHunkTruncated, got %v", err)
	}
}
