package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGraphCLISubcommandsAndCheckDAG(t *testing.T) {
	dir := t.TempDir()
	graphPath := filepath.Join(dir, "global-graph.json")
	raw := `{
		"nodes": [
			{"id": "proto:User", "repo": "org/proto"},
			{"id": "svc:API", "repo": "org/svc"},
			{"id": "web:UI", "repo": "org/web"}
		],
		"links": [
			{"source": "svc:API", "target": "proto:User", "relation": "imports"},
			{"source": "web:UI", "target": "svc:API", "relation": "calls"}
		]
	}`
	if err := os.WriteFile(graphPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	code := run([]string{"graph", "impact", "--graph", graphPath, "--repo", "org/proto", "--hops", "2"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("graph impact exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "org/svc") || !strings.Contains(out.String(), "org/web") {
		t.Fatalf("unexpected impact output: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"graph", "inspect", "--graph", graphPath, "--repo", "org/svc"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("graph inspect exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "org/proto") {
		t.Fatalf("unexpected inspect output: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"check-dag", "--graph", graphPath, "--repos", "org/web,org/svc,org/proto"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("check-dag --graph exit=%d stderr=%s", code, errBuf.String())
	}
	if strings.Index(out.String(), "org/proto") > strings.Index(out.String(), "org/svc") ||
		strings.Index(out.String(), "org/svc") > strings.Index(out.String(), "org/web") {
		t.Fatalf("expected topological order proto -> svc -> web, got:\n%s", out.String())
	}
}
