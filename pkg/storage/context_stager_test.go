package storage

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"testing"

	"github.com/divergedev/converge/pkg/converge"
)

func makeTestTarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for name, content := range files {
		if err := tw.WriteHeader(&tar.Header{
			Name:     name,
			Typeflag: tar.TypeReg,
			Mode:     0o644,
			Size:     int64(len(content)),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	_ = tw.Close()
	_ = gw.Close()
	return buf.Bytes()
}

func readTarGzEntries(t *testing.T, raw []byte) (map[string]string, map[string]int64) {
	t.Helper()
	gr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gr.Close() }()
	tr := tar.NewReader(gr)
	contents := make(map[string]string)
	modes := make(map[string]int64)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if hdr.Typeflag == tar.TypeReg {
			b, err := io.ReadAll(tr)
			if err != nil {
				t.Fatal(err)
			}
			contents[hdr.Name] = string(b)
			modes[hdr.Name] = hdr.Mode
		}
	}
	return contents, modes
}

type stubContextProvider struct {
	bundle converge.RepoContextBundle
	err    error
}

func (s stubContextProvider) BuildRepoContext(_ context.Context, _ converge.RepoContextRequest) (converge.RepoContextBundle, error) {
	return s.bundle, s.err
}

func TestWrapContextTarballStager_InjectsReadOnlyAndReplacesExisting(t *testing.T) {
	base := makeTestTarGz(t, map[string]string{
		"main.go":                         "package main\n",
		".converge-context/stale-file.md": "stale",
	})
	inner := func(_ context.Context, _, _, _ string) ([]byte, error) {
		return base, nil
	}
	prov := stubContextProvider{
		bundle: converge.RepoContextBundle{
			Files: []converge.ContextFile{
				{RelPath: "graph-summary.md", Data: []byte("# summary\n")},
				{RelPath: "graph-slice.json", Data: []byte(`{"nodes":[],"links":[]}`)},
			},
		},
	}
	wrapped := WrapContextTarballStager(inner, prov, ContextStagerConfig{})
	out, err := wrapped(context.Background(), "run-1", "org/svc", "abc123")
	if err != nil {
		t.Fatalf("wrapped stager failed: %v", err)
	}
	entries, modes := readTarGzEntries(t, out)
	if _, exists := entries[".converge-context/stale-file.md"]; exists {
		t.Fatal("expected stale context file to be stripped")
	}
	if entries[".converge-context/graph-summary.md"] != "# summary\n" {
		t.Fatalf("missing graph-summary.md: %+v", entries)
	}
	if _, hasReadme := entries[".converge-context/README.md"]; !hasReadme {
		t.Fatal("expected auto-generated README.md")
	}
	if modes[".converge-context/graph-summary.md"] != 0o444 {
		t.Fatalf("expected mode 0444, got %o", modes[".converge-context/graph-summary.md"])
	}
	if entries["main.go"] != "package main\n" {
		t.Fatal("base repo file was modified")
	}
}

func TestCompositeContextProvider_DLPFiltersPlannerSummary(t *testing.T) {
	comp := &CompositeContextProvider{
		ContextDir: ".factory-context",
		Providers: []converge.RepoContextProvider{
			stubContextProvider{
				bundle: converge.RepoContextBundle{
					Files:          []converge.ContextFile{{RelPath: "clean.md", Data: []byte("ok")}},
					PlannerSummary: "Clean architecture summary",
					PromptPreamble: "Read .factory-context/ first",
					Provenance:     map[string]string{"sha256": "abc"},
				},
			},
			stubContextProvider{
				bundle: converge.RepoContextBundle{
					Files:          []converge.ContextFile{{RelPath: "other.md", Data: []byte("ok")}},
					PlannerSummary: "Patient SSN 123-45-6789 must be blocked",
				},
			},
		},
	}
	bundle, err := comp.BuildRepoContext(context.Background(), converge.RepoContextRequest{RepoPath: "org/svc"})
	if err != nil {
		t.Fatalf("BuildRepoContext: %v", err)
	}
	if bundle.ContextDir != ".factory-context" {
		t.Fatalf("unexpected ContextDir: %q", bundle.ContextDir)
	}
	if bundle.PlannerSummary != "Clean architecture summary" {
		t.Fatalf("expected DLP to strip SSN summary, got %q", bundle.PlannerSummary)
	}
	if len(bundle.Files) != 2 {
		t.Fatalf("expected 2 merged files, got %d", len(bundle.Files))
	}
	if bundle.Provenance["sha256"] != "abc" {
		t.Fatalf("missing provenance sha256: %+v", bundle.Provenance)
	}
}

func TestBuildContextManifestAndOnManifestCallback(t *testing.T) {
	var gotRunID, gotRepo string
	var gotManifest []converge.ContextManifestEntry

	prov := stubContextProvider{
		bundle: converge.RepoContextBundle{
			Files: []converge.ContextFile{
				{RelPath: "skills/testing/SKILL.md", Data: []byte("---\nname: testing\n---\n")},
				{RelPath: "rules/style/slog.md", Data: []byte("# Use slog\n")},
				{RelPath: "openwiki/index.md", Data: []byte("# Wiki\n")},
				{RelPath: "graph-summary.md", Data: []byte("# Graph\n")},
				{RelPath: "proto/service.proto", Data: []byte("syntax = \"proto3\";\n")},
				{RelPath: "notes.txt", Data: []byte("misc")},
			},
		},
	}

	baseGz := makeTestTarGz(t, map[string]string{"main.go": "package main\n"})
	stager := WrapContextTarballStager(func(_ context.Context, _, _, _ string) ([]byte, error) {
		return baseGz, nil
	}, prov, ContextStagerConfig{
		ContextDir: ".converge-context",
		OnManifest: func(runID, repoPath string, manifest []converge.ContextManifestEntry) {
			gotRunID = runID
			gotRepo = repoPath
			gotManifest = manifest
		},
	})

	if _, err := stager(context.Background(), "run-42", "org/svc", "abc123"); err != nil {
		t.Fatalf("stager: %v", err)
	}
	if gotRunID != "run-42" || gotRepo != "org/svc" {
		t.Fatalf("unexpected callback args: runID=%q repo=%q", gotRunID, gotRepo)
	}
	sourceByPath := make(map[string]string, len(gotManifest))
	for _, entry := range gotManifest {
		if len(entry.SHA256) != 64 || entry.ApproxTokens <= 0 {
			t.Fatalf("invalid manifest entry: %+v", entry)
		}
		sourceByPath[entry.Path] = entry.Source
	}
	wantSources := map[string]string{
		".converge-context/README.md":               "context",
		".converge-context/graph-summary.md":        "graph",
		".converge-context/notes.txt":               "context",
		".converge-context/openwiki/index.md":       "wiki",
		".converge-context/proto/service.proto":     "proto",
		".converge-context/rules/style/slog.md":     "rule",
		".converge-context/skills/testing/SKILL.md": "skill",
	}
	for p, want := range wantSources {
		if sourceByPath[p] != want {
			t.Fatalf("source for %s = %q, want %q (all=%+v)", p, sourceByPath[p], want, sourceByPath)
		}
	}

	// Corrupt base tarball must NOT emit a manifest callback.
	calledOnErr := false
	errStager := WrapContextTarballStager(func(_ context.Context, _, _, _ string) ([]byte, error) {
		return []byte("not-gzip"), nil
	}, prov, ContextStagerConfig{
		ContextDir: ".converge-context",
		OnManifest: func(_, _ string, _ []converge.ContextManifestEntry) {
			calledOnErr = true
		},
	})
	if out, err := errStager(context.Background(), "run-bad", "org/svc", "abc123"); err != nil || string(out) != "not-gzip" {
		t.Fatalf("expected fail-open returning raw base bytes, got out=%q err=%v", string(out), err)
	}
	if calledOnErr {
		t.Fatal("OnManifest must not be called when injectContextFiles fails")
	}
}

func TestCompositeContextProvider_MergesAndDLPFiltersSkillRules(t *testing.T) {
	comp := &CompositeContextProvider{
		ContextDir: ".converge-context",
		Providers: []converge.RepoContextProvider{
			stubContextProvider{
				bundle: converge.RepoContextBundle{
					SkillRules: []string{
						"Always use structured logging.",
						"Duplicate rule.",
						"Block SSN 123-45-6789 in rules",
					},
				},
			},
			stubContextProvider{
				bundle: converge.RepoContextBundle{
					SkillRules: []string{
						"Duplicate rule.",
						"Reject empty tokens.",
					},
				},
			},
		},
	}
	bundle, err := comp.BuildRepoContext(context.Background(), converge.RepoContextRequest{RepoPath: "org/svc"})
	if err != nil {
		t.Fatalf("BuildRepoContext: %v", err)
	}
	want := []string{
		"Always use structured logging.",
		"Duplicate rule.",
		"Reject empty tokens.",
	}
	if len(bundle.SkillRules) != len(want) {
		t.Fatalf("SkillRules = %+v, want %+v", bundle.SkillRules, want)
	}
	for i := range want {
		if bundle.SkillRules[i] != want[i] {
			t.Fatalf("SkillRules[%d] = %q, want %q", i, bundle.SkillRules[i], want[i])
		}
	}
}
