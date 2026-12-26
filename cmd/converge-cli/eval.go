// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/eval"
)

func runEval(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "corpus":
			return runEvalCorpus(args[1:], stdout, stderr)
		case "compare":
			return runEvalCompare(args[1:], stdout, stderr)
		case "taxonomy":
			return runEvalTaxonomy(args[1:], stdout, stderr)
		default:
			printf(stderr, "unknown eval subcommand %q (expected corpus|compare|taxonomy)\n", args[0])
			return 2
		}
	}

	fs := flag.NewFlagSet("eval", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	score := eval.RunDefaultSuite(ctx)
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(score); err != nil {
		printf(stderr, "encode eval scorecard: %v\n", err)
		return 1
	}
	if score.Failed > 0 {
		return 1
	}
	return 0
}

func runEvalCorpus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("eval corpus", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inputDir := fs.String("input", "", "Path to redacted run-export directory (required)")
	outputPath := fs.String("output", "", "Optional path to write stratified corpus JSON")
	limit := fs.Int("limit", eval.DefaultCorpusLimit, "Maximum number of runs to include in stratified corpus")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if strings.TrimSpace(*inputDir) == "" {
		println(stderr, "usage: converge-cli eval corpus --input <dir> [--output <file>] [--limit 30]")
		return 2
	}
	if fs.NArg() > 0 {
		printf(stderr, "unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	corpus, err := eval.BuildCorpusFromDir(strings.TrimSpace(*inputDir), eval.CorpusOptions{
		Limit: *limit,
	})
	if err != nil {
		printf(stderr, "build corpus: %v\n", err)
		return 1
	}

	if out := strings.TrimSpace(*outputPath); out != "" {
		if err := eval.WriteCorpusJSON(out, corpus); err != nil {
			printf(stderr, "write corpus: %v\n", err)
			return 1
		}
		printf(stdout, "wrote corpus (%d selected, %d scanned, %d skipped) to %s\n", corpus.Selected, corpus.TotalScanned, corpus.Skipped, out)
		return 0
	}

	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(corpus); err != nil {
		printf(stderr, "encode corpus JSON: %v\n", err)
		return 1
	}
	return 0
}

func runEvalCompare(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("eval compare", flag.ContinueOnError)
	fs.SetOutput(stderr)
	baselinePath := fs.String("baseline", "", "Path to baseline ShadowScorecard JSON (required)")
	candidatePath := fs.String("candidate", "", "Path to candidate ShadowScorecard JSON (required)")
	format := fs.String("format", "markdown", "Output format (markdown|json)")
	failOnRegression := fs.Bool("fail-on-regression", false, "Exit non-zero when promotion is blocked")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if strings.TrimSpace(*baselinePath) == "" || strings.TrimSpace(*candidatePath) == "" {
		println(stderr, "usage: converge-cli eval compare --baseline <a.json> --candidate <b.json> [--format markdown|json] [--fail-on-regression]")
		return 2
	}
	if fs.NArg() > 0 {
		printf(stderr, "unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	outFmt := strings.ToLower(strings.TrimSpace(*format))
	if outFmt != "markdown" && outFmt != "json" {
		printf(stderr, "unsupported format %q (expected markdown or json)\n", *format)
		return 2
	}

	baseline, err := readScorecardFile(strings.TrimSpace(*baselinePath))
	if err != nil {
		printf(stderr, "read baseline scorecard: %v\n", err)
		return 1
	}
	candidate, err := readScorecardFile(strings.TrimSpace(*candidatePath))
	if err != nil {
		printf(stderr, "read candidate scorecard: %v\n", err)
		return 1
	}

	report := eval.CompareScorecards(baseline, candidate, eval.DefaultPromotionThresholds())
	if outFmt == "markdown" {
		if _, err := io.WriteString(stdout, eval.FormatComparisonMarkdown(report)); err != nil {
			printf(stderr, "write comparison markdown: %v\n", err)
			return 1
		}
	} else {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			printf(stderr, "encode comparison report: %v\n", err)
			return 1
		}
	}

	if *failOnRegression && !report.Promotable {
		return 1
	}
	return 0
}

func readScorecardFile(path string) (eval.ShadowScorecard, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return eval.ShadowScorecard{}, err
	}
	var card eval.ShadowScorecard
	if err := json.Unmarshal(data, &card); err != nil {
		return eval.ShadowScorecard{}, err
	}
	return card, nil
}

func runEvalTaxonomy(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("eval taxonomy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inputPath := fs.String("input", "", "Path to JSON array of FailureSample (required)")
	top := fs.Int("top", eval.DefaultTaxonomyTopN, "Maximum number of top signatures per bucket")
	format := fs.String("format", "markdown", "Output format (markdown|json)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		printf(stderr, "unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	trimmedInput := strings.TrimSpace(*inputPath)
	if trimmedInput == "" {
		println(stderr, "usage: converge-cli eval taxonomy --input <failures.json> [--top 5] [--format markdown|json]")
		return 2
	}
	if *top < 0 {
		printf(stderr, "invalid --top %d (must be non-negative)\n", *top)
		return 2
	}
	outFmt := strings.ToLower(strings.TrimSpace(*format))
	if outFmt != "markdown" && outFmt != "json" {
		printf(stderr, "unsupported format %q (expected markdown or json)\n", *format)
		return 2
	}

	data, err := os.ReadFile(trimmedInput)
	if err != nil {
		printf(stderr, "read failure samples %q: %v\n", trimmedInput, err)
		return 1
	}
	var samples []eval.FailureSample
	if err := json.Unmarshal(data, &samples); err != nil {
		printf(stderr, "decode FailureSample array: %v\n", err)
		return 1
	}

	report, err := eval.BuildFailureTaxonomy(samples, *top)
	if err != nil {
		printf(stderr, "build failure taxonomy: %v\n", err)
		return 1
	}

	if outFmt == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			printf(stderr, "encode taxonomy JSON: %v\n", err)
			return 1
		}
		return 0
	}

	md := formatFailureTaxonomyMarkdown(report)
	if _, err := io.WriteString(stdout, md); err != nil {
		printf(stderr, "write taxonomy markdown: %v\n", err)
		return 1
	}
	return 0
}

func formatFailureTaxonomyMarkdown(report eval.FailureTaxonomyReport) string {
	var b strings.Builder
	b.WriteString("# Failure Taxonomy\n\n")
	fmt.Fprintf(&b, "- Total samples: %d\n\n", report.TotalSamples)
	b.WriteString("| Bucket | Count | Share | Top Signatures | Recommendation |\n")
	b.WriteString("| --- | ---: | ---: | --- | --- |\n")
	for _, bucket := range report.Buckets {
		sigs := "-"
		if len(bucket.TopSignatures) > 0 {
			parts := make([]string, 0, len(bucket.TopSignatures))
			for _, s := range bucket.TopSignatures {
				parts = append(parts, fmt.Sprintf("%s (%d)", escapeMarkdownTableCell(s.Signature), s.Count))
			}
			sigs = strings.Join(parts, "; ")
		}
		rec := "-"
		if trimmed := escapeMarkdownTableCell(bucket.Recommendation); trimmed != "" {
			rec = trimmed
		}
		fmt.Fprintf(&b, "| `%s` | %d | %.1f%% | %s | %s |\n",
			bucket.Bucket,
			bucket.Count,
			bucket.Percentage,
			sigs,
			rec,
		)
	}
	return b.String()
}

func escapeMarkdownTableCell(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", `\|`)
	return strings.TrimSpace(s)
}
