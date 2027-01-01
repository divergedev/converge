// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/divergedev/converge/internal/dlptext"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/eval"
	"github.com/divergedev/converge/pkg/index"
	"github.com/divergedev/converge/pkg/sandbox"
)

func runEval(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "corpus":
			return runEvalCorpus(args[1:], stdout, stderr)
		case "replay":
			return runEvalReplay(args[1:], stdout, stderr)
		case "compare":
			return runEvalCompare(args[1:], stdout, stderr)
		case "taxonomy":
			return runEvalTaxonomy(args[1:], stdout, stderr)
		case "readiness":
			return runEvalReadiness(args[1:], stdout, stderr)
		case "graduation":
			return runEvalGraduation(args[1:], stdout, stderr)
		case "exemplars":
			return runEvalExemplars(args[1:], stdout, stderr)
		default:
			printf(stderr, "unknown eval subcommand %q (expected corpus|replay|compare|taxonomy|readiness|graduation|exemplars)\n", args[0])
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

func runEvalReplay(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("eval replay", flag.ContinueOnError)
	fs.SetOutput(stderr)
	corpusPath := fs.String("corpus", "", "Path to stratified corpus JSON (required)")
	sandboxEndpoint := fs.String("sandbox-endpoint", os.Getenv("CONVERGE_SANDBOX_ENDPOINT"), "HTTP endpoint for remote credential-less sandbox executor (required)")
	outputPath := fs.String("output", "", "Optional path to write ShadowScorecard JSON")
	driverName := fs.String("driver", "", "Optional driver override applied to every ticket")
	modelName := fs.String("model", "", "Optional model override applied to every ticket")
	maxAttempts := fs.Int("max-attempts", 0, "Optional max attempts override applied to every ticket")
	limit := fs.Int("limit", 0, "Optional maximum number of tickets to replay")
	timeout := fs.Duration("timeout", 30*time.Minute, "Replay timeout duration")
	failOnFailure := fs.Bool("fail-on-failure", false, "Exit non-zero if any replayed ticket fails")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		printf(stderr, "unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	trimmedCorpus := strings.TrimSpace(*corpusPath)
	trimmedEndpoint := strings.TrimSpace(*sandboxEndpoint)
	if trimmedCorpus == "" || trimmedEndpoint == "" {
		println(stderr, "usage: converge-cli eval replay --corpus <corpus.json> --sandbox-endpoint <url> [--output <scorecard.json>] [--driver <name>] [--model <name>] [--max-attempts <n>] [--limit <n>] [--timeout <duration>] [--fail-on-failure]")
		return 2
	}
	if *maxAttempts < 0 {
		printf(stderr, "invalid --max-attempts %d (must be non-negative)\n", *maxAttempts)
		return 2
	}
	if *limit < 0 {
		printf(stderr, "invalid --limit %d (must be non-negative)\n", *limit)
		return 2
	}
	if *timeout <= 0 {
		printf(stderr, "invalid --timeout %s (must be positive)\n", *timeout)
		return 2
	}

	token := strings.TrimSpace(os.Getenv("CONVERGE_SANDBOX_TOKEN"))
	var httpClient *http.Client
	if token != "" {
		u, err := url.Parse(trimmedEndpoint)
		if err != nil || (u.Scheme != "https" && !isLoopbackHost(u.Hostname())) {
			printf(stderr, "invalid --sandbox-endpoint: refusing to send CONVERGE_SANDBOX_TOKEN over non-HTTPS non-loopback endpoint\n")
			return 2
		}
		httpClient = &http.Client{
			Timeout: 35 * time.Minute,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return errors.New("redirects disabled when bearer token is configured")
			},
		}
	}

	sb, err := sandbox.NewRemoteSandboxExecutor(sandbox.RemoteSandboxConfig{
		Endpoint:    trimmedEndpoint,
		BearerToken: token,
		HTTPClient:  httpClient,
	})
	if err != nil {
		printf(stderr, "invalid --sandbox-endpoint: %v\n", err)
		return 2
	}

	corpus, err := eval.ReadCorpusJSON(trimmedCorpus)
	if err != nil {
		var pathErr *os.PathError
		if errors.As(err, &pathErr) {
			printf(stderr, "read corpus: %v\n", pathErr)
		} else {
			println(stderr, "decode corpus: invalid JSON payload")
		}
		return 1
	}

	tickets := corpus.ShadowTickets()
	if *limit > 0 && *limit < len(tickets) {
		tickets = tickets[:*limit]
	}
	dOverride := strings.TrimSpace(*driverName)
	mOverride := strings.TrimSpace(*modelName)
	for i := range tickets {
		if dOverride != "" {
			tickets[i].Order.Driver = dOverride
		}
		if mOverride != "" {
			tickets[i].Model = mOverride
		}
		if *maxAttempts > 0 {
			tickets[i].MaxAttempts = *maxAttempts
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	card := eval.RunShadowReplay(ctx, tickets, eval.ShadowConfig{
		Sandbox:     sb,
		MaxAttempts: *maxAttempts,
		DurationMs: func(res converge.SandboxResult) int64 {
			return res.DurationMS
		},
	})

	payload, err := json.MarshalIndent(card, "", "  ")
	if err != nil {
		printf(stderr, "encode replay scorecard: %v\n", err)
		return 1
	}
	payload = append(payload, '\n')

	if out := strings.TrimSpace(*outputPath); out != "" {
		if err := writeFileAtomic(out, payload); err != nil {
			printf(stderr, "write replay scorecard: %v\n", err)
			return 1
		}
	} else {
		if _, err := stdout.Write(payload); err != nil {
			printf(stderr, "write replay scorecard: %v\n", err)
			return 1
		}
	}

	if *failOnFailure && card.Failed > 0 {
		return 1
	}
	return 0
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(strings.ToLower(host))
	if h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func writeFileAtomic(outPath string, data []byte) error {
	dir := filepath.Dir(outPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".converge-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		return err
	}
	committed = true
	return nil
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

func runEvalReadiness(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("eval readiness", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inputPath := fs.String("input", "", "Path to JSON RepoReadinessSignals file (required)")
	format := fs.String("format", "markdown", "Output format (markdown|json)")
	failOnDemote := fs.Bool("fail-on-demote", false, "Exit non-zero when recommendation is demote")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		printf(stderr, "unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	trimmedInput := strings.TrimSpace(*inputPath)
	if trimmedInput == "" {
		println(stderr, "usage: converge-cli eval readiness --input <signals.json> [--format markdown|json] [--fail-on-demote]")
		return 2
	}
	outFmt := strings.ToLower(strings.TrimSpace(*format))
	if outFmt != "markdown" && outFmt != "json" {
		printf(stderr, "unsupported format %q (expected markdown or json)\n", *format)
		return 2
	}

	data, err := os.ReadFile(trimmedInput)
	if err != nil {
		printf(stderr, "read readiness signals: %v\n", err)
		return 1
	}
	var signals eval.RepoReadinessSignals
	if err := json.Unmarshal(data, &signals); err != nil {
		println(stderr, "decode RepoReadinessSignals: invalid JSON payload")
		return 1
	}

	// Fail closed on DLP violations in file-derived fields before evaluation or output.
	if hits := dlptext.CheckText(signals.RepoPath); len(hits) > 0 {
		printf(stderr, "readiness report blocked by DLP: %s\n", strings.Join(hits, ","))
		return 1
	}
	if hits := dlptext.CheckText(string(signals.CurrentStage)); len(hits) > 0 {
		printf(stderr, "readiness report blocked by DLP: %s\n", strings.Join(hits, ","))
		return 1
	}

	report := eval.EvaluateRepoReadiness(signals, eval.DefaultReadinessThresholds())
	for _, r := range report.Reasons {
		if hits := dlptext.CheckText(r.Message); len(hits) > 0 {
			printf(stderr, "readiness report blocked by DLP: %s\n", strings.Join(hits, ","))
			return 1
		}
	}

	if outFmt == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			printf(stderr, "encode readiness JSON: %v\n", err)
			return 1
		}
	} else {
		md := formatReadinessMarkdown(report)
		if _, err := io.WriteString(stdout, md); err != nil {
			printf(stderr, "write readiness markdown: %v\n", err)
			return 1
		}
	}

	if *failOnDemote && report.Action == eval.ActionDemote {
		return 1
	}
	return 0
}

func formatReadinessMarkdown(report eval.RepoReadinessReport) string {
	var b strings.Builder
	b.WriteString("## Repo Autonomy Readiness\n\n")
	if repo := escapeMarkdownTableCell(report.RepoPath); repo != "" {
		fmt.Fprintf(&b, "- **Repository:** `%s`\n", repo)
	}
	fmt.Fprintf(&b, "- **Score:** %d/100\n", report.Score)
	fmt.Fprintf(&b, "- **Current stage:** `%s`\n", report.CurrentStage)
	fmt.Fprintf(&b, "- **Recommended stage:** `%s`\n", report.RecommendedStage)
	fmt.Fprintf(&b, "- **Action:** `%s`\n", report.Action)
	if len(report.FailingGates) > 0 {
		gates := make([]string, 0, len(report.FailingGates))
		for _, g := range report.FailingGates {
			gates = append(gates, escapeMarkdownTableCell(g))
		}
		fmt.Fprintf(&b, "- **Failing gates:** %s\n", strings.Join(gates, ", "))
	}
	if len(report.Reasons) > 0 {
		b.WriteString("\n| Gate | Code | Message |\n")
		b.WriteString("| --- | --- | --- |\n")
		for _, r := range report.Reasons {
			fmt.Fprintf(&b, "| `%s` | `%s` | %s |\n",
				escapeMarkdownTableCell(r.Gate),
				escapeMarkdownTableCell(r.Code),
				escapeMarkdownTableCell(r.Message),
			)
		}
	}
	return b.String()
}

func runEvalGraduation(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("eval graduation", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inputPath := fs.String("input", "", "Path to JSON array of FailureMemory (required)")
	region := fs.String("region", "", "Target data region (required)")
	scope := fs.String("scope", "", "Optional repository scope filter")
	minPrevented := fs.Int("min-prevented", 3, "Minimum prevented retries required for graduation")
	format := fs.String("format", "markdown", "Output format (markdown|json)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		printf(stderr, "unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	trimmedInput := strings.TrimSpace(*inputPath)
	trimmedRegion := strings.TrimSpace(*region)
	if trimmedInput == "" || trimmedRegion == "" {
		println(stderr, "usage: converge-cli eval graduation --input <memories.json> --region <region> [--scope <repo>] [--min-prevented 3] [--format markdown|json]")
		return 2
	}
	if *minPrevented < 0 {
		printf(stderr, "invalid --min-prevented %d (must be non-negative)\n", *minPrevented)
		return 2
	}
	outFmt := strings.ToLower(strings.TrimSpace(*format))
	if outFmt != "markdown" && outFmt != "json" {
		printf(stderr, "unsupported format %q (expected markdown or json)\n", *format)
		return 2
	}

	data, err := os.ReadFile(trimmedInput)
	if err != nil {
		printf(stderr, "read failure memories: %v\n", err)
		return 1
	}
	var candidates []index.FailureMemory
	if err := json.Unmarshal(data, &candidates); err != nil {
		println(stderr, "decode FailureMemory array: invalid JSON payload")
		return 1
	}

	prop, err := index.BuildGraduationProposal(candidates, trimmedRegion, strings.TrimSpace(*scope), *minPrevented)
	if err != nil {
		printf(stderr, "build graduation proposal: %v\n", err)
		return 1
	}

	if outFmt == "json" {
		// DLP-check fields exposed only in JSON (omitted from rendered markdown).
		for _, c := range prop.Candidates {
			for _, field := range []string{c.MemoryID, c.DataRegion, c.RepoScope, c.ToolName, c.NormalizedErrHash, c.LockfileMajorHash} {
				if hits := dlptext.CheckText(field); len(hits) > 0 {
					printf(stderr, "graduation report blocked by DLP: %s\n", strings.Join(hits, ","))
					return 1
				}
			}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(prop); err != nil {
			printf(stderr, "encode graduation JSON: %v\n", err)
			return 1
		}
		return 0
	}

	if _, err := io.WriteString(stdout, prop.Markdown); err != nil {
		printf(stderr, "write graduation markdown: %v\n", err)
		return 1
	}
	return 0
}

func runEvalExemplars(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("eval exemplars", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inputPath := fs.String("input", "", "Path to JSON array of GoldenExemplar (required)")
	region := fs.String("region", "", "Target data region (required)")
	scope := fs.String("scope", "", "Optional repository scope filter")
	maxTokens := fs.Int("max-tokens", 1500, "Maximum token budget for distilled exemplars")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		printf(stderr, "unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	trimmedInput := strings.TrimSpace(*inputPath)
	trimmedRegion := strings.TrimSpace(*region)
	if trimmedInput == "" || trimmedRegion == "" {
		println(stderr, "usage: converge-cli eval exemplars --input <exemplars.json> --region <region> [--scope <repo>] [--max-tokens 1500]")
		return 2
	}
	if *maxTokens <= 0 {
		printf(stderr, "invalid --max-tokens %d (must be positive)\n", *maxTokens)
		return 2
	}

	data, err := os.ReadFile(trimmedInput)
	if err != nil {
		printf(stderr, "read golden exemplars: %v\n", err)
		return 1
	}
	var entries []index.GoldenExemplar
	if err := json.Unmarshal(data, &entries); err != nil {
		println(stderr, "decode GoldenExemplar array: invalid JSON payload")
		return 1
	}

	out, err := index.DistillGoldenExemplars(entries, trimmedRegion, strings.TrimSpace(*scope), *maxTokens)
	if err != nil {
		printf(stderr, "distill golden exemplars: %v\n", err)
		return 1
	}

	if _, err := io.WriteString(stdout, out); err != nil {
		printf(stderr, "write golden exemplars: %v\n", err)
		return 1
	}
	return 0
}
