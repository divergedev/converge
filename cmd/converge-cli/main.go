package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/audit"
	convergeclient "github.com/divergedev/converge/pkg/client"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/graph"
	"github.com/divergedev/converge/pkg/inspector"
	"github.com/divergedev/converge/pkg/judge"
	"github.com/divergedev/converge/pkg/workflows"
	sdkclient "go.temporal.io/sdk/client"
)

var (
	version            = "dev"
	dialClient         = defaultDialClient
	dialScheduleClient = defaultDialScheduleClient
)

func defaultDialScheduleClient(address, namespace string) (convergeclient.ScheduleClient, func(), error) {
	tc, err := sdkclient.Dial(sdkclient.Options{
		HostPort:  address,
		Namespace: namespace,
	})
	if err != nil {
		return nil, nil, err
	}
	return tc.ScheduleClient(), tc.Close, nil
}

func defaultDialClient(address, namespace, taskQueue string) (*convergeclient.Client, func(), error) {
	tc, err := sdkclient.Dial(sdkclient.Options{
		HostPort:  address,
		Namespace: namespace,
	})
	if err != nil {
		return nil, nil, err
	}
	cc, err := convergeclient.New(tc, taskQueue)
	if err != nil {
		tc.Close()
		return nil, nil, err
	}
	return cc, tc.Close, nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func printf(w io.Writer, format string, args ...interface{}) {
	_, _ = fmt.Fprintf(w, format, args...)
}

func println(w io.Writer, args ...interface{}) {
	_, _ = fmt.Fprintln(w, args...)
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		println(stderr, "usage: converge-cli <validate-trace|check-guard|check-dag|graph|verify-audit|verify-compliance-proof|verify-change|judge|eval|drift-audit|handoff-summary|handback|submit|status|pause|resume|steer|promote-cell|abort|abort-change|schedule-janitor|version> [args]")
		return 2
	}

	switch args[0] {
	case "version":
		println(stdout, "converge "+version)
		return 0
	case "validate-trace":
		return runValidateTrace(args[1:], stdout, stderr)
	case "check-guard":
		return runCheckGuard(args[1:], stdout, stderr)
	case "check-dag":
		return runCheckDAG(args[1:], stdout, stderr)
	case "graph":
		return runGraph(args[1:], stdout, stderr)
	case "verify-audit":
		return runVerifyAudit(args[1:], stdout, stderr)
	case "verify-compliance-proof":
		return runVerifyComplianceProof(args[1:], stdout, stderr)
	case "verify-change":
		return runVerifyChange(args[1:], stdout, stderr)
	case "judge":
		return runJudge(args[1:], stdout, stderr)
	case "eval":
		return runEval(args[1:], stdout, stderr)
	case "drift-audit":
		return runDriftAudit(args[1:], stdout, stderr)
	case "handoff-summary":
		return runHandoffSummary(args[1:], stdout, stderr)
	case "handback":
		return runHandback(args[1:], stdout, stderr)
	case "submit":
		return runSubmit(args[1:], stdout, stderr)
	case "status":
		return runStatus(args[1:], stdout, stderr)
	case "pause":
		return runPause(args[1:], stdout, stderr)
	case "resume":
		return runResume(args[1:], stdout, stderr)
	case "steer":
		return runSteer(args[1:], stdout, stderr)
	case "promote-cell":
		return runPromoteCell(args[1:], stdout, stderr)
	case "abort":
		return runAbort(args[1:], stdout, stderr)
	case "abort-change":
		return runAbortChange(args[1:], stdout, stderr)
	case "schedule-janitor":
		return runScheduleJanitor(args[1:], stdout, stderr)
	default:
		printf(stderr, "unknown subcommand %q\n", args[0])
		return 2
	}
}

func runValidateTrace(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 || strings.TrimSpace(args[0]) == "" {
		println(stderr, "usage: converge-cli validate-trace <ndjson-path>")
		return 2
	}
	f, err := os.Open(args[0])
	if err != nil {
		printf(stderr, "open trace %q: %v\n", args[0], err)
		return 1
	}
	defer func() { _ = f.Close() }()

	events, err := converge.ParseNDJSONTrace(f)
	if err != nil {
		printf(stderr, "parse trace: %v\n", err)
		return 1
	}
	if err := converge.ValidateControlPlaneTrace(events); err != nil {
		printf(stderr, "invalid trace: %v\n", err)
		return 1
	}
	printf(stdout, "valid trace (%d events)\n", len(events))
	return 0
}

type guardReport struct {
	ChangedFiles  []string                  `json:"changedFiles"`
	ProtectedHits []string                  `json:"protectedHits,omitempty"`
	DiffRuleHits  []converge.DiffContentHit `json:"diffRuleHits,omitempty"`
	Clean         bool                      `json:"clean"`
}

func runCheckGuard(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check-guard", flag.ContinueOnError)
	fs.SetOutput(stderr)
	extra := fs.String("extra-protected", "", "comma-separated extra protected path patterns")

	var diffPath string
	var flagArgs []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") || (len(flagArgs) > 0 && flagArgs[len(flagArgs)-1] == "--extra-protected") {
			flagArgs = append(flagArgs, a)
			continue
		}
		if diffPath == "" {
			diffPath = a
		} else {
			flagArgs = append(flagArgs, a)
		}
	}
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}
	if diffPath == "" {
		rest := fs.Args()
		if len(rest) == 1 {
			diffPath = rest[0]
		}
	}
	if diffPath == "" {
		println(stderr, "usage: converge-cli check-guard <diff-path> [--extra-protected=a,b]")
		return 2
	}

	diffBytes, err := os.ReadFile(diffPath)
	if err != nil {
		printf(stderr, "read diff %q: %v\n", diffPath, err)
		return 1
	}

	var extraPatterns []string
	for _, p := range strings.Split(*extra, ",") {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			extraPatterns = append(extraPatterns, trimmed)
		}
	}

	files, filesErr := inspector.ExtractChangedFilesStrict(diffBytes)
	protected := converge.CheckProtectedPaths(files, extraPatterns)
	diffHits := converge.CheckDiffContent(diffBytes, inspector.DefaultDiffContentRules())
	if filesErr != nil {
		hasMalformed := false
		for _, h := range diffHits {
			if h.Rule == "malformed_diff" {
				hasMalformed = true
				break
			}
		}
		if !hasMalformed {
			diffHits = append(diffHits, converge.DiffContentHit{
				Rule: "malformed_diff",
				File: "<unknown>",
				Line: "malformed unified diff",
			})
		}
	}

	rep := guardReport{
		ChangedFiles:  files,
		ProtectedHits: protected,
		DiffRuleHits:  diffHits,
		Clean:         len(protected) == 0 && len(diffHits) == 0,
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(rep)
	if !rep.Clean {
		return 1
	}
	return 0
}

func runCheckDAG(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check-dag", flag.ContinueOnError)
	fs.SetOutput(stderr)
	graphLoc := fs.String("graph", "", "Optional code graph file path, directory, or HTTP(S) URL")
	reposCSV := fs.String("repos", "", "Comma-separated repositories to order using --graph")
	manifestKey := fs.String("manifest-key", graph.DefaultManifestKey, "Manifest key when --graph is a directory or base URL")
	graphKey := fs.String("graph-key", graph.DefaultGlobalGraphKey, "Graph key when --graph is a directory or base URL")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	var steps []converge.RepoStep
	if strings.TrimSpace(*graphLoc) != "" && strings.TrimSpace(*reposCSV) != "" {
		g, err := openCLIGraph(*graphLoc, *manifestKey, *graphKey)
		if err != nil {
			printf(stderr, "open graph %q: %v\n", *graphLoc, err)
			return 1
		}
		var repos []string
		for _, r := range strings.Split(*reposCSV, ",") {
			if tr := strings.TrimSpace(r); tr != "" {
				repos = append(repos, tr)
			}
		}
		deps, err := g.ResolveDependencies(context.Background(), repos)
		if err != nil {
			printf(stderr, "resolve graph dependencies: %v\n", err)
			return 1
		}
		depMap := make(map[string][]string, len(repos))
		for _, d := range deps {
			depMap[d.Repo] = append(depMap[d.Repo], d.DependsOn)
		}
		for _, r := range repos {
			steps = append(steps, converge.RepoStep{RepoPath: r, DependsOn: depMap[r]})
		}
	} else {
		planArgs := fs.Args()
		if len(planArgs) != 1 || strings.TrimSpace(planArgs[0]) == "" {
			println(stderr, "usage: converge-cli check-dag <plan.json> | --graph <path|url> --repos <r1,r2,...>")
			return 2
		}
		data, err := os.ReadFile(planArgs[0])
		if err != nil {
			printf(stderr, "read plan %q: %v\n", planArgs[0], err)
			return 1
		}
		if err := json.Unmarshal(data, &steps); err != nil {
			printf(stderr, "decode plan: %v\n", err)
			return 1
		}
	}
	levels, err := converge.ValidateAndSortDAG(steps)
	if err != nil {
		printf(stderr, "invalid DAG: %v\n", err)
		return 1
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(levels)
	return 0
}

func openCLIGraph(location, manifestKey, graphKey string) (*graph.JSONStoreGraph, error) {
	store, resolvedKey, err := graph.OpenStoreFromLocation(location, graphKey)
	if err != nil {
		return nil, err
	}
	return graph.NewJSONStoreGraph(graph.Config{
		Store:          store,
		ManifestKey:    manifestKey,
		GlobalGraphKey: resolvedKey,
	}), nil
}

func runGraph(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		println(stderr, "usage: converge-cli graph <inspect|impact> [flags]")
		return 2
	}
	sub := args[0]
	fs := flag.NewFlagSet("graph "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	graphLoc := fs.String("graph", "", "Code graph file path, directory, or HTTP(S) URL")
	repo := fs.String("repo", "", "Repository path or slug")
	hops := fs.Int("hops", graph.DefaultMaxImpactHops, "Max reverse-dependency hops (impact)")
	query := fs.String("query", "", "Optional query for task-seeded slicing (inspect)")
	manifestKey := fs.String("manifest-key", graph.DefaultManifestKey, "Manifest key when --graph is a directory or base URL")
	graphKey := fs.String("graph-key", graph.DefaultGlobalGraphKey, "Graph key when --graph is a directory or base URL")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if strings.TrimSpace(*graphLoc) == "" {
		println(stderr, "--graph is required")
		return 2
	}
	g, err := openCLIGraph(*graphLoc, *manifestKey, *graphKey)
	if err != nil {
		printf(stderr, "open graph %q: %v\n", *graphLoc, err)
		return 1
	}
	ctx := context.Background()
	switch sub {
	case "inspect":
		if strings.TrimSpace(*repo) == "" {
			meta, err := g.Metadata(ctx)
			if err != nil {
				printf(stderr, "load graph metadata: %v\n", err)
				return 1
			}
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(meta)
			return 0
		}
		if strings.TrimSpace(*query) != "" {
			res, err := g.SliceRepo(ctx, graph.SliceRequest{
				RepoPath: *repo,
				Query:    *query,
			})
			if err != nil {
				printf(stderr, "summarize repo %q: %v\n", *repo, err)
				return 1
			}
			println(stdout, res.SummaryMarkdown)
			return 0
		}
		summary := g.SummaryMarkdown(ctx, *repo, "", 0)
		if summary == "" {
			printf(stderr, "summarize repo %q: no graph data loaded\n", *repo)
			return 1
		}
		println(stdout, summary)
		return 0
	case "impact":
		if strings.TrimSpace(*repo) == "" {
			println(stderr, "--repo is required for impact")
			return 2
		}
		res, err := g.Query(ctx, converge.GraphQuery{
			Kind:    converge.GraphQueryImpact,
			Repo:    *repo,
			MaxHops: *hops,
		})
		if err != nil {
			printf(stderr, "compute impact for %q: %v\n", *repo, err)
			return 1
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"repo":     *repo,
			"maxHops":  *hops,
			"impacted": res.ImpactedRepos,
			"warnings": res.Warnings,
		})
		return 0
	default:
		printf(stderr, "unknown graph subcommand %q (expected inspect|impact)\n", sub)
		return 2
	}
}

func runVerifyAudit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify-audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "auto", "Audit log format (auto|legacy|proto)")

	var auditPath string
	var flagArgs []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") || (len(flagArgs) > 0 && (flagArgs[len(flagArgs)-1] == "--format" || flagArgs[len(flagArgs)-1] == "-format")) {
			flagArgs = append(flagArgs, a)
			continue
		}
		if auditPath == "" {
			auditPath = a
		} else {
			flagArgs = append(flagArgs, a)
		}
	}
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}
	if auditPath == "" {
		rest := fs.Args()
		if len(rest) == 1 {
			auditPath = rest[0]
		}
	}
	if strings.TrimSpace(auditPath) == "" {
		println(stderr, "usage: converge-cli verify-audit <ndjson-path> [--format auto|legacy|proto]")
		return 2
	}

	data, err := os.ReadFile(auditPath)
	if err != nil {
		printf(stderr, "read audit log %q: %v\n", auditPath, err)
		return 1
	}

	mode := strings.ToLower(strings.TrimSpace(*format))
	switch mode {
	case "", "auto":
		if firstNonEmptyAuditLineIsProto(data) {
			mode = "proto"
		} else {
			mode = "legacy"
		}
	case "legacy", "proto":
	default:
		printf(stderr, "unsupported audit format %q (expected auto, legacy, or proto)\n", *format)
		return 2
	}

	var n int
	if mode == "proto" {
		n, err = audit.VerifyProtoChain(bytes.NewReader(data))
	} else {
		n, err = audit.VerifyChain(bytes.NewReader(data))
	}
	if err != nil {
		printf(stderr, "invalid audit chain: %v\n", err)
		return 1
	}
	printf(stdout, "valid audit chain (%d records)\n", n)
	return 0
}

func firstNonEmptyAuditLineIsProto(data []byte) bool {
	for _, rawLine := range bytes.Split(data, []byte("\n")) {
		line := strings.TrimSpace(string(rawLine))
		if line == "" {
			continue
		}
		return strings.Contains(line, `"schemaVersion"`) || strings.Contains(line, audit.ProtoAuditSchemaVersion)
	}
	return false
}

func runSubmit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("submit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inputPath := fs.String("input", "", "Path to JSON workflow input file")
	kind := fs.String("kind", "task", "Workflow kind (task|fleet|factory|janitor)")
	runIDFlag := fs.String("run-id", "", "Run ID for janitor submissions")
	addr := fs.String("temporal-address", sdkclient.DefaultHostPort, "Temporal frontend host:port")
	ns := fs.String("temporal-namespace", sdkclient.DefaultNamespace, "Temporal namespace")
	tq := fs.String("task-queue", "converge-control-plane", "Temporal task queue")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*inputPath) == "" {
		println(stderr, "usage: converge-cli submit --input <json-path> [--kind task|fleet|factory|janitor]")
		return 2
	}
	data, err := os.ReadFile(*inputPath)
	if err != nil {
		printf(stderr, "read input %q: %v\n", *inputPath, err)
		return 1
	}

	cc, cleanup, err := dialClient(*addr, *ns, *tq)
	if err != nil {
		printf(stderr, "connect temporal: %v\n", err)
		return 1
	}
	if cleanup != nil {
		defer cleanup()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var wfRun sdkclient.WorkflowRun
	switch strings.ToLower(strings.TrimSpace(*kind)) {
	case "task":
		var in workflows.RepoTaskInput
		if err := json.Unmarshal(data, &in); err != nil {
			printf(stderr, "decode RepoTaskInput: %v\n", err)
			return 1
		}
		wfRun, err = cc.StartRepoTask(ctx, in)
	case "fleet":
		var in workflows.FleetRolloutInput
		if err := json.Unmarshal(data, &in); err != nil {
			printf(stderr, "decode FleetRolloutInput: %v\n", err)
			return 1
		}
		wfRun, err = cc.StartFleetRollout(ctx, in)
	case "factory":
		var in workflows.FactoryRunInput
		if err := json.Unmarshal(data, &in); err != nil {
			printf(stderr, "decode FactoryRunInput: %v\n", err)
			return 1
		}
		wfRun, err = cc.StartFactoryRun(ctx, in)
	case "janitor":
		var in workflows.JanitorInput
		if err := json.Unmarshal(data, &in); err != nil {
			printf(stderr, "decode JanitorInput: %v\n", err)
			return 1
		}
		rid := strings.TrimSpace(*runIDFlag)
		if rid == "" {
			rid = fmt.Sprintf("janitor-%d", time.Now().UTC().Unix())
		}
		wfRun, err = cc.StartJanitor(ctx, rid, in)
	default:
		printf(stderr, "unsupported submit kind %q\n", *kind)
		return 2
	}
	if err != nil {
		printf(stderr, "start workflow: %v\n", err)
		return 1
	}

	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(map[string]string{
		"workflowId": wfRun.GetID(),
		"runId":      wfRun.GetRunID(),
	})
	return 0
}

func runStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	wfID := fs.String("workflow-id", "", "Workflow ID to query")
	kind := fs.String("kind", "task", "Query kind (task|rollout)")
	addr := fs.String("temporal-address", sdkclient.DefaultHostPort, "Temporal frontend host:port")
	ns := fs.String("temporal-namespace", sdkclient.DefaultNamespace, "Temporal namespace")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*wfID) == "" {
		println(stderr, "usage: converge-cli status --workflow-id <id> [--kind task|rollout]")
		return 2
	}

	cc, cleanup, err := dialClient(*addr, *ns, "")
	if err != nil {
		printf(stderr, "connect temporal: %v\n", err)
		return 1
	}
	if cleanup != nil {
		defer cleanup()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var snap interface{}
	switch strings.ToLower(strings.TrimSpace(*kind)) {
	case "task":
		snap, err = cc.QueryTaskState(ctx, *wfID)
	case "rollout":
		snap, err = cc.QueryRolloutState(ctx, *wfID)
	default:
		printf(stderr, "unsupported status kind %q\n", *kind)
		return 2
	}
	if err != nil {
		printf(stderr, "query status: %v\n", err)
		return 1
	}

	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(snap)
	return 0
}

func runPause(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pause", flag.ContinueOnError)
	fs.SetOutput(stderr)
	wfID := fs.String("workflow-id", "", "Workflow ID to pause")
	kind := fs.String("kind", "task", "Workflow kind (task|rollout)")
	mode := fs.String("mode", "drain_and_hold", "Rollout pause mode (drain_and_hold|freeze_all)")
	reason := fs.String("reason", "operator_pause", "Pause reason")
	actor := fs.String("actor", "cli", "Actor requesting pause")
	addr := fs.String("temporal-address", sdkclient.DefaultHostPort, "Temporal frontend host:port")
	ns := fs.String("temporal-namespace", sdkclient.DefaultNamespace, "Temporal namespace")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*wfID) == "" {
		println(stderr, "usage: converge-cli pause --workflow-id <id> [--kind task|rollout] [--mode drain_and_hold|freeze_all] [--reason ...] [--actor ...]")
		return 2
	}

	cc, cleanup, err := dialClient(*addr, *ns, "")
	if err != nil {
		printf(stderr, "connect temporal: %v\n", err)
		return 1
	}
	if cleanup != nil {
		defer cleanup()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	switch strings.ToLower(strings.TrimSpace(*kind)) {
	case "task":
		err = cc.PauseTask(ctx, *wfID, *reason, *actor)
	case "rollout":
		err = cc.ControlRollout(ctx, *wfID, "pause", workflows.RolloutControlSignal{
			Mode:   *mode,
			Reason: *reason,
			Actor:  *actor,
		})
	default:
		printf(stderr, "unsupported pause kind %q\n", *kind)
		return 2
	}
	if err != nil {
		printf(stderr, "pause workflow: %v\n", err)
		return 1
	}
	printf(stdout, "paused %s\n", *wfID)
	return 0
}

func runResume(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("resume", flag.ContinueOnError)
	fs.SetOutput(stderr)
	wfID := fs.String("workflow-id", "", "Workflow ID to resume")
	kind := fs.String("kind", "task", "Workflow kind (task|rollout)")
	instructions := fs.String("instructions", "", "Optional steering instructions to queue on resume")
	expectedHeadSHA := fs.String("expected-head-sha", "", "Optional CAS expected head SHA")
	reason := fs.String("reason", "operator_resume", "Resume reason")
	actor := fs.String("actor", "cli", "Actor requesting resume")
	addr := fs.String("temporal-address", sdkclient.DefaultHostPort, "Temporal frontend host:port")
	ns := fs.String("temporal-namespace", sdkclient.DefaultNamespace, "Temporal namespace")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*wfID) == "" {
		println(stderr, "usage: converge-cli resume --workflow-id <id> [--kind task|rollout] [--instructions ...] [--expected-head-sha ...] [--reason ...] [--actor ...]")
		return 2
	}

	cc, cleanup, err := dialClient(*addr, *ns, "")
	if err != nil {
		printf(stderr, "connect temporal: %v\n", err)
		return 1
	}
	if cleanup != nil {
		defer cleanup()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	switch strings.ToLower(strings.TrimSpace(*kind)) {
	case "task":
		err = cc.ResumeTask(ctx, *wfID, workflows.ResumeSignal{
			Reason:          *reason,
			Actor:           *actor,
			Instructions:    *instructions,
			ExpectedHeadSHA: *expectedHeadSHA,
		})
	case "rollout":
		err = cc.ControlRollout(ctx, *wfID, "resume", workflows.RolloutControlSignal{
			Reason: *reason,
			Actor:  *actor,
		})
	default:
		printf(stderr, "unsupported resume kind %q\n", *kind)
		return 2
	}
	if err != nil {
		printf(stderr, "resume workflow: %v\n", err)
		return 1
	}
	printf(stdout, "resumed %s\n", *wfID)
	return 0
}

func runSteer(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("steer", flag.ContinueOnError)
	fs.SetOutput(stderr)
	wfID := fs.String("workflow-id", "", "Workflow ID to steer")
	instructions := fs.String("instructions", "", "Steering instructions (required)")
	expectedHeadSHA := fs.String("expected-head-sha", "", "Optional CAS expected head SHA")
	preempt := fs.Bool("preempt", false, "Interrupt active sandbox and relaunch with steering instructions")
	preserveCheckpoint := fs.Bool("preserve-checkpoint", false, "Preserve sandbox checkpoint when supported")
	forkFromCell := fs.String("fork-from-cell", "", "Optional archived cell ID (or 'root') to fork from")
	actor := fs.String("actor", "cli", "Actor requesting steer")
	addr := fs.String("temporal-address", sdkclient.DefaultHostPort, "Temporal frontend host:port")
	ns := fs.String("temporal-namespace", sdkclient.DefaultNamespace, "Temporal namespace")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*wfID) == "" || strings.TrimSpace(*instructions) == "" {
		println(stderr, "usage: converge-cli steer --workflow-id <id> --instructions <text> [--expected-head-sha ...] [--preempt] [--preserve-checkpoint] [--fork-from-cell ...] [--actor ...]")
		return 2
	}

	cc, cleanup, err := dialClient(*addr, *ns, "")
	if err != nil {
		printf(stderr, "connect temporal: %v\n", err)
		return 1
	}
	if cleanup != nil {
		defer cleanup()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := cc.SteerTask(ctx, *wfID, workflows.TaskSteerSignal{
		Instructions:       *instructions,
		ExpectedHeadSHA:    *expectedHeadSHA,
		Actor:              *actor,
		PreemptCurrent:     *preempt,
		PreserveCheckpoint: *preserveCheckpoint,
		ForkFromCell:       *forkFromCell,
	}); err != nil {
		printf(stderr, "steer workflow: %v\n", err)
		return 1
	}
	printf(stdout, "steered %s\n", *wfID)
	return 0
}

func runPromoteCell(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("promote-cell", flag.ContinueOnError)
	fs.SetOutput(stderr)
	wfID := fs.String("workflow-id", "", "Workflow ID to promote a cell on")
	cellID := fs.String("cell-id", "", "Archived candidate cell ID to promote")
	expectedHeadSHA := fs.String("expected-head-sha", "", "Optional CAS expected head SHA")
	actor := fs.String("actor", "cli", "Actor requesting cell promotion")
	addr := fs.String("temporal-address", sdkclient.DefaultHostPort, "Temporal frontend host:port")
	ns := fs.String("temporal-namespace", sdkclient.DefaultNamespace, "Temporal namespace")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*wfID) == "" || strings.TrimSpace(*cellID) == "" {
		println(stderr, "usage: converge-cli promote-cell --workflow-id <id> --cell-id <cell-id> [--expected-head-sha ...] [--actor ...]")
		return 2
	}

	cc, cleanup, err := dialClient(*addr, *ns, "")
	if err != nil {
		printf(stderr, "connect temporal: %v\n", err)
		return 1
	}
	if cleanup != nil {
		defer cleanup()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := cc.PromoteCell(ctx, *wfID, workflows.PromoteCellSignal{
		CellID:          *cellID,
		ExpectedHeadSHA: *expectedHeadSHA,
		Actor:           *actor,
	}); err != nil {
		printf(stderr, "promote cell: %v\n", err)
		return 1
	}
	printf(stdout, "promoted %s on %s\n", *cellID, *wfID)
	return 0
}

func runAbort(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("abort", flag.ContinueOnError)
	fs.SetOutput(stderr)
	wfID := fs.String("workflow-id", "", "Workflow ID to abort")
	reason := fs.String("reason", "operator_abort", "Abort reason")
	actor := fs.String("actor", "cli", "Actor requesting abort")
	addr := fs.String("temporal-address", sdkclient.DefaultHostPort, "Temporal frontend host:port")
	ns := fs.String("temporal-namespace", sdkclient.DefaultNamespace, "Temporal namespace")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*wfID) == "" {
		println(stderr, "usage: converge-cli abort --workflow-id <id> [--reason ...] [--actor ...]")
		return 2
	}

	cc, cleanup, err := dialClient(*addr, *ns, "")
	if err != nil {
		printf(stderr, "connect temporal: %v\n", err)
		return 1
	}
	if cleanup != nil {
		defer cleanup()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := cc.AbortTask(ctx, *wfID, *reason, *actor); err != nil {
		printf(stderr, "abort workflow: %v\n", err)
		return 1
	}
	printf(stdout, "aborted %s\n", *wfID)
	return 0
}

func runScheduleJanitor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("schedule-janitor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	scheduleID := fs.String("schedule-id", "converge-janitor", "Temporal schedule ID")
	interval := fs.Duration("interval", 6*time.Hour, "Sweep cadence interval")
	maxAge := fs.Duration("max-age", 24*time.Hour, "Maximum artifact/CR age before cleanup")
	dryRun := fs.Bool("dry-run", false, "Report sweep targets without deleting")
	enableExpiredPurge := fs.Bool("enable-expired-content-purge", false, "Enable Class A expired operational content purge pass")
	enableDailyManifest := fs.Bool("enable-daily-audit-manifest", false, "Enable daily chained WORM audit _manifest.json sealing pass")
	addr := fs.String("temporal-address", sdkclient.DefaultHostPort, "Temporal frontend host:port")
	ns := fs.String("temporal-namespace", sdkclient.DefaultNamespace, "Temporal namespace")
	tq := fs.String("task-queue", "converge-control-plane", "Temporal task queue")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	sc, cleanup, err := dialScheduleClient(*addr, *ns)
	if err != nil {
		printf(stderr, "connect temporal schedule client: %v\n", err)
		return 1
	}
	if cleanup != nil {
		defer cleanup()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	err = convergeclient.EnsureJanitorSchedule(ctx, sc, convergeclient.JanitorScheduleConfig{
		ScheduleID: *scheduleID,
		Interval:   *interval,
		TaskQueue:  *tq,
		Input: workflows.JanitorInput{
			MaxAge:                    *maxAge,
			DryRun:                    *dryRun,
			EnableOrphanDrafts:        true,
			EnableOrphanSandboxes:     true,
			EnableAbandonedChanges:    true,
			EnableResolvedDigests:     true,
			EnableExpiredContentPurge: *enableExpiredPurge,
			EnableDailyAuditManifest:  *enableDailyManifest,
		},
	})
	if err != nil {
		printf(stderr, "ensure janitor schedule: %v\n", err)
		return 1
	}
	printf(stdout, "scheduled %s every %s\n", *scheduleID, interval.String())
	return 0
}

func runJudge(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("judge", flag.ContinueOnError)
	fs.SetOutput(stderr)
	diffPath := fs.String("diff", "", "Path to unified diff file (required)")
	headSHA := fs.String("head-sha", "", "Commit SHA under review (required)")
	repoPath := fs.String("repo", "", "Repository path")
	author := fs.String("author", "", "Author actor identity (blocked from self-approval)")
	approver := fs.String("approver", judge.DefaultApproverActor, "Approver actor identity")
	intent := fs.String("intent", "", "Short summary of intended change")
	extraProtected := fs.String("extra-protected", "", "Comma-separated extra protected path patterns")
	maxDiffBytes := fs.Int("max-diff-bytes", judge.DefaultMaxDiffBytes, "Maximum un-clamped diff size in bytes")
	llmEndpoint := fs.String("llm-endpoint", "", "Optional OpenAI-compatible chat completions URL")
	llmModel := fs.String("llm-model", "", "Model name (required when --llm-endpoint is set)")
	webhookURL := fs.String("webhook-url", "", "Optional Converge /webhooks/converge URL to post signed verdict")
	workflowID := fs.String("workflow-id", "", "Workflow ID (required when --webhook-url is set)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if strings.TrimSpace(*diffPath) == "" || strings.TrimSpace(*headSHA) == "" {
		println(stderr, "usage: converge-cli judge --diff <path> --head-sha <sha> [flags]")
		return 2
	}
	if strings.TrimSpace(*webhookURL) != "" && strings.TrimSpace(*workflowID) == "" {
		println(stderr, "--workflow-id is required when --webhook-url is set")
		return 2
	}

	diffBytes, err := os.ReadFile(*diffPath)
	if err != nil {
		printf(stderr, "read diff %q: %v\n", *diffPath, err)
		return 1
	}

	var extraPatterns []string
	for _, p := range strings.Split(*extraProtected, ",") {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			extraPatterns = append(extraPatterns, trimmed)
		}
	}

	var evaluator judge.Evaluator = &judge.RuleBasedEvaluator{}
	if strings.TrimSpace(*llmEndpoint) != "" {
		modelEval, err := judge.NewHTTPModelEvaluator(judge.HTTPModelConfig{
			Endpoint: *llmEndpoint,
			Model:    *llmModel,
			APIKey:   os.Getenv("CONVERGE_JUDGE_API_KEY"),
		})
		if err != nil {
			printf(stderr, "configure LLM judge: %v\n", err)
			return 2
		}
		evaluator = modelEval
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	res, err := evaluator.Evaluate(ctx, judge.Request{
		RepoPath:               *repoPath,
		HeadSHA:                *headSHA,
		AuthorActor:            *author,
		ApproverActor:          *approver,
		IntentSummary:          *intent,
		Diff:                   diffBytes,
		ExtraProtectedPatterns: extraPatterns,
		MaxDiffBytes:           *maxDiffBytes,
	})
	if err != nil {
		printf(stderr, "evaluate diff: %v\n", err)
		return 1
	}

	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(res); err != nil {
		printf(stderr, "encode verdict: %v\n", err)
		return 1
	}

	if strings.TrimSpace(*webhookURL) != "" {
		secret := os.Getenv("CONVERGE_WEBHOOK_SECRET")
		if err := judge.PostVerdict(ctx, nil, *webhookURL, secret, *workflowID, res.Decision); err != nil {
			printf(stderr, "post webhook verdict: %v\n", err)
			return 1
		}
	}
	return 0
}

func runAbortChange(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("abort-change", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inputPath := fs.String("input", "", "Optional path to JSON AbortChangeInput file")
	repoPath := fs.String("repo", "", "Repository path (required unless provided in --input)")
	changeID := fs.String("change-id", "", "VCS change / PR / MR ID (required unless provided in --input)")
	branch := fs.String("branch", "", "Change branch name")
	runIDFlag := fs.String("run-id", "", "WorkOrder run ID override")
	reason := fs.String("reason", "operator_abort", "Abort reason")
	actor := fs.String("actor", "cli", "Actor requesting abort")
	leaseWorkflowID := fs.String("lease-workflow-id", "", "Optional lease workflow ID")
	leaseWaitTimeout := fs.Duration("lease-wait-timeout", 0, "Optional lease wait timeout")
	addr := fs.String("temporal-address", sdkclient.DefaultHostPort, "Temporal frontend host:port")
	ns := fs.String("temporal-namespace", sdkclient.DefaultNamespace, "Temporal namespace")
	tq := fs.String("task-queue", "converge-control-plane", "Temporal task queue")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		visited[f.Name] = true
	})

	var in workflows.AbortChangeInput
	if strings.TrimSpace(*inputPath) != "" {
		data, err := os.ReadFile(*inputPath)
		if err != nil {
			printf(stderr, "read input %q: %v\n", *inputPath, err)
			return 1
		}
		if err := json.Unmarshal(data, &in); err != nil {
			printf(stderr, "decode AbortChangeInput: %v\n", err)
			return 1
		}
	}

	if v := strings.TrimSpace(*repoPath); v != "" {
		in.RepoPath = v
	}
	if v := strings.TrimSpace(*changeID); v != "" {
		in.ChangeID = v
	}
	if v := strings.TrimSpace(*branch); v != "" {
		in.Branch = v
	}
	if v := strings.TrimSpace(*runIDFlag); v != "" {
		in.Order.RunID = v
	}
	if v := strings.TrimSpace(*leaseWorkflowID); v != "" {
		in.LeaseWorkflowID = v
	}
	if visited["lease-wait-timeout"] {
		in.LeaseWaitTimeout = *leaseWaitTimeout
	}
	if visited["reason"] || strings.TrimSpace(in.Reason) == "" {
		in.Reason = strings.TrimSpace(*reason)
	}
	if visited["actor"] || strings.TrimSpace(in.Actor) == "" {
		in.Actor = strings.TrimSpace(*actor)
	}

	if strings.TrimSpace(in.RepoPath) == "" || strings.TrimSpace(in.ChangeID) == "" {
		println(stderr, "usage: converge-cli abort-change (--input <json-path> | --repo <path> --change-id <id>) [--branch ...] [--reason ...] [--actor ...]")
		return 2
	}

	cc, cleanup, err := dialClient(*addr, *ns, *tq)
	if err != nil {
		printf(stderr, "connect temporal: %v\n", err)
		return 1
	}
	if cleanup != nil {
		defer cleanup()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	wfRun, err := cc.StartAbortChange(ctx, in)
	if err != nil {
		printf(stderr, "start abort-change: %v\n", err)
		return 1
	}

	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(map[string]string{
		"workflowId": wfRun.GetID(),
		"runId":      wfRun.GetRunID(),
	})
	return 0
}
