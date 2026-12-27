// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"flag"
	"io"
	"os"
	"strings"

	"github.com/divergedev/converge/pkg/policy"
)

func runDriftAudit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("drift-audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inputPath := fs.String("input", "", "Path to JSON array of DriftCheckInput records (required)")
	format := fs.String("format", "markdown", "Output format (markdown|json)")
	failOnDrift := fs.Bool("fail-on-drift", false, "Exit non-zero when any repository has policy drift")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if fs.NArg() > 0 {
		printf(stderr, "unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	trimmedInput := strings.TrimSpace(*inputPath)
	if trimmedInput == "" {
		println(stderr, "usage: converge-cli drift-audit --input <checks.json> [--format markdown|json] [--fail-on-drift]")
		return 2
	}
	outFmt := strings.ToLower(strings.TrimSpace(*format))
	if outFmt != "markdown" && outFmt != "json" {
		printf(stderr, "unsupported format %q (expected markdown or json)\n", *format)
		return 2
	}

	data, err := os.ReadFile(trimmedInput)
	if err != nil {
		printf(stderr, "read drift audit input: %v\n", err)
		return 1
	}

	var inputs []policy.DriftCheckInput
	if err := json.Unmarshal(data, &inputs); err != nil {
		printf(stderr, "decode drift audit input: %v\n", err)
		return 1
	}

	report := policy.AuditFleetDrift(inputs)
	// Always validate DLP via FormatDriftReportMarkdown so both markdown and json fail closed.
	md, err := policy.FormatDriftReportMarkdown(report)
	if err != nil {
		printf(stderr, "drift audit blocked: %v\n", err)
		return 1
	}

	if outFmt == "markdown" {
		if _, err := io.WriteString(stdout, md); err != nil {
			printf(stderr, "write drift audit markdown: %v\n", err)
			return 1
		}
	} else {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			printf(stderr, "encode drift audit JSON: %v\n", err)
			return 1
		}
	}

	if report.FailClosed || (*failOnDrift && report.DriftedRepos > 0) {
		return 1
	}
	return 0
}
