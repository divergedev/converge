// Copyright 2026 DivergeDev Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"flag"
	"io"
	"os"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/workflows"
	sdkclient "go.temporal.io/sdk/client"
)

func runHandback(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("handback", flag.ContinueOnError)
	fs.SetOutput(stderr)
	wfID := fs.String("workflow-id", "", "Workflow ID to hand back (required)")
	expectedHeadSHA := fs.String("expected-head-sha", "", "Expected git head SHA for CAS validation (required)")
	actor := fs.String("actor", "", "Human actor handing back control (required)")
	reason := fs.String("reason", "human_handback", "Handback reason")
	instructions := fs.String("instructions", "", "Optional instructions for resumed execution")
	callerChannel := fs.String("caller-channel", "cli", "Caller channel recorded on the control update")
	addr := fs.String("temporal-address", sdkclient.DefaultHostPort, "Temporal frontend host:port")
	ns := fs.String("temporal-namespace", sdkclient.DefaultNamespace, "Temporal namespace")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	trimmedWFID := strings.TrimSpace(*wfID)
	trimmedHead := strings.TrimSpace(*expectedHeadSHA)
	trimmedActor := strings.TrimSpace(*actor)
	if fs.NArg() > 0 {
		printf(stderr, "unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	if trimmedWFID == "" || trimmedHead == "" || trimmedActor == "" {
		println(stderr, "usage: converge-cli handback --workflow-id <id> --expected-head-sha <sha> --actor <actor> [--reason ...] [--instructions ...] [--caller-channel ...]")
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

	resp, err := cc.UpdateTaskControl(ctx, trimmedWFID, workflows.TaskControlUpdateRequest{
		Action:          "handback",
		ExpectedHeadSHA: trimmedHead,
		Actor:           trimmedActor,
		CallerChannel:   strings.TrimSpace(*callerChannel),
		Reason:          strings.TrimSpace(*reason),
		Instructions:    *instructions,
	})
	if err != nil {
		printf(stderr, "handback workflow: %v\n", err)
		return 1
	}

	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(resp); err != nil {
		printf(stderr, "encode handback response: %v\n", err)
		return 1
	}
	return 0
}

func runHandoffSummary(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("handoff-summary", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inputPath := fs.String("input", "", "Path to JSON HandoffBundle file (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if fs.NArg() > 0 {
		printf(stderr, "unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	trimmedInput := strings.TrimSpace(*inputPath)
	if trimmedInput == "" {
		println(stderr, "usage: converge-cli handoff-summary --input <bundle.json>")
		return 2
	}

	data, err := os.ReadFile(trimmedInput)
	if err != nil {
		printf(stderr, "read handoff bundle: %v\n", err)
		return 1
	}

	var bundle converge.HandoffBundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		printf(stderr, "decode handoff bundle: %v\n", err)
		return 1
	}

	md := converge.BuildHandoffSummaryMarkdown(bundle)
	if _, err := io.WriteString(stdout, md); err != nil {
		printf(stderr, "write handoff summary: %v\n", err)
		return 1
	}
	return 0
}
