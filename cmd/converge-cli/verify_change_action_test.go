package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestVerifyChangeGitHubAction(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "action.yml"))
	if err != nil {
		t.Fatalf("read action.yml: %v", err)
	}

	var doc struct {
		Inputs map[string]struct {
			Default string `yaml:"default"`
		} `yaml:"inputs"`
		Outputs map[string]struct {
			Value string `yaml:"value"`
		} `yaml:"outputs"`
		Runs struct {
			Using string `yaml:"using"`
			Steps []struct {
				ID   string            `yaml:"id"`
				Env  map[string]string `yaml:"env"`
				Run  string            `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"runs"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse action.yml: %v", err)
	}

	if doc.Runs.Using != "composite" {
		t.Fatalf("runs.using = %q, want composite", doc.Runs.Using)
	}
	for _, key := range []string{"version", "provider", "repo", "change-id", "policy", "format", "token"} {
		if _, ok := doc.Inputs[key]; !ok {
			t.Errorf("missing input %q in action.yml", key)
		}
	}
	for _, key := range []string{"report-path", "exit-code"} {
		if _, ok := doc.Outputs[key]; !ok {
			t.Errorf("missing output %q in action.yml", key)
		}
	}
	if len(doc.Runs.Steps) == 0 {
		t.Fatal("action.yml has no steps")
	}

	step := doc.Runs.Steps[0]
	if strings.Contains(step.Run, "${{ inputs.") {
		t.Fatal("action.yml run block must not interpolate ${{ inputs.* }} directly; pass via env")
	}
	if !strings.Contains(step.Run, "checksums.txt") || !strings.Contains(step.Run, "EXPECTED_SHA") {
		t.Fatal("action.yml must verify binary SHA-256 against checksums.txt")
	}
	if !strings.Contains(step.Run, "GITHUB_TOKEN=") || !strings.Contains(step.Run, "GITLAB_TOKEN=") {
		t.Fatal("action.yml must pass token via GITHUB_TOKEN/GITLAB_TOKEN env vars")
	}
	if strings.Contains(step.Run, "--token") {
		t.Fatal("action.yml must not pass token via CLI flag")
	}
	if step.Env["CONVERGE_TOKEN"] != "${{ inputs.token }}" {
		t.Fatalf("expected CONVERGE_TOKEN env binding, got %q", step.Env["CONVERGE_TOKEN"])
	}
}

func TestVerifyChangeGitLabComponent(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "templates", "verify-change.yml"))
	if err != nil {
		t.Fatalf("read templates/verify-change.yml: %v", err)
	}

	parts := bytes.SplitN(raw, []byte("\n---\n"), 2)
	if len(parts) != 2 {
		t.Fatalf("expected 2 YAML documents in templates/verify-change.yml, got %d", len(parts))
	}

	var specDoc struct {
		Spec struct {
			Inputs map[string]struct {
				Default string `yaml:"default"`
			} `yaml:"inputs"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal(parts[0], &specDoc); err != nil {
		t.Fatalf("parse spec document: %v", err)
	}
	for _, key := range []string{"version", "policy", "format", "stage", "image"} {
		if _, ok := specDoc.Spec.Inputs[key]; !ok {
			t.Errorf("missing spec input %q", key)
		}
	}

	var jobDoc struct {
		Job struct {
			Rules []struct {
				If string `yaml:"if"`
			} `yaml:"rules"`
			Variables map[string]string `yaml:"variables"`
			Script    []string          `yaml:"script"`
		} `yaml:"converge-verify-change"`
	}
	if err := yaml.Unmarshal(parts[1], &jobDoc); err != nil {
		t.Fatalf("parse job document: %v", err)
	}
	if len(jobDoc.Job.Rules) == 0 || !strings.Contains(jobDoc.Job.Rules[0].If, "merge_request_event") {
		t.Fatalf("expected merge_request_event rule, got %+v", jobDoc.Job.Rules)
	}
	script := strings.Join(jobDoc.Job.Script, "\n")
	if !strings.Contains(script, "checksums.txt") || !strings.Contains(script, "sha256sum") {
		t.Fatal("GitLab component must verify SHA-256 against checksums.txt")
	}
	if !strings.Contains(script, "GITLAB_TOKEN=") || !strings.Contains(script, "GITLAB_URL=") {
		t.Fatal("GitLab component must export GITLAB_URL and GITLAB_TOKEN")
	}
	if strings.Contains(script, "--token") {
		t.Fatal("GitLab component must not pass token via CLI flag")
	}
}
