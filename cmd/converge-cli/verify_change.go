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

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/vcs"
	"github.com/divergedev/converge/pkg/verifiers/sbomdiff"
)

type verifyChangeResult struct {
	Provider  string                    `json:"provider"`
	RepoPath  string                    `json:"repoPath"`
	ChangeID  string                    `json:"changeId"`
	HeadSHA   string                    `json:"headSha"`
	BaseSHA   string                    `json:"baseSha"`
	AllProven bool                      `json:"allProven"`
	Results   []converge.CriterionProof `json:"results"`
	Reason    string                    `json:"reason,omitempty"`
}

type verifyChangeDeps struct {
	ResolveChange func(ctx context.Context, provider, repoPath, changeID string) (converge.VerificationContext, []converge.ProofVerifier, error)
}

var newVerifyChangeDeps = defaultVerifyChangeDeps

func defaultVerifyChangeDeps() verifyChangeDeps {
	return verifyChangeDeps{
		ResolveChange: func(ctx context.Context, provider, repoPath, changeID string) (converge.VerificationContext, []converge.ProofVerifier, error) {
			prov := strings.ToLower(strings.TrimSpace(provider))
			var (
				client converge.VCSProvider
				err    error
			)
			switch prov {
			case "gitlab":
				baseURL := strings.TrimSpace(os.Getenv("GITLAB_URL"))
				if baseURL == "" {
					baseURL = "https://gitlab.com"
				}
				client, err = vcs.NewGitLabProvider(vcs.GitLabConfig{
					BaseURL: baseURL,
					Token:   os.Getenv("GITLAB_TOKEN"),
				})
			case "github":
				baseURL := strings.TrimSpace(os.Getenv("GITHUB_API_URL"))
				if baseURL == "" {
					baseURL = "https://api.github.com"
				}
				client, err = vcs.NewGitHubProvider(vcs.GitHubConfig{
					BaseURL: baseURL,
					Token:   os.Getenv("GITHUB_TOKEN"),
				})
			default:
				return converge.VerificationContext{}, nil, fmt.Errorf("unsupported provider %q (expected gitlab or github)", provider)
			}
			if err != nil {
				return converge.VerificationContext{}, nil, err
			}
			live, err := client.GetLiveMergeState(ctx, repoPath, changeID)
			if err != nil {
				return converge.VerificationContext{}, nil, err
			}
			vc := converge.VerificationContext{
				RepoPath: repoPath,
				ChangeID: changeID,
				Origin:   converge.OriginExternal,
				BaseSHA:  live.LiveMainHeadSHA,
				HeadSHA:  live.ChangeHeadSHA,
			}
			var verifiers []converge.ProofVerifier
			if blobs, ok := client.(converge.BlobReader); ok {
				verifiers = append(verifiers, &sbomdiff.Verifier{
					Source: &sbomdiff.BlobSource{Reader: blobs},
				})
			}
			return vc, verifiers, nil
		},
	}
}

func runVerifyChange(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify-change", flag.ContinueOnError)
	fs.SetOutput(stderr)
	provider := fs.String("provider", "gitlab", "VCS provider (gitlab|github)")
	repo := fs.String("repo", "", "Repository path (required)")
	pr := fs.String("pr", "", "Pull request number")
	mr := fs.String("mr", "", "Merge request IID")
	policyPath := fs.String("policy", "", "Optional path to JSON RepoPolicy file")
	format := fs.String("format", "json", "Output format (json|markdown)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	changeID := strings.TrimSpace(*mr)
	if changeID == "" {
		changeID = strings.TrimSpace(*pr)
	}
	if strings.TrimSpace(*repo) == "" || changeID == "" {
		println(stderr, "usage: converge-cli verify-change --provider <gitlab|github> --repo <path> (--mr <id> | --pr <id>) [--policy <json>] [--format json|markdown]")
		return 2
	}
	outFmt := strings.ToLower(strings.TrimSpace(*format))
	if outFmt != "json" && outFmt != "markdown" {
		printf(stderr, "unsupported format %q (expected json or markdown)\n", *format)
		return 2
	}

	var policy converge.RepoPolicy
	if p := strings.TrimSpace(*policyPath); p != "" {
		raw, err := os.ReadFile(p)
		if err != nil {
			printf(stderr, "read policy %q: %v\n", p, err)
			return 1
		}
		if err := json.Unmarshal(raw, &policy); err != nil {
			printf(stderr, "decode policy %q: %v\n", p, err)
			return 1
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	deps := newVerifyChangeDeps()
	vc, verifiers, err := deps.ResolveChange(ctx, *provider, strings.TrimSpace(*repo), changeID)
	if err != nil {
		printf(stderr, "resolve change: %v\n", err)
		return 1
	}

	runner := &activities.Activities{Verifiers: verifiers}
	verRes, err := runner.RunExternalVerifiers(ctx, activities.RunExternalVerifiersRequest{VC: vc})
	if err != nil {
		printf(stderr, "verify change: %v\n", err)
		return 1
	}

	allProven := !verRes.TouchedProtectedPaths
	reason := verRes.BlockingReason
	provenSet := make(map[string]struct{}, len(verRes.Results))
	for _, r := range verRes.Results {
		if r.Status != converge.ProofProven {
			allProven = false
			if reason == "" {
				reason = r.Summary
			}
			continue
		}
		provenSet[strings.TrimSpace(r.CriterionID)] = struct{}{}
	}
	for _, req := range append(append([]string(nil), policy.RequiredCriteria...), policy.ExternalRequiredCriteria...) {
		id := strings.TrimSpace(req)
		if id == "" {
			continue
		}
		if _, ok := provenSet[id]; !ok {
			allProven = false
			if reason == "" {
				reason = "missing_required_criterion"
			}
		}
	}

	res := verifyChangeResult{
		Provider:  strings.ToLower(strings.TrimSpace(*provider)),
		RepoPath:  vc.RepoPath,
		ChangeID:  vc.ChangeID,
		HeadSHA:   vc.HeadSHA,
		BaseSHA:   vc.BaseSHA,
		AllProven: allProven,
		Results:   verRes.Results,
		Reason:    reason,
	}

	if outFmt == "markdown" {
		outcome := "PASSED"
		if !allProven {
			outcome = "FAILED"
		}
		var proven, notProven []string
		for _, r := range verRes.Results {
			line := fmt.Sprintf("`%s` (%s): %s", r.CriterionID, r.ProofKind, r.Summary)
			if r.Status == converge.ProofProven {
				proven = append(proven, line)
			} else {
				notProven = append(notProven, line)
			}
		}
		if _, err := io.WriteString(stdout, vcs.FormatProofReceipt(vcs.ProofReceiptInput{
			RunID:     fmt.Sprintf("verify-%s-%s", vc.RepoPath, vc.ChangeID),
			Outcome:   outcome,
			HeadSHA:   vc.HeadSHA,
			Intent:    "external change verification",
			Proven:    proven,
			NotProven: notProven,
			Reason:    reason,
		})); err != nil {
			printf(stderr, "write markdown report: %v\n", err)
			return 1
		}
	} else {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			printf(stderr, "write json report: %v\n", err)
			return 1
		}
	}

	if !allProven {
		return 1
	}
	return 0
}
