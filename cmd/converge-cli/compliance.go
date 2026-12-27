package main

import (
	"encoding/json"
	"flag"
	"io"
	"os"
	"strings"

	"github.com/divergedev/converge/pkg/lockdown"
)

func runVerifyComplianceProof(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify-compliance-proof", flag.ContinueOnError)
	fs.SetOutput(stderr)
	filePath := fs.String("file", "", "path to ComplianceProofBundle JSON file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*filePath) == "" {
		println(stderr, "usage: converge-cli verify-compliance-proof --file <bundle.json>")
		return 2
	}
	raw, err := os.ReadFile(*filePath)
	if err != nil {
		printf(stderr, "read compliance proof bundle: %v\n", err)
		return 1
	}
	var bundle lockdown.ComplianceProofBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		printf(stderr, "parse compliance proof bundle: %v\n", err)
		return 1
	}
	if err := lockdown.VerifyComplianceProofBundle(bundle); err != nil {
		printf(stderr, "INVALID: %v\n", err)
		return 1
	}
	out := map[string]any{
		"valid":              true,
		"overallPassed":      bundle.OverallPassed,
		"profile":            bundle.Profile,
		"dataRegion":         bundle.DataRegion,
		"policyDigestSha256": bundle.PolicyDigestSHA256,
		"bundleSha256":       bundle.BundleSHA256,
		"daysChecked":        bundle.AuditSummary.DaysChecked,
		"recordsChecked":     bundle.AuditSummary.RecordsChecked,
	}
	encoded, _ := json.MarshalIndent(out, "", "  ")
	println(stdout, string(encoded))
	if !bundle.OverallPassed {
		return 1
	}
	return 0
}
