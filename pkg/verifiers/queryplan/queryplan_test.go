package queryplan

import (
	"context"
	"strings"
	"testing"

	"github.com/divergedev/converge/pkg/converge"
)

func TestParseAndComparePlans_AllRegressionRules(t *testing.T) {
	baseIndex := []byte(`[{"Plan":{"Node Type":"Index Scan","Schema":"public","Relation Name":"orders","Total Cost":25.0,"Plan Rows":1000}}]`)
	headSeqScan := []byte(`[{"Plan":{"Node Type":"Gather","Total Cost":150.0,"Plan Rows":60000,"Plans":[{"Node Type":"Seq Scan","Schema":"public","Relation Name":"orders","Total Cost":120.0,"Plan Rows":60000}]}}]`)

	res, err := ParseAndComparePlans(baseIndex, headSeqScan, map[string]float64{"public.orders": 100_000})
	if err != nil {
		t.Fatalf("ParseAndComparePlans: %v", err)
	}
	if res.Passed {
		t.Fatalf("expected regression findings, got pass")
	}
	kinds := make(map[string]bool)
	for _, f := range res.Findings {
		kinds[f.Kind] = true
	}
	for _, want := range []string{"new_seq_scan", "cost_regression", "row_explosion"} {
		if !kinds[want] {
			t.Fatalf("missing finding %q in %+v", want, res.Findings)
		}
	}

	// Below thresholds: small table Seq Scan (< 50k), low cost (< 100), low rows (< 50k).
	smallHead := []byte(`{"Plan":{"Node Type":"Seq Scan","Relation Name":"tiny_cfg","Total Cost":80.0,"Plan Rows":40000}}`)
	smallRes, err := ParseAndComparePlans(baseIndex, smallHead, map[string]float64{"tiny_cfg": 49_999})
	if err != nil {
		t.Fatalf("small plan compare: %v", err)
	}
	if !smallRes.Passed || len(smallRes.Findings) != 0 {
		t.Fatalf("expected pass below thresholds, got %+v", smallRes)
	}

	// Exact boundary: Seq Scan already present in base is not flagged as new.
	existingSeqBase := []byte(`[{"Plan":{"Node Type":"Seq Scan","Schema":"public","Relation Name":"orders","Total Cost":100.0,"Plan Rows":60000}}]`)
	existingSeqHead := []byte(`[{"Plan":{"Node Type":"Seq Scan","Schema":"public","Relation Name":"orders","Total Cost":300.0,"Plan Rows":600000}}]`)
	boundaryRes, err := ParseAndComparePlans(existingSeqBase, existingSeqHead, map[string]float64{"orders": 100_000})
	if err != nil {
		t.Fatalf("boundary compare: %v", err)
	}
	// Ratios are exactly 3.0x and 10.0x (strictly greater '>' required).
	if !boundaryRes.Passed || len(boundaryRes.Findings) != 0 {
		t.Fatalf("expected exact boundary ratios 3.0x and 10.0x to pass, got %+v", boundaryRes)
	}
}

func TestParseAndComparePlans_InvalidJSON(t *testing.T) {
	if _, err := ParseAndComparePlans([]byte(""), []byte("{}"), nil); err == nil {
		t.Fatal("expected error on empty base JSON")
	}
	if _, err := ParseAndComparePlans([]byte(`[{"Plan":{}}]`), []byte(`[{"notPlan":{}}]`), nil); err == nil {
		t.Fatal("expected error on missing Plan root")
	}
}

type staticPairProvider struct {
	pairs []PlanPair
}

func (p staticPairProvider) ListPlanPairs(context.Context, converge.VerificationContext) ([]PlanPair, error) {
	return p.pairs, nil
}

func TestVerifier_ProofStatus(t *testing.T) {
	v := &Verifier{
		Provider: staticPairProvider{pairs: []PlanPair{{
			QueryID:   "list-orders",
			BaseJSON:  []byte(`[{"Plan":{"Node Type":"Index Scan","Relation Name":"orders","Total Cost":10,"Plan Rows":10}}]`),
			HeadJSON:  []byte(`[{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders","Total Cost":150,"Plan Rows":60000}}]`),
			Reltuples: map[string]float64{"orders": 50_000},
		}}},
	}
	proofs, err := v.Verify(context.Background(), converge.VerificationContext{RepoPath: "acme/svc"})
	if err != nil || len(proofs) != 1 || proofs[0].Status != converge.ProofFailed {
		t.Fatalf("expected ProofFailed, got proofs=%+v err=%v", proofs, err)
	}
	if !strings.Contains(proofs[0].Summary, "list-orders:new_seq_scan") {
		t.Fatalf("unexpected proof summary: %q", proofs[0].Summary)
	}
}
