package queryplan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/divergedev/converge/pkg/converge"
)

const (
	// DefaultCriterionID is the criterion ID emitted by Verifier when CriterionID is empty.
	DefaultCriterionID = "query_plan"
	// DefaultSeqScanMinReltuples is the default table cardinality floor for flagging a new Seq Scan.
	DefaultSeqScanMinReltuples = 50_000.0
	// DefaultCostRatioThreshold is the maximum allowed head/base Total Cost ratio.
	DefaultCostRatioThreshold = 3.0
	// DefaultMinTotalCost is the minimum head Total Cost before evaluating cost regression ratios.
	DefaultMinTotalCost = 100.0
	// DefaultRowExplosionRatio is the maximum allowed head/base Plan Rows ratio.
	DefaultRowExplosionRatio = 10.0
	// DefaultMinPlanRows is the minimum head Plan Rows before evaluating row explosion ratios.
	DefaultMinPlanRows = 50_000.0
)

// Thresholds configures regression sensitivity for ParseAndComparePlans.
type Thresholds struct {
	SeqScanMinReltuples float64
	CostRatioThreshold  float64
	MinTotalCost        float64
	RowExplosionRatio   float64
	MinPlanRows         float64
}

// DefaultThresholds returns the canonical Wave 6 query-plan regression thresholds.
func DefaultThresholds() Thresholds {
	return Thresholds{
		SeqScanMinReltuples: DefaultSeqScanMinReltuples,
		CostRatioThreshold:  DefaultCostRatioThreshold,
		MinTotalCost:        DefaultMinTotalCost,
		RowExplosionRatio:   DefaultRowExplosionRatio,
		MinPlanRows:         DefaultMinPlanRows,
	}
}

func normalizeThresholds(in []Thresholds) Thresholds {
	t := DefaultThresholds()
	if len(in) == 0 {
		return t
	}
	c := in[0]
	if c.SeqScanMinReltuples > 0 {
		t.SeqScanMinReltuples = c.SeqScanMinReltuples
	}
	if c.CostRatioThreshold > 0 {
		t.CostRatioThreshold = c.CostRatioThreshold
	}
	if c.MinTotalCost > 0 {
		t.MinTotalCost = c.MinTotalCost
	}
	if c.RowExplosionRatio > 0 {
		t.RowExplosionRatio = c.RowExplosionRatio
	}
	if c.MinPlanRows > 0 {
		t.MinPlanRows = c.MinPlanRows
	}
	return t
}

// PlanNode models the relevant subset of PostgreSQL EXPLAIN (FORMAT JSON) output.
type PlanNode struct {
	NodeType     string     `json:"Node Type"`
	RelationName string     `json:"Relation Name,omitempty"`
	Schema       string     `json:"Schema,omitempty"`
	TotalCost    float64    `json:"Total Cost"`
	PlanRows     float64    `json:"Plan Rows"`
	Plans        []PlanNode `json:"Plans,omitempty"`
}

// Finding describes one detected query-plan regression without emitting raw SQL text.
type Finding struct {
	QueryID  string  `json:"queryId,omitempty"`
	Kind     string  `json:"kind"` // new_seq_scan | cost_regression | row_explosion
	Relation string  `json:"relation,omitempty"`
	BaseVal  float64 `json:"baseVal,omitempty"`
	HeadVal  float64 `json:"headVal,omitempty"`
	Ratio    float64 `json:"ratio,omitempty"`
	Summary  string  `json:"summary"`
}

// ComparisonResult summarizes the outcome of comparing base and head query plans.
type ComparisonResult struct {
	Passed   bool      `json:"passed"`
	Findings []Finding `json:"findings,omitempty"`
}

// ParsePlanJSON parses a PostgreSQL EXPLAIN (FORMAT JSON) payload formatted either as
// a single-element array ([{"Plan": {...}}]) or a standalone object ({"Plan": {...}}).
func ParsePlanJSON(raw []byte) (PlanNode, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return PlanNode{}, errors.New("queryplan: empty EXPLAIN JSON")
	}
	type envelope struct {
		Plan *PlanNode `json:"Plan"`
	}
	switch trimmed[0] {
	case '[':
		var list []envelope
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return PlanNode{}, fmt.Errorf("queryplan: parse EXPLAIN array: %w", err)
		}
		if len(list) == 0 || list[0].Plan == nil {
			return PlanNode{}, errors.New("queryplan: EXPLAIN array missing Plan root")
		}
		return validatePlanNode(*list[0].Plan)
	case '{':
		var env envelope
		if err := json.Unmarshal(trimmed, &env); err != nil {
			return PlanNode{}, fmt.Errorf("queryplan: parse EXPLAIN object: %w", err)
		}
		if env.Plan == nil {
			return PlanNode{}, errors.New("queryplan: EXPLAIN object missing Plan root")
		}
		return validatePlanNode(*env.Plan)
	default:
		return PlanNode{}, errors.New("queryplan: EXPLAIN JSON must be an array or object")
	}
}

func validatePlanNode(n PlanNode) (PlanNode, error) {
	if math.IsNaN(n.TotalCost) || math.IsInf(n.TotalCost, 0) || n.TotalCost < 0 {
		return PlanNode{}, errors.New("queryplan: invalid Total Cost")
	}
	if math.IsNaN(n.PlanRows) || math.IsInf(n.PlanRows, 0) || n.PlanRows < 0 {
		return PlanNode{}, errors.New("queryplan: invalid Plan Rows")
	}
	for _, child := range n.Plans {
		if _, err := validatePlanNode(child); err != nil {
			return PlanNode{}, err
		}
	}
	return n, nil
}

// ParseAndComparePlans compares base and head PostgreSQL EXPLAIN (FORMAT JSON) plans and
// flags new Seq Scans at reltuples >= 50,000, Total Cost regressions > 3.0x at >= 100.0,
// and Plan Rows explosions > 10.0x at >= 50,000.
func ParseAndComparePlans(baseJSON, headJSON []byte, reltuples map[string]float64, thresholds ...Thresholds) (ComparisonResult, error) {
	return ParseAndCompareNamedPlans("", baseJSON, headJSON, reltuples, thresholds...)
}

// ParseAndCompareNamedPlans behaves identically to ParseAndComparePlans while attaching
// queryID to every Finding.
func ParseAndCompareNamedPlans(queryID string, baseJSON, headJSON []byte, reltuples map[string]float64, thresholds ...Thresholds) (ComparisonResult, error) {
	baseRoot, err := ParsePlanJSON(baseJSON)
	if err != nil {
		return ComparisonResult{}, fmt.Errorf("base plan: %w", err)
	}
	headRoot, err := ParsePlanJSON(headJSON)
	if err != nil {
		return ComparisonResult{}, fmt.Errorf("head plan: %w", err)
	}
	th := normalizeThresholds(thresholds)

	baseSeq := collectSeqScans(baseRoot)
	headSeq := collectSeqScans(headRoot)

	var findings []Finding
	headRels := make([]string, 0, len(headSeq))
	for rel := range headSeq {
		headRels = append(headRels, rel)
	}
	sort.Strings(headRels)
	for _, rel := range headRels {
		if baseSeq[rel] {
			continue
		}
		tuples := lookupReltuples(reltuples, rel)
		if tuples >= th.SeqScanMinReltuples {
			findings = append(findings, Finding{
				QueryID:  queryID,
				Kind:     "new_seq_scan",
				Relation: rel,
				HeadVal:  tuples,
				Summary:  fmt.Sprintf("new seq scan on %s (reltuples=%.0f >= %.0f)", rel, tuples, th.SeqScanMinReltuples),
			})
		}
	}

	if headRoot.TotalCost >= th.MinTotalCost && baseRoot.TotalCost > 0 {
		ratio := headRoot.TotalCost / baseRoot.TotalCost
		if ratio > th.CostRatioThreshold {
			findings = append(findings, Finding{
				QueryID: queryID,
				Kind:    "cost_regression",
				BaseVal: baseRoot.TotalCost,
				HeadVal: headRoot.TotalCost,
				Ratio:   ratio,
				Summary: fmt.Sprintf("total cost regressed %.2fx (%.2f -> %.2f)", ratio, baseRoot.TotalCost, headRoot.TotalCost),
			})
		}
	}

	if headRoot.PlanRows >= th.MinPlanRows && baseRoot.PlanRows > 0 {
		ratio := headRoot.PlanRows / baseRoot.PlanRows
		if ratio > th.RowExplosionRatio {
			findings = append(findings, Finding{
				QueryID: queryID,
				Kind:    "row_explosion",
				BaseVal: baseRoot.PlanRows,
				HeadVal: headRoot.PlanRows,
				Ratio:   ratio,
				Summary: fmt.Sprintf("plan rows exploded %.2fx (%.0f -> %.0f)", ratio, baseRoot.PlanRows, headRoot.PlanRows),
			})
		}
	}

	return ComparisonResult{
		Passed:   len(findings) == 0,
		Findings: findings,
	}, nil
}

func collectSeqScans(root PlanNode) map[string]bool {
	out := make(map[string]bool)
	var walk func(n PlanNode)
	walk = func(n PlanNode) {
		if strings.EqualFold(strings.TrimSpace(n.NodeType), "Seq Scan") {
			if key := formatRelationKey(n.Schema, n.RelationName); key != "" {
				out[key] = true
			}
		}
		for _, child := range n.Plans {
			walk(child)
		}
	}
	walk(root)
	return out
}

func formatRelationKey(schema, table string) string {
	s := strings.ToLower(strings.TrimSpace(schema))
	t := strings.ToLower(strings.TrimSpace(table))
	if t == "" {
		return ""
	}
	if s != "" {
		return s + "." + t
	}
	return t
}

func lookupReltuples(reltuples map[string]float64, qualified string) float64 {
	if len(reltuples) == 0 {
		return 0
	}
	lowerQ := strings.ToLower(strings.TrimSpace(qualified))
	_, unqualified, hasSchema := strings.Cut(lowerQ, ".")
	for k, v := range reltuples {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == lowerQ {
			return v
		}
		if hasSchema && lk == unqualified {
			return v
		}
		if !hasSchema {
			if _, kt, kHas := strings.Cut(lk, "."); kHas && kt == lowerQ {
				return v
			}
		}
	}
	return 0
}

// PlanPair supplies base and head EXPLAIN (FORMAT JSON) payloads for one named query.
type PlanPair struct {
	QueryID   string
	BaseJSON  []byte
	HeadJSON  []byte
	Reltuples map[string]float64
}

// Provider supplies query-plan comparison pairs for a verification context.
type Provider interface {
	ListPlanPairs(ctx context.Context, vc converge.VerificationContext) ([]PlanPair, error)
}

// Verifier wraps a Provider as a converge.ProofVerifier.
type Verifier struct {
	Provider    Provider
	CriterionID string
	Thresholds  Thresholds
}

var _ converge.ProofVerifier = (*Verifier)(nil)

// Name returns the stable verifier identifier.
func (v *Verifier) Name() string {
	return DefaultCriterionID
}

// Verify evaluates every query-plan pair supplied by Provider.
func (v *Verifier) Verify(ctx context.Context, vc converge.VerificationContext) ([]converge.CriterionProof, error) {
	critID := strings.TrimSpace(v.CriterionID)
	if critID == "" {
		critID = DefaultCriterionID
	}
	if v.Provider == nil {
		return []converge.CriterionProof{{
			CriterionID: critID,
			ProofKind:   v.Name(),
			Status:      converge.ProofNotProven,
			Summary:     "query_plan_provider_not_configured",
		}}, nil
	}
	pairs, err := v.Provider.ListPlanPairs(ctx, vc)
	if err != nil {
		return nil, fmt.Errorf("queryplan: list plan pairs: %w", err)
	}
	if len(pairs) == 0 {
		return []converge.CriterionProof{{
			CriterionID: critID,
			ProofKind:   v.Name(),
			Status:      converge.ProofNotProven,
			Summary:     "no_query_plans_provided",
		}}, nil
	}

	var allFindings []Finding
	for _, pair := range pairs {
		res, err := ParseAndCompareNamedPlans(pair.QueryID, pair.BaseJSON, pair.HeadJSON, pair.Reltuples, v.Thresholds)
		if err != nil {
			return []converge.CriterionProof{{
				CriterionID: critID,
				ProofKind:   v.Name(),
				Status:      converge.ProofNotProven,
				Summary:     err.Error(),
			}}, nil
		}
		allFindings = append(allFindings, res.Findings...)
	}
	if len(allFindings) > 0 {
		parts := make([]string, 0, len(allFindings))
		for _, f := range allFindings {
			label := f.Kind
			if f.QueryID != "" {
				label = f.QueryID + ":" + label
			}
			parts = append(parts, label)
		}
		sort.Strings(parts)
		return []converge.CriterionProof{{
			CriterionID: critID,
			ProofKind:   v.Name(),
			Status:      converge.ProofFailed,
			Summary:     fmt.Sprintf("query_plan_regression (%d): %s", len(allFindings), strings.Join(parts, ", ")),
		}}, nil
	}
	return []converge.CriterionProof{{
		CriterionID: critID,
		ProofKind:   v.Name(),
		Status:      converge.ProofProven,
		Summary:     fmt.Sprintf("verified %d query plans within regression thresholds", len(pairs)),
	}}, nil
}
