package repair

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"sort"
	"strings"
)

const (
	DefaultMaxArchiveCells = 8
	DefaultMaxInfraRetries = 2
	RootCellID             = "root"
)

// StrategyKind is a bounded enum controlling the prompt-tail approach hint.
type StrategyKind string

const (
	StrategyMinimalFix StrategyKind = "minimal_fix"
	StrategyTestFirst  StrategyKind = "test_first"
	StrategyRefactor   StrategyKind = "refactor"
	StrategyCodemod    StrategyKind = "codemod"
)

// NextStrategy advances the default strategy rotation (minimal_fix -> test_first -> refactor).
func NextStrategy(cur StrategyKind) (StrategyKind, bool) {
	switch StrategyKind(strings.ToLower(strings.TrimSpace(string(cur)))) {
	case "", StrategyMinimalFix:
		return StrategyTestFirst, true
	case StrategyTestFirst:
		return StrategyRefactor, true
	default:
		return "", false
	}
}

// CellStatus tracks the lifecycle state of one archived candidate patch.
type CellStatus string

const (
	CellPending     CellStatus = "PENDING"
	CellCandidate   CellStatus = "CANDIDATE"    // cumulative patch built & inspected, not yet published
	CellVerified    CellStatus = "VERIFIED"     // passed pre-publish verify & judge gates
	CellDeadEnd     CellStatus = "DEAD_END"     // deterministic semantic failure (enters DeadEnds)
	CellInfraFailed CellStatus = "INFRA_FAILED" // transient runtime/quota error (never enters DeadEnds)
	CellStaleBase   CellStatus = "STALE_BASE"   // invalidated by BaseSHA drift or human branch commit
	CellPublished   CellStatus = "PUBLISHED"    // promoted to draft change under repo lease
)

// CellKey defines the deterministic 6D coordinate in AttemptArchive.
// Explicitly excluded: Attempt counter, DispatchSeq, timestamps, pod names, raw stderr.
type CellKey struct {
	BaseSHA      string       `json:"baseSha"`
	ParentCellID string       `json:"parentCellId"` // "root" or prior CellID
	Strategy     StrategyKind `json:"strategy"`
	ModelRung    string       `json:"modelRung"`
	FailureFP    string       `json:"failureFp"`             // "root" or repair.Fingerprint
	SteerSHA256  string       `json:"steerSha256,omitempty"` // "" if unsteered
}

// CanonicalID returns a stable 16-hex SHA-256 identifier over the normalized CellKey.
func (k CellKey) CanonicalID() string {
	parent := strings.TrimSpace(k.ParentCellID)
	if parent == "" {
		parent = RootCellID
	}
	fp := strings.TrimSpace(k.FailureFP)
	if fp == "" {
		fp = RootCellID
	}
	strategy := StrategyKind(strings.ToLower(strings.TrimSpace(string(k.Strategy))))
	if strategy == "" {
		strategy = StrategyMinimalFix
	}
	norm := CellKey{
		BaseSHA:      strings.TrimSpace(k.BaseSHA),
		ParentCellID: parent,
		Strategy:     strategy,
		ModelRung:    strings.ToLower(strings.TrimSpace(k.ModelRung)),
		FailureFP:    fp,
		SteerSHA256:  strings.ToLower(strings.TrimSpace(k.SteerSHA256)),
	}
	raw, _ := json.Marshal(norm)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])[:16]
}

// AttemptCell stores metadata and immutable object references for one evaluated candidate.
// PatchURI is ALWAYS a squashed cumulative diff relative to Key.BaseSHA (never a delta chain).
// Raw diffs, stdout/stderr, and prompts are never stored inside Temporal workflow state.
type AttemptCell struct {
	CellID       string `json:"cellId"`
	Key          CellKey `json:"key"`
	DispatchSeq  int    `json:"dispatchSeq"`
	PatchURI     string `json:"patchUri,omitempty"`
	PatchSHA256  string `json:"patchSha256,omitempty"`
	AliasOf      string `json:"aliasOf,omitempty"` // canonical CellID when PatchSHA256 already exists
	DiffLines    int    `json:"diffLines,omitempty"`
	ChangedFiles int    `json:"changedFiles,omitempty"`
	// Pre-publish ranking signals (available on PushMode: "none" static diffs):
	InspectorOK      bool   `json:"inspectorOk"`
	PreverifyOK      bool   `json:"preverifyOk"`
	DiffJudgeVerdict string `json:"diffJudgeVerdict,omitempty"` // APPROVED | CHANGES_REQUESTED
	DiffJudgeConf    int    `json:"diffJudgeConf,omitempty"`
	// Post-publish signals (populated only after promotion to a draft change):
	PostCIStatus    string            `json:"postCiStatus,omitempty"` // PENDING | PASSED | FAILED
	HoldoutOK       *bool             `json:"holdoutOk,omitempty"`
	OutFailureFP    string            `json:"outFailureFp,omitempty"`
	Criteria        map[string]string `json:"criteria,omitempty"` // bounded criterion_id -> PASS|FAIL; count order-independently, sort keys before formatting/serialization
	SpendCents      int               `json:"spendCents"`
	InfraRetryCount int               `json:"infraRetryCount,omitempty"`
	Status          CellStatus        `json:"status"`
}

// AttemptArchive is a bounded, replay-deterministic hashmap.
// Callers must always traverse Order or OrderedCells(); never range over Go maps directly.
type AttemptArchive struct {
	MaxCells        int                     `json:"maxCells"`
	MaxInfraRetries int                     `json:"maxInfraRetries"`
	InfraRetries    int                     `json:"infraRetries,omitempty"`
	Cells           map[string]*AttemptCell `json:"cells"`
	Order           []string                `json:"order"`
	Patches         map[string]string       `json:"patches,omitempty"`  // BaseSHA + ":" + PatchSHA256 -> canonical CellID
	DeadEnds        []string                `json:"deadEnds,omitempty"` // sorted canonical CellIDs (semantic only)
}

// NewAttemptArchive initializes a bounded AttemptArchive with safe defaults.
func NewAttemptArchive(maxCells, maxInfraRetries int) *AttemptArchive {
	if maxCells <= 0 {
		maxCells = DefaultMaxArchiveCells
	}
	if maxInfraRetries <= 0 {
		maxInfraRetries = DefaultMaxInfraRetries
	}
	return &AttemptArchive{
		MaxCells:        maxCells,
		MaxInfraRetries: maxInfraRetries,
		Cells:           make(map[string]*AttemptCell),
		Patches:         make(map[string]string),
	}
}

func patchDedupKey(baseSHA, patchSHA256 string) string {
	return strings.TrimSpace(baseSHA) + ":" + strings.ToLower(strings.TrimSpace(patchSHA256))
}

var (
	ErrArchiveFull        = errors.New("repair: attempt archive cell limit reached")
	ErrInfraRetryExceeded = errors.New("repair: infra retry limit reached for cell")
)

// Upsert inserts or updates cell deterministically, enforcing MaxInfraRetries,
// deduplicating identical PatchSHA256 payloads via Patches, and adding only semantic
// CellDeadEnd outcomes to DeadEnds.
func (a *AttemptArchive) Upsert(cell AttemptCell) (duplicateOf string, err error) {
	if a.MaxCells <= 0 {
		a.MaxCells = DefaultMaxArchiveCells
	}
	if a.MaxInfraRetries <= 0 {
		a.MaxInfraRetries = DefaultMaxInfraRetries
	}
	if a.Cells == nil {
		a.Cells = make(map[string]*AttemptCell)
	}
	if a.Patches == nil {
		a.Patches = make(map[string]string)
	}
	id := cell.Key.CanonicalID()
	cell.CellID = id
	prev, exists := a.Cells[id]
	if !exists && len(a.Order) >= a.MaxCells {
		return "", ErrArchiveFull
	}
	if cell.Status == CellInfraFailed {
		if a.InfraRetries >= a.MaxInfraRetries {
			return "", ErrInfraRetryExceeded
		}
		a.InfraRetries++
		if exists {
			cell.InfraRetryCount = prev.InfraRetryCount + 1
		} else if cell.InfraRetryCount == 0 {
			cell.InfraRetryCount = 1
		}
	}
	if !exists {
		a.Order = append(a.Order, id)
	}
	newSha := strings.ToLower(strings.TrimSpace(cell.PatchSHA256))
	if exists && prev != nil {
		oldSha := strings.ToLower(strings.TrimSpace(prev.PatchSHA256))
		if oldSha != "" && (oldSha != newSha || strings.TrimSpace(prev.Key.BaseSHA) != strings.TrimSpace(cell.Key.BaseSHA)) {
			oldKey := patchDedupKey(prev.Key.BaseSHA, oldSha)
			if a.Patches[oldKey] == id {
				replacementID := ""
				for _, otherID := range a.Order {
					if otherID == id {
						continue
					}
					other, ok := a.Cells[otherID]
					if !ok || other == nil || other.Status == CellStaleBase {
						continue
					}
					if strings.TrimSpace(other.Key.BaseSHA) == strings.TrimSpace(prev.Key.BaseSHA) &&
						strings.ToLower(strings.TrimSpace(other.PatchSHA256)) == oldSha {
						replacementID = otherID
						other.AliasOf = ""
						break
					}
				}
				if replacementID != "" {
					a.Patches[oldKey] = replacementID
				} else {
					delete(a.Patches, oldKey)
				}
				for _, otherID := range a.Order {
					if otherID == id || otherID == replacementID {
						continue
					}
					other, ok := a.Cells[otherID]
					if !ok || other == nil || other.AliasOf != id {
						continue
					}
					if replacementID != "" &&
						strings.TrimSpace(other.Key.BaseSHA) == strings.TrimSpace(prev.Key.BaseSHA) &&
						strings.ToLower(strings.TrimSpace(other.PatchSHA256)) == oldSha {
						other.AliasOf = replacementID
					} else {
						other.AliasOf = ""
					}
				}
			}
			// Replacing payload clears any prior AliasOf unless re-derived below.
			cell.AliasOf = ""
		}
	}
	if sha := newSha; sha != "" {
		cell.PatchSHA256 = sha
		dedupKey := patchDedupKey(cell.Key.BaseSHA, sha)
		canonical, seen := a.Patches[dedupKey]
		if seen && canonical != id {
			if existingCanonical, ok := a.Cells[canonical]; ok && existingCanonical.Status != CellStaleBase {
				cell.AliasOf = canonical
				duplicateOf = canonical
			} else {
				a.Patches[dedupKey] = id
			}
		} else if !seen {
			a.Patches[dedupKey] = id
		}
	}
	// Clone Criteria map so callers cannot mutate archived state externally.
	if len(cell.Criteria) > 0 {
		cloned := make(map[string]string, len(cell.Criteria))
		maps.Copy(cloned, cell.Criteria)
		cell.Criteria = cloned
	}
	if cell.HoldoutOK != nil {
		v := *cell.HoldoutOK
		cell.HoldoutOK = &v
	}
	cp := cell
	a.Cells[id] = &cp
	if cell.Status == CellDeadEnd && !slices.Contains(a.DeadEnds, id) {
		a.DeadEnds = append(a.DeadEnds, id)
		sort.Strings(a.DeadEnds)
	}
	return duplicateOf, nil
}

// IsDeadEnd reports whether key already resolved to a deterministic semantic dead end.
// CellInfraFailed outcomes never appear here and remain retryable up to MaxInfraRetries.
func (a *AttemptArchive) IsDeadEnd(key CellKey) bool {
	if a == nil {
		return false
	}
	_, ok := slices.BinarySearch(a.DeadEnds, key.CanonicalID())
	return ok
}

// Get returns the cell for cellID, if present.
func (a *AttemptArchive) Get(cellID string) (*AttemptCell, bool) {
	if a == nil || a.Cells == nil {
		return nil, false
	}
	c, ok := a.Cells[strings.TrimSpace(cellID)]
	if !ok || c == nil {
		return nil, false
	}
	return c, true
}

// ResolveCanonical follows AliasOf (bounded) to return the canonical cell for cellID.
func (a *AttemptArchive) ResolveCanonical(cellID string) (*AttemptCell, bool) {
	cur, ok := a.Get(cellID)
	if !ok {
		return nil, false
	}
	for range a.MaxCells + 1 {
		if strings.TrimSpace(cur.AliasOf) == "" || cur.AliasOf == cur.CellID {
			return cur, true
		}
		next, exists := a.Get(cur.AliasOf)
		if !exists {
			return cur, true
		}
		cur = next
	}
	return cur, true
}

// InvalidateBaseSHA deterministically marks all cells built on a different BaseSHA
// (except terminal semantic dead-ends and infra failures) as CellStaleBase so stale
// cells and their aliases are invalidated atomically and never re-aliased.
func (a *AttemptArchive) InvalidateBaseSHA(newBaseSHA string) {
	if a == nil {
		return
	}
	target := strings.TrimSpace(newBaseSHA)
	for _, id := range a.Order {
		c, ok := a.Cells[id]
		if !ok || c == nil {
			continue
		}
		if strings.TrimSpace(c.Key.BaseSHA) != target &&
			c.Status != CellDeadEnd && c.Status != CellInfraFailed {
			c.Status = CellStaleBase
		}
	}
}

// OrderedCells returns copies of cells in deterministic insertion order.
func (a *AttemptArchive) OrderedCells() []AttemptCell {
	if a == nil {
		return nil
	}
	out := make([]AttemptCell, 0, len(a.Order))
	for _, id := range a.Order {
		c, ok := a.Cells[id]
		if !ok || c == nil {
			continue
		}
		cp := *c
		if len(c.Criteria) > 0 {
			cp.Criteria = make(map[string]string, len(c.Criteria))
			maps.Copy(cp.Criteria, c.Criteria)
		}
		if c.HoldoutOK != nil {
			v := *c.HoldoutOK
			cp.HoldoutOK = &v
		}
		out = append(out, cp)
	}
	return out
}

// SortedCriteriaKeys returns c.Criteria keys in deterministic sorted order.
func SortedCriteriaKeys(c *AttemptCell) []string {
	if c == nil || len(c.Criteria) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(c.Criteria))
}

func countPassedCriteria(criteria map[string]string) int {
	n := 0
	for _, v := range criteria {
		if strings.EqualFold(strings.TrimSpace(v), "PASS") {
			n++
		}
	}
	return n
}

func judgeVerdictRank(verdict string) int {
	switch strings.ToUpper(strings.TrimSpace(verdict)) {
	case "APPROVED":
		return 2
	case "CHANGES_REQUESTED":
		return 1
	default:
		return 0
	}
}

// RankCandidates returns eligible canonical cells ordered by the deterministic 4-tier
// pre-publish ranking policy. Aliases, unsafe cells, and non-candidate cells are excluded.
//
// Tiers:
//  1. Hermetic pre-verify: PreverifyOK (true > false), then count of PASS criteria (desc).
//  2. Independent diff judge: APPROVED > CHANGES_REQUESTED > "", then DiffJudgeConf (desc).
//  3. Parsimony & cost: DiffLines (asc), ChangedFiles (asc), SpendCents (asc).
//  4. Stability: earlier index in archive.Order.
func (a *AttemptArchive) RankCandidates() []*AttemptCell {
	if a == nil || len(a.Order) == 0 {
		return nil
	}
	type ranked struct {
		cell  *AttemptCell
		order int
	}
	var eligible []ranked
	for idx, id := range a.Order {
		c, ok := a.Cells[id]
		if !ok || c == nil {
			continue
		}
		if strings.TrimSpace(c.AliasOf) != "" {
			continue
		}
		if !c.InspectorOK {
			continue
		}
		if c.Status != CellCandidate && c.Status != CellVerified {
			continue
		}
		eligible = append(eligible, ranked{cell: c, order: idx})
	}
	sort.Slice(eligible, func(i, j int) bool {
		aCell, bCell := eligible[i].cell, eligible[j].cell
		if aCell.PreverifyOK != bCell.PreverifyOK {
			return aCell.PreverifyOK
		}
		aPass, bPass := countPassedCriteria(aCell.Criteria), countPassedCriteria(bCell.Criteria)
		if aPass != bPass {
			return aPass > bPass
		}
		aVerdict, bVerdict := judgeVerdictRank(aCell.DiffJudgeVerdict), judgeVerdictRank(bCell.DiffJudgeVerdict)
		if aVerdict != bVerdict {
			return aVerdict > bVerdict
		}
		if aCell.DiffJudgeConf != bCell.DiffJudgeConf {
			return aCell.DiffJudgeConf > bCell.DiffJudgeConf
		}
		if aCell.DiffLines != bCell.DiffLines {
			return aCell.DiffLines < bCell.DiffLines
		}
		if aCell.ChangedFiles != bCell.ChangedFiles {
			return aCell.ChangedFiles < bCell.ChangedFiles
		}
		if aCell.SpendCents != bCell.SpendCents {
			return aCell.SpendCents < bCell.SpendCents
		}
		return eligible[i].order < eligible[j].order
	})
	out := make([]*AttemptCell, len(eligible))
	for i, r := range eligible {
		out[i] = r.cell
	}
	return out
}
