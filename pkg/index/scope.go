package index

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/auth"
)

// SQLDialect controls placeholder formatting for parameterized SQL queries.
type SQLDialect int

const (
	DialectSQLite SQLDialect = iota
	DialectPostgres
)

func (d SQLDialect) placeholder(idx int) string {
	if d == DialectPostgres {
		return fmt.Sprintf("$%d", idx)
	}
	return "?"
}

func normalizeRunRecord(rec RunRecord, now time.Time) RunRecord {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	rec.WorkflowID = strings.TrimSpace(rec.WorkflowID)
	rec.RunID = strings.TrimSpace(rec.RunID)
	rec.TenantID = strings.TrimSpace(rec.TenantID)
	rec.Team = strings.TrimSpace(rec.Team)
	rec.DataRegion = strings.TrimSpace(rec.DataRegion)
	rec.Visibility = strings.ToLower(strings.TrimSpace(rec.Visibility))
	if rec.Visibility == "" {
		rec.Visibility = auth.VisibilityTeamScoped
	}
	if strings.TrimSpace(rec.Environment) == "" {
		rec.Environment = "dev"
	}
	if strings.TrimSpace(rec.Kind) == "" {
		rec.Kind = "repo_task"
	}
	rec.WorkOrderKind = strings.TrimSpace(rec.WorkOrderKind)
	rec.Origin = strings.TrimSpace(rec.Origin)
	if rec.Origin == "" {
		rec.Origin = "factory"
	}
	rec.LastEvaluatedHeadSHA = strings.TrimSpace(rec.LastEvaluatedHeadSHA)
	if rec.ReevaluateAfter != nil && !rec.ReevaluateAfter.IsZero() {
		t := rec.ReevaluateAfter.UTC()
		rec.ReevaluateAfter = &t
	} else {
		rec.ReevaluateAfter = nil
	}
	if len(rec.SnapshotJSON) == 0 {
		rec.SnapshotJSON = []byte("{}")
	}
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = now.UTC()
	} else {
		rec.UpdatedAt = rec.UpdatedAt.UTC()
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = rec.UpdatedAt
	} else {
		rec.CreatedAt = rec.CreatedAt.UTC()
	}
	return rec
}

func shouldAdvanceState(existing, incoming RunRecord) bool {
	if incoming.StateVersion > 0 && existing.StateVersion > 0 {
		return incoming.StateVersion >= existing.StateVersion
	}
	if existing.StateVersion > 0 && incoming.StateVersion == 0 && incoming.UpdatedAt.Before(existing.UpdatedAt) {
		return false
	}
	return !incoming.UpdatedAt.Before(existing.UpdatedAt)
}

func effectiveDefaultVisibility(scope auth.ReadScope) string {
	v := strings.ToLower(strings.TrimSpace(scope.DefaultVisibility))
	if v == "" {
		return auth.VisibilityTeamScoped
	}
	return v
}

func containsWildcardOrFold(list []string, target string) bool {
	for _, item := range list {
		trimmed := strings.TrimSpace(item)
		if trimmed == "*" || strings.EqualFold(trimmed, target) {
			return true
		}
	}
	return false
}

func hasWildcard(list []string) bool {
	return slices.ContainsFunc(list, func(s string) bool { return strings.TrimSpace(s) == "*" })
}

func combinedTenants(scope auth.ReadScope) []string {
	if len(scope.NonRestrictedTenants) == 0 {
		return scope.ReadableTenants
	}
	seen := make(map[string]struct{}, len(scope.ReadableTenants)+len(scope.NonRestrictedTenants))
	out := make([]string, 0, len(scope.ReadableTenants)+len(scope.NonRestrictedTenants))
	for _, list := range [][]string{scope.ReadableTenants, scope.NonRestrictedTenants} {
		for _, t := range list {
			trimmed := strings.TrimSpace(t)
			key := strings.ToLower(trimmed)
			if trimmed == "" {
				continue
			}
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, trimmed)
		}
	}
	return out
}

// ScopeAllows reports whether rec is readable under scope using identical rules to SQL pushdown.
func ScopeAllows(scope auth.ReadScope, rec RunRecord) bool {
	if len(scope.AllowedRegions) > 0 && !hasWildcard(scope.AllowedRegions) {
		if strings.TrimSpace(rec.DataRegion) == "" || !containsWildcardOrFold(scope.AllowedRegions, rec.DataRegion) {
			return false
		}
	}
	if scope.GlobalRead {
		return true
	}
	allTenants := combinedTenants(scope)
	tenant := strings.TrimSpace(rec.TenantID)
	if tenant != "" {
		if !containsWildcardOrFold(allTenants, tenant) {
			return false
		}
	}
	vis := strings.ToLower(strings.TrimSpace(rec.Visibility))
	if vis == "" {
		vis = effectiveDefaultVisibility(scope)
	}
	if vis == auth.VisibilityRestricted && (tenant == "" || !containsWildcardOrFold(scope.ReadableTenants, tenant)) {
		return false
	}
	if vis == auth.VisibilityOrgWide {
		return true
	}
	if tenant != "" && containsWildcardOrFold(allTenants, tenant) {
		return true
	}
	if strings.TrimSpace(rec.Team) != "" && containsWildcardOrFold(scope.ReadableTeams, rec.Team) {
		return true
	}
	return hasWildcard(scope.ReadableTeams)
}

// BuildRunScopeWhere constructs a parameterized SQL WHERE fragment enforcing auth.ReadScope.
func BuildRunScopeWhere(dialect SQLDialect, scope auth.ReadScope, startArg int) (string, []any, int) {
	if startArg <= 0 {
		startArg = 1
	}
	argIdx := startArg
	var clauses []string
	var args []any

	if len(scope.AllowedRegions) > 0 && !hasWildcard(scope.AllowedRegions) {
		phs := make([]string, 0, len(scope.AllowedRegions))
		for _, r := range scope.AllowedRegions {
			phs = append(phs, dialect.placeholder(argIdx))
			args = append(args, strings.ToLower(strings.TrimSpace(r)))
			argIdx++
		}
		clauses = append(clauses, "LOWER(data_region) IN ("+strings.Join(phs, ", ")+")")
	}

	if !scope.GlobalRead {
		allTenants := combinedTenants(scope)
		if !hasWildcard(allTenants) {
			if len(allTenants) == 0 {
				clauses = append(clauses, "TRIM(tenant_id) = ''")
			} else {
				phs := make([]string, 0, len(allTenants))
				for _, t := range allTenants {
					phs = append(phs, dialect.placeholder(argIdx))
					args = append(args, strings.ToLower(strings.TrimSpace(t)))
					argIdx++
				}
				clauses = append(clauses, "(TRIM(tenant_id) = '' OR LOWER(TRIM(tenant_id)) IN ("+strings.Join(phs, ", ")+"))")
			}
		}

		defVis := effectiveDefaultVisibility(scope)
		visExpr := fmt.Sprintf("COALESCE(NULLIF(LOWER(visibility), ''), %s)", dialect.placeholder(argIdx))
		args = append(args, defVis)
		argIdx++
		if len(scope.NonRestrictedTenants) == 0 || hasWildcard(scope.ReadableTenants) {
			clauses = append(clauses, "("+visExpr+" != 'restricted' OR TRIM(tenant_id) != '')")
		} else if len(scope.ReadableTenants) == 0 {
			clauses = append(clauses, visExpr+" != 'restricted'")
		} else {
			phs := make([]string, 0, len(scope.ReadableTenants))
			for _, tn := range scope.ReadableTenants {
				phs = append(phs, dialect.placeholder(argIdx))
				args = append(args, strings.ToLower(strings.TrimSpace(tn)))
				argIdx++
			}
			clauses = append(clauses, "("+visExpr+" != 'restricted' OR (TRIM(tenant_id) != '' AND LOWER(TRIM(tenant_id)) IN ("+strings.Join(phs, ", ")+")))")
		}

		if !hasWildcard(scope.ReadableTeams) {
			visOrgExpr := fmt.Sprintf("COALESCE(NULLIF(LOWER(visibility), ''), %s) = 'org_wide'", dialect.placeholder(argIdx))
			args = append(args, defVis)
			argIdx++
			orBranches := []string{visOrgExpr}
			if len(scope.ReadableTeams) > 0 {
				phs := make([]string, 0, len(scope.ReadableTeams))
				for _, tm := range scope.ReadableTeams {
					phs = append(phs, dialect.placeholder(argIdx))
					args = append(args, strings.ToLower(strings.TrimSpace(tm)))
					argIdx++
				}
				orBranches = append(orBranches, "LOWER(team) IN ("+strings.Join(phs, ", ")+")")
			}
			if hasWildcard(allTenants) {
				orBranches = append(orBranches, "TRIM(tenant_id) != ''")
			} else if len(allTenants) > 0 {
				phs := make([]string, 0, len(allTenants))
				for _, tn := range allTenants {
					phs = append(phs, dialect.placeholder(argIdx))
					args = append(args, strings.ToLower(strings.TrimSpace(tn)))
					argIdx++
				}
				orBranches = append(orBranches, "(TRIM(tenant_id) != '' AND LOWER(TRIM(tenant_id)) IN ("+strings.Join(phs, ", ")+"))")
			}
			clauses = append(clauses, "("+strings.Join(orBranches, " OR ")+")")
		}
	}

	if len(clauses) == 0 {
		return "1 = 1", nil, argIdx
	}
	return strings.Join(clauses, " AND "), args, argIdx
}

// BuildListRunsWhere builds the full parameterized SQL WHERE clause combining ReadScope and ListRunsFilter.
func BuildListRunsWhere(dialect SQLDialect, scope auth.ReadScope, filter ListRunsFilter, startArg int) (string, []any, int) {
	scopeWhere, args, argIdx := BuildRunScopeWhere(dialect, scope, startArg)
	clauses := []string{scopeWhere}

	if len(filter.States) > 0 {
		phs := make([]string, 0, len(filter.States))
		for _, s := range filter.States {
			phs = append(phs, dialect.placeholder(argIdx))
			args = append(args, strings.TrimSpace(s))
			argIdx++
		}
		clauses = append(clauses, "state IN ("+strings.Join(phs, ", ")+")")
	}
	addEq := func(col, val string) {
		val = strings.TrimSpace(val)
		if val == "" {
			return
		}
		clauses = append(clauses, col+" = "+dialect.placeholder(argIdx))
		args = append(args, val)
		argIdx++
	}
	addLowerEq := func(col, val string) {
		val = strings.ToLower(strings.TrimSpace(val))
		if val == "" {
			return
		}
		clauses = append(clauses, "LOWER("+col+") = "+dialect.placeholder(argIdx))
		args = append(args, val)
		argIdx++
	}
	addEq("repo_path", filter.RepoPath)
	addLowerEq("team", filter.Team)
	addLowerEq("tenant_id", filter.TenantID)
	addEq("environment", filter.Environment)
	addLowerEq("data_region", filter.DataRegion)
	addEq("mission_id", filter.MissionID)
	addEq("origin", filter.Origin)
	addEq("change_id", filter.ChangeID)
	return strings.Join(clauses, " AND "), args, argIdx
}

func normalizeMissionRecord(rec MissionRecord, now time.Time) MissionRecord {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	rec.MissionID = strings.TrimSpace(rec.MissionID)
	rec.TenantID = strings.TrimSpace(rec.TenantID)
	rec.Team = strings.TrimSpace(rec.Team)
	rec.DataRegion = strings.TrimSpace(rec.DataRegion)
	rec.Visibility = strings.ToLower(strings.TrimSpace(rec.Visibility))
	if rec.Visibility == "" {
		rec.Visibility = auth.VisibilityTeamScoped
	}
	if strings.TrimSpace(rec.Environment) == "" {
		rec.Environment = "dev"
	}
	if strings.TrimSpace(rec.Lane) == "" {
		rec.Lane = "SPEC"
	}
	if strings.TrimSpace(rec.State) == "" {
		rec.State = "DRAFT"
	}
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = now.UTC()
	} else {
		rec.UpdatedAt = rec.UpdatedAt.UTC()
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = rec.UpdatedAt
	} else {
		rec.CreatedAt = rec.CreatedAt.UTC()
	}
	return rec
}

// ScopeAllowsMission reports whether a mission record is readable under scope using identical rules to RunRecord.
func ScopeAllowsMission(scope auth.ReadScope, rec MissionRecord) bool {
	return ScopeAllows(scope, RunRecord{
		DataRegion: rec.DataRegion,
		Team:       rec.Team,
		TenantID:   rec.TenantID,
		Visibility: rec.Visibility,
	})
}

// BuildListMissionsWhere builds the parameterized SQL WHERE clause combining ReadScope and ListMissionsFilter.
func BuildListMissionsWhere(dialect SQLDialect, scope auth.ReadScope, filter ListMissionsFilter, startArg int) (string, []any, int) {
	scopeWhere, args, argIdx := BuildRunScopeWhere(dialect, scope, startArg)
	clauses := []string{scopeWhere}

	if len(filter.States) > 0 {
		phs := make([]string, 0, len(filter.States))
		for _, s := range filter.States {
			phs = append(phs, dialect.placeholder(argIdx))
			args = append(args, strings.TrimSpace(s))
			argIdx++
		}
		clauses = append(clauses, "state IN ("+strings.Join(phs, ", ")+")")
	}
	addEq := func(col, val string) {
		val = strings.TrimSpace(val)
		if val == "" {
			return
		}
		clauses = append(clauses, col+" = "+dialect.placeholder(argIdx))
		args = append(args, val)
		argIdx++
	}
	addLowerEq := func(col, val string) {
		val = strings.ToLower(strings.TrimSpace(val))
		if val == "" {
			return
		}
		clauses = append(clauses, "LOWER("+col+") = "+dialect.placeholder(argIdx))
		args = append(args, val)
		argIdx++
	}
	addLowerEq("team", filter.Team)
	addLowerEq("tenant_id", filter.TenantID)
	addLowerEq("data_region", filter.DataRegion)
	addEq("lane", filter.Lane)
	return strings.Join(clauses, " AND "), args, argIdx
}

func parsePageOffset(token string) int {
	if strings.TrimSpace(token) == "" {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(token))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func effectivePageSize(n int) int {
	if n <= 0 {
		return 50
	}
	if n > 200 {
		return 200
	}
	return n
}

const (
	actionInboxBaseExpr      = "UPPER(state) <> 'SHADOW_EVALUATED' AND (waiting_on <> '' OR UPPER(state) IN ('ESCALATED','WAITING_APPROVAL','PAUSED'))"
	actionInboxExternalExpr  = "(LOWER(TRIM(origin)) = 'external' OR LOWER(TRIM(kind)) = 'adopt_external_change')"
	actionInboxEscalatedExpr = "(UPPER(state) = 'ESCALATED' AND NOT " + actionInboxExternalExpr + ")"
	actionInboxApprovalsExpr = "(NOT " + actionInboxExternalExpr + " AND (UPPER(state) IN ('WAITING_APPROVAL','REVIEWING') OR (waiting_on <> '' AND UPPER(state) NOT IN ('ESCALATED','PAUSED','FAILED'))))"
	actionInboxPausedExpr    = "(UPPER(state) = 'PAUSED')"
)

// IsExternalAdoptionRun reports whether rec represents an adopted external PR/MR workflow.
func IsExternalAdoptionRun(rec RunRecord) bool {
	return strings.EqualFold(strings.TrimSpace(rec.Origin), "external") ||
		strings.EqualFold(strings.TrimSpace(rec.Kind), "adopt_external_change")
}

// NormalizeActionInboxFilter validates and normalizes an Action Inbox filter string.
func NormalizeActionInboxFilter(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "all":
		return "all", nil
	case "escalated":
		return "escalated", nil
	case "approvals":
		return "approvals", nil
	case "paused":
		return "paused", nil
	case "external":
		return "external", nil
	default:
		return "", fmt.Errorf("unsupported action inbox filter %q", raw)
	}
}

// ActionInboxMatchesFilter reports whether an inbox-eligible run matches normFilter.
func ActionInboxMatchesFilter(rec RunRecord, normFilter string) bool {
	state := strings.ToUpper(strings.TrimSpace(rec.State))
	isExt := IsExternalAdoptionRun(rec)
	switch normFilter {
	case "", "all":
		return true
	case "escalated":
		return state == "ESCALATED" && !isExt
	case "approvals":
		if isExt {
			return false
		}
		if state == "WAITING_APPROVAL" || state == "REVIEWING" {
			return true
		}
		return strings.TrimSpace(rec.WaitingOn) != "" && state != "ESCALATED" && state != "PAUSED" && state != "FAILED"
	case "paused":
		return state == "PAUSED"
	case "external":
		return isExt
	default:
		return false
	}
}

// AccumulateActionInboxSummary updates summary counts and OldestSince for an inbox-eligible run.
func AccumulateActionInboxSummary(summary *ActionInboxSummary, rec RunRecord) {
	summary.TotalCount++
	if ActionInboxMatchesFilter(rec, "escalated") {
		summary.EscalatedCount++
	}
	if ActionInboxMatchesFilter(rec, "approvals") {
		summary.ApprovalsCount++
	}
	if ActionInboxMatchesFilter(rec, "paused") {
		summary.PausedCount++
	}
	if ActionInboxMatchesFilter(rec, "external") {
		summary.ExternalCount++
	}
	if !rec.UpdatedAt.IsZero() && (summary.OldestSince.IsZero() || rec.UpdatedAt.Before(summary.OldestSince)) {
		summary.OldestSince = rec.UpdatedAt.UTC()
	}
}

func actionInboxFilterTotal(summary ActionInboxSummary, normFilter string) int {
	switch normFilter {
	case "escalated":
		return summary.EscalatedCount
	case "approvals":
		return summary.ApprovalsCount
	case "paused":
		return summary.PausedCount
	case "external":
		return summary.ExternalCount
	default:
		return summary.TotalCount
	}
}

// BuildActionInboxWhere builds parameterized base and filtered WHERE clauses enforcing auth.ReadScope.
func BuildActionInboxWhere(dialect SQLDialect, scope auth.ReadScope, normFilter string, startArg int) (baseWhere, filteredWhere string, args []any, nextArg int) {
	scopeWhere, args, nextArg := BuildRunScopeWhere(dialect, scope, startArg)
	baseWhere = scopeWhere + " AND " + actionInboxBaseExpr
	switch normFilter {
	case "escalated":
		filteredWhere = baseWhere + " AND " + actionInboxEscalatedExpr
	case "approvals":
		filteredWhere = baseWhere + " AND " + actionInboxApprovalsExpr
	case "paused":
		filteredWhere = baseWhere + " AND " + actionInboxPausedExpr
	case "external":
		filteredWhere = baseWhere + " AND " + actionInboxExternalExpr
	default:
		filteredWhere = baseWhere
	}
	return baseWhere, filteredWhere, args, nextArg
}

// BuildActionInboxSummarySelect returns the aggregate SELECT statement for ActionInboxSummary.
func BuildActionInboxSummarySelect(baseWhere string) string {
	return "SELECT " +
		"COUNT(*), " +
		"COALESCE(SUM(CASE WHEN " + actionInboxEscalatedExpr + " THEN 1 ELSE 0 END), 0), " +
		"COALESCE(SUM(CASE WHEN " + actionInboxApprovalsExpr + " THEN 1 ELSE 0 END), 0), " +
		"COALESCE(SUM(CASE WHEN " + actionInboxPausedExpr + " THEN 1 ELSE 0 END), 0), " +
		"COALESCE(SUM(CASE WHEN " + actionInboxExternalExpr + " THEN 1 ELSE 0 END), 0), " +
		"MIN(updated_at) " +
		"FROM runs WHERE " + baseWhere
}

func isActionInboxState(rec RunRecord) bool {
	if strings.EqualFold(strings.TrimSpace(rec.State), "SHADOW_EVALUATED") {
		return false
	}
	if strings.TrimSpace(rec.WaitingOn) != "" {
		return true
	}
	switch strings.ToUpper(strings.TrimSpace(rec.State)) {
	case "PAUSED":
		return true
	case "ESCALATED", "WAITING_APPROVAL", "REVIEWING", "FAILED":
		return strings.TrimSpace(rec.WaitingOn) != "" || strings.ToUpper(strings.TrimSpace(rec.State)) == "ESCALATED" || strings.ToUpper(strings.TrimSpace(rec.State)) == "WAITING_APPROVAL"
	default:
		return false
	}
}

func deriveActionInboxItem(rec RunRecord) ActionInboxItem {
	required := "review"
	switch strings.ToUpper(strings.TrimSpace(rec.State)) {
	case "WAITING_APPROVAL":
		required = "approve"
	case "PAUSED":
		required = "resume_or_abort"
	case "ESCALATED":
		if IsExternalAdoptionRun(rec) {
			required = "review_mr"
		} else {
			required = "steer_or_abort"
		}
	case "FAILED":
		required = "investigate"
	case "REVIEWING":
		required = "merge_or_review"
	}
	return ActionInboxItem{
		Run:            rec,
		RequiredAction: required,
		WaitingOn:      rec.WaitingOn,
		ReasonCode:     rec.ReasonCode,
		Since:          rec.UpdatedAt,
	}
}

func accumulateSummary(summary *FactorySummary, rec RunRecord, totalAttempts *int) {
	summary.TotalRuns++
	summary.SpendCentsUSD += int64(rec.SpendCentsUSD)
	*totalAttempts += rec.Attempts
	switch strings.ToUpper(strings.TrimSpace(rec.State)) {
	case "QUEUED", "PENDING", "PLANNING":
		summary.QueuedRuns++
	case "PAUSED":
		summary.PausedRuns++
	case "ESCALATED":
		summary.EscalatedRuns++
	case "WAITING_APPROVAL":
		summary.WaitingApprovalRuns++
	case "MERGED", "COMPLETED", "DONE":
		summary.MergedRuns++
	case "FAILED", "ABORTED":
		summary.FailedRuns++
	default:
		summary.ActiveRuns++
	}
}
