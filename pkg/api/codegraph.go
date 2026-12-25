package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"connectrpc.com/connect"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/residency"
	"github.com/protocgen/proto2mcp/pkg/mcpruntime"
)

const (
	codeGraphAPIRoute     = "/api/v1/code-graph/query"
	codeGraphMCPToolName  = "query_code_graph"
	codeGraphMCPToolInput = `{"type":"object","properties":{"kind":{"type":"string","enum":["summary","neighbors","path","search","impact"],"description":"Read-only code graph query operation."},"repo":{"type":"string","description":"Optional repository path scope."},"entityId":{"type":"string","description":"Starting entity ID for neighbors, path, or impact queries."},"targetId":{"type":"string","description":"Target entity ID for path queries."},"query":{"type":"string","description":"Search term for search queries."},"relationKinds":{"type":"array","items":{"type":"string"},"description":"Optional allowlist of relation kinds to traverse."},"maxHops":{"type":"integer","minimum":1,"maximum":4,"description":"Maximum traversal hops (clamped to 4)."},"limit":{"type":"integer","minimum":1,"maximum":100,"description":"Maximum returned items (clamped to 100)."},"maxBytes":{"type":"integer","minimum":1,"maximum":65536,"description":"Maximum serialized response size in bytes (clamped to 65536)."}},"additionalProperties":false}`
)

// CodeGraphHandler serves authenticated GET and POST /api/v1/code-graph/query requests,
// enforcing mission:read or run:read authorization and sovereign-cell residency filtering.
func (s *Server) CodeGraphHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, POST")
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		if !s.isAuthConfigured() || s.cfg.CodeGraph == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "code graph endpoint not configured"})
			return
		}

		p, fail := s.authenticateHTTPRequest(r.Context(), r)
		if fail != nil {
			writeJSON(w, fail.httpStatus, map[string]string{"error": fail.err.Error()})
			return
		}

		var (
			q   converge.GraphQuery
			err error
		)
		if r.Method == http.MethodGet {
			q, err = parseAPICodeGraphQueryParams(r)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
		} else {
			maxBytes := s.cfg.MaxBodyBytes
			if maxBytes <= 0 {
				maxBytes = defaultMaxBodyBytes
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
			dec := json.NewDecoder(r.Body)
			dec.DisallowUnknownFields()
			if err := dec.Decode(&q); err != nil {
				var maxErr *http.MaxBytesError
				if errors.As(err, &maxErr) {
					writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body too large"})
					return
				}
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "malformed json"})
				return
			}
		}

		res, apiFail := s.executeCodeGraphQuery(r.Context(), p, q)
		if apiFail != nil {
			writeJSON(w, apiFail.httpStatus, map[string]string{
				"error":   apiFail.code,
				"message": apiFail.err.Error(),
			})
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
}

func (s *Server) executeCodeGraphQuery(ctx context.Context, p auth.Principal, q converge.GraphQuery) (converge.GraphQueryResult, *authFailure) {
	if s.cfg.CodeGraph == nil {
		return converge.GraphQueryResult{}, &authFailure{
			httpStatus:  http.StatusServiceUnavailable,
			connectCode: connect.CodeUnavailable,
			code:        "UNAVAILABLE",
			err:         errors.New("code graph endpoint not configured"),
		}
	}

	cq := q.Clamp()
	if fail := s.authorizeCodeGraphRead(ctx, p, cq.Repo); fail != nil {
		return converge.GraphQueryResult{}, fail
	}
	scope, scopeErr := s.scopedReadScope(ctx, p)
	if scopeErr != nil {
		return converge.GraphQueryResult{}, &authFailure{
			httpStatus:  http.StatusInternalServerError,
			connectCode: connect.CodeInternal,
			code:        "AUTHZ_ERROR",
			err:         scopeErr,
		}
	}
	if cq.Repo != "" && !s.isCodeGraphRepoAllowed(ctx, scope, cq.Repo) {
		return converge.GraphQueryResult{}, &authFailure{
			httpStatus:  http.StatusForbidden,
			connectCode: connect.CodePermissionDenied,
			code:        "REPO_REGION_DENIED",
			err:         fmt.Errorf("repository %q denied by residency or scope policy", cq.Repo),
		}
	}

	res, err := s.cfg.CodeGraph.Query(ctx, cq)
	if err != nil {
		return converge.GraphQueryResult{}, &authFailure{
			httpStatus:  http.StatusBadRequest,
			connectCode: connect.CodeInvalidArgument,
			code:        "INVALID_QUERY",
			err:         err,
		}
	}
	return s.filterCodeGraphResult(ctx, scope, res), nil
}

func (s *Server) authorizeCodeGraphRead(ctx context.Context, p auth.Principal, repoPath string) *authFailure {
	missionFail := s.authorize(ctx, auth.AuthzRequest{
		Principal: p,
		Action:    auth.ActionMissionRead,
		RepoPath:  repoPath,
	})
	if missionFail == nil {
		return nil
	}
	if missionFail.code == "REPO_REGION_DENIED" || missionFail.code == "REPO_SCOPE_ERROR" {
		return missionFail
	}
	runFail := s.authorize(ctx, auth.AuthzRequest{
		Principal: p,
		Action:    auth.ActionRunRead,
		RepoPath:  repoPath,
	})
	if runFail == nil {
		return nil
	}
	return runFail
}

func (s *Server) isCodeGraphRepoAllowed(ctx context.Context, scope auth.ReadScope, repo string) bool {
	var (
		repoScope auth.RepoScope
		resolved  bool
	)
	resolve := func() bool {
		if resolved {
			return true
		}
		if s.cfg.Directory == nil {
			return true
		}
		sc, err := s.cfg.Directory.ResolveRepoScope(ctx, repo)
		if err != nil {
			return false
		}
		repoScope = sc
		resolved = true
		return true
	}

	if s.cfg.Residency != nil && s.cfg.Residency.Mode == residency.ModeSovereignCell {
		if !resolve() {
			return false
		}
		if residency.CheckRepoRegion(s.cfg.Residency, repoScope.DataRegion) != nil {
			return false
		}
	}
	if s.cfg.Directory != nil && !scope.GlobalRead && repo != "" {
		if !resolve() {
			return false
		}
		if repoScope.TenantID != "" {
			if !slicesContainsFoldOrWildcard(scope.ReadableTenants, repoScope.TenantID) {
				return false
			}
		} else if repoScope.Team != "" || repoScope.Environment != "" {
			teamOK := repoScope.Team != "" && slicesContainsFoldOrWildcard(scope.ReadableTeams, repoScope.Team)
			envOK := repoScope.Environment != "" && slicesContainsFoldOrWildcard(scope.ReadableEnvs, repoScope.Environment)
			if !teamOK && !envOK {
				return false
			}
		}
	}
	return true
}

func (s *Server) filterCodeGraphResult(ctx context.Context, scope auth.ReadScope, res converge.GraphQueryResult) converge.GraphQueryResult {
	needResidency := s.cfg.Residency != nil && s.cfg.Residency.Mode == residency.ModeSovereignCell
	needScope := s.cfg.Directory != nil && !scope.GlobalRead
	if !needResidency && !needScope {
		return res
	}

	repoCache := make(map[string]bool)
	repoAllowed := func(repo string) bool {
		if repo == "" {
			return s.isCodeGraphRepoAllowed(ctx, scope, "")
		}
		if allowed, ok := repoCache[repo]; ok {
			return allowed
		}
		allowed := s.isCodeGraphRepoAllowed(ctx, scope, repo)
		repoCache[repo] = allowed
		return allowed
	}

	stripped := false
	deniedEntities := make(map[string]bool)
	if len(res.Entities) > 0 {
		filtered := make([]converge.GraphEntity, 0, len(res.Entities))
		for _, e := range res.Entities {
			if !repoAllowed(e.Repo) {
				deniedEntities[e.ID] = true
				stripped = true
				continue
			}
			filtered = append(filtered, e)
		}
		res.Entities = filtered
	}

	if len(res.Relations) > 0 && len(deniedEntities) > 0 {
		filtered := make([]converge.GraphRelation, 0, len(res.Relations))
		for _, rel := range res.Relations {
			if deniedEntities[rel.From] || deniedEntities[rel.To] {
				stripped = true
				continue
			}
			filtered = append(filtered, rel)
		}
		res.Relations = filtered
	}

	if len(res.ImpactedRepos) > 0 {
		filtered := make([]string, 0, len(res.ImpactedRepos))
		for _, repo := range res.ImpactedRepos {
			if !repoAllowed(repo) {
				stripped = true
				continue
			}
			filtered = append(filtered, repo)
		}
		res.ImpactedRepos = filtered
	}

	if stripped {
		res.SummaryMarkdown = fmt.Sprintf(
			"Filtered code graph result (%d entities, %d relations, %d impacted repos permitted in this cell).",
			len(res.Entities), len(res.Relations), len(res.ImpactedRepos),
		)
	}
	return res
}

func (s *Server) registerCodeGraphMCPTool(registry mcpruntime.Registry, authToken string) {
	if s == nil || registry == nil || s.cfg.CodeGraph == nil {
		return
	}
	def := mcpruntime.ToolDefinition{
		Name:        codeGraphMCPToolName,
		Description: "Query the read-only code graph (summary, neighbors, path, search, or impact) with repository residency filtering.",
		InputSchema: json.RawMessage(codeGraphMCPToolInput),
		Annotations: map[string]any{
			"readOnlyHint":    true,
			"destructiveHint": false,
			"idempotentHint":  true,
			"openWorldHint":   false,
		},
	}
	registry.Register(def, func(ctx context.Context, req mcpruntime.ToolRequest) (*mcpruntime.CallToolResult, error) {
		p, fail := s.resolveMCPPrincipal(ctx, authToken)
		if fail != nil {
			return mcpruntime.InternalError(fail.err.Error()), nil
		}
		var q converge.GraphQuery
		if trimmed := strings.TrimSpace(string(req.Arguments)); trimmed != "" && trimmed != "null" {
			if err := json.Unmarshal(req.Arguments, &q); err != nil {
				return mcpruntime.InvalidParamsError(err), nil
			}
		}
		res, queryFail := s.executeCodeGraphQuery(ctx, p, q)
		if queryFail != nil {
			return mcpruntime.InternalError(queryFail.err.Error()), nil
		}
		raw, err := json.Marshal(res)
		if err != nil {
			return mcpruntime.InternalError(err.Error()), nil
		}
		return &mcpruntime.CallToolResult{Content: raw}, nil
	})
}

func (s *Server) resolveMCPPrincipal(ctx context.Context, authToken string) (auth.Principal, *authFailure) {
	if p, hasPrincipal := auth.PrincipalFromContext(ctx); hasPrincipal {
		p.Channel = auth.ChannelAgentOBO
		if strings.TrimSpace(p.DelegatedByAgent) == "" {
			p.DelegatedByAgent = "mcp"
		}
		return p, nil
	}
	if !s.isAuthConfigured() {
		return auth.Principal{}, &authFailure{
			httpStatus:  http.StatusServiceUnavailable,
			connectCode: connect.CodeUnavailable,
			code:        "UNAVAILABLE",
			err:         errors.New("converge api not configured"),
		}
	}
	fakeReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "/mcp", nil)
	if err != nil {
		return auth.Principal{}, &authFailure{
			httpStatus:  http.StatusInternalServerError,
			connectCode: connect.CodeInternal,
			code:        "INTERNAL",
			err:         err,
		}
	}
	if tok := strings.TrimSpace(authToken); tok != "" {
		fakeReq.Header.Set("Authorization", "Bearer "+tok)
	}
	p, fail := s.authenticateHTTPRequest(ctx, fakeReq)
	if fail != nil {
		return auth.Principal{}, fail
	}
	p.Channel = auth.ChannelAgentOBO
	if strings.TrimSpace(p.DelegatedByAgent) == "" {
		p.DelegatedByAgent = "mcp"
	}
	return p, nil
}

func parseAPICodeGraphQueryParams(r *http.Request) (converge.GraphQuery, error) {
	vals := r.URL.Query()
	q := converge.GraphQuery{
		Kind:     converge.GraphQueryKind(vals.Get("kind")),
		Repo:     vals.Get("repo"),
		EntityID: vals.Get("entity_id"),
		TargetID: vals.Get("target_id"),
		Query:    vals.Get("q"),
	}
	for _, raw := range vals["relation_kinds"] {
		for _, part := range strings.Split(raw, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				q.RelationKinds = append(q.RelationKinds, trimmed)
			}
		}
	}
	if raw := strings.TrimSpace(vals.Get("max_hops")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			return converge.GraphQuery{}, errors.New("invalid max_hops")
		}
		q.MaxHops = n
	}
	if raw := strings.TrimSpace(vals.Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			return converge.GraphQuery{}, errors.New("invalid limit")
		}
		q.Limit = n
	}
	if raw := strings.TrimSpace(vals.Get("max_bytes")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			return converge.GraphQuery{}, errors.New("invalid max_bytes")
		}
		q.MaxBytes = n
	}
	return q, nil
}
