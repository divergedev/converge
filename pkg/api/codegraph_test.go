package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/residency"
	"github.com/protocgen/proto2mcp/pkg/mcpruntime"
)

type stubGraphDirectory struct {
	scopes map[string]auth.RepoScope
}

func (d stubGraphDirectory) Enrich(_ context.Context, p auth.Principal) (auth.Principal, error) {
	return p, nil
}

func (d stubGraphDirectory) ResolveRepoScope(_ context.Context, repoPath string) (auth.RepoScope, error) {
	return d.scopes[repoPath], nil
}

type stubGraphAuthorizer struct {
	allowedActions map[auth.Action]bool
	scope          auth.ReadScope
}

func (a stubGraphAuthorizer) Authorize(_ context.Context, req auth.AuthzRequest) (auth.Decision, error) {
	if a.allowedActions[req.Action] {
		return auth.Decision{Allowed: true, Code: "OK"}, nil
	}
	return auth.Decision{Allowed: false, Code: "FORBIDDEN", Reason: "denied"}, nil
}

func (a stubGraphAuthorizer) ReadScope(_ context.Context, _ auth.Principal) (auth.ReadScope, error) {
	return a.scope, nil
}

func (a stubGraphAuthorizer) Capabilities(_ context.Context, _ auth.Principal) (auth.Capabilities, error) {
	return auth.Capabilities{}, nil
}

func (a stubGraphAuthorizer) Explain(_ context.Context, _ auth.AuthzRequest) (auth.ExplainResult, error) {
	return auth.ExplainResult{}, nil
}

func TestCodeGraphAPIAndMCP_AuthzResidencyAndReadOnlyTool(t *testing.T) {
	graph := converge.NewStaticCodeGraph(
		[]converge.GraphEntity{
			{ID: "eu:api", Kind: "service", Repo: "org/eu-api", Name: "EUAPI"},
			{ID: "us:api", Kind: "service", Repo: "org/us-api", Name: "USAPI"},
		},
		[]converge.GraphRelation{
			{From: "eu:api", To: "us:api", Kind: "calls"},
		},
		[]converge.RepoDependency{
			{Repo: "org/us-api", DependsOn: "org/eu-api", Reason: "cross-region"},
		},
	)

	resCfg := &residency.Config{
		Mode:                residency.ModeSovereignCell,
		CellRegion:          "eu",
		AllowedCloudRegions: []string{"europe-west4"},
		Repos: residency.ReposResidencyConfig{
			AllowedDataRegions:        []string{"eu"},
			RequireExplicitRepoRegion: true,
		},
	}

	dir := stubGraphDirectory{
		scopes: map[string]auth.RepoScope{
			"org/eu-api": {DataRegion: "eu", Team: "eu-core"},
			"org/us-api": {DataRegion: "us", Team: "us-core"},
		},
	}

	srv := NewServer(Config{
		AuthToken: "test-token",
		Directory: dir,
		Authorizer: stubGraphAuthorizer{
			allowedActions: map[auth.Action]bool{auth.ActionRunRead: true},
			scope:          auth.ReadScope{GlobalRead: true},
		},
		Residency: resCfg,
		CodeGraph: graph,
	})

	mux := http.NewServeMux()
	srv.Register(mux)

	// Unauthenticated request rejected.
	unauthRec := httptest.NewRecorder()
	mux.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "/api/v1/code-graph/query?kind=summary", nil))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", unauthRec.Code)
	}

	// GET summary filters out US repo entity, cross-region relation, and scrubs summary text.
	getReq := httptest.NewRequest(http.MethodGet, "/api/v1/code-graph/query?kind=summary", nil)
	getReq.Header.Set("Authorization", "Bearer test-token")
	getRec := httptest.NewRecorder()
	mux.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for GET, got %d (%s)", getRec.Code, getRec.Body.String())
	}
	var getRes converge.GraphQueryResult
	if err := json.Unmarshal(getRec.Body.Bytes(), &getRes); err != nil {
		t.Fatal(err)
	}
	if len(getRes.Entities) != 1 || getRes.Entities[0].Repo != "org/eu-api" || len(getRes.Relations) != 0 {
		t.Fatalf("expected only eu entity after residency filter, got %+v", getRes)
	}

	// POST impact on EU repo strips US repo from ImpactedRepos.
	postReq := httptest.NewRequest(http.MethodPost, "/api/v1/code-graph/query", bytes.NewBufferString(`{"kind":"impact","repo":"org/eu-api"}`))
	postReq.Header.Set("Authorization", "Bearer test-token")
	postRec := httptest.NewRecorder()
	mux.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for POST, got %d (%s)", postRec.Code, postRec.Body.String())
	}
	var postRes converge.GraphQueryResult
	if err := json.Unmarshal(postRec.Body.Bytes(), &postRes); err != nil {
		t.Fatal(err)
	}
	if len(postRes.ImpactedRepos) != 1 || postRes.ImpactedRepos[0] != "org/eu-api" {
		t.Fatalf("expected only org/eu-api in ImpactedRepos, got %v", postRes.ImpactedRepos)
	}

	// Direct query against US repo denied with 403.
	deniedReq := httptest.NewRequest(http.MethodGet, "/api/v1/code-graph/query?kind=summary&repo=org/us-api", nil)
	deniedReq.Header.Set("Authorization", "Bearer test-token")
	deniedRec := httptest.NewRecorder()
	mux.ServeHTTP(deniedRec, deniedReq)
	if deniedRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for out-of-region repo, got %d (%s)", deniedRec.Code, deniedRec.Body.String())
	}

	// Denied when principal has neither mission:read nor run:read.
	denySrv := NewServer(Config{
		AuthToken:  "test-token",
		Directory:  dir,
		Authorizer: stubGraphAuthorizer{allowedActions: map[auth.Action]bool{}},
		Residency:  resCfg,
		CodeGraph:  graph,
	})
	denyMux := http.NewServeMux()
	denySrv.Register(denyMux)
	denyReq := httptest.NewRequest(http.MethodGet, "/api/v1/code-graph/query?kind=summary", nil)
	denyReq.Header.Set("Authorization", "Bearer test-token")
	denyRec := httptest.NewRecorder()
	denyMux.ServeHTTP(denyRec, denyReq)
	if denyRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when lacking read permissions, got %d", denyRec.Code)
	}

	// MCP tool registration and invocation via RegisterMCP and POST /mcp.
	reg := mcpruntime.NewToolRegistry()
	srv.RegisterMCP(reg, "test-token")
	def, ok := reg.LookupDefinition("query_code_graph")
	if !ok {
		t.Fatal("expected query_code_graph tool to be registered when CodeGraph != nil")
	}
	if ro, _ := def.Annotations["readOnlyHint"].(bool); !ro {
		t.Fatalf("expected readOnlyHint=true annotation, got %+v", def.Annotations)
	}

	mcpBody := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query_code_graph","arguments":{"kind":"summary"}}}`
	mcpReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(mcpBody))
	mcpReq.Header.Set("Authorization", "Bearer test-token")
	mcpRec := httptest.NewRecorder()
	mux.ServeHTTP(mcpRec, mcpReq)
	if mcpRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from /mcp, got %d (%s)", mcpRec.Code, mcpRec.Body.String())
	}
	var rpcResp struct {
		Result struct {
			IsError           bool            `json:"isError"`
			StructuredContent json.RawMessage `json:"structuredContent"`
		} `json:"result"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(mcpRec.Body.Bytes(), &rpcResp); err != nil {
		t.Fatal(err)
	}
	if rpcResp.Error != nil || rpcResp.Result.IsError {
		t.Fatalf("unexpected MCP error response: %s", mcpRec.Body.String())
	}
	var mcpRes converge.GraphQueryResult
	if err := json.Unmarshal(rpcResp.Result.StructuredContent, &mcpRes); err != nil {
		t.Fatal(err)
	}
	if len(mcpRes.Entities) != 1 || mcpRes.Entities[0].Repo != "org/eu-api" {
		t.Fatalf("expected residency-filtered MCP result, got %+v", mcpRes)
	}

	// Tool must NOT be registered when CodeGraph is nil.
	emptySrv := NewServer(Config{AuthToken: "test-token"})
	emptyReg := mcpruntime.NewToolRegistry()
	emptySrv.RegisterMCP(emptyReg, "test-token")
	if _, exists := emptyReg.LookupDefinition("query_code_graph"); exists {
		t.Fatal("query_code_graph must not be registered when CodeGraph is nil")
	}
}

func TestCodeGraph_EnforcesCallerReadScope(t *testing.T) {
	graph := converge.NewStaticCodeGraph(
		[]converge.GraphEntity{
			{ID: "a:svc", Kind: "service", Repo: "org/team-a-svc", Name: "TeamASvc"},
			{ID: "b:svc", Kind: "service", Repo: "org/team-b-svc", Name: "TeamBSvc"},
			{ID: "t:svc", Kind: "service", Repo: "org/tenant-x-svc", Name: "TenantXSvc"},
		},
		[]converge.GraphRelation{
			{From: "a:svc", To: "b:svc", Kind: "calls"},
			{From: "a:svc", To: "t:svc", Kind: "calls"},
		},
		nil,
	)

	dir := stubGraphDirectory{
		scopes: map[string]auth.RepoScope{
			"org/team-a-svc":   {Team: "team-a"},
			"org/team-b-svc":   {Team: "team-b"},
			"org/tenant-x-svc": {Team: "team-a", TenantID: "tenant-x"},
		},
	}

	srv := NewServer(Config{
		AuthToken: "test-token",
		Directory: dir,
		Authorizer: stubGraphAuthorizer{
			allowedActions: map[auth.Action]bool{auth.ActionMissionRead: true},
			scope:          auth.ReadScope{ReadableTeams: []string{"team-a"}},
		},
		CodeGraph: graph,
	})

	mux := http.NewServeMux()
	srv.Register(mux)

	// Summary only returns team-a entity (strips team-b and tenant-isolated entity even in same team).
	getReq := httptest.NewRequest(http.MethodGet, "/api/v1/code-graph/query?kind=summary", nil)
	getReq.Header.Set("Authorization", "Bearer test-token")
	getRec := httptest.NewRecorder()
	mux.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d (%s)", getRec.Code, getRec.Body.String())
	}
	var res converge.GraphQueryResult
	if err := json.Unmarshal(getRec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Entities) != 1 || res.Entities[0].Repo != "org/team-a-svc" || len(res.Relations) != 0 {
		t.Fatalf("expected only team-a-svc entity, got %+v", res)
	}

	// Direct queries against team-b or tenant-isolated repos are denied with 403.
	for _, repo := range []string{"org/team-b-svc", "org/tenant-x-svc"} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/code-graph/query?kind=summary&repo="+repo, nil)
		req.Header.Set("Authorization", "Bearer test-token")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for %s, got %d (%s)", repo, rec.Code, rec.Body.String())
		}
	}

	// Environment-scoped viewer can query non-tenant repos in their environment, not tenant repos.
	envDir := stubGraphDirectory{
		scopes: map[string]auth.RepoScope{
			"org/team-b-dev":     {Team: "team-b", Environment: "dev"},
			"org/tenant-x-dev":   {Team: "team-b", Environment: "dev", TenantID: "tenant-x"},
			"org/team-b-staging": {Team: "team-b", Environment: "staging"},
		},
	}
	envSrv := NewServer(Config{
		AuthToken: "test-token",
		Directory: envDir,
		Authorizer: stubGraphAuthorizer{
			allowedActions: map[auth.Action]bool{auth.ActionMissionRead: true},
			scope:          auth.ReadScope{ReadableEnvs: []string{"dev"}},
		},
		CodeGraph: graph,
	})
	envMux := http.NewServeMux()
	envSrv.Register(envMux)
	for _, tc := range []struct {
		repo string
		want int
	}{
		{"org/team-b-dev", http.StatusOK},
		{"org/tenant-x-dev", http.StatusForbidden},
		{"org/team-b-staging", http.StatusForbidden},
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/code-graph/query?kind=summary&repo="+tc.repo, nil)
		req.Header.Set("Authorization", "Bearer test-token")
		rec := httptest.NewRecorder()
		envMux.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("env:dev query %s: got %d, want %d (%s)", tc.repo, rec.Code, tc.want, rec.Body.String())
		}
	}
}
