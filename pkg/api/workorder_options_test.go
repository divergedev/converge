package api

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect"

	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/pkg/auth"
)

type stubModelLister struct {
	models []ModelOption
	err    error
}

func (l stubModelLister) ListModels(context.Context) ([]ModelOption, error) { return l.models, l.err }

type fixedPrincipalAuthenticator struct {
	principal auth.Principal
}

func (a fixedPrincipalAuthenticator) Authenticate(_ context.Context, r *http.Request) (auth.Principal, error) {
	if strings.TrimSpace(r.Header.Get("Authorization")) == "" {
		return auth.Principal{}, auth.ErrNoCredentials
	}
	return a.principal, nil
}

func optionsRequest[T any](msg *T) *connect.Request[T] {
	req := connect.NewRequest(msg)
	req.Header().Set("Authorization", "Bearer tok")
	return req
}

func TestGetWorkOrderOptions(t *testing.T) {
	srv := NewServer(Config{
		AuthToken:             "tok",
		DefaultModel:          "Flash (Low)",
		DefaultBudgetCentsUSD: 1500,
		ModelLister: stubModelLister{models: []ModelOption{
			{
				ID:       "flash",
				Label:    "Flash",
				Provider: "google",
				Driver:   "agy",
				Efforts:  []ModelEffort{{"Low", "Flash (Low)"}, {"Empty", "   "}, {"High", "Flash (High)"}},
			},
			{ID: "unusable", Label: "No effort the driver accepts", Driver: "agy"},
			{ID: "", Label: "Missing ID", Driver: "agy", Efforts: []ModelEffort{{"Low", "Flash (Low)"}}},
			{ID: "no-driver", Label: "Missing driver", Efforts: []ModelEffort{{"Low", "Flash (Low)"}}},
			{ID: "blank-efforts", Label: "Only blank efforts", Driver: "agy", Efforts: []ModelEffort{{"Low", " "}}},
		}},
	})

	resp, err := srv.GetWorkOrderOptions(t.Context(), optionsRequest(&convergev1.GetWorkOrderOptionsRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	got := resp.Msg
	if got.GetDefaultModel() != "Flash (Low)" || got.GetDefaultBudgetCentsUsd() != 1500 {
		t.Errorf("defaults = %q, %d", got.GetDefaultModel(), got.GetDefaultBudgetCentsUsd())
	}
	if len(got.GetModels()) != 1 || got.GetModels()[0].GetId() != "flash" || got.GetModels()[0].GetDriver() != "agy" || len(got.GetModels()[0].GetEfforts()) != 2 || got.GetModels()[0].GetEfforts()[1].GetModel() != "Flash (High)" {
		t.Errorf("models = %v", got.GetModels())
	}

	if _, err := srv.GetWorkOrderOptions(t.Context(), connect.NewRequest(&convergev1.GetWorkOrderOptionsRequest{})); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("anonymous caller: err = %v", err)
	}
}

func TestGetWorkOrderOptions_DefaultModelInvariantsAndBudgetClamp(t *testing.T) {
	noLister := NewServer(Config{
		AuthToken:             "tok",
		DefaultModel:          "Flash (Low)",
		DefaultBudgetCentsUSD: math.MaxInt32 + 500,
	})
	resp, err := noLister.GetWorkOrderOptions(t.Context(), optionsRequest(&convergev1.GetWorkOrderOptionsRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Msg.GetDefaultModel() != "" {
		t.Errorf("expected empty default_model when ModelLister is nil, got %q", resp.Msg.GetDefaultModel())
	}
	if resp.Msg.GetDefaultBudgetCentsUsd() != math.MaxInt32 {
		t.Errorf("expected budget clamped to MaxInt32, got %d", resp.Msg.GetDefaultBudgetCentsUsd())
	}

	unmatched := NewServer(Config{
		AuthToken:    "tok",
		DefaultModel: "Nonexistent",
		ModelLister: stubModelLister{models: []ModelOption{
			{ID: "flash", Label: "Flash", Driver: "agy", Efforts: []ModelEffort{{"Low", "Flash (Low)"}}},
		}},
	})
	resp, err = unmatched.GetWorkOrderOptions(t.Context(), optionsRequest(&convergev1.GetWorkOrderOptionsRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Msg.GetDefaultModel() != "" {
		t.Errorf("expected empty default_model when unmatched, got %q", resp.Msg.GetDefaultModel())
	}
}

func TestGetWorkOrderOptions_Authorization(t *testing.T) {
	engine, err := auth.NewPolicyEngine(auth.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	zeroRoles := NewServer(Config{
		Authenticator: fixedPrincipalAuthenticator{principal: auth.Principal{ID: "nobody@example.com", Kind: auth.PrincipalHuman}},
		Authorizer:    engine,
		ModelLister: stubModelLister{models: []ModelOption{
			{ID: "flash", Label: "Flash", Driver: "agy", Efforts: []ModelEffort{{"Low", "Flash (Low)"}}},
		}},
	})
	if _, err := zeroRoles.GetWorkOrderOptions(t.Context(), optionsRequest(&convergev1.GetWorkOrderOptionsRequest{})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("zero-role caller: err = %v, want PermissionDenied", err)
	}

	scopedEngineer := NewServer(Config{
		Authenticator: fixedPrincipalAuthenticator{principal: auth.Principal{
			ID:          "eng@example.com",
			Kind:        auth.PrincipalHuman,
			ScopedRoles: map[string]string{"team:platform": "engineer"},
		}},
		Authorizer: engine,
		ModelLister: stubModelLister{models: []ModelOption{
			{ID: "flash", Label: "Flash", Driver: "agy", Efforts: []ModelEffort{{"Low", "Flash (Low)"}}},
		}},
	})
	if _, err := scopedEngineer.GetWorkOrderOptions(t.Context(), optionsRequest(&convergev1.GetWorkOrderOptionsRequest{})); err != nil {
		t.Fatalf("scoped engineer: unexpected err = %v", err)
	}
}

func TestGetWorkOrderOptions_ListerFailure(t *testing.T) {
	srv := NewServer(Config{
		AuthToken:   "tok",
		ModelLister: stubModelLister{err: errors.New("dial tcp 10.24.0.9:8080: connection refused")},
	})
	_, err := srv.GetWorkOrderOptions(t.Context(), optionsRequest(&convergev1.GetWorkOrderOptionsRequest{}))
	if connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "10.24.0.9") {
		t.Fatalf("leaked internal endpoint in error: %v", err)
	}
}

func TestSubmitWorkOrder_DefaultBudget(t *testing.T) {
	for _, tc := range []struct {
		name       string
		defaultCap int
		budget     int32
		codemod    bool
		want       int
	}{
		{"missing budget takes the default", 1500, 0, false, 1500},
		{"explicit budget wins", 1500, 200, false, 200},
		{"codemod spends nothing", 1500, 0, true, 0},
		{"no default configured", 0, 0, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := &spyController{}
			srv := NewServer(Config{AuthToken: "tok", Controller: ctrl, DefaultBudgetCentsUSD: tc.defaultCap})
			order := &convergev1.WorkOrder{RunId: "r1", BudgetCentsUsd: tc.budget}
			for _, req := range []*convergev1.SubmitWorkOrderRequest{
				{Spec: &convergev1.SubmitWorkOrderRequest_Task{Task: &convergev1.RepoTaskSpec{Order: order, RepoPath: "acme/a", CodemodOnly: tc.codemod}}},
				{Spec: &convergev1.SubmitWorkOrderRequest_Fleet{Fleet: &convergev1.FleetRolloutSpec{Order: order, CodemodOnly: tc.codemod}}},
				{Spec: &convergev1.SubmitWorkOrderRequest_Factory{Factory: &convergev1.FactoryRunSpec{Order: order, CodemodOnly: tc.codemod}}},
			} {
				if _, err := srv.SubmitWorkOrder(t.Context(), optionsRequest(req)); err != nil {
					t.Fatal(err)
				}
			}
			if got := ctrl.lastTask.Order.BudgetCentsUSD; got != tc.want {
				t.Errorf("task budget = %d, want %d", got, tc.want)
			}
			if got := ctrl.lastFleet.Order.BudgetCentsUSD; got != tc.want {
				t.Errorf("fleet budget = %d, want %d", got, tc.want)
			}
			if got := ctrl.lastFactory.Order.BudgetCentsUSD; got != tc.want {
				t.Errorf("factory budget = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestSubmitWorkOrder_NegativeBudgetRejected(t *testing.T) {
	for _, defaultCap := range []int{0, 1500} {
		for _, codemod := range []bool{false, true} {
			ctrl := &spyController{}
			srv := NewServer(Config{AuthToken: "tok", Controller: ctrl, DefaultBudgetCentsUSD: defaultCap})
			order := &convergev1.WorkOrder{RunId: "r1", BudgetCentsUsd: -500}
			for _, req := range []*convergev1.SubmitWorkOrderRequest{
				{Spec: &convergev1.SubmitWorkOrderRequest_Task{Task: &convergev1.RepoTaskSpec{Order: order, RepoPath: "acme/a", CodemodOnly: codemod}}},
				{Spec: &convergev1.SubmitWorkOrderRequest_Fleet{Fleet: &convergev1.FleetRolloutSpec{Order: order, CodemodOnly: codemod}}},
				{Spec: &convergev1.SubmitWorkOrderRequest_Factory{Factory: &convergev1.FactoryRunSpec{Order: order, CodemodOnly: codemod}}},
			} {
				if _, err := srv.SubmitWorkOrder(t.Context(), optionsRequest(req)); connect.CodeOf(err) != connect.CodeInvalidArgument {
					t.Fatalf("defaultCap=%d codemod=%v: err = %v, want InvalidArgument", defaultCap, codemod, err)
				}
			}
			if ctrl.lastTask != nil || ctrl.lastFleet != nil || ctrl.lastFactory != nil {
				t.Fatal("controller must not be invoked when budget is negative")
			}
		}
	}
}

func TestLegacyWorkOrder_DefaultBudgetAndNegativeRejected(t *testing.T) {
	for _, tc := range []struct {
		name       string
		body       string
		wantStatus int
		check      func(*testing.T, *spyController)
	}{
		{
			name:       "task default budget",
			body:       `{"kind":"task","task":{"repoPath":"acme/a","order":{"runId":"r1"}}}`,
			wantStatus: http.StatusAccepted,
			check: func(t *testing.T, c *spyController) {
				if c.lastTask == nil || c.lastTask.Order.BudgetCentsUSD != 1500 {
					t.Fatalf("task = %+v, want 1500", c.lastTask)
				}
			},
		},
		{
			name:       "task codemod keeps zero",
			body:       `{"kind":"task","task":{"repoPath":"acme/a","codemodOnly":true,"order":{"runId":"r1"}}}`,
			wantStatus: http.StatusAccepted,
			check: func(t *testing.T, c *spyController) {
				if c.lastTask == nil || c.lastTask.Order.BudgetCentsUSD != 0 {
					t.Fatalf("codemod task = %+v, want 0", c.lastTask)
				}
			},
		},
		{
			name:       "fleet default budget",
			body:       `{"kind":"fleet","fleet":{"order":{"runId":"r1","targetRepos":["acme/a"]}}}`,
			wantStatus: http.StatusAccepted,
			check: func(t *testing.T, c *spyController) {
				if c.lastFleet == nil || c.lastFleet.Order.BudgetCentsUSD != 1500 {
					t.Fatalf("fleet = %+v, want 1500", c.lastFleet)
				}
			},
		},
		{
			name:       "factory default budget",
			body:       `{"kind":"factory","factory":{"order":{"runId":"r1","targetRepos":["acme/a"]}}}`,
			wantStatus: http.StatusAccepted,
			check: func(t *testing.T, c *spyController) {
				if c.lastFactory == nil || c.lastFactory.Order.BudgetCentsUSD != 1500 {
					t.Fatalf("factory = %+v, want 1500", c.lastFactory)
				}
			},
		},
		{
			name:       "negative budget rejected",
			body:       `{"kind":"task","task":{"repoPath":"acme/a","order":{"runId":"r1","budgetCentsUsd":-100}}}`,
			wantStatus: http.StatusBadRequest,
			check: func(t *testing.T, c *spyController) {
				if c.lastTask != nil {
					t.Fatalf("unexpected task dispatch: %+v", c.lastTask)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := &spyController{}
			srv := NewServer(Config{AuthToken: "tok", Controller: ctrl, DefaultBudgetCentsUSD: 1500})
			req := httptest.NewRequest(http.MethodPost, "/api/v1/workorders", strings.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer tok")
			rec := httptest.NewRecorder()
			srv.LegacyWorkOrderHandler().ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d (%s), want %d", rec.Code, rec.Body.String(), tc.wantStatus)
			}
			tc.check(t, ctrl)
		})
	}
}

type recordingAuthorizer struct {
	auth.Authorizer
	budgets []int
}

func (a *recordingAuthorizer) Authorize(ctx context.Context, req auth.AuthzRequest) (auth.Decision, error) {
	a.budgets = append(a.budgets, req.BudgetCentsUSD)
	return a.Authorizer.Authorize(ctx, req)
}

func TestSubmitWorkOrder_DefaultBudgetIsAuthorized(t *testing.T) {
	engine, err := auth.NewPolicyEngine(auth.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	authz := &recordingAuthorizer{Authorizer: engine}
	srv := NewServer(Config{
		Authenticator: fixedPrincipalAuthenticator{principal: auth.Principal{
			ID:          "eng@example.com",
			Kind:        auth.PrincipalHuman,
			ScopedRoles: map[string]string{"team:platform": "engineer"},
		}},
		Controller:            &spyController{},
		Authorizer:            authz,
		DefaultBudgetCentsUSD: 1500,
	})
	_, err = srv.SubmitWorkOrder(t.Context(), optionsRequest(&convergev1.SubmitWorkOrderRequest{
		Spec: &convergev1.SubmitWorkOrderRequest_Task{Task: &convergev1.RepoTaskSpec{
			RepoPath: "acme/a",
			Order:    &convergev1.WorkOrder{RunId: "r1", Team: "platform"},
		}},
	}))
	if connect.CodeOf(err) != connect.CodePermissionDenied || !strings.Contains(err.Error(), "BUDGET_EXCEEDED") {
		t.Fatalf("expected BUDGET_EXCEEDED PermissionDenied, got %v", err)
	}
	if len(authz.budgets) == 0 || authz.budgets[0] != 1500 {
		t.Fatalf("authorized budgets = %v, want [1500]", authz.budgets)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/workorders", strings.NewReader(`{"kind":"task","task":{"repoPath":"acme/a","order":{"runId":"r1","team":"platform"}}}`))
	req.Header.Set("Authorization", "Bearer tok")
	rec := httptest.NewRecorder()
	srv.LegacyWorkOrderHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "BUDGET_EXCEEDED") {
		t.Fatalf("legacy status = %d body = %s, want 403 BUDGET_EXCEEDED", rec.Code, rec.Body.String())
	}
}

func TestSubmitWorkOrder_InvalidKindRejected(t *testing.T) {
	ctrl := &spyController{}
	srv := NewServer(Config{AuthToken: "tok", Controller: ctrl})
	order := &convergev1.WorkOrder{RunId: "r-bad-kind", Kind: convergev1.WorkOrderKind(9)}
	for _, req := range []*convergev1.SubmitWorkOrderRequest{
		{Spec: &convergev1.SubmitWorkOrderRequest_Task{Task: &convergev1.RepoTaskSpec{Order: order, RepoPath: "acme/a"}}},
		{Spec: &convergev1.SubmitWorkOrderRequest_Fleet{Fleet: &convergev1.FleetRolloutSpec{Order: order}}},
		{Spec: &convergev1.SubmitWorkOrderRequest_Factory{Factory: &convergev1.FactoryRunSpec{Order: order}}},
	} {
		if _, err := srv.SubmitWorkOrder(t.Context(), optionsRequest(req)); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("SubmitWorkOrder(invalid kind) err = %v, want InvalidArgument", err)
		}
	}

	legacyReq := httptest.NewRequest(http.MethodPost, "/api/v1/workorders", strings.NewReader(`{"kind":"task","task":{"repoPath":"acme/a","order":{"runId":"r-bad-kind","kind":"SSN-123-45-6789"}}}`))
	legacyReq.Header.Set("Authorization", "Bearer tok")
	rec := httptest.NewRecorder()
	srv.LegacyWorkOrderHandler().ServeHTTP(rec, legacyReq)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("legacy invalid kind status = %d (%s), want 400", rec.Code, rec.Body.String())
	}
	if ctrl.lastTask != nil || ctrl.lastFleet != nil || ctrl.lastFactory != nil {
		t.Fatal("controller must not be invoked for invalid WorkOrderKind")
	}
}
