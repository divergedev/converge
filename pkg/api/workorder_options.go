package api

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"strings"

	connect "connectrpc.com/connect"

	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/pkg/converge"
)

// ModelEffort is one reasoning setting of a model. Model is the exact value the
// host's driver accepts, sent back as RepoTaskSpec.model.
type ModelEffort struct {
	Label string
	Model string
}

// ModelOption is a model that callers may select for a work order.
type ModelOption struct {
	ID       string
	Label    string
	Provider string
	Driver   string
	Efforts  []ModelEffort
}

// ModelLister lists the models the host's driver and LLM gateway can both serve.
type ModelLister interface {
	ListModels(ctx context.Context) ([]ModelOption, error)
}

// GetWorkOrderOptions lists the selectable models and the defaults for new work orders.
func (s *Server) GetWorkOrderOptions(ctx context.Context, req *connect.Request[convergev1.GetWorkOrderOptionsRequest]) (*connect.Response[convergev1.GetWorkOrderOptionsResponse], error) {
	var hdr http.Header
	if req != nil {
		hdr = req.Header()
	}
	p, err := s.authenticateConnect(ctx, hdr)
	if err != nil {
		return nil, err
	}
	scope, err := s.scopedReadScope(ctx, p)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if !scope.GlobalRead && len(scope.ReadableTeams) == 0 && len(scope.ReadableTenants) == 0 {
		caps, cErr := s.effectiveAuthorizer().Capabilities(ctx, p)
		if cErr != nil {
			return nil, connect.NewError(connect.CodeInternal, cErr)
		}
		if !caps.CanSubmitTask && !caps.CanFleetRollout {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("FORBIDDEN: principal lacks work-order scope"))
		}
	}

	out := &convergev1.GetWorkOrderOptionsResponse{
		DefaultBudgetCentsUsd: int32(min(max(s.cfg.DefaultBudgetCentsUSD, 0), math.MaxInt32)),
	}
	if s.cfg.ModelLister == nil {
		return connect.NewResponse(out), nil
	}
	models, err := s.cfg.ModelLister.ListModels(ctx)
	if err != nil {
		slog.WarnContext(ctx, "work-order model catalog unavailable", "err", err)
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("model catalog unavailable"))
	}
	defaultModel := strings.TrimSpace(s.cfg.DefaultModel)
	defaultMatched := false
	for _, m := range models {
		id := strings.TrimSpace(m.ID)
		drv := strings.TrimSpace(m.Driver)
		if id == "" || drv == "" || len(m.Efforts) == 0 {
			continue
		}
		opt := &convergev1.ModelOption{Id: id, Label: m.Label, Provider: m.Provider, Driver: drv}
		for _, e := range m.Efforts {
			modelVal := strings.TrimSpace(e.Model)
			if modelVal == "" {
				continue
			}
			if defaultModel != "" && modelVal == defaultModel {
				defaultMatched = true
			}
			opt.Efforts = append(opt.Efforts, &convergev1.ModelEffortOption{Label: e.Label, Model: modelVal})
		}
		if len(opt.Efforts) == 0 {
			continue
		}
		out.Models = append(out.Models, opt)
	}
	if defaultMatched {
		out.DefaultModel = defaultModel
	}
	return connect.NewResponse(out), nil
}

// applyDefaultBudget runs before authorization, so the role's budget limit also
// covers the default. Negative budgets are left untouched so validation rejects them.
func (s *Server) applyDefaultBudget(order *converge.WorkOrder, codemodOnly bool) {
	if !codemodOnly && order.BudgetCentsUSD == 0 && s.cfg.DefaultBudgetCentsUSD > 0 {
		order.BudgetCentsUSD = s.cfg.DefaultBudgetCentsUSD
	}
}

func (s *Server) applySubmitDefaults(req *SubmitRequest) {
	if req.Task != nil {
		s.applyDefaultBudget(&req.Task.Order, req.Task.CodemodOnly)
	}
	if req.Fleet != nil {
		s.applyDefaultBudget(&req.Fleet.Order, req.Fleet.CodemodOnly)
	}
	if req.Factory != nil {
		s.applyDefaultBudget(&req.Factory.Order, req.Factory.CodemodOnly)
	}
}
