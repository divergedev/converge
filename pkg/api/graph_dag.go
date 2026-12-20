package api

import (
	"context"
	"slices"
	"sort"
	"strings"

	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/index"
	"github.com/divergedev/converge/pkg/planner"
)

// GraphDAGPlanner implements DAGPlanner using a converge.CodeGraph to enrich repository
// dependency ordering before validating acyclicity with converge.ValidateAndSortDAG.
type GraphDAGPlanner struct {
	Graph converge.CodeGraph
}

var _ DAGPlanner = (*GraphDAGPlanner)(nil)

// NewGraphDAGPlanner constructs a DAGPlanner backed by graph.
func NewGraphDAGPlanner(graph converge.CodeGraph) *GraphDAGPlanner {
	return &GraphDAGPlanner{Graph: graph}
}

// BuildFactorySpec builds a validated FactoryRunSpec from mission metadata, draft spec,
// execution plan, and optional CodeGraph dependencies.
func (p *GraphDAGPlanner) BuildFactorySpec(ctx context.Context, mission index.MissionRecord, spec planner.SpecDraft, plan planner.ExecutionPlan) (*convergev1.FactoryRunSpec, error) {
	steps := make([]converge.RepoStep, 0, len(plan.Steps)+len(spec.TargetRepos))
	seen := make(map[string]bool)
	depsByRepo := make(map[string]map[string]bool)
	proofsByRepo := make(map[string][]string)

	addRepo := func(repo string) string {
		r := strings.Trim(strings.TrimSpace(repo), "/")
		if r == "" {
			return ""
		}
		if !seen[r] {
			seen[r] = true
			depsByRepo[r] = make(map[string]bool)
		}
		return r
	}

	for _, st := range plan.Steps {
		r := addRepo(st.RepoPath)
		if r == "" {
			continue
		}
		for _, dep := range st.DependsOn {
			d := strings.Trim(strings.TrimSpace(dep), "/")
			if d != "" && d != r {
				depsByRepo[r][d] = true
			}
		}
		if len(st.RequiredProofKinds) > 0 {
			proofsByRepo[r] = append([]string(nil), st.RequiredProofKinds...)
		}
	}
	for _, repo := range spec.TargetRepos {
		addRepo(repo)
	}

	repos := make([]string, 0, len(seen))
	for r := range seen {
		repos = append(repos, r)
	}
	sort.Strings(repos)

	if p != nil && p.Graph != nil && len(repos) >= 2 {
		if deps, err := p.Graph.ResolveDependencies(ctx, repos); err == nil {
			for _, d := range deps {
				if seen[d.Repo] && seen[d.DependsOn] && d.Repo != d.DependsOn {
					depsByRepo[d.Repo][d.DependsOn] = true
				}
			}
		}
	}

	for _, r := range repos {
		var depList []string
		for d := range depsByRepo[r] {
			if seen[d] {
				depList = append(depList, d)
			}
		}
		sort.Strings(depList)
		steps = append(steps, converge.RepoStep{
			RepoPath:           r,
			DependsOn:          depList,
			RequiredProofKinds: proofsByRepo[r],
		})
	}

	levels, err := converge.ValidateAndSortDAG(steps)
	if err != nil {
		return nil, err
	}

	protoSteps := make([]*convergev1.RepoStep, 0, len(steps))
	for _, lvl := range levels {
		for _, st := range lvl {
			protoSteps = append(protoSteps, &convergev1.RepoStep{
				RepoPath:           st.RepoPath,
				DependsOn:          st.DependsOn,
				RequiredProofKinds: st.RequiredProofKinds,
			})
		}
	}

	criteria := make([]*convergev1.AcceptanceCriterion, 0, len(plan.Criteria))
	for _, c := range plan.Criteria {
		criteria = append(criteria, &convergev1.AcceptanceCriterion{
			Id:                 c.ID,
			Description:        c.Description,
			RequiredProofKinds: slices.Clone(c.RequiredProofKinds),
		})
	}

	return &convergev1.FactoryRunSpec{
		Order: &convergev1.WorkOrder{
			RunId:         "run-" + mission.MissionID,
			Tier:          converge.AutonomyTierToProto(plan.EffectiveTier),
			Priority:      converge.PriorityToProto(parseMissionPriorityString(mission.Priority)),
			Team:          mission.Team,
			TargetRepos:   repos,
			IntentSummary: spec.ProblemStatement,
			DataRegion:    mission.DataRegion,
			Environment:   mission.Environment,
			TenantId:      mission.TenantID,
			MissionId:     mission.MissionID,
		},
		Plan: &convergev1.ExecutionPlan{
			EffectiveTier:        converge.AutonomyTierToProto(plan.EffectiveTier),
			RequiresHumanPlanAck: plan.RequiresHumanPlanAck,
			Dag:                  protoSteps,
			Criteria:             criteria,
		},
		Concurrency: 4,
	}, nil
}
