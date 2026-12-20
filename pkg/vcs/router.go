package vcs

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/inspector"
	"github.com/divergedev/converge/pkg/storage"
)

// Route associates a normalized repository path prefix (for example "github.com/org/") with a target.
type Route[T any] struct {
	Prefix string
	Target T
}

func matchRoute[T any](routes []Route[T], fallback T, hasFallback bool, repoPath string) (T, bool) {
	normRepo := strings.ToLower(strings.Trim(strings.TrimSpace(repoPath), "/"))
	bestLen := -1
	var best T
	for _, r := range routes {
		p := strings.ToLower(strings.Trim(strings.TrimSpace(r.Prefix), "/"))
		if p == "" {
			continue
		}
		if normRepo == p || strings.HasPrefix(normRepo, p+"/") {
			if len(p) > bestLen {
				bestLen = len(p)
				best = r.Target
			}
		}
	}
	if bestLen >= 0 {
		return best, true
	}
	if hasFallback {
		return fallback, true
	}
	var zero T
	return zero, false
}

// RoutingVCSProvider dispatches VCS, status polling, transient CI retry, and wave digest calls
// by longest-matching repository path prefix across multiple forges (e.g., GitHub and GitLab).
type RoutingVCSProvider struct {
	routes   []Route[converge.VCSProvider]
	fallback converge.VCSProvider
}

// NewRoutingVCSProvider builds a RoutingVCSProvider with prefix routes and an optional default fallback.
func NewRoutingVCSProvider(routes []Route[converge.VCSProvider], fallback converge.VCSProvider) *RoutingVCSProvider {
	cp := make([]Route[converge.VCSProvider], len(routes))
	copy(cp, routes)
	return &RoutingVCSProvider{routes: cp, fallback: fallback}
}

func (r *RoutingVCSProvider) resolve(repoPath string) (converge.VCSProvider, error) {
	p, ok := matchRoute(r.routes, r.fallback, r.fallback != nil, repoPath)
	if !ok || p == nil {
		return nil, fmt.Errorf("vcs/router: no provider configured for repository %q", repoPath)
	}
	return p, nil
}

// GetMainHeadSHA implements converge.VCSProvider.
func (r *RoutingVCSProvider) GetMainHeadSHA(ctx context.Context, repoPath string) (string, error) {
	p, err := r.resolve(repoPath)
	if err != nil {
		return "", err
	}
	return p.GetMainHeadSHA(ctx, repoPath)
}

// GetLiveMergeState implements converge.VCSProvider.
func (r *RoutingVCSProvider) GetLiveMergeState(ctx context.Context, repoPath, changeID string) (converge.MergeState, error) {
	p, err := r.resolve(repoPath)
	if err != nil {
		return converge.MergeState{}, err
	}
	return p.GetLiveMergeState(ctx, repoPath, changeID)
}

// OpenDraftChange implements converge.VCSProvider.
func (r *RoutingVCSProvider) OpenDraftChange(ctx context.Context, repoPath, branch, title, body string) (string, error) {
	p, err := r.resolve(repoPath)
	if err != nil {
		return "", err
	}
	return p.OpenDraftChange(ctx, repoPath, branch, title, body)
}

// MarkChangeReady implements converge.VCSProvider.
func (r *RoutingVCSProvider) MarkChangeReady(ctx context.Context, repoPath, changeID string, reviewerIDs []string) error {
	p, err := r.resolve(repoPath)
	if err != nil {
		return err
	}
	return p.MarkChangeReady(ctx, repoPath, changeID, reviewerIDs)
}

// AtomicMerge implements converge.VCSProvider.
func (r *RoutingVCSProvider) AtomicMerge(ctx context.Context, repoPath, changeID, expectedHeadSHA string) error {
	p, err := r.resolve(repoPath)
	if err != nil {
		return err
	}
	return p.AtomicMerge(ctx, repoPath, changeID, expectedHeadSHA)
}

// PollChangeStatus implements activities.ChangeStatusPoller.
func (r *RoutingVCSProvider) PollChangeStatus(ctx context.Context, repoPath, changeID string) (activities.ChangeStatusResult, error) {
	p, err := r.resolve(repoPath)
	if err != nil {
		return activities.ChangeStatusResult{}, err
	}
	poller, ok := p.(activities.ChangeStatusPoller)
	if !ok {
		return activities.ChangeStatusResult{}, fmt.Errorf("vcs/router: provider for %q does not implement ChangeStatusPoller", repoPath)
	}
	return poller.PollChangeStatus(ctx, repoPath, changeID)
}

// CloseChange implements activities.ChangeStatusPoller.
func (r *RoutingVCSProvider) CloseChange(ctx context.Context, repoPath, changeID, branch, reason string) error {
	p, err := r.resolve(repoPath)
	if err != nil {
		return err
	}
	poller, ok := p.(activities.ChangeStatusPoller)
	if !ok {
		return fmt.Errorf("vcs/router: provider for %q does not implement CloseChange", repoPath)
	}
	return poller.CloseChange(ctx, repoPath, changeID, branch, reason)
}

// CountOpenHumanReviews implements activities.ChangeStatusPoller by summing open reviews across providers.
func (r *RoutingVCSProvider) CountOpenHumanReviews(ctx context.Context, team string) (int, error) {
	seen := make(map[converge.VCSProvider]struct{})
	total := 0
	for _, rt := range r.routes {
		if rt.Target == nil {
			continue
		}
		if _, ok := seen[rt.Target]; ok {
			continue
		}
		seen[rt.Target] = struct{}{}
		if poller, ok := rt.Target.(activities.ChangeStatusPoller); ok {
			n, err := poller.CountOpenHumanReviews(ctx, team)
			if err != nil {
				return 0, err
			}
			total += n
		}
	}
	if r.fallback != nil {
		if _, ok := seen[r.fallback]; !ok {
			if poller, ok := r.fallback.(activities.ChangeStatusPoller); ok {
				n, err := poller.CountOpenHumanReviews(ctx, team)
				if err != nil {
					return 0, err
				}
				total += n
			}
		}
	}
	return total, nil
}

// PublishWaveDigest implements activities.DigestReporter.
func (r *RoutingVCSProvider) PublishWaveDigest(ctx context.Context, req activities.DigestRequest) (string, error) {
	var target converge.VCSProvider
	if len(req.Failures) > 0 {
		if p, err := r.resolve(req.Failures[0].RepoPath); err == nil {
			target = p
		}
	}
	if target == nil && r.fallback != nil {
		target = r.fallback
	}
	if target == nil && len(r.routes) > 0 {
		target = r.routes[0].Target
	}
	if target == nil {
		return "", errors.New("vcs/router: no provider available for PublishWaveDigest")
	}
	rep, ok := target.(activities.DigestReporter)
	if !ok {
		return "", errors.New("vcs/router: selected provider does not implement DigestReporter")
	}
	return rep.PublishWaveDigest(ctx, req)
}

// RetryTransientCI implements activities.TransientCIRetrier.
func (r *RoutingVCSProvider) RetryTransientCI(ctx context.Context, repoPath, changeID, headSHA string) (bool, error) {
	p, err := r.resolve(repoPath)
	if err != nil {
		return false, err
	}
	retrier, ok := p.(activities.TransientCIRetrier)
	if !ok {
		return false, nil
	}
	return retrier.RetryTransientCI(ctx, repoPath, changeID, headSHA)
}

// PostChangeComment routes review comment creation by longest-matching repository prefix.
func (r *RoutingVCSProvider) PostChangeComment(ctx context.Context, repoPath, changeID, body string) error {
	p, err := r.resolve(repoPath)
	if err != nil {
		return err
	}
	c, ok := p.(ChangeCommenter)
	if !ok {
		return errors.New("vcs/router: selected provider does not implement ChangeCommenter")
	}
	return c.PostChangeComment(ctx, repoPath, changeID, body)
}

// RoutingArchiveStager routes TarballStager invocations by longest-matching repository prefix.
func RoutingArchiveStager(routes []Route[storage.TarballStager], fallback storage.TarballStager) storage.TarballStager {
	cp := make([]Route[storage.TarballStager], len(routes))
	copy(cp, routes)
	return func(ctx context.Context, runID, repoPath, baseSHA string) ([]byte, error) {
		stager, ok := matchRoute(cp, fallback, fallback != nil, repoPath)
		if !ok || stager == nil {
			return nil, fmt.Errorf("vcs/router: no tarball stager configured for repository %q", repoPath)
		}
		return stager(ctx, runID, repoPath, baseSHA)
	}
}

// RoutingBranchPusher routes inspector.BranchPusher calls by longest-matching repository prefix.
type RoutingBranchPusher struct {
	routes   []Route[inspector.BranchPusher]
	fallback inspector.BranchPusher
}

// NewRoutingBranchPusher builds a RoutingBranchPusher with prefix routes and an optional default fallback.
func NewRoutingBranchPusher(routes []Route[inspector.BranchPusher], fallback inspector.BranchPusher) *RoutingBranchPusher {
	cp := make([]Route[inspector.BranchPusher], len(routes))
	copy(cp, routes)
	return &RoutingBranchPusher{routes: cp, fallback: fallback}
}

// ApplyAndPush implements inspector.BranchPusher.
func (r *RoutingBranchPusher) ApplyAndPush(ctx context.Context, req inspector.ApplyAndPushRequest) (string, error) {
	pusher, ok := matchRoute(r.routes, r.fallback, r.fallback != nil, req.RepoPath)
	if !ok || pusher == nil {
		return "", fmt.Errorf("vcs/router: no branch pusher configured for repository %q", req.RepoPath)
	}
	return pusher.ApplyAndPush(ctx, req)
}
