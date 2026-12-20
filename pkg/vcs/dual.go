package vcs

import (
	"context"
	"errors"
	"strings"

	"github.com/divergedev/converge/pkg/converge"
)

// DualIdentityConfig configures separation-of-duties routing across publisher and merger identities.
type DualIdentityConfig struct {
	Publisher        converge.VCSProvider
	Merger           converge.VCSProvider
	BranchNormalizer func(string) string
}

// DualIdentityProvider enforces role separation by routing draft change reads and
// creation/update calls through Publisher and routing AtomicMerge strictly through Merger.
type DualIdentityProvider struct {
	publisher        converge.VCSProvider
	merger           converge.VCSProvider
	branchNormalizer func(string) string
}

var _ converge.VCSProvider = (*DualIdentityProvider)(nil)

// NewDualIdentityProvider validates both identities and constructs a DualIdentityProvider.
func NewDualIdentityProvider(cfg DualIdentityConfig) (*DualIdentityProvider, error) {
	if cfg.Publisher == nil {
		return nil, errors.New("publisher VCS provider must not be nil")
	}
	if cfg.Merger == nil {
		return nil, errors.New("merger VCS provider must not be nil")
	}
	return &DualIdentityProvider{
		publisher:        cfg.Publisher,
		merger:           cfg.Merger,
		branchNormalizer: cfg.BranchNormalizer,
	}, nil
}

// GetMainHeadSHA delegates default-branch HEAD reads to the publisher identity.
func (p *DualIdentityProvider) GetMainHeadSHA(ctx context.Context, repoPath string) (string, error) {
	return p.publisher.GetMainHeadSHA(ctx, repoPath)
}

// GetLiveMergeState delegates change status reads to the publisher identity.
func (p *DualIdentityProvider) GetLiveMergeState(ctx context.Context, repoPath, changeID string) (converge.MergeState, error) {
	return p.publisher.GetLiveMergeState(ctx, repoPath, changeID)
}

// OpenDraftChange normalizes the branch when configured and opens the draft change as Publisher.
func (p *DualIdentityProvider) OpenDraftChange(ctx context.Context, repoPath, branch, title, body string) (string, error) {
	if p.branchNormalizer != nil {
		branch = p.branchNormalizer(branch)
	}
	branch = strings.TrimPrefix(strings.TrimSpace(branch), "refs/heads/")
	return p.publisher.OpenDraftChange(ctx, repoPath, branch, title, body)
}

// MarkChangeReady marks the change ready for review using the publisher identity.
func (p *DualIdentityProvider) MarkChangeReady(ctx context.Context, repoPath, changeID string, reviewerIDs []string) error {
	return p.publisher.MarkChangeReady(ctx, repoPath, changeID, reviewerIDs)
}

// AtomicMerge executes CAS SHA-pinned merge strictly using the merger identity.
func (p *DualIdentityProvider) AtomicMerge(ctx context.Context, repoPath, changeID, expectedHeadSHA string) error {
	return p.merger.AtomicMerge(ctx, repoPath, changeID, expectedHeadSHA)
}

// PostChangeComment delegates review comment posting to the publisher identity when supported.
func (p *DualIdentityProvider) PostChangeComment(ctx context.Context, repoPath, changeID, body string) error {
	c, ok := p.publisher.(ChangeCommenter)
	if !ok {
		return errors.New("vcs/dual: publisher provider does not implement ChangeCommenter")
	}
	return c.PostChangeComment(ctx, repoPath, changeID, body)
}
