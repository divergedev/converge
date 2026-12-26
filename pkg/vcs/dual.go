package vcs

import (
	"context"
	"errors"
	"strings"
	"time"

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

var (
	_ converge.VCSProvider = (*DualIdentityProvider)(nil)
	_ ChangeCommenter      = (*DualIdentityProvider)(nil)
	_ StickyCommenter      = (*DualIdentityProvider)(nil)
	_ LabelAdder           = (*DualIdentityProvider)(nil)
	_ LabelRemover         = (*DualIdentityProvider)(nil)
	_ IssueUpserter        = (*DualIdentityProvider)(nil)
	_ ChangeApprover       = (*DualIdentityProvider)(nil)
	_ MergeReadinessPoller = (*DualIdentityProvider)(nil)
	_ CASRebaser           = (*DualIdentityProvider)(nil)
	_ BlobReader           = (*DualIdentityProvider)(nil)
	_ RevertCreator        = (*DualIdentityProvider)(nil)
	_ ExternalChangeLister   = (*DualIdentityProvider)(nil)
	_ ExternalChangeHydrator = (*DualIdentityProvider)(nil)
)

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

// UpsertStickyComment delegates sticky comment upserts strictly to the publisher identity.
func (p *DualIdentityProvider) UpsertStickyComment(ctx context.Context, repoPath, changeID, marker, body string) error {
	c, ok := p.publisher.(StickyCommenter)
	if !ok {
		return errors.New("vcs/dual: publisher provider does not implement StickyCommenter")
	}
	return c.UpsertStickyComment(ctx, repoPath, changeID, marker, body)
}

// AddLabels delegates label additions strictly to the publisher identity.
func (p *DualIdentityProvider) AddLabels(ctx context.Context, repoPath, changeID string, labels []string) error {
	l, ok := p.publisher.(LabelAdder)
	if !ok {
		return errors.New("vcs/dual: publisher provider does not implement LabelAdder")
	}
	return l.AddLabels(ctx, repoPath, changeID, labels)
}

// RemoveLabels delegates label removals strictly to the publisher identity.
func (p *DualIdentityProvider) RemoveLabels(ctx context.Context, repoPath, changeID string, labels []string) error {
	l, ok := p.publisher.(LabelRemover)
	if !ok {
		return errors.New("vcs/dual: publisher provider does not implement LabelRemover")
	}
	return l.RemoveLabels(ctx, repoPath, changeID, labels)
}

// UpsertIssue delegates issue creation/updates strictly to the publisher identity.
func (p *DualIdentityProvider) UpsertIssue(ctx context.Context, repoPath, marker, title, body string, labels []string) (string, error) {
	u, ok := p.publisher.(IssueUpserter)
	if !ok {
		return "", errors.New("vcs/dual: publisher provider does not implement IssueUpserter")
	}
	return u.UpsertIssue(ctx, repoPath, marker, title, body, labels)
}

// ApproveChange delegates change approvals strictly to the merger identity.
func (p *DualIdentityProvider) ApproveChange(ctx context.Context, repoPath, changeID, headSHA string) error {
	a, ok := p.merger.(ChangeApprover)
	if !ok {
		return errors.New("vcs/dual: merger provider does not implement ChangeApprover")
	}
	return a.ApproveChange(ctx, repoPath, changeID, headSHA)
}

// WaitMergeable delegates merge readiness polling strictly to the publisher identity.
func (p *DualIdentityProvider) WaitMergeable(ctx context.Context, repoPath, changeID, expectedHeadSHA string, timeout time.Duration) (bool, string, error) {
	w, ok := p.publisher.(MergeReadinessPoller)
	if !ok {
		return false, "", errors.New("vcs/dual: publisher provider does not implement MergeReadinessPoller")
	}
	return w.WaitMergeable(ctx, repoPath, changeID, expectedHeadSHA, timeout)
}

// RebaseChangeWithCAS delegates CAS server-side rebasing strictly to the publisher identity.
func (p *DualIdentityProvider) RebaseChangeWithCAS(ctx context.Context, repoPath, changeID, expectedHeadSHA string) (converge.RebaseResult, error) {
	r, ok := p.publisher.(CASRebaser)
	if !ok {
		return converge.RebaseResult{}, errors.New("vcs/dual: publisher provider does not implement CASRebaser")
	}
	return r.RebaseChangeWithCAS(ctx, repoPath, changeID, expectedHeadSHA)
}

// GetFileAtRef delegates repository blob reads strictly to the publisher identity.
func (p *DualIdentityProvider) GetFileAtRef(ctx context.Context, repoPath, ref, filePath string) ([]byte, error) {
	b, ok := p.publisher.(BlobReader)
	if !ok {
		return nil, errors.New("vcs/dual: publisher provider does not implement BlobReader")
	}
	return b.GetFileAtRef(ctx, repoPath, ref, filePath)
}

// CreateRevertChange delegates revert PR/MR creation strictly to the publisher identity.
func (p *DualIdentityProvider) CreateRevertChange(ctx context.Context, repoPath, commitSHA, targetBranch, reason string) (string, error) {
	r, ok := p.publisher.(RevertCreator)
	if !ok {
		return "", errors.New("vcs/dual: publisher provider does not implement RevertCreator")
	}
	return r.CreateRevertChange(ctx, repoPath, commitSHA, targetBranch, reason)
}

// ListOpenExternalChanges delegates external change discovery strictly to the publisher identity.
func (p *DualIdentityProvider) ListOpenExternalChanges(ctx context.Context, groups []string, authors []string) ([]ExternalChange, error) {
	l, ok := p.publisher.(ExternalChangeLister)
	if !ok {
		return nil, errors.New("vcs/dual: publisher provider does not implement ExternalChangeLister")
	}
	return l.ListOpenExternalChanges(ctx, groups, authors)
}

// HydrateExternalChange delegates external change metadata hydration strictly to the publisher identity.
func (p *DualIdentityProvider) HydrateExternalChange(ctx context.Context, repoPath, changeID string) (ExternalChangeDetails, error) {
	h, ok := p.publisher.(ExternalChangeHydrator)
	if !ok {
		return ExternalChangeDetails{}, errors.New("vcs/dual: publisher provider does not implement ExternalChangeHydrator")
	}
	return h.HydrateExternalChange(ctx, repoPath, changeID)
}
