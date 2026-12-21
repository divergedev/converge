package webhook

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"go.temporal.io/api/serviceerror"
	"go.temporal.io/api/workflowservice/v1"
	sdkclient "go.temporal.io/sdk/client"
	"go.temporal.io/sdk/converter"

	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/index"
	"github.com/divergedev/converge/pkg/workflows"
)

var activeWorkflowStates = []string{
	"QUEUED",
	"PENDING",
	"PLANNING",
	"RUNNING",
	"BUILDING",
	"VERIFYING",
	"REVIEWING",
	"WAITING_APPROVAL",
	"PAUSED",
	"ESCALATED",
	"DEFERRED",
}

func isTerminalWorkflowState(state string) bool {
	switch strings.ToUpper(strings.TrimSpace(state)) {
	case "MERGED", "COMPLETED", "DONE", "FAILED", "ABORTED", "CANCELLED", "CANCELED", "SHADOW_EVALUATED":
		return true
	default:
		return false
	}
}

// MemoryWorkflowResolver maintains a thread-safe in-memory index mapping
// (repoPath, changeID) pairs to active Temporal workflow IDs.
type MemoryWorkflowResolver struct {
	mu       sync.RWMutex
	bindings map[string]string
}

// NewMemoryWorkflowResolver constructs an empty MemoryWorkflowResolver.
func NewMemoryWorkflowResolver() *MemoryWorkflowResolver {
	return &MemoryWorkflowResolver{
		bindings: make(map[string]string),
	}
}

// Bind records a mapping from (repoPath, changeID) to workflowID.
func (r *MemoryWorkflowResolver) Bind(repoPath, changeID, workflowID string) {
	k := bindingKey(repoPath, changeID)
	wf := strings.TrimSpace(workflowID)
	if r == nil || k == "" || wf == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.bindings[k] = wf
}

// Unbind removes any stored workflow mapping for (repoPath, changeID).
func (r *MemoryWorkflowResolver) Unbind(repoPath, changeID string) {
	k := bindingKey(repoPath, changeID)
	if r == nil || k == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.bindings, k)
}

// ResolveWorkflowID returns the bound workflow ID for (repoPath, changeID).
func (r *MemoryWorkflowResolver) ResolveWorkflowID(_ context.Context, repoPath, changeID string) (string, error) {
	k := bindingKey(repoPath, changeID)
	if r == nil || k == "" {
		return "", fmt.Errorf("workflow binding not found for %q #%q", repoPath, changeID)
	}
	r.mu.RLock()
	wf, ok := r.bindings[k]
	r.mu.RUnlock()
	if !ok {
		return "", fmt.Errorf("workflow binding not found for %q #%q", repoPath, changeID)
	}
	return wf, nil
}

// TemporalWorkflowLister captures the Temporal client operations needed to look up running
// workflows on cache miss across stateless worker replicas.
type TemporalWorkflowLister interface {
	ListWorkflow(ctx context.Context, request *workflowservice.ListWorkflowExecutionsRequest) (*workflowservice.ListWorkflowExecutionsResponse, error)
	QueryWorkflow(ctx context.Context, workflowID string, runID string, queryType string, args ...interface{}) (converter.EncodedValue, error)
}

var _ TemporalWorkflowLister = (sdkclient.Client)(nil)

// TemporalWorkflowResolver combines an in-memory binding cache with Temporal Visibility
// lookup + workflow query fallback so any worker replica can route incoming webhooks.
type TemporalWorkflowResolver struct {
	cache     *MemoryWorkflowResolver
	lister    TemporalWorkflowLister
	runIndex  index.RunIndex
	namespace string
}

// NewTemporalWorkflowResolver constructs a multi-replica resolver backed by Temporal Visibility.
func NewTemporalWorkflowResolver(lister TemporalWorkflowLister, namespace string) *TemporalWorkflowResolver {
	return NewTemporalWorkflowResolverWithIndex(lister, namespace, nil)
}

// NewTemporalWorkflowResolverWithIndex constructs a multi-replica resolver that checks RunIndex
// before falling back to Temporal Visibility listing.
func NewTemporalWorkflowResolverWithIndex(lister TemporalWorkflowLister, namespace string, idx index.RunIndex) *TemporalWorkflowResolver {
	ns := strings.TrimSpace(namespace)
	if ns == "" {
		ns = sdkclient.DefaultNamespace
	}
	return &TemporalWorkflowResolver{
		cache:     NewMemoryWorkflowResolver(),
		lister:    lister,
		runIndex:  idx,
		namespace: ns,
	}
}

// SetRunIndex configures an optional RunIndex for O(1) indexed webhook resolution.
func (r *TemporalWorkflowResolver) SetRunIndex(idx index.RunIndex) {
	if r == nil {
		return
	}
	r.runIndex = idx
}

// Bind stores a local (repoPath, changeID) -> workflowID mapping in the warm cache.
func (r *TemporalWorkflowResolver) Bind(repoPath, changeID, workflowID string) {
	if r == nil {
		return
	}
	r.cache.Bind(repoPath, changeID, workflowID)
}

// Unbind removes a (repoPath, changeID) entry from the local cache.
func (r *TemporalWorkflowResolver) Unbind(repoPath, changeID string) {
	if r == nil {
		return
	}
	r.cache.Unbind(repoPath, changeID)
}

// Evict removes a stale cached (repoPath, changeID) binding.
func (r *TemporalWorkflowResolver) Evict(repoPath, changeID string) {
	r.Unbind(repoPath, changeID)
}

// EvictIfNotFound removes a cached binding when err indicates the Temporal workflow execution is gone.
func (r *TemporalWorkflowResolver) EvictIfNotFound(repoPath, changeID string, err error) {
	if r == nil || err == nil {
		return
	}
	var notFound *serviceerror.NotFound
	if errors.As(err, &notFound) {
		r.cache.Unbind(repoPath, changeID)
	}
}

// ResolveWorkflowID checks the local cache first and falls back to RunIndex and then
// listing & querying running workflows in Temporal on cache miss.
func (r *TemporalWorkflowResolver) ResolveWorkflowID(ctx context.Context, repoPath, changeID string) (string, error) {
	if r == nil {
		return "", fmt.Errorf("workflow binding not found for %q #%q", repoPath, changeID)
	}
	if wfID, err := r.cache.ResolveWorkflowID(ctx, repoPath, changeID); err == nil {
		return wfID, nil
	}
	wantRepo := strings.TrimSpace(repoPath)
	wantChange := strings.TrimSpace(changeID)
	if r.runIndex != nil && wantRepo != "" && wantChange != "" {
		page, err := r.runIndex.ListRuns(ctx, auth.ReadScope{GlobalRead: true}, index.ListRunsFilter{
			RepoPath: wantRepo,
			ChangeID: wantChange,
			States:   activeWorkflowStates,
			PageSize: 20,
		})
		if err == nil {
			for _, rec := range page.Runs {
				if isTerminalWorkflowState(rec.State) {
					continue
				}
				if strings.TrimSpace(rec.ChangeID) == wantChange && strings.TrimSpace(rec.WorkflowID) != "" {
					wfID := strings.TrimSpace(rec.WorkflowID)
					r.cache.Bind(wantRepo, wantChange, wfID)
					return wfID, nil
				}
			}
		}
	}
	if r.lister == nil {
		return "", fmt.Errorf("workflow binding not found for %q #%q", repoPath, changeID)
	}

	resp, err := r.lister.ListWorkflow(ctx, &workflowservice.ListWorkflowExecutionsRequest{
		Namespace: r.namespace,
		PageSize:  100,
		Query:     "WorkflowType IN ('RepoTaskWorkflow', 'AdoptChangeWorkflow') AND ExecutionStatus = 'Running'",
	})
	if err != nil {
		return "", fmt.Errorf("list running workflows: %w", err)
	}

	matchedWFID := ""

	for _, info := range resp.GetExecutions() {
		exec := info.GetExecution()
		wfID := strings.TrimSpace(exec.GetWorkflowId())
		if wfID == "" {
			continue
		}
		enc, err := r.lister.QueryWorkflow(ctx, wfID, exec.GetRunId(), workflows.QueryTaskState)
		if err != nil {
			continue
		}
		var snap workflows.TaskStateSnapshot
		if err := enc.Get(&snap); err != nil {
			continue
		}
		if snap.RepoPath != "" && snap.ChangeID != "" {
			r.cache.Bind(snap.RepoPath, snap.ChangeID, wfID)
		}
		if matchedWFID == "" &&
			strings.EqualFold(strings.TrimSpace(snap.RepoPath), wantRepo) &&
			strings.TrimSpace(snap.ChangeID) == wantChange {
			matchedWFID = wfID
		}
	}

	if matchedWFID != "" {
		return matchedWFID, nil
	}
	return "", fmt.Errorf("workflow binding not found for %q #%q", repoPath, changeID)
}

func bindingKey(repoPath, changeID string) string {
	repo := strings.TrimSpace(repoPath)
	chg := strings.TrimSpace(changeID)
	if repo == "" || chg == "" {
		return ""
	}
	return repo + "\x00" + chg
}
