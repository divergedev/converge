package webhook

import (
	"context"
	"strings"
	"testing"

	"github.com/divergedev/converge/pkg/index"
	"go.temporal.io/api/serviceerror"
	"go.temporal.io/api/workflowservice/v1"
	"go.temporal.io/sdk/converter"
)

type panicOnListWorkflowLister struct{}

func (panicOnListWorkflowLister) ListWorkflow(context.Context, *workflowservice.ListWorkflowExecutionsRequest) (*workflowservice.ListWorkflowExecutionsResponse, error) {
	panic("ListWorkflow should not be called when RunIndex matches")
}

func (panicOnListWorkflowLister) QueryWorkflow(context.Context, string, string, string, ...interface{}) (converter.EncodedValue, error) {
	panic("QueryWorkflow should not be called when RunIndex matches")
}

func TestTemporalWorkflowResolver_PrefersRunIndexOverListWorkflow(t *testing.T) {
	store := index.NewMemoryStore()
	defer func() { _ = store.Close() }()

	for i := 0; i < 120; i++ {
		_ = store.UpsertRun(t.Context(), index.RunRecord{
			WorkflowID: "converge-task-paused-" + string(rune('a'+(i%26))) + "-" + intToStr(i),
			RunID:      "paused-" + intToStr(i),
			RepoPath:   "acme/svc",
			ChangeID:   intToStr(1000 + i),
			State:      "PAUSED",
		})
	}
	wantWF := "converge-task-target"
	if err := store.UpsertRun(t.Context(), index.RunRecord{
		WorkflowID: wantWF,
		RunID:      "target",
		RepoPath:   "acme/svc",
		ChangeID:   "9999",
		State:      "PAUSED",
	}); err != nil {
		t.Fatal(err)
	}

	resolver := NewTemporalWorkflowResolverWithIndex(panicOnListWorkflowLister{}, "default", store)
	got, err := resolver.ResolveWorkflowID(t.Context(), "acme/svc", "9999")
	if err != nil {
		t.Fatalf("ResolveWorkflowID failed: %v", err)
	}
	if got != wantWF {
		t.Fatalf("got workflowID %q, want %q", got, wantWF)
	}
}

type captureQueryWorkflowLister struct {
	lastQuery string
}

func (c *captureQueryWorkflowLister) ListWorkflow(_ context.Context, req *workflowservice.ListWorkflowExecutionsRequest) (*workflowservice.ListWorkflowExecutionsResponse, error) {
	c.lastQuery = req.GetQuery()
	return &workflowservice.ListWorkflowExecutionsResponse{}, nil
}

func (c *captureQueryWorkflowLister) QueryWorkflow(context.Context, string, string, string, ...interface{}) (converter.EncodedValue, error) {
	return nil, nil
}

func TestTemporalWorkflowResolver_SkipsTerminalRowsAndQueriesAdoptWorkflow(t *testing.T) {
	store := index.NewMemoryStore()
	defer func() { _ = store.Close() }()

	if err := store.UpsertRun(t.Context(), index.RunRecord{
		WorkflowID: "wf-merged",
		RunID:      "r-merged",
		RepoPath:   "acme/svc",
		ChangeID:   "77",
		State:      "MERGED",
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertRun(t.Context(), index.RunRecord{
		WorkflowID: "wf-shadow",
		RunID:      "r-shadow",
		RepoPath:   "acme/svc",
		ChangeID:   "77",
		State:      "SHADOW_EVALUATED",
	}); err != nil {
		t.Fatal(err)
	}

	lister := &captureQueryWorkflowLister{}
	resolver := NewTemporalWorkflowResolverWithIndex(lister, "default", store)
	if _, err := resolver.ResolveWorkflowID(t.Context(), "acme/svc", "77"); err == nil {
		t.Fatal("expected error when only terminal/shadow rows exist")
	}
	if !strings.Contains(lister.lastQuery, "'RepoTaskWorkflow'") || !strings.Contains(lister.lastQuery, "'AdoptChangeWorkflow'") {
		t.Fatalf("expected visibility query to include RepoTaskWorkflow and AdoptChangeWorkflow, got %q", lister.lastQuery)
	}

	// Now add an active row for the same repo/change and verify EvictIfNotFound clears cache.
	if err := store.UpsertRun(t.Context(), index.RunRecord{
		WorkflowID: "wf-active",
		RunID:      "r-active",
		RepoPath:   "acme/svc",
		ChangeID:   "77",
		State:      "RUNNING",
	}); err != nil {
		t.Fatal(err)
	}
	got, err := resolver.ResolveWorkflowID(t.Context(), "acme/svc", "77")
	if err != nil || got != "wf-active" {
		t.Fatalf("expected wf-active, got %q err=%v", got, err)
	}
	resolver.EvictIfNotFound("acme/svc", "77", serviceerror.NewNotFound("gone"))
	if _, err := resolver.cache.ResolveWorkflowID(t.Context(), "acme/svc", "77"); err == nil {
		t.Fatal("expected cache entry evicted on NotFound")
	}
}

func intToStr(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
