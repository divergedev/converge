package webhook

import (
	"context"
	"testing"

	"github.com/divergedev/converge/pkg/index"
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
