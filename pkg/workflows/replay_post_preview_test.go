package workflows

import (
	"testing"

	"go.temporal.io/sdk/worker"
)

func TestWorkflowReplayer_RepoTaskPostPreviewV1(t *testing.T) {
	replayer := worker.NewWorkflowReplayer()
	replayer.RegisterWorkflow(RepoTaskWorkflow)
	if err := replayer.ReplayWorkflowHistoryFromJSONFile(nil, "testdata/repo_task_post_preview_v1.history.json"); err != nil {
		t.Fatalf("ReplayWorkflowHistoryFromJSONFile(repo_task_post_preview_v1.history.json) failed: %v", err)
	}
}
