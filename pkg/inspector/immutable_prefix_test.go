package inspector

import (
	"context"
	"strings"
	"testing"

	"github.com/divergedev/converge/pkg/activities"
	"go.temporal.io/sdk/temporal"
)

type staticFetcher struct{ data []byte }

func (f staticFetcher) FetchPatch(_ context.Context, _ string, _ int64) ([]byte, error) {
	return f.data, nil
}

type noopPusher struct{ called bool }

func (p *noopPusher) ApplyAndPush(_ context.Context, _ ApplyAndPushRequest) (string, error) {
	p.called = true
	return "head-sha", nil
}

func TestPatchInspector_ImmutablePrefixesArbitraryDepth(t *testing.T) {
	deepPatch := `diff --git a/.factory-context/proto/org/v1/nested/service.proto b/.factory-context/proto/org/v1/nested/service.proto
new file mode 100644
--- /dev/null
+++ b/.factory-context/proto/org/v1/nested/service.proto
@@ -0,0 +1 @@
+syntax = "proto3";
`
	pusher := &noopPusher{}
	insp := &PatchInspector{
		Fetcher:           staticFetcher{data: []byte(deepPatch)},
		Pusher:            pusher,
		ImmutablePrefixes: []string{".factory-context/"},
	}
	res, err := insp.InspectAndPush(context.Background(), activities.DiffInspectAndPushRequest{
		RunID:    "run-deep",
		RepoPath: "org/svc",
		PatchURI: "mem://patch",
	})
	if err == nil {
		t.Fatal("expected ERR_POLICY rejection for 5-level nested immutable context file")
	}
	var appErr *temporal.ApplicationError
	if !strings.Contains(err.Error(), "immutable_prefix:.factory-context/proto/org/v1/nested/service.proto") {
		t.Fatalf("unexpected error: %v (%T)", err, appErr)
	}
	if pusher.called {
		t.Fatal("pusher must not be invoked when immutable prefix is modified")
	}
	if !res.TouchedProtectedPaths {
		t.Fatal("expected TouchedProtectedPaths to be true")
	}
}
