package vcs

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/divergedev/converge/pkg/activities"
)

var _ activities.ChangeBodyUpdater = (*GitLabProvider)(nil)

func TestGitLabProvider_UpdateChangeBody(t *testing.T) {
	var (
		gotMethod string
		gotPath   string
		gotToken  string
		gotBody   map[string]interface{}
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.RawPath
		if gotPath == "" {
			gotPath = r.URL.Path
		}
		gotToken = r.Header.Get("PRIVATE-TOKEN")
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	gl, err := NewGitLabProvider(GitLabConfig{
		BaseURL: srv.URL,
		Token:   "gl-tok",
	})
	if err != nil {
		t.Fatalf("NewGitLabProvider failed: %v", err)
	}

	if err := gl.UpdateChangeBody(t.Context(), "team/app", "", "ignored"); err == nil {
		t.Fatal("expected error when changeID is empty")
	}

	wantDesc := "## Intent\n\nFix unit test\n\n## Proven\n\n- [x] `ci` passed"
	if err := gl.UpdateChangeBody(t.Context(), "team/app", "42", wantDesc); err != nil {
		t.Fatalf("UpdateChangeBody failed: %v", err)
	}
	if gotMethod != http.MethodPut {
		t.Fatalf("got method %s, want PUT", gotMethod)
	}
	if gotPath != "/api/v4/projects/team%2Fapp/merge_requests/42" {
		t.Fatalf("got path %q, want %q", gotPath, "/api/v4/projects/team%2Fapp/merge_requests/42")
	}
	if gotToken != "gl-tok" {
		t.Fatalf("got token %q, want gl-tok", gotToken)
	}
	if gotBody["description"] != wantDesc || len(gotBody) != 1 {
		t.Fatalf("unexpected PUT payload: %+v", gotBody)
	}
}
