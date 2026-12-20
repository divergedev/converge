package vcs

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/inspector"
	"github.com/divergedev/converge/pkg/storage"
)

type stubFullVCS struct {
	name      string
	headSHA   string
	reviews   int
	digestURL string
	retried   bool
	lastRepo  string
	lastCmt   string
}

func (s *stubFullVCS) GetMainHeadSHA(_ context.Context, repoPath string) (string, error) {
	s.lastRepo = repoPath
	return s.headSHA, nil
}

func (s *stubFullVCS) GetLiveMergeState(_ context.Context, repoPath, _ string) (converge.MergeState, error) {
	s.lastRepo = repoPath
	return converge.MergeState{LiveMainHeadSHA: s.headSHA, ChangeHeadSHA: s.headSHA}, nil
}

func (s *stubFullVCS) OpenDraftChange(_ context.Context, repoPath, _, _, _ string) (string, error) {
	s.lastRepo = repoPath
	return s.name + "-1", nil
}

func (s *stubFullVCS) MarkChangeReady(_ context.Context, repoPath, _ string, _ []string) error {
	s.lastRepo = repoPath
	return nil
}

func (s *stubFullVCS) AtomicMerge(_ context.Context, repoPath, _, _ string) error {
	s.lastRepo = repoPath
	return nil
}

func (s *stubFullVCS) PollChangeStatus(_ context.Context, repoPath, _ string) (activities.ChangeStatusResult, error) {
	s.lastRepo = repoPath
	return activities.ChangeStatusResult{CIGreen: true, CIFinished: true}, nil
}

func (s *stubFullVCS) CloseChange(_ context.Context, repoPath, _, _, _ string) error {
	s.lastRepo = repoPath
	return nil
}

func (s *stubFullVCS) CountOpenHumanReviews(_ context.Context, _ string) (int, error) {
	return s.reviews, nil
}

func (s *stubFullVCS) PublishWaveDigest(_ context.Context, _ activities.DigestRequest) (string, error) {
	return s.digestURL, nil
}

func (s *stubFullVCS) RetryTransientCI(_ context.Context, repoPath, _, _ string) (bool, error) {
	s.lastRepo = repoPath
	return s.retried, nil
}

func (s *stubFullVCS) PostChangeComment(_ context.Context, repoPath, _, body string) error {
	s.lastRepo = repoPath
	s.lastCmt = body
	return nil
}

type stubPusher struct {
	sha string
}

func (p stubPusher) ApplyAndPush(_ context.Context, _ inspector.ApplyAndPushRequest) (string, error) {
	return p.sha, nil
}

type stubPolicyLoader struct {
	pol converge.RepoPolicy
}

func (l stubPolicyLoader) ResolveRepoPolicy(_ context.Context, _ string) (converge.RepoPolicy, error) {
	return l.pol, nil
}

func (l stubPolicyLoader) ListTargetRepos(_ context.Context, _ string) ([]string, error) {
	return []string{l.pol.RepoPath}, nil
}

func TestRoutingVCSProviderStagerAndPusher(t *testing.T) {
	ctx := context.Background()
	gh := &stubFullVCS{name: "gh", headSHA: "gh-sha", reviews: 2, digestURL: "https://github.com/d/1", retried: true}
	gl := &stubFullVCS{name: "gl", headSHA: "gl-sha", reviews: 3, digestURL: "https://gitlab.com/d/1", retried: false}
	special := &stubFullVCS{name: "special", headSHA: "sp-sha", reviews: 1}

	router := NewRoutingVCSProvider([]Route[converge.VCSProvider]{
		{Prefix: "github.com/org", Target: gh},
		{Prefix: "github.com/org/special", Target: special},
		{Prefix: "gitlab.com/group", Target: gl},
	}, nil)

	sha, err := router.GetMainHeadSHA(ctx, "github.com/org/svc")
	if err != nil || sha != "gh-sha" {
		t.Fatalf("gh route failed: sha=%q err=%v", sha, err)
	}
	sha, err = router.GetMainHeadSHA(ctx, "github.com/org/special/repo")
	if err != nil || sha != "sp-sha" {
		t.Fatalf("longest prefix route failed: sha=%q err=%v", sha, err)
	}
	sha, err = router.GetMainHeadSHA(ctx, "gitlab.com/group/svc")
	if err != nil || sha != "gl-sha" {
		t.Fatalf("gl route failed: sha=%q err=%v", sha, err)
	}
	if _, err := router.GetMainHeadSHA(ctx, "bitbucket.org/unknown/repo"); err == nil {
		t.Fatal("expected error for unrouted host without fallback")
	}

	reviews, err := router.CountOpenHumanReviews(ctx, "platform")
	if err != nil || reviews != 6 {
		t.Fatalf("expected aggregated reviews=6, got %d err=%v", reviews, err)
	}
	retried, err := router.RetryTransientCI(ctx, "github.com/org/svc", "12", "gh-sha")
	if err != nil || !retried {
		t.Fatalf("expected retried=true, got %v err=%v", retried, err)
	}
	if err := router.PostChangeComment(ctx, "github.com/org/special/repo", "9", "LGTM"); err != nil || special.lastCmt != "LGTM" {
		t.Fatalf("PostChangeComment route failed: cmt=%q err=%v", special.lastCmt, err)
	}
	digestURL, err := router.PublishWaveDigest(ctx, activities.DigestRequest{
		Failures: []activities.WaveFailureItem{{RepoPath: "gitlab.com/group/svc"}},
	})
	if err != nil || digestURL != "https://gitlab.com/d/1" {
		t.Fatalf("unexpected digest URL %q err=%v", digestURL, err)
	}

	stager := RoutingArchiveStager([]Route[storage.TarballStager]{
		{Prefix: "github.com/org", Target: func(_ context.Context, _, _, _ string) ([]byte, error) { return []byte("gh-tar"), nil }},
	}, func(_ context.Context, _, _, _ string) ([]byte, error) { return []byte("fallback-tar"), nil })
	if b, err := stager(ctx, "r1", "github.com/org/app", "sha"); err != nil || string(b) != "gh-tar" {
		t.Fatalf("stager route failed: %q err=%v", string(b), err)
	}
	if b, err := stager(ctx, "r1", "gitlab.com/other/app", "sha"); err != nil || string(b) != "fallback-tar" {
		t.Fatalf("stager fallback failed: %q err=%v", string(b), err)
	}

	pusher := NewRoutingBranchPusher([]Route[inspector.BranchPusher]{
		{Prefix: "gitlab.com/group", Target: stubPusher{sha: "pushed-gl"}},
	}, stubPusher{sha: "pushed-default"})
	if psha, err := pusher.ApplyAndPush(ctx, inspector.ApplyAndPushRequest{RepoPath: "gitlab.com/group/svc"}); err != nil || psha != "pushed-gl" {
		t.Fatalf("pusher route failed: %q err=%v", psha, err)
	}
}

func TestGitHubCodeownersAuditorAndPolicyLoader(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/repos/org/strict/contents/.github/CODEOWNERS":
			_ = json.NewEncoder(w).Encode(map[string]string{"name": "CODEOWNERS"})
		case r.URL.Path == "/repos/org/strict/branches/main/protection":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"required_pull_request_reviews": map[string]any{
					"require_code_owner_reviews":     true,
					"required_approving_review_count": 1,
				},
			})
		case strings.HasPrefix(r.URL.Path, "/repos/org/open/contents/"):
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"Not Found"}`))
		case r.URL.Path == "/repos/org/open/branches/main/protection":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"Branch not protected"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	auditor, err := NewGitHubCodeownersAuditor(GitHubCodeownersConfig{BaseURL: srv.URL, Token: "tok", DefaultBranch: "main"})
	if err != nil {
		t.Fatal(err)
	}
	resStrict, err := auditor.AuditRepo(ctx, "org/strict")
	if err != nil || !resStrict.CodeownersPresent || !resStrict.CodeOwnerApprovalReq || resStrict.EligibleForAutoMerge {
		t.Fatalf("unexpected strict audit: %+v err=%v", resStrict, err)
	}

	loader := &AuditingPolicyLoader{
		Inner:   stubPolicyLoader{pol: converge.RepoPolicy{RepoPath: "org/strict", AllowAutoMerge: true, AllowLLMAutoMerge: true}},
		Auditor: auditor,
	}
	pol, err := loader.ResolveRepoPolicy(ctx, "org/strict")
	if err != nil || pol.AllowAutoMerge || pol.AllowLLMAutoMerge {
		t.Fatalf("expected AuditingPolicyLoader to downgrade auto-merge on GitHub CODEOWNERS: %+v err=%v", pol, err)
	}

	resOpen, err := auditor.AuditRepo(ctx, "org/open")
	if err != nil || !resOpen.EligibleForAutoMerge {
		t.Fatalf("expected org/open eligible for auto-merge: %+v err=%v", resOpen, err)
	}
}

func TestGitHubNotePosterAndJanitorAndCIAndRebase(t *testing.T) {
	ctx := context.Background()
	var commentPosted, rerunCalled, updateBranchCalled, closedPR bool
	oldCreated := time.Now().UTC().Add(-48 * time.Hour).Format(time.RFC3339)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/repos/org/app/issues/42/comments":
			commentPosted = true
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":1}`))
		case r.Method == http.MethodGet && r.URL.Path == "/repos/org/app/pulls":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"number":     99,
					"draft":      true,
					"created_at": oldCreated,
					"head":       map[string]string{"ref": "converge/orphan-1", "sha": "abc"},
					"labels":     []map[string]string{{"name": "converge-review"}},
				},
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/org/app/pulls/99":
			closedPR = true
			_, _ = w.Write([]byte(`{"number":99,"state":"closed"}`))
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/repos/org/app/git/refs/heads/"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPut && r.URL.Path == "/repos/org/app/pulls/42/update-branch":
			updateBranchCalled = true
			_, _ = w.Write([]byte(`{"message":"Updating"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/repos/org/app/pulls/42":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"head": map[string]string{"sha": "sha-42"},
				"user": map[string]string{"login": "bot"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/org/app/commits/sha-42/status":
			_ = json.NewEncoder(w).Encode(map[string]any{"state": "failure"})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/org/app/actions/runs":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"workflow_runs": []map[string]any{
					{"id": 777, "status": "completed", "conclusion": "failure", "run_attempt": 1},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/org/app/actions/runs/777/rerun-failed-jobs":
			rerunCalled = true
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	var poster ChangeNotePoster
	ghPoster, err := NewGitHubNotePoster(srv.URL, "tok", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	poster = ghPoster
	if err := poster.PostAuditReceipt(ctx, activities.AuditRecord{
		Outcome:    "ESCALATED",
		ChangeID:   "42",
		ReasonCode: "VERIFY_FAILED",
		Order:      converge.WorkOrder{RunID: "run-42"},
		Proof:      converge.ProofBundle{RepoPath: "org/app", HeadSHA: "sha-42"},
	}); err != nil || !commentPosted {
		t.Fatalf("GitHubNotePoster failed: posted=%v err=%v", commentPosted, err)
	}

	gh, err := NewGitHubProvider(GitHubConfig{BaseURL: srv.URL, Token: "tok"})
	if err != nil {
		t.Fatal(err)
	}

	sweepRes, err := gh.SweepOrphanDrafts(ctx, activities.JanitorSweepRequest{
		MaxAge:       24 * time.Hour,
		RepoPrefixes: []string{"org/app"},
	})
	if err != nil || sweepRes.Cleaned != 1 || !closedPR {
		t.Fatalf("SweepOrphanDrafts failed: %+v closed=%v err=%v", sweepRes, closedPR, err)
	}

	reb, err := gh.RebaseBranch(ctx, "org/app", "42")
	if err != nil || !reb.Rebased || !updateBranchCalled || reb.NewHeadSHA != "sha-42" {
		t.Fatalf("RebaseBranch failed: %+v updated=%v err=%v", reb, updateBranchCalled, err)
	}

	retried, err := gh.RetryTransientCI(ctx, "org/app", "42", "sha-42")
	if err != nil || !retried || !rerunCalled {
		t.Fatalf("RetryTransientCI failed: retried=%v rerun=%v err=%v", retried, rerunCalled, err)
	}
}

func TestVCSSecurityHardening_RoutingHostStripTraversalRedirectsAndCommitStatus(t *testing.T) {
	// 1. NewRateLimitedHTTPClient refuses HTTP redirects.
	hc := NewRateLimitedHTTPClient(10*time.Second, HTTPTransportConfig{})
	if err := hc.CheckRedirect(&http.Request{}, []*http.Request{{}}); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("expected NewRateLimitedHTTPClient CheckRedirect to return http.ErrUseLastResponse, got %v", err)
	}

	// 2. Case-insensitive RoutingVCSProvider prefix matching.
	ghStub := &stubFullVCS{name: "gh", headSHA: "gh-sha"}
	glStub := &stubFullVCS{name: "gl", headSHA: "gl-sha"}
	router := NewRoutingVCSProvider([]Route[converge.VCSProvider]{
		{Prefix: "github.com/Org/", Target: ghStub},
	}, glStub)
	if _, err := router.GetMainHeadSHA(context.Background(), "GitHub.com/org/svc"); err != nil {
		t.Fatal(err)
	}
	if ghStub.lastRepo != "GitHub.com/org/svc" {
		t.Fatalf("expected case-insensitive route to ghStub, got %q", ghStub.lastRepo)
	}

	// 3. GitHubProvider strips github.com/ host prefix, rejects traversal/queries in repoPath/changeID,
	// and refuses RetryTransientCI when /commits/{sha}/status lists an external failing context.
	var seenPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPath = r.URL.Path
		switch r.URL.Path {
		case "/repos/org/app/commits/sha-ext/status":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"state":    "failure",
				"statuses": []map[string]any{{"context": "ci/external", "state": "failure"}},
			})
		case "/repos/org/app/pulls/42":
			_ = json.NewEncoder(w).Encode(map[string]any{"head": map[string]string{"sha": "sha-ext"}})
		case "/repos/org/app/pulls/42/update-branch":
			_, _ = w.Write([]byte(`{"message":"Updating"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	gh, err := NewGitHubProvider(GitHubConfig{BaseURL: srv.URL, Token: "tok"})
	if err != nil {
		t.Fatal(err)
	}

	// Reject traversal and query injection in repoPath / changeID.
	if _, err := gh.RebaseBranch(context.Background(), "../evil/repo", "42"); err == nil {
		t.Fatal("expected traversal repoPath rejected")
	}
	if _, err := gh.RebaseBranch(context.Background(), "org/app?foo=bar", "42"); err == nil {
		t.Fatal("expected query repoPath rejected")
	}
	if _, err := gh.RebaseBranch(context.Background(), "org/app", "42/../../evil"); err == nil {
		t.Fatal("expected invalid changeID rejected")
	}

	// Host stripping (github.com/org/app -> /repos/org/app/pulls/42...) + external /commits/{sha}/status failure returns false.
	if _, err := gh.RebaseBranch(context.Background(), "github.com/org/app", "42"); err != nil {
		t.Fatalf("expected github.com host prefix stripped cleanly, got %v", err)
	}
	if !strings.HasPrefix(seenPath, "/repos/org/app/pulls/42") {
		t.Fatalf("expected stripped repo path /repos/org/app/pulls/42..., got %q", seenPath)
	}
	retried, err := gh.RetryTransientCI(context.Background(), "github.com/org/app", "42", "sha-ext")
	if err != nil || retried {
		t.Fatalf("expected RetryTransientCI=false on failing external commit status, got retried=%v err=%v", retried, err)
	}
}
