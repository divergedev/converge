package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/workflows"
)

const defaultMaxBodyBytes int64 = 1 << 20

// WorkflowSignaler delivers external webhook events as asynchronous Temporal workflow signals.
type WorkflowSignaler interface {
	SignalWorkflow(ctx context.Context, workflowID, runID, signalName string, arg interface{}) error
}

// WorkflowResolver maps a repository path and VCS change identifier to a running Temporal workflow ID.
type WorkflowResolver interface {
	ResolveWorkflowID(ctx context.Context, repoPath, changeID string) (string, error)
}

// RouterConfig configures webhook verification secrets, request limits, and Temporal dispatch targets.
type RouterConfig struct {
	GitHubSecret   string
	GitLabSecret   string
	ConvergeSecret string
	MaxBodyBytes       int64
	Signaler           WorkflowSignaler
	Resolver           WorkflowResolver
	OnChangeTerminated func(ctx context.Context, repoPath, changeID, action string) error
	OnCIFailed         func(ctx context.Context, repoPath, changeID, headSHA, diagnostic string) error
}

// Router verifies signed webhooks from VCS providers and internal judges and routes them
// into Temporal workflow signals.
type Router struct {
	cfg RouterConfig
	mux *http.ServeMux
}

// NewRouter constructs a Router wired to /healthz, /webhooks/github, /webhooks/gitlab,
// and /webhooks/converge.
func NewRouter(cfg RouterConfig) *Router {
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = defaultMaxBodyBytes
	}
	r := &Router{
		cfg: cfg,
		mux: http.NewServeMux(),
	}
	r.mux.HandleFunc("/healthz", r.handleHealthz)
	r.mux.HandleFunc("/webhooks/github", r.handleGitHub)
	r.mux.HandleFunc("/webhooks/gitlab", r.handleGitLab)
	r.mux.HandleFunc("/webhooks/converge", r.handleConverge)
	return r
}

// ServeHTTP implements http.Handler.
func (r *Router) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mux.ServeHTTP(w, req)
}

func (r *Router) handleHealthz(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (r *Router) readBoundedBody(w http.ResponseWriter, req *http.Request) ([]byte, bool) {
	if req.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return nil, false
	}
	req.Body = http.MaxBytesReader(w, req.Body, r.cfg.MaxBodyBytes)
	body, err := io.ReadAll(req.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return nil, false
		}
		http.Error(w, "failed to read request body", http.StatusBadRequest)
		return nil, false
	}
	return body, true
}

func (r *Router) resolveWorkflow(ctx context.Context, req *http.Request, repoPath, changeID string) (string, error) {
	if r.cfg.Resolver != nil && repoPath != "" && changeID != "" {
		if wfID, err := r.cfg.Resolver.ResolveWorkflowID(ctx, repoPath, changeID); err != nil {
			return "", err
		} else if wfID != "" {
			return wfID, nil
		}
	}
	if wfID := strings.TrimSpace(req.Header.Get("X-Converge-Workflow-ID")); wfID != "" {
		return wfID, nil
	}
	return "", errors.New("unable to resolve target workflow ID")
}

func (r *Router) dispatchSignal(w http.ResponseWriter, req *http.Request, wfID, signalName string, payload interface{}) {
	if r.cfg.Signaler == nil {
		http.Error(w, "workflow signaler not configured", http.StatusServiceUnavailable)
		return
	}
	if err := r.cfg.Signaler.SignalWorkflow(req.Context(), wfID, "", signalName, payload); err != nil {
		http.Error(w, "failed to signal workflow", http.StatusBadGateway)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{
		"status":     "dispatched",
		"workflowId": wfID,
		"signal":     signalName,
	})
}

func (r *Router) handleGitHub(w http.ResponseWriter, req *http.Request) {
	body, ok := r.readBoundedBody(w, req)
	if !ok {
		return
	}
	if !verifyHMACSHA256(r.cfg.GitHubSecret, body, req.Header.Get("X-Hub-Signature-256")) {
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}

	event := req.Header.Get("X-GitHub-Event")
	switch event {
	case "check_suite":
		var p struct {
			Action     string `json:"action"`
			Repository struct {
				FullName string `json:"full_name"`
			} `json:"repository"`
			CheckSuite struct {
				Conclusion   string `json:"conclusion"`
				HeadSHA      string `json:"head_sha"`
				PullRequests []struct {
					Number int64 `json:"number"`
				} `json:"pull_requests"`
			} `json:"check_suite"`
		}
		if err := json.Unmarshal(body, &p); err != nil {
			http.Error(w, "invalid github check_suite payload", http.StatusBadRequest)
			return
		}
		if p.Action != "completed" {
			writeJSON(w, http.StatusAccepted, map[string]string{"status": "ignored"})
			return
		}
		var changeID string
		if len(p.CheckSuite.PullRequests) > 0 {
			changeID = strconv.FormatInt(p.CheckSuite.PullRequests[0].Number, 10)
		}
		wfID, err := r.resolveWorkflow(req.Context(), req, p.Repository.FullName, changeID)
		if err != nil {
			if p.CheckSuite.Conclusion != "success" && r.cfg.OnCIFailed != nil && p.Repository.FullName != "" && changeID != "" {
				if invErr := r.cfg.OnCIFailed(req.Context(), p.Repository.FullName, changeID, p.CheckSuite.HeadSHA, p.CheckSuite.Conclusion); invErr != nil {
					http.Error(w, "failed to process ci failure", http.StatusBadGateway)
					return
				}
				writeJSON(w, http.StatusAccepted, map[string]string{"status": "invalidated"})
				return
			}
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		sig := workflows.CIResultSignal{
			HeadSHA:    p.CheckSuite.HeadSHA,
			SourceSHA:  p.CheckSuite.HeadSHA,
			Passed:     p.CheckSuite.Conclusion == "success",
			Diagnostic: p.CheckSuite.Conclusion,
		}
		if p.CheckSuite.Conclusion != "success" && r.cfg.OnCIFailed != nil && p.Repository.FullName != "" && changeID != "" {
			if r.cfg.Signaler == nil {
				http.Error(w, "workflow signaler not configured", http.StatusServiceUnavailable)
				return
			}
			if sigErr := r.cfg.Signaler.SignalWorkflow(req.Context(), wfID, "", workflows.SignalCIResult, sig); sigErr != nil {
				if invErr := r.cfg.OnCIFailed(req.Context(), p.Repository.FullName, changeID, p.CheckSuite.HeadSHA, p.CheckSuite.Conclusion); invErr != nil {
					http.Error(w, "failed to signal workflow or invalidate verification", http.StatusBadGateway)
					return
				}
				writeJSON(w, http.StatusAccepted, map[string]string{"status": "invalidated"})
				return
			}
			writeJSON(w, http.StatusAccepted, map[string]string{
				"status":     "dispatched",
				"workflowId": wfID,
				"signal":     workflows.SignalCIResult,
			})
			return
		}
		r.dispatchSignal(w, req, wfID, workflows.SignalCIResult, sig)

	case "pull_request_review":
		var p struct {
			Action     string `json:"action"`
			Repository struct {
				FullName string `json:"full_name"`
			} `json:"repository"`
			PullRequest struct {
				Number int64 `json:"number"`
				User   struct {
					Login string `json:"login"`
				} `json:"user"`
			} `json:"pull_request"`
			Review struct {
				State    string `json:"state"`
				CommitID string `json:"commit_id"`
				User     struct {
					Login string `json:"login"`
				} `json:"user"`
			} `json:"review"`
		}
		if err := json.Unmarshal(body, &p); err != nil {
			http.Error(w, "invalid github pull_request_review payload", http.StatusBadRequest)
			return
		}
		if p.Action != "submitted" {
			writeJSON(w, http.StatusAccepted, map[string]string{"status": "ignored"})
			return
		}
		wfID, err := r.resolveWorkflow(req.Context(), req, p.Repository.FullName, strconv.FormatInt(p.PullRequest.Number, 10))
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		verdict := converge.VerdictNone
		switch strings.ToLower(p.Review.State) {
		case "approved":
			verdict = converge.VerdictApproved
		case "changes_requested":
			verdict = converge.VerdictChangesRequested
		}
		sig := workflows.ReviewVerdictSignal{
			Decision: converge.ReviewDecision{
				Verdict:       verdict,
				ApprovedSHA:   p.Review.CommitID,
				AuthorActor:   p.PullRequest.User.Login,
				ApproverActor: p.Review.User.Login,
			},
			PreserveConfidence: true,
		}
		r.dispatchSignal(w, req, wfID, workflows.SignalReviewVerdict, sig)

	default:
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "ignored"})
	}
}

func (r *Router) handleGitLab(w http.ResponseWriter, req *http.Request) {
	body, ok := r.readBoundedBody(w, req)
	if !ok {
		return
	}
	if !verifySharedToken(r.cfg.GitLabSecret, req.Header.Get("X-Gitlab-Token")) {
		http.Error(w, "invalid token", http.StatusUnauthorized)
		return
	}

	var envelope struct {
		ObjectKind string `json:"object_kind"`
		Project    struct {
			PathWithNamespace string `json:"path_with_namespace"`
		} `json:"project"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		http.Error(w, "invalid gitlab payload", http.StatusBadRequest)
		return
	}

	switch envelope.ObjectKind {
	case "pipeline":
		var p struct {
			ObjectAttributes struct {
				Status string `json:"status"`
				SHA    string `json:"sha"`
			} `json:"object_attributes"`
			MergeRequest struct {
				IID int64 `json:"iid"`
			} `json:"merge_request"`
		}
		if err := json.Unmarshal(body, &p); err != nil {
			http.Error(w, "invalid pipeline payload", http.StatusBadRequest)
			return
		}
		status := strings.ToLower(p.ObjectAttributes.Status)
		if status != "success" && status != "failed" {
			writeJSON(w, http.StatusAccepted, map[string]string{"status": "ignored"})
			return
		}
		changeID := ""
		if p.MergeRequest.IID > 0 {
			changeID = strconv.FormatInt(p.MergeRequest.IID, 10)
		}
		wfID, err := r.resolveWorkflow(req.Context(), req, envelope.Project.PathWithNamespace, changeID)
		if err != nil {
			if status == "failed" && r.cfg.OnCIFailed != nil && envelope.Project.PathWithNamespace != "" && changeID != "" {
				if invErr := r.cfg.OnCIFailed(req.Context(), envelope.Project.PathWithNamespace, changeID, p.ObjectAttributes.SHA, status); invErr != nil {
					http.Error(w, "failed to process ci failure", http.StatusBadGateway)
					return
				}
				writeJSON(w, http.StatusAccepted, map[string]string{"status": "invalidated"})
				return
			}
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		sig := workflows.CIResultSignal{
			HeadSHA:    p.ObjectAttributes.SHA,
			SourceSHA:  p.ObjectAttributes.SHA,
			Passed:     status == "success",
			Diagnostic: status,
		}
		if status == "failed" && r.cfg.OnCIFailed != nil && envelope.Project.PathWithNamespace != "" && changeID != "" {
			if r.cfg.Signaler == nil {
				http.Error(w, "workflow signaler not configured", http.StatusServiceUnavailable)
				return
			}
			if sigErr := r.cfg.Signaler.SignalWorkflow(req.Context(), wfID, "", workflows.SignalCIResult, sig); sigErr != nil {
				if invErr := r.cfg.OnCIFailed(req.Context(), envelope.Project.PathWithNamespace, changeID, p.ObjectAttributes.SHA, status); invErr != nil {
					http.Error(w, "failed to signal workflow or invalidate verification", http.StatusBadGateway)
					return
				}
				writeJSON(w, http.StatusAccepted, map[string]string{"status": "invalidated"})
				return
			}
			writeJSON(w, http.StatusAccepted, map[string]string{
				"status":     "dispatched",
				"workflowId": wfID,
				"signal":     workflows.SignalCIResult,
			})
			return
		}
		r.dispatchSignal(w, req, wfID, workflows.SignalCIResult, sig)

	case "merge_request":
		var p struct {
			User struct {
				Username string `json:"username"`
			} `json:"user"`
			Author struct {
				Username string `json:"username"`
			} `json:"author"`
			ObjectAttributes struct {
				IID      int64  `json:"iid"`
				Action   string `json:"action"`
				AuthorID int64  `json:"author_id"`
				Author   struct {
					Username string `json:"username"`
				} `json:"author"`
				LastCommit struct {
					ID string `json:"id"`
				} `json:"last_commit"`
			} `json:"object_attributes"`
		}
		if err := json.Unmarshal(body, &p); err != nil {
			http.Error(w, "invalid merge_request payload", http.StatusBadRequest)
			return
		}
		repoPath := envelope.Project.PathWithNamespace
		changeID := strconv.FormatInt(p.ObjectAttributes.IID, 10)
		action := strings.ToLower(strings.TrimSpace(p.ObjectAttributes.Action))
		if action == "merge" {
			if r.cfg.OnChangeTerminated != nil {
				if err := r.cfg.OnChangeTerminated(req.Context(), repoPath, changeID, "merge"); err != nil {
					http.Error(w, "failed to process change termination", http.StatusBadGateway)
					return
				}
			}
			writeJSON(w, http.StatusAccepted, map[string]string{"status": "accepted"})
			return
		}
		var termErr error
		if action == "close" && r.cfg.OnChangeTerminated != nil {
			termErr = r.cfg.OnChangeTerminated(req.Context(), repoPath, changeID, "close")
		}
		wfID, err := r.resolveWorkflow(req.Context(), req, repoPath, changeID)
		if err != nil {
			if action == "close" && r.cfg.OnChangeTerminated != nil {
				if termErr != nil {
					http.Error(w, "failed to process change termination", http.StatusBadGateway)
					return
				}
				writeJSON(w, http.StatusAccepted, map[string]string{"status": "accepted"})
				return
			}
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		authorActor := strings.TrimSpace(p.ObjectAttributes.Author.Username)
		if authorActor == "" {
			authorActor = strings.TrimSpace(p.Author.Username)
		}
		if authorActor == "" && p.ObjectAttributes.AuthorID > 0 {
			authorActor = fmt.Sprintf("user:%d", p.ObjectAttributes.AuthorID)
		}
		switch action {
		case "approved":
			sig := workflows.ReviewVerdictSignal{
				Decision: converge.ReviewDecision{
					Verdict:         converge.VerdictApproved,
					ApprovedSHA:     p.ObjectAttributes.LastCommit.ID,
					AuthorActor:     authorActor,
					ApproverActor:   p.User.Username,
					MergeConfidence: 0,
				},
				PreserveConfidence: true,
			}
			r.dispatchSignal(w, req, wfID, workflows.SignalReviewVerdict, sig)
		case "unapproved":
			sig := workflows.ReviewVerdictSignal{
				Decision: converge.ReviewDecision{
					Verdict:         converge.VerdictChangesRequested,
					ApprovedSHA:     p.ObjectAttributes.LastCommit.ID,
					AuthorActor:     authorActor,
					ApproverActor:   p.User.Username,
					MergeConfidence: 0,
				},
				PreserveConfidence: true,
			}
			r.dispatchSignal(w, req, wfID, workflows.SignalReviewVerdict, sig)
		case "close":
			sig := workflows.AbortSignal{
				Reason: "merge_request_closed",
				Actor:  p.User.Username,
			}
			if r.cfg.Signaler == nil {
				http.Error(w, "workflow signaler not configured", http.StatusServiceUnavailable)
				return
			}
			if err := r.cfg.Signaler.SignalWorkflow(req.Context(), wfID, "", workflows.SignalAbort, sig); err != nil {
				http.Error(w, "failed to signal workflow", http.StatusBadGateway)
				return
			}
			if termErr != nil {
				http.Error(w, "failed to process change termination", http.StatusBadGateway)
				return
			}
			writeJSON(w, http.StatusAccepted, map[string]string{
				"status":     "dispatched",
				"workflowId": wfID,
				"signal":     workflows.SignalAbort,
			})
		default:
			writeJSON(w, http.StatusAccepted, map[string]string{"status": "ignored"})
		}

	default:
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "ignored"})
	}
}

type convergeWebhookPayload struct {
	WorkflowID    string                         `json:"workflowId"`
	SignalType    string                         `json:"signalType"`
	CIResult      *workflows.CIResultSignal      `json:"ciResult,omitempty"`
	ReviewVerdict *workflows.ReviewVerdictSignal `json:"reviewVerdict,omitempty"`
	Abort         *workflows.AbortSignal         `json:"abort,omitempty"`
}

func (r *Router) handleConverge(w http.ResponseWriter, req *http.Request) {
	body, ok := r.readBoundedBody(w, req)
	if !ok {
		return
	}
	if !verifyHMACSHA256(r.cfg.ConvergeSecret, body, req.Header.Get("X-Converge-Signature-256")) {
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}
	var p convergeWebhookPayload
	if err := json.Unmarshal(body, &p); err != nil {
		http.Error(w, "invalid converge webhook payload", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(p.WorkflowID) == "" {
		http.Error(w, "workflowId is required", http.StatusBadRequest)
		return
	}

	switch p.SignalType {
	case workflows.SignalCIResult, "ci_result":
		if p.CIResult == nil {
			http.Error(w, "ciResult payload required", http.StatusBadRequest)
			return
		}
		r.dispatchSignal(w, req, p.WorkflowID, workflows.SignalCIResult, *p.CIResult)
	case workflows.SignalReviewVerdict, "review_verdict":
		if p.ReviewVerdict == nil {
			http.Error(w, "reviewVerdict payload required", http.StatusBadRequest)
			return
		}
		r.dispatchSignal(w, req, p.WorkflowID, workflows.SignalReviewVerdict, *p.ReviewVerdict)
	case workflows.SignalAbort, "abort":
		if p.Abort == nil {
			http.Error(w, "abort payload required", http.StatusBadRequest)
			return
		}
		r.dispatchSignal(w, req, p.WorkflowID, workflows.SignalAbort, *p.Abort)
	default:
		http.Error(w, "unsupported signalType", http.StatusBadRequest)
	}
}

func verifyHMACSHA256(secret string, body []byte, sigHeader string) bool {
	if secret == "" {
		return false
	}
	const prefix = "sha256="
	if !strings.HasPrefix(sigHeader, prefix) {
		return false
	}
	gotMAC, err := hex.DecodeString(strings.TrimPrefix(sigHeader, prefix))
	if err != nil || len(gotMAC) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	wantMAC := mac.Sum(nil)
	return subtle.ConstantTimeCompare(gotMAC, wantMAC) == 1
}

func verifySharedToken(secret string, got string) bool {
	if secret == "" || got == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(secret), []byte(got)) == 1
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
