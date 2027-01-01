package workflows

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/inspector"
)

// RepairTrailerKey is the Git commit trailer written by ExternalRepairChildWorkflow
// so webhook ingestion can disambiguate self-repair pushes from external bot pushes.
const RepairTrailerKey = "Converge-Repair-ID"

// ExternalRepairState tracks optimistic external-repair reservation state on a
// parent AdoptChangeWorkflow. Once Repaired is set or Attempts is incremented,
// InvalidateForNewHead must NEVER clear them so auto-merge remains permanently
// disabled for LLM-touched external MRs and repair loops stay bounded.
type ExternalRepairState struct {
	Attempts   int    `json:"attempts"`
	MaxAllowed int    `json:"maxAllowed,omitempty"`
	Repaired   bool   `json:"repaired"`
	LastID     string `json:"lastId,omitempty"`
}

// ReserveAttempt optimistically increments Attempts and marks Repaired=true
// BEFORE launching ExternalRepairChildWorkflow.
func (s *ExternalRepairState) ReserveAttempt(childWorkflowID string) error {
	maxAllowed := s.MaxAllowed
	if maxAllowed <= 0 {
		maxAllowed = 1
	}
	if s.Attempts >= maxAllowed {
		return fmt.Errorf("external repair budget exhausted (%d/%d)", s.Attempts, maxAllowed)
	}
	s.Attempts++
	s.Repaired = true
	s.LastID = strings.TrimSpace(childWorkflowID)
	return nil
}

// InvalidateForNewHead acknowledges a new commit head without ever clearing
// Repaired or Attempts (monotonic safety invariant).
func (s *ExternalRepairState) InvalidateForNewHead(_ string) {
	// Intentionally preserves Repaired and Attempts.
}

// ExternalRepairChildWorkflowID returns the deterministic child workflow ID for
// a single external MR repair attempt against expectedHeadSHA.
func ExternalRepairChildWorkflowID(repoPath, changeID, expectedHeadSHA string) string {
	repo := strings.Trim(strings.NewReplacer("/", "-", ":", "-", " ", "-").Replace(strings.TrimSpace(repoPath)), "-")
	mr := strings.TrimSpace(changeID)
	sha := strings.TrimSpace(expectedHeadSHA)
	if sha == "" {
		sha = "unknown"
	}
	return fmt.Sprintf("external-repair-%s-mr-%s-%s", repo, mr, sha)
}

func externalRepairSandboxRunID(childID string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(childID)))
	return "extrep-" + hex.EncodeToString(sum[:])[:24]
}

// ExternalRepairChildWorkflowOptions returns safe child workflow options
// enforcing PARENT_CLOSE_POLICY_REQUEST_CANCEL and MaximumAttempts: 1.
func ExternalRepairChildWorkflowOptions(repoPath, changeID, expectedHeadSHA, taskQueue string) workflow.ChildWorkflowOptions {
	opts := workflow.ChildWorkflowOptions{
		WorkflowID:        ExternalRepairChildWorkflowID(repoPath, changeID, expectedHeadSHA),
		ParentClosePolicy: enumspb.PARENT_CLOSE_POLICY_REQUEST_CANCEL,
		RetryPolicy: &temporal.RetryPolicy{
			MaximumAttempts: 1,
		},
	}
	if tq := strings.TrimSpace(taskQueue); tq != "" {
		opts.TaskQueue = tq
	}
	return opts
}

// FormatRepairTrailer formats the Git commit trailer identifying a self-repair push.
func FormatRepairTrailer(childWorkflowID string) string {
	return fmt.Sprintf("%s: %s", RepairTrailerKey, strings.TrimSpace(childWorkflowID))
}

// ExtractRepairTrailer parses the Converge-Repair-ID trailer from a commit message.
func ExtractRepairTrailer(commitMsg string) string {
	for _, line := range strings.Split(commitMsg, "\n") {
		trimmed := strings.TrimSpace(line)
		prefix := RepairTrailerKey + ":"
		if len(trimmed) >= len(prefix) && strings.EqualFold(trimmed[:len(prefix)], prefix) {
			return strings.TrimSpace(trimmed[len(prefix):])
		}
	}
	return ""
}

// IsSelfRepairPush reports whether commitMsg carries a Converge-Repair-ID trailer
// matching expectedChildWorkflowID.
func IsSelfRepairPush(commitMsg, expectedChildWorkflowID string) bool {
	want := strings.TrimSpace(expectedChildWorkflowID)
	if want == "" {
		return false
	}
	return ExtractRepairTrailer(commitMsg) == want
}

// ExternalRepairInput supplies the bounded inputs for ExternalRepairChildWorkflow.
type ExternalRepairInput struct {
	Order           converge.WorkOrder `json:"order"`
	RepoPath        string             `json:"repoPath"`
	ChangeID        string             `json:"changeId"`
	Branch          string             `json:"branch"`
	BaseSHA         string             `json:"baseSha"`
	ExpectedHeadSHA string             `json:"expectedHeadSha"`
	Diagnostic      string             `json:"diagnostic,omitempty"`
	Driver          string             `json:"driver,omitempty"`
	Model           string             `json:"model,omitempty"`
	Command         string             `json:"command,omitempty"`
	PoolRef         string             `json:"poolRef,omitempty"`
	TaskQueues      TaskQueues         `json:"taskQueues,omitempty"`
}

// ExternalRepairResult summarizes the outcome of ExternalRepairChildWorkflow.
// Proof.ExternalLLMRepaired is ALWAYS true so EvaluateAutoMerge unconditionally
// requires human approval and merge.
type ExternalRepairResult struct {
	ChildWorkflowID string               `json:"childWorkflowId"`
	Outcome         string               `json:"outcome"` // "REPAIRED" | "FAILED" | "CONFLICT" | "CANCELLED"
	NewHeadSHA      string               `json:"newHeadSha,omitempty"`
	CommitTrailer   string               `json:"commitTrailer,omitempty"`
	Reason          string               `json:"reason,omitempty"`
	Proof           converge.ProofBundle `json:"proof"`
}

// ExternalRepairChildWorkflow executes a single bounded LLM repair attempt on an
// external MR. It enforces deterministic child IDs, disconnected-context sandbox
// cleanup, Converge-Repair-ID commit trailers, and unconditional
// ProofBundle.ExternalLLMRepaired = true.
func ExternalRepairChildWorkflow(ctx workflow.Context, in ExternalRepairInput) (res ExternalRepairResult, retErr error) {
	info := workflow.GetInfo(ctx)
	childID := info.WorkflowExecution.ID
	if childID == "" {
		childID = ExternalRepairChildWorkflowID(in.RepoPath, in.ChangeID, in.ExpectedHeadSHA)
	}
	sandboxRunID := externalRepairSandboxRunID(childID)
	expectedHead := strings.TrimSpace(in.ExpectedHeadSHA)
	trailer := FormatRepairTrailer(childID)
	res = ExternalRepairResult{
		ChildWorkflowID: childID,
		CommitTrailer:   trailer,
		Proof: converge.ProofBundle{
			RepoPath:            in.RepoPath,
			Origin:              converge.OriginExternal,
			BaseSHA:             strings.TrimSpace(in.BaseSHA),
			MainBaseSHA:         strings.TrimSpace(in.BaseSHA),
			HeadSHA:             expectedHead,
			DataRegion:          in.Order.DataRegion,
			ExternalLLMRepaired: true,
		},
	}
	if expectedHead == "" {
		res.Outcome = "FAILED"
		res.Reason = "missing_expected_head_sha"
		return res, nil
	}

	shortOpts := workflow.ActivityOptions{
		StartToCloseTimeout: 2 * time.Minute,
		RetryPolicy: &temporal.RetryPolicy{
			InitialInterval:    2 * time.Second,
			BackoffCoefficient: 2.0,
			MaximumAttempts:    2,
		},
	}
	sandboxOpts := workflow.ActivityOptions{
		StartToCloseTimeout: 15 * time.Minute,
		HeartbeatTimeout:    1 * time.Minute,
		RetryPolicy: &temporal.RetryPolicy{
			MaximumAttempts: 1,
		},
	}
	if tq := strings.TrimSpace(in.TaskQueues.Sandbox); tq != "" {
		sandboxOpts.TaskQueue = tq
	}
	vcsOpts := shortOpts
	if tq := strings.TrimSpace(in.TaskQueues.VCS); tq != "" {
		vcsOpts.TaskQueue = tq
	}

	sandboxCtx := workflow.WithActivityOptions(ctx, sandboxOpts)
	vcsCtx := workflow.WithActivityOptions(ctx, vcsOpts)

	var actRef *activities.Activities
	var sandboxStarted bool

	defer func() {
		// Always guarantee ExternalLLMRepaired=true on every exit path.
		res.Proof.ExternalLLMRepaired = true
		if !sandboxStarted {
			return
		}
		disconnCtx, cancel := workflow.NewDisconnectedContext(ctx)
		defer cancel()
		cleanCtx := workflow.WithActivityOptions(disconnCtx, sandboxOpts)
		_ = workflow.ExecuteActivity(cleanCtx, actRef.InterruptSandbox, activities.InterruptSandboxRequest{
			RunID: sandboxRunID,
			Mode:  "terminate",
		}).Get(cleanCtx, nil)
	}()

	var ws activities.PrepareWorkspaceResult
	if err := workflow.ExecuteActivity(vcsCtx, actRef.PrepareWorkspace, activities.PrepareWorkspaceRequest{
		RunID:    sandboxRunID,
		RepoPath: in.RepoPath,
		BaseSHA:  expectedHead,
	}).Get(ctx, &ws); err != nil {
		res.Outcome = "FAILED"
		res.Reason = fmt.Sprintf("prepare_workspace_failed:%s", err.Error())
		return res, nil
	}

	sandboxStarted = true
	var sbRes converge.SandboxResult
	if err := workflow.ExecuteActivity(sandboxCtx, actRef.ExecuteSandbox, converge.SandboxRequest{
		RunID:               sandboxRunID,
		RepoPath:            in.RepoPath,
		TarballURL:          ws.TarballURL,
		BaseSHA:             ws.BaseSHA,
		UploadPatchURL:      ws.UploadPatchURL,
		UploadMetaURL:       ws.UploadMetaURL,
		UploadCheckpointURL: ws.UploadCheckpointURL,
		UploadPatchRef:      ws.UploadPatchRef,
		UploadMetaRef:       ws.UploadMetaRef,
		UploadCheckpointRef: ws.UploadCheckpointRef,
		Driver:              in.Driver,
		Model:               in.Model,
		Command:             in.Command,
		PoolRef:             in.PoolRef,
		Priority:            in.Order.Priority,
		CodemodOnly:         false,
	}).Get(ctx, &sbRes); err != nil {
		if ctx.Err() != nil {
			res.Outcome = "CANCELLED"
			res.Reason = "parent_cancelled"
			return res, nil
		}
		res.Outcome = "FAILED"
		res.Reason = fmt.Sprintf("sandbox_failed:%s", err.Error())
		return res, nil
	}

	commitMsg := fmt.Sprintf("fix(deps): automated repair for MR %s\n\n%s", in.ChangeID, trailer)
	var inspect activities.DiffInspectAndPushResult
	if err := workflow.ExecuteActivity(vcsCtx, actRef.InspectDiffAndPush, activities.DiffInspectAndPushRequest{
		RunID:               sandboxRunID,
		RepoPath:            in.RepoPath,
		BaseSHA:             ws.BaseSHA,
		ExpectedHeadSHA:     expectedHead,
		WorkingBranch:       in.Branch,
		PatchURI:            sbRes.PatchURI,
		ExpectedPatchSHA256: sbRes.PatchSHA256,
		ReplaceBranch:       false,
		CommitTitle:         commitMsg,
	}).Get(ctx, &inspect); err != nil {
		var appErr *temporal.ApplicationError
		if (errors.As(err, &appErr) && (appErr.Type() == "HumanPushConflict" || appErr.Type() == "ERR_HUMAN_COMMIT_CONFLICT")) || errors.Is(err, inspector.ErrHumanPushConflict) {
			res.Outcome = "CONFLICT"
			res.Reason = "human_push_conflict"
			return res, nil
		}
		res.Outcome = "FAILED"
		res.Reason = fmt.Sprintf("inspect_and_push_failed:%s", err.Error())
		return res, nil
	}

	if inspect.EmptyDiff || strings.TrimSpace(inspect.HeadSHA) == "" {
		res.Outcome = "FAILED"
		res.Reason = "empty_repair_diff"
		return res, nil
	}

	res.Outcome = "REPAIRED"
	res.NewHeadSHA = strings.TrimSpace(inspect.HeadSHA)
	res.Proof.HeadSHA = res.NewHeadSHA
	res.Proof.ExternalLLMRepaired = true
	return res, nil
}
