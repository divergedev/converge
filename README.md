# Converge — Proof-Carrying Software Factory Control Plane

Converge is the architectural counterpart to **Diverge**: where Diverge branches work outward into isolated sandboxes and preview environments, **Converge** verifies changes independently and safely fences them back into `main`.

## Core Principles

1. **Five-Role Separation of Duties:**
   - **Builder / Codemod Sandbox** — runs inside an isolated zero-credential sandbox (`PushMode: none`) and emits only a unified `patch.diff` + metadata.
   - **Out-of-Band Guard & Signer** — inspects diffs outside the untrusted container (`CheckProtectedPaths`, `CheckDiffContent`, `PatchInspector`), binds exact commit SHAs, and opens a silent draft pull/merge request.
   - **Authoritative Verifier** — runs clean-checkout CI pipelines (immutable-test check, strict suppression checks, SAST/dependency scans).
   - **Independent Judge** — evaluates diffs independently once CI passes against a calibrated confidence threshold, with truncation clamping on oversized diffs.
   - **Publisher & Automerger** — separates change-publishing identity from unattended merge identity, enforcing live VCS API atomic `sha`, `ci_source_sha`, and `main`-drift verification.
2. **Formally Verified Control Plane (`specs/tla/FactoryControlPlane.tla`):**
   - Exhaustively model-checked with TLC across 7 safety invariants (atomic SHA fence, `LeaseExpires` zombie-merge prevention, `NoDuplicateBaseMerge`, merged-results `ciSourceSHA`, non-self-approval, protected-path & truncation clamps, DAG ordering) and weak-fairness liveness (`EventuallyTerminates`).
3. **Zero-Credential Sandboxes:**
   - Sandboxes hold zero VCS tokens, cloud IAM keys, or direct LLM credentials; egress routes strictly via HMAC-signed URLs and an opaque-nonce egress proxy.

## Package Layout

- `pkg/converge` — Core types (`WorkOrder`, `ProofBundle`, `MergeState`), `EvaluateAutoMerge` safety fence, protected-path & diff-content guards, DAG topological planner, and TLA+ trace validator (`ValidateControlPlaneTrace`).
- `pkg/workflows` — Deterministic Temporal workflows (`RepoWriteLeaseWorkflow`, `RepoTaskWorkflow`, `FleetRolloutWorkflow`, `FactoryRunWorkflow`, `JanitorWorkflow`) and signal/query contracts.
- `pkg/activities` — Stateless Temporal activity wrappers and janitor sweep interfaces.
- `pkg/vcs` — GitLab & GitHub REST `VCSProvider`, `ChangeStatusPoller`, and `DigestReporter` adapters behind `RateLimitedVCSProvider`, plus `DualIdentityProvider`, `GitLabCodeownersAuditor`, `GitLabNotePoster`, and `RateLimitedHTTPClient`.
- `pkg/sandbox` — Zero-credential local (`CommandSandboxExecutor`), remote (`RemoteSandboxExecutor`), and Kubernetes `divergedev.com/v1alpha1` (`DivergeAgentTaskExecutor`) sandbox runners with secret-scrubbed environments and traversal-safe `.tar.gz` unpacking.
- `pkg/inspector` — Out-of-band patch fetcher, unified-diff path/suppression inspector (`PatchInspector`), and isolated `LocalGitBranchPusher`.
- `pkg/judge` — Independent judge evaluators (`RuleBasedEvaluator`, fail-closed `HTTPModelEvaluator` with diff truncation clamping) and HMAC-signed `/webhooks/converge` verdict emitter.
- `pkg/janitor` — Periodic cleanup implementation (`CompositeSweeper`) backing `JanitorWorkflow`.
- `pkg/egress` — Fail-closed `NonceBudgetStore` (`BudgetManager`), stateful nonce-swapping reverse proxy (`Proxy`), and multi-replica stateless HMAC reverse proxy (`NewStatelessProxy`).
- `pkg/storage` — Local filesystem (`SignedLocalStore`), S3/GCS-interop SigV4 presigned (`S3Store`), and Workload Identity IAM `signBlob` (`GCSStore`) artifact stores enforcing method- and expiry-bound URLs.
- `pkg/cloudauth` — Workload Identity metadata token provider and bearer-authenticated HTTP client helpers.
- `pkg/dlp` — Pre-ingestion deterministic secret, PII/PHI, and payload-size scanner (`CheckWorkOrder`).
- `pkg/api` — ConnectRPC `ConvergeService` (`SubmitWorkOrder`, `GetTaskStatus`, `GetRolloutStatus`, `AbortTask`, `GetControlFlags`) with backwards-compatible `POST /api/v1/workorders` intake and pluggable preflight checks.
- `pkg/policy` — Fail-closed JSON `PolicyLoader` and `FileControlFlagsProvider`.
- `pkg/webhook` — Signature-verified GitHub, GitLab, and internal webhook router dispatching Temporal signals with multi-replica `TemporalWorkflowResolver` lookup plus `/healthz`.
- `pkg/audit` — Hash-chained zero-snippet NDJSON provenance archiver (`NDJSONArchiver`), S3/GCS WORM archivers (`S3AuditArchiver`, `GCSWORMArchiver`), and offline `VerifyChain` verifier.
- `pkg/driver` — Builder CLI drivers (`AgyDriver`, `OpenCodeDriver`, `ClaudeDriver`) and stream-json token/cache telemetry parser.
- `pkg/worker` — Temporal `worker.Registry` wiring helper.
- `pkg/client` — Typed Temporal workflow launcher, query, and abort client (`Client`).
- `pkg/metrics` — Zero-dependency Prometheus metrics `Registry` and `/metrics` HTTP handler.
- `gen/converge/v1` — Generated Protobuf & ConnectRPC Go bindings from `proto/converge/v1/{converge,service}.proto`.
- `pkg/api/ui/` — Embedded `remote-web` production bundle (`dist/`) pinned via `remote-web.lock` from [divergedev/remote](https://github.com/divergedev/remote) (all UI & mobile app development lives there).
- `pkg/integration` — End-to-end five-role verification suite wiring `RepoTaskWorkflow`, real bare Git repos, signed artifact store, sandbox execution, patch inspection, VCS provider, trace validation, and audit hashing.

## Commands

```bash
# CLI verification, offline tools & Temporal control commands
go run ./cmd/converge-cli version
go run ./cmd/converge-cli validate-trace <trace.ndjson>
go run ./cmd/converge-cli check-guard <patch.diff> [--extra-protected=a,b]
go run ./cmd/converge-cli check-dag <plan.json>
go run ./cmd/converge-cli verify-audit <audit.ndjson>
go run ./cmd/converge-cli judge --diff <patch.diff> --head-sha <sha> [--webhook-url <url> --workflow-id <id>]
go run ./cmd/converge-cli submit --input <workorder.json> [--kind task|fleet|factory|janitor]
go run ./cmd/converge-cli status --workflow-id <id> [--kind task|rollout]
go run ./cmd/converge-cli abort --workflow-id <id> [--reason ...] [--actor ...]
go run ./cmd/converge-cli schedule-janitor [--schedule-id converge-janitor] [--interval 6h]

# Temporal worker & sidecar listeners
go run ./cmd/converge-worker \
  --temporal-address localhost:7233 \
  --policy-file policy.json \
  --control-flags-file flags.json \
  --webhook-addr :8080 \
  --storage-dir ./artifacts --storage-addr :8090 \
  --metrics-addr :9090 \
  --audit-file ./audit.ndjson
```

## Deployment Packaging & Security

- `Dockerfile` — Minimal non-root `alpine:3.21` image (`git` + `ca-certificates`) with static `CGO_ENABLED=0` `converge-worker` and `converge-cli` binaries.
- `deploy/kubernetes/` — Kustomize bundle (`namespace.yaml`, `kustomization.yaml`) with hardened non-root `Deployment`, `ClusterIP` `Service`, fail-closed policy/flags `ConfigMap`, least-privilege `rbac.yaml` (`ServiceAccount` + `AgentTask` `Role`/`RoleBinding`), zero-credential sandbox egress `NetworkPolicy`, and `overlays/s3/` for S3/GCS artifact storage.
- `docs/deployment.md` — Production Kubernetes deployment, secret wiring, webhook/judge setup, and operational runbook.
- `deploy/local/docker-compose.yml` — Local Temporal + UI + `converge-worker` stack using `examples/`.
- `SECURITY.md` — Five-role threat model, sandbox isolation boundaries, and vulnerability disclosure guidelines.

## Quick Verification

```bash
make check     # go vet, golangci-lint run, go build, go test -race -v, buf lint, and TLC model checks across all configs
make ui-sync   # Download, SHA-256 verify, and unpack the pinned remote-web tarball into pkg/api/ui/dist
make ui-check  # Verify pkg/api/ui/dist matches the pinned remote-web release tarball without modifying files
```
