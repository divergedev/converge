# Standalone `converge-cli verify-change` in CI

`converge-cli verify-change` runs external change verification directly against a GitHub pull request or GitLab merge request. It requires **no** Converge control-plane cluster, Temporal server, or webhook ingress.

## CLI Reference

```sh
converge-cli verify-change \
  --provider <gitlab|github> \
  --repo <path> \
  (--mr <id> | --pr <id>) \
  [--policy <json>] \
  [--format json|markdown]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--provider` | `gitlab` | VCS provider (`gitlab` or `github`). |
| `--repo` | *(required)* | Repository path (for example, `owner/repo` or `group/project`). |
| `--mr` | | Merge request IID (used with `--provider gitlab`). |
| `--pr` | | Pull request number (used with `--provider github`). |
| `--policy` | | Optional path to a JSON `RepoPolicy` file supplying `RequiredCriteria` / `ExternalRequiredCriteria`. |
| `--format` | `json` | Output format (`json` or `markdown`). |

### Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `GITHUB_TOKEN` | | API token for `--provider github`. |
| `GITHUB_API_URL` | `https://api.github.com` | Override for GitHub Enterprise Server. |
| `GITLAB_TOKEN` | | API token for `--provider gitlab`. |
| `GITLAB_URL` | `https://gitlab.com` | Override for self-managed GitLab. |

### Exit Codes

- `0`: All verification checks and required criteria passed (`allProven: true`).
- `1`: One or more verification checks failed (`allProven: false`), or a policy/API/output/runtime error occurred.
- `2`: Invalid CLI flags or missing required arguments.

### Prebuilt Release Platforms

Automatic release downloads support `linux/amd64`, `linux/arm64`, and `darwin/arm64` (SHA-256 verified against `checksums.txt`). On other platforms (such as `darwin/amd64`), provide a pre-installed binary via `binary` / `CONVERGE_CLI_BIN` or place `converge-cli` on `PATH`.

## GitHub Actions

Use the composite action at [deploy/ci/github-action/action.yml](../deploy/ci/github-action/action.yml):

```yaml
name: Verify Change

on:
  pull_request:

jobs:
  verify:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: read
      checks: read
    steps:
      - uses: actions/checkout@v4
      - id: verify
        uses: divergedev/converge/deploy/ci/github-action@main
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        with:
          provider: github
          repo: ${{ github.repository }}
          change-id: ${{ github.event.pull_request.number }}
          version: latest
          strict: "true"
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: converge-verify-report
          path: ${{ steps.verify.outputs.report-path }}
```

### Action Inputs

| Input | Default | Description |
| --- | --- | --- |
| `provider` | `github` | Mapped to `--provider` (`github` or `gitlab`). |
| `repo` | `${{ github.repository }}` | Mapped to `--repo`. |
| `change-id` | `${{ github.event.pull_request.number }}` | Mapped to `--pr` for `github` or `--mr` for `gitlab`. |
| `expected-sha` | `${{ github.event.pull_request.head.sha }}` | Optional expected head SHA verified against the generated report (`headSha` in JSON or receipt SHA in Markdown). |
| `policy` | `""` | Optional JSON policy path mapped to `--policy`. |
| `format` | `json` | Mapped to `--format` (`json` or `markdown`). |
| `version` | `latest` | Release tag of `converge-cli` to download when `binary` is unset and `converge-cli` is not on `PATH` (SHA-256 verified against `checksums.txt`). |
| `binary` | `""` | Optional path to a pre-installed `converge-cli` executable (relative paths are resolved to absolute paths). |
| `strict` | `true` | Fail the step when verification reports unproven criteria. Invalid flags, malformed reports, SHA mismatches, and runtime errors always fail. |
| `report-path` | `converge-verify-change.json` / `.md` | Destination file for the CLI output. |

### Action Outputs

- `all-proven`: `"true"` or `"false"`.
- `report-path`: Path to the generated JSON or Markdown report.

## GitLab CI

Include [deploy/ci/gitlab/verify-change.yml](../deploy/ci/gitlab/verify-change.yml) and extend `.converge_verify_change`:

```yaml
include:
  - remote: "https://raw.githubusercontent.com/divergedev/converge/main/deploy/ci/gitlab/verify-change.yml"

converge_verify_change:
  extends: .converge_verify_change
  variables:
    CONVERGE_CLI_VERSION: "latest"
    CONVERGE_FORMAT: "json"
    CONVERGE_STRICT: "true"
```

Set `GITLAB_TOKEN` as a masked CI/CD variable (and `GITLAB_URL` for self-managed GitLab). The job runs on merge request pipelines targeting `${CI_MERGE_REQUEST_PROJECT_PATH:-$CI_PROJECT_PATH}` and `$CI_MERGE_REQUEST_IID` (mapped to `--repo` and `--mr`), validates the report JSON and head SHA (`${CI_MERGE_REQUEST_SOURCE_BRANCH_SHA:-$CI_COMMIT_SHA}`), verifies any downloaded release binary against `checksums.txt`, and uploads `$CONVERGE_REPORT_PATH` as a job artifact (`when: always`).

### Template Variables

| Variable | Default | Description |
| --- | --- | --- |
| `CONVERGE_CLI_BIN` | `""` | Optional path to a pre-installed `converge-cli` binary (relative paths are resolved to absolute paths). |
| `CONVERGE_CLI_VERSION` | `latest` | Release tag to download when `converge-cli` is not pre-installed. |
| `CONVERGE_PROVIDER` | `gitlab` | Mapped to `--provider` (`gitlab` or `github`). |
| `CONVERGE_REPO` | `${CI_MERGE_REQUEST_PROJECT_PATH:-$CI_PROJECT_PATH}` | Mapped to `--repo`. |
| `CONVERGE_CHANGE_ID` | `$CI_MERGE_REQUEST_IID` | Mapped to `--mr` for `gitlab` or `--pr` for `github`. |
| `CONVERGE_EXPECTED_SHA` | `${CI_MERGE_REQUEST_SOURCE_BRANCH_SHA:-$CI_COMMIT_SHA}` | Expected head SHA verified against the generated report. |
| `CONVERGE_POLICY_PATH` | `""` | Optional JSON policy path mapped to `--policy`. |
| `CONVERGE_FORMAT` | `json` | Mapped to `--format` (`json` or `markdown`). |
| `CONVERGE_REPORT_PATH` | `converge-verify-change.json` | Artifact path for CLI output. |
| `CONVERGE_STRICT` | `true` | Set to `false` to warn instead of failing on valid unproven-criteria reports (runtime errors, invalid JSON, and SHA mismatches always fail). |

## Policy File Example

When passing `--policy`, provide a JSON object matching `converge.RepoPolicy`:

```json
{
  "RequiredCriteria": ["sbom_diff"],
  "ExternalRequiredCriteria": ["sbom_diff"]
}
```
