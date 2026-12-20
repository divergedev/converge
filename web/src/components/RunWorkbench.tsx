import { useEffect, useId, useRef, useState, type KeyboardEvent } from 'react';
import { ArrowUpCircle, BookPlus, CheckCircle2, ExternalLink, ShieldAlert, Trash2, X } from 'lucide-react';
import type { Capabilities } from '../gen/converge/v1/auth_pb.js';
import type {
  ApproveAndMergeResponse,
  EscalateRunResponse,
  ProposeFactoryRuleResponse,
} from '../gen/converge/v1/mission_pb.js';
import type {
  CommentOnChangeResponse,
  RunArtifact,
  RunDetail,
  RunDiff,
  RunEvent,
  VerifyAuditChainResponse,
} from '../gen/converge/v1/studio_pb.js';
import { formatTimestamp, isSafeHttpUrl } from '../api/client.js';
import { ConfirmDialog } from './ConfirmDialog.js';
import { DiffViewer, type CommentOnChangeInput } from './DiffViewer.js';
import { EscalateRunDialog, type EscalateRunInput } from './EscalateRunDialog.js';
import { SaveRuleDialog, type SaveRuleInput } from './SaveRuleDialog.js';
import { VisualComparator, type AnnotateScreenshotInput } from './VisualComparator.js';

export interface RunWorkbenchProps {
  detail?: RunDetail;
  diff?: RunDiff;
  artifact?: RunArtifact;
  designSpecArtifact?: RunArtifact;
  artifactError?: string;
  events: RunEvent[];
  streaming: boolean;
  auditResult?: VerifyAuditChainResponse;
  ruleResult?: ProposeFactoryRuleResponse;
  escalateResult?: EscalateRunResponse;
  mergeResult?: ApproveAndMergeResponse;
  capabilities?: Capabilities;
  loading: boolean;
  onClose: () => void;
  onLoadDiff: (workflowId: string) => void;
  onLoadArtifact: (workflowId: string, artifactId: string) => void;
  onLoadDesignSpec?: (workflowId: string, artifactId: string) => void;
  onStartStream: (workflowId: string, afterSeq: bigint) => void;
  onVerifyAudit: () => void;
  onAbortTask: (workflowId: string, reason: string) => Promise<void>;
  onRedactContent: (targetId: string, reason: string) => Promise<void>;
  onProposeRule?: (input: SaveRuleInput) => Promise<void>;
  onEscalateRun?: (input: EscalateRunInput) => Promise<void>;
  onAnnotateScreenshot?: (input: AnnotateScreenshotInput) => Promise<void>;
  onCommentOnChange?: (input: CommentOnChangeInput) => Promise<CommentOnChangeResponse | undefined>;
  onApproveAndMerge?: (input: {
    missionId: string;
    workflowId: string;
    repoPath: string;
    changeId: string;
    expectedHeadSha: string;
    comment: string;
  }) => Promise<void>;
}

const WORKBENCH_TABS = [
  { id: 'diff', label: 'Diff' },
  { id: 'fences', label: 'Fence Matrix' },
  { id: 'proofs', label: 'Proofs & WORM' },
  { id: 'events', label: 'Live Events' },
  { id: 'artifacts', label: 'Artifacts' },
] as const;

type TabId = (typeof WORKBENCH_TABS)[number]['id'];

export function RunWorkbench({
  detail,
  diff,
  artifact,
  designSpecArtifact,
  artifactError,
  events,
  streaming,
  auditResult,
  ruleResult,
  escalateResult,
  mergeResult,
  capabilities,
  loading,
  onClose,
  onLoadDiff,
  onLoadArtifact,
  onLoadDesignSpec,
  onStartStream,
  onVerifyAudit,
  onAbortTask,
  onRedactContent,
  onProposeRule,
  onEscalateRun,
  onAnnotateScreenshot,
  onCommentOnChange,
  onApproveAndMerge,
}: RunWorkbenchProps) {
  const [activeTab, setActiveTab] = useState<TabId>('diff');
  const [artifactIdInput, setArtifactIdInput] = useState('preview-shot');
  const [designIdInput, setDesignIdInput] = useState('');
  const [confirmKind, setConfirmKind] = useState<'abort' | 'redact' | 'merge' | null>(null);
  const [confirmReason, setConfirmReason] = useState('');
  const [ruleDlgOpen, setRuleDlgOpen] = useState(false);
  const [escalateDlgOpen, setEscalateDlgOpen] = useState(false);
  const tabRefs = useRef<Record<string, HTMLButtonElement | null>>({});

  const baseId = useId();
  const abortHintId = useId();
  const redactHintId = useId();
  const ruleHintId = useId();
  const steerHintId = useId();
  const mergeHintId = useId();
  const artifactFieldId = useId();
  const designFieldId = useId();

  const summary = detail?.summary;
  const wfId = summary?.workflowId ?? '';

  useEffect(() => {
    if (!wfId) {
      return;
    }
    if (activeTab === 'diff') {
      onLoadDiff(wfId);
    } else if (activeTab === 'events') {
      const lastSeq = events.length > 0 ? events[events.length - 1].seq : 0n;
      onStartStream(wfId, lastSeq);
    }
  }, [wfId, activeTab]);

  if (!detail || !summary) {
    return null;
  }

  const canAbort = Boolean(capabilities?.canAbortTask);
  const canRedact = Boolean(capabilities?.canRedactContent) && !summary.contentRedacted;
  const canProposeRule = Boolean(capabilities?.canProposeRule);
  const canSteer = Boolean(capabilities?.canSteerTask);
  const isMerged = summary.state.toUpperCase() === 'MERGED';
  const mergeHeadSha = diff?.headSha || summary.headSha || '';
  const canMerge = Boolean(capabilities?.canMergeChange) && !isMerged && Boolean(mergeHeadSha);
  const abortHint = capabilities?.elevationHints?.['task:abort'] ?? '';
  const redactHint = capabilities?.elevationHints?.['mission:redact'] ?? '';
  const ruleHint = capabilities?.elevationHints?.['rule:propose'] ?? '';
  const steerHint = capabilities?.elevationHints?.['task:steer'] ?? '';
  const mergeHint = capabilities?.elevationHints?.['change:merge'] ?? '';

  const fenceRows = [
    ...(detail.mergeGates ?? []),
    {
      name: 'residency_pinned',
      passed: Boolean(summary.dataRegion),
      status: summary.dataRegion ? 'passed' : 'pending',
      detail: summary.dataRegion || 'unset',
      required: true,
    },
    {
      name: 'tenant_isolated',
      passed: true,
      status: 'passed',
      detail: summary.tenantId || 'org-scoped',
      required: true,
    },
    {
      name: 'budget_within_limit',
      passed: summary.budgetLimitCentsUsd === 0 || summary.budgetSpentCentsUsd <= summary.budgetLimitCentsUsd,
      status:
        summary.budgetLimitCentsUsd === 0 || summary.budgetSpentCentsUsd <= summary.budgetLimitCentsUsd
          ? 'passed'
          : 'failed',
      detail: `${summary.budgetSpentCentsUsd}/${summary.budgetLimitCentsUsd} cents`,
      required: true,
    },
    {
      name: 'tier_declared',
      passed: Boolean(summary.tier),
      status: summary.tier ? 'passed' : 'pending',
      detail: summary.tier || 'unspecified',
      required: true,
    },
    {
      name: 'intent_hashed',
      passed: Boolean(summary.intentSummarySha256),
      status: summary.intentSummarySha256 ? 'passed' : 'pending',
      detail: summary.intentSummarySha256 || 'n/a',
      required: true,
    },
    {
      name: 'content_redaction_state',
      passed: !summary.contentRedacted,
      status: summary.contentRedacted ? 'redacted' : 'active',
      detail: summary.contentRedacted ? 'Class A scrubbed' : 'Class A active',
      required: false,
    },
    {
      name: 'audit_receipt_verified',
      passed: Boolean(auditResult?.valid),
      status: auditResult ? (auditResult.valid ? 'passed' : 'failed') : 'unchecked',
      detail: auditResult?.latestRecordHash || 'run WORM verify',
      required: false,
    },
    {
      name: 'reason_code_bounded',
      passed: true,
      status: detail.reasonCode || 'ok',
      detail: detail.reasonCode || 'none',
      required: true,
    },
  ];

  function handleTabKeyDown(e: KeyboardEvent<HTMLButtonElement>, idx: number) {
    let nextIdx = -1;
    if (e.key === 'ArrowRight') {
      nextIdx = (idx + 1) % WORKBENCH_TABS.length;
    } else if (e.key === 'ArrowLeft') {
      nextIdx = (idx - 1 + WORKBENCH_TABS.length) % WORKBENCH_TABS.length;
    } else if (e.key === 'Home') {
      nextIdx = 0;
    } else if (e.key === 'End') {
      nextIdx = WORKBENCH_TABS.length - 1;
    }
    if (nextIdx >= 0) {
      e.preventDefault();
      const target = WORKBENCH_TABS[nextIdx];
      setActiveTab(target.id);
      tabRefs.current[target.id]?.focus();
    }
  }

  return (
    <aside aria-labelledby={`${baseId}-wb-title`} className="card">
      <div className="filters-row">
        <div>
          <h2 id={`${baseId}-wb-title`} className="section-heading">
            Run Workbench: {summary.workflowId}
          </h2>
          <p className="field-hint">
            {summary.repoPath} · State: <strong>{summary.state}</strong> · Region: {summary.dataRegion || '—'} · Team:{' '}
            {summary.team || '—'}
          </p>
        </div>
        <button type="button" className="btn" aria-label="Close Workbench" onClick={onClose}>
          <X size={16} aria-hidden="true" /> Close
        </button>
      </div>

      <div className="action-row">
        {onApproveAndMerge ? (
          <>
            <button
              type="button"
              className="btn btn-primary"
              disabled={!canMerge || loading}
              aria-describedby={!canMerge && mergeHint ? mergeHintId : undefined}
              onClick={() => {
                setConfirmReason('');
                setConfirmKind('merge');
              }}
            >
              <CheckCircle2 size={16} aria-hidden="true" /> Approve &amp; Merge
            </button>
            {!canMerge && mergeHint ? (
              <span id={mergeHintId} className="field-hint">
                {mergeHint}
              </span>
            ) : null}
          </>
        ) : null}

        {isSafeHttpUrl(summary.changeUrl) ? (
          <a
            href={summary.changeUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="btn"
          >
            Open MR ↗ <ExternalLink size={14} aria-hidden="true" />
          </a>
        ) : null}
        {isSafeHttpUrl(summary.previewUrl) ? (
          <a
            href={summary.previewUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="btn"
          >
            Open Live Preview ↗ <ExternalLink size={14} aria-hidden="true" />
          </a>
        ) : null}

        <button
          type="button"
          className="btn btn-danger"
          disabled={!canAbort || loading}
          aria-describedby={!canAbort && abortHint ? abortHintId : undefined}
          onClick={() => {
            setConfirmReason('');
            setConfirmKind('abort');
          }}
        >
          <ShieldAlert size={16} aria-hidden="true" /> Abort Task
        </button>
        {!canAbort && abortHint ? (
          <span id={abortHintId} className="field-hint">
            {abortHint}
          </span>
        ) : null}

        <button
          type="button"
          className="btn btn-danger"
          disabled={!canRedact || loading}
          aria-describedby={!canRedact && redactHint ? redactHintId : undefined}
          onClick={() => {
            setConfirmReason('');
            setConfirmKind('redact');
          }}
        >
          <Trash2 size={16} aria-hidden="true" /> Redact Content
        </button>
        {!canRedact && redactHint ? (
          <span id={redactHintId} className="field-hint">
            {redactHint}
          </span>
        ) : null}

        {onProposeRule ? (
          <>
            <button
              type="button"
              className="btn"
              disabled={!canProposeRule || loading}
              aria-describedby={!canProposeRule && ruleHint ? ruleHintId : undefined}
              onClick={() => setRuleDlgOpen(true)}
            >
              <BookPlus size={16} aria-hidden="true" /> Save as Factory Rule
            </button>
            {!canProposeRule && ruleHint ? (
              <span id={ruleHintId} className="field-hint">
                {ruleHint}
              </span>
            ) : null}
          </>
        ) : null}

        {onEscalateRun ? (
          <>
            <button
              type="button"
              className="btn btn-primary"
              disabled={!canSteer || loading}
              aria-describedby={!canSteer && steerHint ? steerHintId : undefined}
              onClick={() => setEscalateDlgOpen(true)}
            >
              <ArrowUpCircle size={16} aria-hidden="true" /> Escalate Model/Driver
            </button>
            {!canSteer && steerHint ? (
              <span id={steerHintId} className="field-hint">
                {steerHint}
              </span>
            ) : null}
          </>
        ) : null}
      </div>

      {mergeResult ? (
        <div role="status" className="card" style={{ marginBlockStart: '0.75rem', borderColor: mergeResult.merged ? 'var(--ok)' : 'var(--warn)' }}>
          <p style={{ margin: 0 }}>
            <strong>{mergeResult.merged ? 'Merged:' : 'Manual Forge Merge Required:'}</strong>{' '}
            {mergeResult.message || (mergeResult.merged ? 'Change merged cleanly.' : 'Complete merge in VCS forge.')}{' '}
            {isSafeHttpUrl(mergeResult.changeUrl) ? (
              <a href={mergeResult.changeUrl} target="_blank" rel="noopener noreferrer">
                Open Change ↗ <ExternalLink size={14} aria-hidden="true" />
              </a>
            ) : null}
          </p>
        </div>
      ) : null}

      {ruleResult ? (
        <div role="status" className="card" style={{ marginBlockStart: '0.75rem', borderColor: 'var(--ok)' }}>
          <p style={{ margin: 0 }}>
            <strong>Rule MR Proposed:</strong> <code>{ruleResult.rulePath}</code> (branch{' '}
            <code>{ruleResult.branch}</code>){' '}
            {isSafeHttpUrl(ruleResult.changeUrl) ? (
              <a href={ruleResult.changeUrl} target="_blank" rel="noopener noreferrer">
                Open Governance MR ↗ <ExternalLink size={14} aria-hidden="true" />
              </a>
            ) : null}
          </p>
        </div>
      ) : null}

      {escalateResult ? (
        <div role="status" className="card" style={{ marginBlockStart: '0.75rem', borderColor: 'var(--accent)' }}>
          <p style={{ margin: 0 }}>
            <strong>Escalated Run Launched:</strong> <code>{escalateResult.newWorkflowId}</code> (rung{' '}
            <strong>{escalateResult.appliedRung?.id || 'next'}</strong>, budget{' '}
            {escalateResult.effectiveBudgetCentsUsd}¢)
          </p>
        </div>
      ) : null}

      <div role="tablist" aria-label="Run inspection views" className="workbench-tablist">
        {WORKBENCH_TABS.map((tab, idx) => {
          const selected = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              ref={(el) => {
                tabRefs.current[tab.id] = el;
              }}
              id={`${baseId}-tab-${tab.id}`}
              type="button"
              role="tab"
              aria-selected={selected}
              tabIndex={selected ? 0 : -1}
              onClick={() => setActiveTab(tab.id)}
              onKeyDown={(e) => handleTabKeyDown(e, idx)}
            >
              {tab.label}
            </button>
          );
        })}
      </div>

      <div
        role="tabpanel"
        aria-labelledby={`${baseId}-tab-diff`}
        hidden={activeTab !== 'diff'}
        tabIndex={activeTab === 'diff' ? 0 : undefined}
      >
        {diff ? (
          <DiffViewer
            workflowId={wfId}
            diff={diff}
            canComment={canSteer}
            commentHint={steerHint}
            loading={loading}
            onCommentOnChange={onCommentOnChange}
          />
        ) : (
          <p className="field-hint">No inspected diff loaded for this run yet.</p>
        )}
      </div>

      <div
        role="tabpanel"
        aria-labelledby={`${baseId}-tab-fences`}
        hidden={activeTab !== 'fences'}
        tabIndex={activeTab === 'fences' ? 0 : undefined}
      >
        <div tabIndex={0} role="region" aria-labelledby={`${baseId}-fences-cap`} className="table-wrapper">
          <table className="studio-table">
            <caption id={`${baseId}-fences-cap`}>Auto-merge safety fence evaluation matrix</caption>
            <thead>
              <tr>
                <th scope="col">Gate</th>
                <th scope="col">Status</th>
                <th scope="col">Required</th>
                <th scope="col">Detail</th>
              </tr>
            </thead>
            <tbody>
              {fenceRows.map((gate) => (
                <tr key={gate.name}>
                  <th scope="row">{gate.name}</th>
                  <td>
                    <span className="pill" data-tone={gate.passed ? 'ok' : 'warn'}>
                      {gate.passed ? 'PASS' : 'PENDING'} ({gate.status})
                    </span>
                  </td>
                  <td>{gate.required ? 'Yes' : 'Advisory'}</td>
                  <td>{gate.detail || '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div
        role="tabpanel"
        aria-labelledby={`${baseId}-tab-proofs`}
        hidden={activeTab !== 'proofs'}
        tabIndex={activeTab === 'proofs' ? 0 : undefined}
      >
        <div className="action-row">
          <p className="field-hint">
            Intent SHA-256: <code>{summary.intentSummarySha256 || 'n/a'}</code> · Snapshot Head:{' '}
            <code>{detail.snapshot?.headSha || summary.headSha || 'n/a'}</code>
          </p>
          <button type="button" className="btn" onClick={onVerifyAudit} disabled={loading}>
            Verify WORM Chain
          </button>
        </div>
        {auditResult ? (
          <p className="field-hint">
            WORM Chain: <strong>{auditResult.valid ? 'VALID' : 'INVALID'}</strong> · Checked:{' '}
            {auditResult.recordsChecked} · Schema: {auditResult.schemaVersion} · Head:{' '}
            <code>{auditResult.latestRecordHash}</code>
          </p>
        ) : null}
        {(detail.proof?.results ?? []).length === 0 ? (
          <p className="field-hint">No proof criteria recorded on this snapshot.</p>
        ) : (
          <ul>
            {detail.proof?.results.map((r) => (
              <li key={r.criterionId}>
                <strong>{r.criterionId}</strong> ({r.proofKind}) — SHA-256: <code>{r.sha256 || 'n/a'}</code>
              </li>
            ))}
          </ul>
        )}
      </div>

      <div
        role="tabpanel"
        aria-labelledby={`${baseId}-tab-events`}
        hidden={activeTab !== 'events'}
        tabIndex={activeTab === 'events' ? 0 : undefined}
      >
        <div className="action-row">
          <span className="pill" data-tone={streaming ? 'ok' : 'warn'}>
            {streaming ? 'Streaming WatchRunEvents' : 'Stream Idle'}
          </span>
          <button
            type="button"
            className="btn"
            onClick={() => onStartStream(wfId, events.length > 0 ? events[events.length - 1].seq : 0n)}
          >
            Reconnect Stream
          </button>
        </div>
        {events.length === 0 ? (
          <p className="field-hint">No execution events recorded yet.</p>
        ) : (
          <ol>
            {events.map((ev) => (
              <li key={`${ev.workflowId}-${ev.seq.toString()}`}>
                <strong>#{ev.seq.toString()}</strong> [{ev.eventType}] ({formatTimestamp(ev.createdAt)}){' '}
                <code>{ev.payloadJson}</code>
              </li>
            ))}
          </ol>
        )}
      </div>

      <div
        role="tabpanel"
        aria-labelledby={`${baseId}-tab-artifacts`}
        hidden={activeTab !== 'artifacts'}
        tabIndex={activeTab === 'artifacts' ? 0 : undefined}
      >
        <div className="filters-row">
          <div className="field">
            <label htmlFor={artifactFieldId}>Artifact ID (PNG/WebP only)</label>
            <input
              id={artifactFieldId}
              type="text"
              value={artifactIdInput}
              onChange={(e) => setArtifactIdInput(e.target.value)}
            />
          </div>
          <button
            type="button"
            className="btn btn-primary"
            disabled={loading || !artifactIdInput.trim()}
            onClick={() => onLoadArtifact(wfId, artifactIdInput.trim())}
          >
            Load Artifact
          </button>
          {onLoadDesignSpec ? (
            <>
              <div className="field">
                <label htmlFor={designFieldId}>Design Spec ID (PNG/WebP)</label>
                <input
                  id={designFieldId}
                  type="text"
                  value={designIdInput}
                  onChange={(e) => setDesignIdInput(e.target.value)}
                  placeholder="design-spec-shot"
                />
              </div>
              <button
                type="button"
                className="btn"
                disabled={loading || !designIdInput.trim()}
                onClick={() => onLoadDesignSpec(wfId, designIdInput.trim())}
              >
                Load Design Spec
              </button>
            </>
          ) : null}
        </div>
        {artifactError ? (
          <div role="alert" className="alert-banner">
            {artifactError}
          </div>
        ) : null}
        {(artifact && (artifact.contentType === 'image/png' || artifact.contentType === 'image/webp')) ||
        (designSpecArtifact &&
          (designSpecArtifact.contentType === 'image/png' ||
            designSpecArtifact.contentType === 'image/webp')) ? (
          <VisualComparator
            workflowId={wfId}
            missionId={summary.missionId}
            previewUrl={summary.previewUrl}
            expectedHeadSha={summary.headSha}
            designSpecArtifact={designSpecArtifact}
            previewArtifact={artifact}
            canSteerTask={canSteer}
            loading={loading}
            onAnnotateScreenshot={onAnnotateScreenshot}
          />
        ) : null}
      </div>

      {onProposeRule ? (
        <SaveRuleDialog
          open={ruleDlgOpen}
          missionId={summary.missionId}
          workflowId={wfId}
          defaultRepo={summary.repoPath}
          loading={loading}
          onSubmit={async (input) => {
            setRuleDlgOpen(false);
            await onProposeRule(input);
          }}
          onCancel={() => setRuleDlgOpen(false)}
        />
      ) : null}

      {onEscalateRun ? (
        <EscalateRunDialog
          open={escalateDlgOpen}
          workflowId={wfId}
          loading={loading}
          onSubmit={async (input) => {
            setEscalateDlgOpen(false);
            await onEscalateRun(input);
          }}
          onCancel={() => setEscalateDlgOpen(false)}
        />
      ) : null}

      <ConfirmDialog
        open={confirmKind === 'abort'}
        title={`Abort run ${wfId}?`}
        description="This signals the Temporal workflow to halt execution and release repository leases."
        confirmLabel="Confirm Abort"
        cancelLabel="Cancel"
        destructive
        requireReason
        reasonLabel="Abort Reason"
        reasonValue={confirmReason}
        onReasonChange={setConfirmReason}
        onCancel={() => setConfirmKind(null)}
        onConfirm={async () => {
          const reason = confirmReason.trim() || 'operator_abort';
          setConfirmKind(null);
          await onAbortTask(wfId, reason);
        }}
      />

      <ConfirmDialog
        open={confirmKind === 'redact'}
        title={`Redact Class A content for ${wfId}?`}
        description="This permanently scrubs operational prompts, diff snapshots, and event payloads while preserving Class B SHA-256 provenance."
        confirmLabel="Confirm Redaction"
        cancelLabel="Cancel"
        destructive
        requireReason
        reasonLabel="Redaction Reason"
        reasonValue={confirmReason}
        onReasonChange={setConfirmReason}
        onCancel={() => setConfirmKind(null)}
        onConfirm={async () => {
          const reason = confirmReason.trim() || 'operator_redaction';
          setConfirmKind(null);
          await onRedactContent(wfId, reason);
        }}
      />

      {onApproveAndMerge ? (
        <ConfirmDialog
          open={confirmKind === 'merge'}
          title={`Approve & merge ${wfId}?`}
          description={`Approves and merges commit ${mergeHeadSha || 'n/a'} on ${summary.repoPath || 'repository'}. Protected repositories will fall back to manual forge merge.`}
          confirmLabel="Confirm Merge"
          cancelLabel="Cancel"
          destructive={false}
          showReason
          requireReason={false}
          reasonLabel="Approval Comment (optional)"
          reasonValue={confirmReason}
          onReasonChange={setConfirmReason}
          onCancel={() => setConfirmKind(null)}
          onConfirm={async () => {
            const comment = confirmReason.trim();
            setConfirmKind(null);
            await onApproveAndMerge({
              missionId: summary.missionId || '',
              workflowId: wfId,
              repoPath: summary.repoPath,
              changeId: summary.changeId || diff?.changeId || '',
              expectedHeadSha: mergeHeadSha,
              comment,
            });
          }}
        />
      ) : null}
    </aside>
  );
}
