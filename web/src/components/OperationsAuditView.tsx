import { useId, useState, type FormEvent } from 'react';
import { ShieldCheck } from 'lucide-react';
import type {
  AvailableOAuthConnector,
  Capabilities,
  ConnectedOAuthAccount,
  ExplainAuthzResponse,
} from '../gen/converge/v1/auth_pb.js';
import { AutonomyTier, Priority } from '../gen/converge/v1/converge_pb.js';
import type { VerifyAuditChainResponse } from '../gen/converge/v1/studio_pb.js';
import { formatTimestamp } from '../api/client.js';
import { ConfirmDialog } from './ConfirmDialog.js';

function oauthStatusMeta(raw: string): { status: string; label: string; tone: 'ok' | 'warn' | 'err' } {
  switch (raw) {
    case 'connected':
      return { status: 'connected', label: 'Connected', tone: 'ok' };
    case 'refreshable':
      return { status: 'refreshable', label: 'Connected (auto-refresh)', tone: 'ok' };
    case 'expiring_soon':
      return { status: 'expiring_soon', label: 'Expiring soon', tone: 'warn' };
    case 'needs_reconnect':
      return { status: 'needs_reconnect', label: 'Needs reconnect', tone: 'err' };
    default:
      return { status: 'not_connected', label: 'Not connected', tone: 'warn' };
  }
}

export interface SubmitWorkOrderInput {
  repoPath: string;
  team: string;
  tenantId: string;
  dataRegion: string;
  tier: AutonomyTier;
  priority: Priority;
  intentSummary: string;
  sourceRef: string;
  command: string;
  codemodOnly: boolean;
  allowAutoMerge: boolean;
}

export interface ExplainInput {
  action: string;
  resourceId: string;
  team: string;
  tenantId: string;
  dataRegion: string;
  repoPath: string;
}

export interface OperationsAuditViewProps {
  paused: boolean;
  autoMergePaused: boolean;
  canaryCircuitOpen: boolean;
  capabilities?: Capabilities;
  auditResult?: VerifyAuditChainResponse;
  explainResult?: ExplainAuthzResponse;
  oauthAccounts?: ConnectedOAuthAccount[];
  availableOAuthConnectors?: AvailableOAuthConnector[];
  oauthRegion?: string;
  oauthStatusMessage?: string;
  oauthErrorMessage?: string;
  lastSubmittedWorkflowId?: string;
  loading: boolean;
  onSetControlFlags: (paused: boolean, autoMergePaused: boolean, reason: string) => Promise<void>;
  onResetCanary: (reason: string) => Promise<void>;
  onVerifyAudit: (date: string, maxRecords: number) => Promise<void>;
  onExplainAuthz: (input: ExplainInput) => Promise<void>;
  onSubmitWorkOrder: (input: SubmitWorkOrderInput) => Promise<void>;
  onRefreshOAuth?: () => Promise<void>;
  onConnectOAuth?: (connector: string) => Promise<void>;
  onRevokeOAuth?: (connector: string) => Promise<void>;
}

export function OperationsAuditView({
  paused,
  autoMergePaused,
  canaryCircuitOpen,
  capabilities,
  auditResult,
  explainResult,
  oauthAccounts = [],
  availableOAuthConnectors = [],
  oauthRegion = '',
  oauthStatusMessage = '',
  oauthErrorMessage = '',
  lastSubmittedWorkflowId,
  loading,
  onSetControlFlags,
  onResetCanary,
  onVerifyAudit,
  onExplainAuthz,
  onSubmitWorkOrder,
  onRefreshOAuth,
  onConnectOAuth,
  onRevokeOAuth,
}: OperationsAuditViewProps) {
  const [nextPaused, setNextPaused] = useState(paused);
  const [nextAutoMergePaused, setNextAutoMergePaused] = useState(autoMergePaused);
  const [confirmKind, setConfirmKind] = useState<'flags' | 'canary' | null>(null);
  const [confirmReason, setConfirmReason] = useState('');
  const [revokeConnector, setRevokeConnector] = useState<string | null>(null);

  const [auditDate, setAuditDate] = useState('');
  const [auditMax, setAuditMax] = useState('100');

  const [explainAction, setExplainAction] = useState('task:submit');
  const [explainResource, setExplainResource] = useState('');
  const [explainTeam, setExplainTeam] = useState('');
  const [explainTenant, setExplainTenant] = useState('');
  const [explainRegion, setExplainRegion] = useState('');
  const [explainRepo, setExplainRepo] = useState('');

  const [repoPath, setRepoPath] = useState('');
  const [team, setTeam] = useState('');
  const [tenantId, setTenantId] = useState('');
  const [dataRegion, setDataRegion] = useState('');
  const [tier, setTier] = useState<AutonomyTier>(AutonomyTier.AUTONOMY_TIER_1_SCOPED);
  const [priority, setPriority] = useState<Priority>(Priority.P1_FLEET);
  const [intentSummary, setIntentSummary] = useState('');
  const [sourceRef, setSourceRef] = useState('');
  const [command, setCommand] = useState('');
  const [codemodOnly, setCodemodOnly] = useState(false);
  const [allowAutoMerge, setAllowAutoMerge] = useState(false);

  const ids = {
    pausedCheck: useId(),
    autoMergeCheck: useId(),
    flagsHint: useId(),
    canaryHint: useId(),
    auditDate: useId(),
    auditMax: useId(),
    auditHint: useId(),
    expAction: useId(),
    expRes: useId(),
    expTeam: useId(),
    expTenant: useId(),
    expRegion: useId(),
    expRepo: useId(),
    woRepo: useId(),
    woTeam: useId(),
    woTenant: useId(),
    woRegion: useId(),
    woTier: useId(),
    woPriority: useId(),
    woIntent: useId(),
    woSource: useId(),
    woCommand: useId(),
    woSubmitHint: useId(),
    oauthCaption: useId(),
    availOAuthCaption: useId(),
    oauthInteractiveHint: useId(),
  };

  const canWriteFlags = Boolean(capabilities?.canWriteFlags);
  const canResetCanary = Boolean(capabilities?.canResetCanary);
  const canVerifyAudit = Boolean(capabilities?.canVerifyAudit);
  const canSubmit = Boolean(capabilities?.canSubmitTask);
  const canConnectOAuth = Boolean(capabilities?.interactiveWebSession);

  const flagsHint = capabilities?.elevationHints?.['flags:write'] ?? '';
  const canaryHint = capabilities?.elevationHints?.['canary:reset'] ?? '';
  const auditHint = capabilities?.elevationHints?.['audit:verify'] ?? '';
  const submitHint = capabilities?.elevationHints?.['task:submit'] ?? '';

  function handleAuditSubmit(e: FormEvent) {
    e.preventDefault();
    const maxN = Number.parseInt(auditMax, 10);
    void onVerifyAudit(auditDate.trim(), Number.isFinite(maxN) && maxN > 0 ? maxN : 100);
  }

  function handleExplainSubmit(e: FormEvent) {
    e.preventDefault();
    void onExplainAuthz({
      action: explainAction,
      resourceId: explainResource.trim(),
      team: explainTeam.trim(),
      tenantId: explainTenant.trim(),
      dataRegion: explainRegion.trim(),
      repoPath: explainRepo.trim(),
    });
  }

  function handleWorkOrderSubmit(e: FormEvent) {
    e.preventDefault();
    void onSubmitWorkOrder({
      repoPath: repoPath.trim(),
      team: team.trim(),
      tenantId: tenantId.trim(),
      dataRegion: dataRegion.trim(),
      tier,
      priority,
      intentSummary: intentSummary.trim(),
      sourceRef: sourceRef.trim(),
      command: command.trim(),
      codemodOnly,
      allowAutoMerge,
    });
  }

  return (
    <div className="split-workbench">
      <section aria-labelledby="ops-heading" className="card">
        <h1 id="ops-heading" className="page-heading">
          <ShieldCheck size={20} aria-hidden="true" /> Operations &amp; Audit
        </h1>
        <p className="field-hint">
          Break-glass control switches, WORM chain verification, policy explanations, and work order submission.
        </p>

        <div className="card">
          <h2 className="section-heading">Kill Switches &amp; Canary Circuit</h2>
          <div className="filters-row">
            <label className="checkbox-field" htmlFor={ids.pausedCheck}>
              <input
                id={ids.pausedCheck}
                type="checkbox"
                checked={nextPaused}
                onChange={(e) => setNextPaused(e.target.checked)}
              />
              Factory Paused
            </label>
            <label className="checkbox-field" htmlFor={ids.autoMergeCheck}>
              <input
                id={ids.autoMergeCheck}
                type="checkbox"
                checked={nextAutoMergePaused}
                onChange={(e) => setNextAutoMergePaused(e.target.checked)}
              />
              Auto-Merge Paused
            </label>
            <button
              type="button"
              className="btn btn-danger"
              disabled={!canWriteFlags || loading}
              aria-describedby={!canWriteFlags && flagsHint ? ids.flagsHint : undefined}
              onClick={() => {
                setConfirmReason('');
                setConfirmKind('flags');
              }}
            >
              Update Control Flags
            </button>
            <button
              type="button"
              className="btn"
              disabled={!canResetCanary || loading}
              aria-describedby={!canResetCanary && canaryHint ? ids.canaryHint : undefined}
              onClick={() => {
                setConfirmReason('');
                setConfirmKind('canary');
              }}
            >
              Reset Canary Circuit ({canaryCircuitOpen ? 'OPEN' : 'CLOSED'})
            </button>
          </div>
          {!canWriteFlags && flagsHint ? (
            <p id={ids.flagsHint} className="field-hint">
              {flagsHint}
            </p>
          ) : null}
          {!canResetCanary && canaryHint ? (
            <p id={ids.canaryHint} className="field-hint">
              {canaryHint}
            </p>
          ) : null}
        </div>

        <div className="card">
          <h2 className="section-heading">WORM Audit Chain Verification</h2>
          <form className="filters-row" onSubmit={handleAuditSubmit}>
            <div className="field">
              <label htmlFor={ids.auditDate}>Partition Date (YYYY-MM-DD, optional)</label>
              <input
                id={ids.auditDate}
                type="text"
                value={auditDate}
                onChange={(e) => setAuditDate(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor={ids.auditMax}>Max Records</label>
              <input
                id={ids.auditMax}
                type="number"
                min={1}
                value={auditMax}
                onChange={(e) => setAuditMax(e.target.value)}
              />
            </div>
            <button
              type="submit"
              className="btn btn-primary"
              disabled={!canVerifyAudit || loading}
              aria-describedby={!canVerifyAudit && auditHint ? ids.auditHint : undefined}
            >
              Verify Audit Chain
            </button>
          </form>
          {!canVerifyAudit && auditHint ? (
            <p id={ids.auditHint} className="field-hint">
              {auditHint}
            </p>
          ) : null}
          {auditResult ? (
            <p className="field-hint">
              Valid: <strong>{auditResult.valid ? 'true' : 'false'}</strong> · Records Checked:{' '}
              {auditResult.recordsChecked} · Schema: {auditResult.schemaVersion || 'v2'} · Latest Hash:{' '}
              <code>{auditResult.latestRecordHash || 'n/a'}</code>
              {auditResult.firstError ? ` · Error: ${auditResult.firstError}` : ''}
            </p>
          ) : null}
        </div>

        <div className="card">
          <h2 className="section-heading">Explain Authorization Decision</h2>
          <form className="form-grid" onSubmit={handleExplainSubmit}>
            <div className="field">
              <label htmlFor={ids.expAction}>Action</label>
              <input
                id={ids.expAction}
                type="text"
                value={explainAction}
                onChange={(e) => setExplainAction(e.target.value)}
                required
              />
            </div>
            <div className="field">
              <label htmlFor={ids.expRes}>Resource ID</label>
              <input
                id={ids.expRes}
                type="text"
                value={explainResource}
                onChange={(e) => setExplainResource(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor={ids.expTeam}>Team</label>
              <input
                id={ids.expTeam}
                type="text"
                value={explainTeam}
                onChange={(e) => setExplainTeam(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor={ids.expTenant}>Tenant ID</label>
              <input
                id={ids.expTenant}
                type="text"
                value={explainTenant}
                onChange={(e) => setExplainTenant(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor={ids.expRegion}>Data Region</label>
              <input
                id={ids.expRegion}
                type="text"
                value={explainRegion}
                onChange={(e) => setExplainRegion(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor={ids.expRepo}>Repository</label>
              <input
                id={ids.expRepo}
                type="text"
                value={explainRepo}
                onChange={(e) => setExplainRepo(e.target.value)}
              />
            </div>
            <div>
              <button type="submit" className="btn btn-primary" disabled={loading}>
                Explain Policy
              </button>
            </div>
          </form>
          {explainResult ? (
            <div className="code-block">
              Decision: {explainResult.allowed ? 'ALLOWED' : 'DENIED'} ({explainResult.code}) — {explainResult.reason}
              {explainResult.evaluationTrace.length > 0 ? `\n${explainResult.evaluationTrace.join('\n')}` : ''}
            </div>
          ) : null}
        </div>

        <div className="card">
          <div className="filters-row">
            <div>
              <h2 id={ids.oauthCaption} className="section-heading">
                Connected OAuth Accounts
              </h2>
              <p className="field-hint">
                Cell-scoped delegated tokens{oauthRegion ? ` (${oauthRegion})` : ''}. Secrets never leave the encrypted vault.
              </p>
            </div>
            {onRefreshOAuth ? (
              <button type="button" className="btn" disabled={loading} onClick={() => void onRefreshOAuth()}>
                Refresh OAuth
              </button>
            ) : null}
          </div>
          {oauthStatusMessage ? (
            <div role="status" className="field-hint" style={{ marginBlockEnd: '0.5rem' }}>
              {oauthStatusMessage}
            </div>
          ) : null}
          {oauthErrorMessage ? (
            <div role="alert" className="alert-banner" style={{ marginBlockEnd: '0.5rem' }}>
              {oauthErrorMessage}
            </div>
          ) : null}
          {availableOAuthConnectors.length > 0 ? (
            <div style={{ marginBlockEnd: '1rem' }}>
              <h3 id={ids.availOAuthCaption} className="field-hint" style={{ fontWeight: 600 }}>
                Available OAuth Connectors
              </h3>
              <div tabIndex={0} role="region" aria-labelledby={ids.availOAuthCaption} className="table-wrapper">
                <table className="studio-table">
                  <caption className="visually-hidden">Available OAuth Connectors</caption>
                  <thead>
                    <tr>
                      <th scope="col">Connector</th>
                      <th scope="col">Kind</th>
                      <th scope="col">Scopes</th>
                      <th scope="col">Status</th>
                      <th scope="col">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {availableOAuthConnectors.map((item) => {
                      const label = item.displayName || item.connector;
                      const health = oauthStatusMeta(item.status || (item.connected ? 'connected' : 'not_connected'));
                      const needsPrimaryAction = health.status === 'not_connected' || health.status === 'needs_reconnect';
                      const actionVerb = health.status === 'not_connected' ? 'Connect' : 'Reconnect';
                      return (
                        <tr key={item.connector}>
                          <td data-label="Connector">
                            <strong>{label}</strong> (<code>{item.connector}</code>)
                          </td>
                          <td data-label="Kind">{item.kind || '—'}</td>
                          <td data-label="Scopes">{item.scopes.join(', ') || '—'}</td>
                          <td data-label="Status">
                            <span className="pill" data-tone={health.tone}>
                              {health.label}
                            </span>
                          </td>
                          <td data-label="Actions">
                            <button
                              type="button"
                              className={needsPrimaryAction ? 'btn btn-primary' : 'btn'}
                              disabled={loading || !onConnectOAuth || !canConnectOAuth}
                              aria-describedby={!canConnectOAuth ? ids.oauthInteractiveHint : undefined}
                              onClick={() => void onConnectOAuth?.(item.connector)}
                            >
                              {actionVerb} {label}
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              {!canConnectOAuth ? (
                <p id={ids.oauthInteractiveHint} className="field-hint">
                  Connecting delegated OAuth accounts requires an interactive human web session.
                </p>
              ) : null}
            </div>
          ) : null}
          {oauthAccounts.length === 0 ? (
            <p className="empty-state">No delegated OAuth connectors active in this cell.</p>
          ) : (
            <div tabIndex={0} role="region" aria-labelledby={ids.oauthCaption} className="table-wrapper">
              <table className="studio-table">
                <caption className="visually-hidden">Connected OAuth Accounts</caption>
                <thead>
                  <tr>
                    <th scope="col">Connector</th>
                    <th scope="col">Region</th>
                    <th scope="col">Scopes</th>
                    <th scope="col">Health</th>
                    <th scope="col">Updated</th>
                    <th scope="col">Expires</th>
                    <th scope="col">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {oauthAccounts.map((acct) => {
                    const health = oauthStatusMeta(acct.status || 'connected');
                    return (
                    <tr key={`${acct.connector}-${acct.dataRegion}`}>
                      <td data-label="Connector">
                        <code>{acct.connector}</code>
                      </td>
                      <td data-label="Region">{acct.dataRegion || oauthRegion || 'default'}</td>
                      <td data-label="Scopes">{acct.scopes.join(', ') || '—'}</td>
                      <td data-label="Health">
                        <span className="pill" data-tone={health.tone}>
                          {health.label}
                        </span>{' '}
                        <span className="field-hint">{acct.hasRefreshToken ? 'Auto-refresh' : 'Manual'}</span>
                      </td>
                      <td data-label="Updated">{formatTimestamp(acct.updatedAt)}</td>
                      <td data-label="Expires">{acct.expiresAt ? formatTimestamp(acct.expiresAt) : 'None'}</td>
                      <td data-label="Actions">
                        <button
                          type="button"
                          className="btn btn-danger"
                          disabled={loading || !onRevokeOAuth}
                          onClick={() => setRevokeConnector(acct.connector)}
                        >
                          Revoke {acct.connector}
                        </button>
                      </td>
                    </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </section>

      <section aria-labelledby="submit-heading" className="card">
        <h2 id="submit-heading" className="section-heading">
          Submit Repo Work Order
        </h2>
        <form className="form-grid" onSubmit={handleWorkOrderSubmit}>
          <div className="field">
            <label htmlFor={ids.woRepo}>Repository Path</label>
            <input
              id={ids.woRepo}
              type="text"
              value={repoPath}
              onChange={(e) => setRepoPath(e.target.value)}
              required
            />
          </div>
          <div className="field">
            <label htmlFor={ids.woTeam}>Team</label>
            <input id={ids.woTeam} type="text" value={team} onChange={(e) => setTeam(e.target.value)} required />
          </div>
          <div className="field">
            <label htmlFor={ids.woTenant}>Tenant ID (optional)</label>
            <input id={ids.woTenant} type="text" value={tenantId} onChange={(e) => setTenantId(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor={ids.woRegion}>Data Region</label>
            <input
              id={ids.woRegion}
              type="text"
              value={dataRegion}
              onChange={(e) => setDataRegion(e.target.value)}
            />
          </div>
          <div className="field">
            <label htmlFor={ids.woTier}>Autonomy Tier</label>
            <select
              id={ids.woTier}
              value={String(tier)}
              onChange={(e) => setTier(Number(e.target.value) as AutonomyTier)}
            >
              <option value={String(AutonomyTier.AUTONOMY_TIER_0_AUTOMATED)}>Tier 0 — Automated</option>
              <option value={String(AutonomyTier.AUTONOMY_TIER_1_SCOPED)}>Tier 1 — Scoped</option>
              <option value={String(AutonomyTier.AUTONOMY_TIER_2_MULTI_REPO)}>Tier 2 — Multi-Repo</option>
              <option value={String(AutonomyTier.AUTONOMY_TIER_3_HIGH_ASSURANCE)}>Tier 3 — High Assurance</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor={ids.woPriority}>Priority</label>
            <select
              id={ids.woPriority}
              value={String(priority)}
              onChange={(e) => setPriority(Number(e.target.value) as Priority)}
            >
              <option value={String(Priority.P0_SECURITY)}>P0 Security</option>
              <option value={String(Priority.P1_FLEET)}>P1 Fleet</option>
              <option value={String(Priority.P2_PRODUCT)}>P2 Product</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor={ids.woSource}>Source Reference</label>
            <input id={ids.woSource} type="text" value={sourceRef} onChange={(e) => setSourceRef(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor={ids.woCommand}>Command Override (optional)</label>
            <input id={ids.woCommand} type="text" value={command} onChange={(e) => setCommand(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor={ids.woIntent}>Intent Summary</label>
            <textarea
              id={ids.woIntent}
              rows={3}
              value={intentSummary}
              onChange={(e) => setIntentSummary(e.target.value)}
              required
            />
          </div>
          <div className="action-row">
            <label className="checkbox-field">
              <input type="checkbox" checked={codemodOnly} onChange={(e) => setCodemodOnly(e.target.checked)} />
              Codemod Only
            </label>
            <label className="checkbox-field">
              <input
                type="checkbox"
                checked={allowAutoMerge}
                onChange={(e) => setAllowAutoMerge(e.target.checked)}
              />
              Allow Auto-Merge
            </label>
          </div>
          <div>
            <button
              type="submit"
              className="btn btn-primary"
              disabled={!canSubmit || loading}
              aria-describedby={!canSubmit && submitHint ? ids.woSubmitHint : undefined}
            >
              Submit Work Order
            </button>
          </div>
        </form>
        {!canSubmit && submitHint ? (
          <p id={ids.woSubmitHint} className="field-hint">
            {submitHint}
          </p>
        ) : null}
        {lastSubmittedWorkflowId ? (
          <p className="field-hint">
            Dispatched workflow: <code>{lastSubmittedWorkflowId}</code>
          </p>
        ) : null}
      </section>

      <ConfirmDialog
        open={confirmKind === 'flags'}
        title="Confirm Control Flag Change"
        description={`Apply Factory Paused=${String(nextPaused)} and Auto-Merge Paused=${String(nextAutoMergePaused)}?`}
        confirmLabel="Apply Control Flags"
        cancelLabel="Cancel"
        destructive
        requireReason
        reasonLabel="Change Reason"
        reasonValue={confirmReason}
        onReasonChange={setConfirmReason}
        onCancel={() => setConfirmKind(null)}
        onConfirm={async () => {
          const r = confirmReason.trim() || 'operator_update';
          setConfirmKind(null);
          await onSetControlFlags(nextPaused, nextAutoMergePaused, r);
        }}
      />

      <ConfirmDialog
        open={confirmKind === 'canary'}
        title="Reset Canary Circuit Breaker?"
        description="This re-enables fleet canary rollouts after operator remediation."
        confirmLabel="Confirm Reset"
        cancelLabel="Cancel"
        destructive
        requireReason
        reasonLabel="Reset Reason"
        reasonValue={confirmReason}
        onReasonChange={setConfirmReason}
        onCancel={() => setConfirmKind(null)}
        onConfirm={async () => {
          const r = confirmReason.trim() || 'operator_reset';
          setConfirmKind(null);
          await onResetCanary(r);
        }}
      />

      <ConfirmDialog
        open={revokeConnector !== null}
        title={`Revoke ${revokeConnector ?? ''} OAuth Connection?`}
        description="This deletes your delegated OAuth token from the regional vault. Future source fetches using delegated OAuth will require reconnecting."
        confirmLabel="Revoke Connection"
        cancelLabel="Cancel"
        destructive
        onCancel={() => setRevokeConnector(null)}
        onConfirm={async () => {
          const target = revokeConnector;
          setRevokeConnector(null);
          if (target && onRevokeOAuth) {
            await onRevokeOAuth(target);
          }
        }}
      />
    </div>
  );
}
