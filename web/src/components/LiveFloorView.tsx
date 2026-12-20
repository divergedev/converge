import { useId, useState, type FormEvent } from 'react';
import { Activity, Columns3, Table2 } from 'lucide-react';
import type { FactorySummary, RunSummary } from '../gen/converge/v1/studio_pb.js';
import { formatTimestamp } from '../api/client.js';

export interface RunFilterState {
  state: string;
  team: string;
  repoPath: string;
  dataRegion: string;
}

export interface LiveFloorViewProps {
  summary?: FactorySummary;
  runs: RunSummary[];
  selectedWorkflowId: string;
  filters: RunFilterState;
  loading: boolean;
  onFiltersChange: (next: RunFilterState) => void;
  onApplyFilters: () => void;
  onSelectRun: (workflowId: string) => void;
}

const KANBAN_STATES = ['QUEUED', 'RUNNING', 'PAUSED', 'WAITING_APPROVAL', 'ESCALATED', 'MERGED', 'FAILED'] as const;

export function LiveFloorView({
  summary,
  runs,
  selectedWorkflowId,
  filters,
  loading,
  onFiltersChange,
  onApplyFilters,
  onSelectRun,
}: LiveFloorViewProps) {
  const [viewMode, setViewMode] = useState<'table' | 'kanban'>('table');
  const captionId = useId();
  const stateFilterId = useId();
  const teamFilterId = useId();
  const repoFilterId = useId();
  const regionFilterId = useId();

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    onApplyFilters();
  }

  return (
    <section aria-labelledby="floor-heading" className="card">
      <div className="filters-row">
        <div>
          <h1 id="floor-heading" className="page-heading">
            <Activity size={20} aria-hidden="true" /> Live Floor
          </h1>
          <p className="field-hint">Scoped factory telemetry, spend, and live run execution.</p>
        </div>
        <div className="action-row" role="group" aria-label="Floor layout">
          <button
            type="button"
            className="btn"
            aria-pressed={viewMode === 'table'}
            onClick={() => setViewMode('table')}
          >
            <Table2 size={16} aria-hidden="true" /> Table
          </button>
          <button
            type="button"
            className="btn"
            aria-pressed={viewMode === 'kanban'}
            onClick={() => setViewMode('kanban')}
          >
            <Columns3 size={16} aria-hidden="true" /> Kanban
          </button>
        </div>
      </div>

      {summary ? (
        <div className="kpi-grid" aria-label="Factory summary metrics">
          <div className="kpi-card">
            <div className="kpi-label">Active Runs</div>
            <div className="kpi-value">{summary.activeRuns}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">Paused</div>
            <div className="kpi-value">{summary.pausedRuns}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">Escalated</div>
            <div className="kpi-value">{summary.escalatedRuns}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">Waiting Approval</div>
            <div className="kpi-value">{summary.waitingApprovalRuns}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">Merged</div>
            <div className="kpi-value">{summary.mergedRuns}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">Spend (USD)</div>
            <div className="kpi-value">${(Number(summary.spendCentsUsd) / 100).toFixed(2)}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">Avg Attempts</div>
            <div className="kpi-value">{summary.avgAttempts.toFixed(2)}</div>
          </div>
        </div>
      ) : null}

      <form className="filters-row" onSubmit={handleSubmit}>
        <div className="field">
          <label htmlFor={stateFilterId}>State</label>
          <select
            id={stateFilterId}
            value={filters.state}
            onChange={(e) => onFiltersChange({ ...filters, state: e.target.value })}
          >
            <option value="">All states</option>
            {KANBAN_STATES.map((st) => (
              <option key={st} value={st}>
                {st}
              </option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor={teamFilterId}>Team</label>
          <input
            id={teamFilterId}
            type="text"
            value={filters.team}
            onChange={(e) => onFiltersChange({ ...filters, team: e.target.value })}
          />
        </div>
        <div className="field">
          <label htmlFor={repoFilterId}>Repository</label>
          <input
            id={repoFilterId}
            type="text"
            value={filters.repoPath}
            onChange={(e) => onFiltersChange({ ...filters, repoPath: e.target.value })}
          />
        </div>
        <div className="field">
          <label htmlFor={regionFilterId}>Data Region</label>
          <input
            id={regionFilterId}
            type="text"
            value={filters.dataRegion}
            onChange={(e) => onFiltersChange({ ...filters, dataRegion: e.target.value })}
          />
        </div>
        <button type="submit" className="btn btn-primary" disabled={loading}>
          Apply Filters
        </button>
      </form>

      {runs.length === 0 ? (
        <p className="field-hint">No workflow runs match your current scope and filters.</p>
      ) : viewMode === 'table' ? (
        <div tabIndex={0} role="region" aria-labelledby={captionId} className="table-wrapper">
          <table className="studio-table runs-table">
            <caption id={captionId}>Factory workflow runs</caption>
            <thead>
              <tr>
                <th scope="col">Workflow</th>
                <th scope="col">State</th>
                <th scope="col">Repo</th>
                <th scope="col">Region / Team</th>
                <th scope="col">Attempts</th>
                <th scope="col">Updated</th>
                <th scope="col">Actions</th>
              </tr>
            </thead>
            <tbody>
              {runs.map((run) => (
                <tr key={run.workflowId}>
                  <th scope="row">{run.workflowId}</th>
                  <td>
                    <span
                      className="pill"
                      data-tone={
                        run.state === 'MERGED'
                          ? 'ok'
                          : run.state === 'ESCALATED' || run.state === 'FAILED'
                            ? 'danger'
                            : 'warn'
                      }
                    >
                      {run.state}
                    </span>
                  </td>
                  <td>{run.repoPath}</td>
                  <td>
                    {run.dataRegion || '—'} / {run.team || '—'}
                    {run.tenantId ? ` (${run.tenantId})` : ''}
                  </td>
                  <td>
                    {run.attempts}
                    {run.maxAttempts > 0 ? ` / ${run.maxAttempts}` : ''}
                  </td>
                  <td>{formatTimestamp(run.updatedAt)}</td>
                  <td>
                    <button
                      type="button"
                      className="btn"
                      aria-pressed={selectedWorkflowId === run.workflowId}
                      onClick={() => onSelectRun(run.workflowId)}
                    >
                      Inspect Run
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="kanban-grid" aria-label="Runs grouped by state">
          {KANBAN_STATES.map((col) => {
            const colRuns = runs.filter((r) => r.state === col);
            return (
              <div key={col} className="kanban-col">
                <h2 className="section-heading">
                  {col} ({colRuns.length})
                </h2>
                {colRuns.map((run) => (
                  <div key={run.workflowId} className="card">
                    <div>
                      <strong>{run.workflowId}</strong>
                    </div>
                    <div className="field-hint">{run.repoPath}</div>
                    <button
                      type="button"
                      className="btn"
                      onClick={() => onSelectRun(run.workflowId)}
                    >
                      Inspect Run
                    </button>
                  </div>
                ))}
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}
