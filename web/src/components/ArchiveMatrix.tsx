import type { AttemptCellSummary } from '../gen/converge/v1/converge_pb.js';

export interface ArchiveMatrixProps {
  cells: AttemptCellSummary[];
  canPromote: boolean;
  canSteer: boolean;
  loading?: boolean;
  onPromoteCell?: (cellId: string) => void;
  onForkFromCell?: (cellId: string) => void;
}

function statusTone(status: string): 'ok' | 'warn' | 'bad' | 'neutral' {
  switch (status) {
    case 'PUBLISHED':
    case 'VERIFIED':
      return 'ok';
    case 'CANDIDATE':
    case 'PENDING':
      return 'neutral';
    case 'INFRA_FAILED':
    case 'STALE_BASE':
      return 'warn';
    case 'DEAD_END':
      return 'bad';
    default:
      return 'neutral';
  }
}

export function ArchiveMatrix({
  cells,
  canPromote,
  canSteer,
  loading = false,
  onPromoteCell,
  onForkFromCell,
}: ArchiveMatrixProps) {
  if (cells.length === 0) {
    return null;
  }

  // Group alias strategies onto their canonical cellId so byte-identical diffs collapse into one slot.
  const aliasesByCanonical = new Map<string, string[]>();
  const canonicalCells: AttemptCellSummary[] = [];
  for (const c of cells) {
    if (c.aliasOf) {
      const existing = aliasesByCanonical.get(c.aliasOf) ?? [];
      existing.push(c.strategy || c.cellId);
      aliasesByCanonical.set(c.aliasOf, existing);
      continue;
    }
    canonicalCells.push(c);
  }

  const strategies = Array.from(new Set(canonicalCells.map((c) => c.strategy || 'minimal_fix'))).sort();
  const columns = Array.from(
    new Set(canonicalCells.map((c) => `${c.modelRung || 'default'}#g${c.dispatchSeq || 1}`)),
  ).sort();

  const cellMap = new Map<string, AttemptCellSummary>();
  for (const c of canonicalCells) {
    const key = `${c.strategy || 'minimal_fix'}|${c.modelRung || 'default'}#g${c.dispatchSeq || 1}`;
    cellMap.set(key, c);
  }

  return (
    <section aria-label="Attempt Archive Matrix" className="panel" data-testid="archive-matrix">
      <div className="section-head">
        <h3>Attempt Archive Matrix</h3>
        <span className="field-hint">
          {canonicalCells.length} canonical cell{canonicalCells.length === 1 ? '' : 's'}
          {cells.length > canonicalCells.length
            ? ` (${cells.length - canonicalCells.length} deduplicated alias${cells.length - canonicalCells.length === 1 ? '' : 'es'})`
            : ''}
        </span>
      </div>
      <div style={{ overflowX: 'auto' }}>
        <table className="data-table">
          <thead>
            <tr>
              <th scope="col">Strategy</th>
              {columns.map((col) => (
                <th key={col} scope="col">
                  {col}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {strategies.map((strat) => (
              <tr key={strat}>
                <th scope="row">
                  <code>{strat}</code>
                </th>
                {columns.map((col) => {
                  const cell = cellMap.get(`${strat}|${col}`);
                  if (!cell) {
                    return (
                      <td key={col}>
                        <span className="field-hint">—</span>
                      </td>
                    );
                  }
                  const aliases = aliasesByCanonical.get(cell.cellId) ?? [];
                  const promotable =
                    canPromote &&
                    onPromoteCell &&
                    (cell.status === 'CANDIDATE' || cell.status === 'VERIFIED');
                  const forkable = canSteer && onForkFromCell && cell.status !== 'STALE_BASE';
                  return (
                    <td key={col}>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem' }}>
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.25rem', alignItems: 'center' }}>
                          <span className="pill" data-tone={statusTone(cell.status)}>
                            {cell.status}
                          </span>
                          {cell.preverifyOk ? (
                            <span className="pill" data-tone="ok">
                              preverify
                            </span>
                          ) : null}
                          {cell.postCiStatus ? (
                            <span
                              className="pill"
                              data-tone={
                                cell.postCiStatus === 'PASSED'
                                  ? 'ok'
                                  : cell.postCiStatus === 'FAILED'
                                    ? 'bad'
                                    : 'neutral'
                              }
                            >
                              ci:{cell.postCiStatus.toLowerCase()}
                            </span>
                          ) : null}
                        </div>
                        <span className="field-hint">
                          <code>{cell.cellId.slice(0, 8)}</code> · {cell.diffLines} lines · {cell.spendCents}¢
                        </span>
                        {aliases.length > 0 ? (
                          <span className="field-hint">also produced by: {aliases.join(', ')}</span>
                        ) : null}
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.25rem' }}>
                          {promotable ? (
                            <button
                              type="button"
                              className="btn"
                              disabled={loading}
                              onClick={() => onPromoteCell(cell.cellId)}
                            >
                              Promote Cell
                            </button>
                          ) : null}
                          {forkable ? (
                            <button
                              type="button"
                              className="btn"
                              disabled={loading}
                              onClick={() => onForkFromCell(cell.cellId)}
                            >
                              Fork &amp; Steer
                            </button>
                          ) : null}
                        </div>
                      </div>
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
