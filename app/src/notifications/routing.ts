import type { CellConfig } from '@/src/types/cell';

export const VALID_PUSH_KINDS = [
  'plan_approval',
  'clarification',
  'mission_escalated',
  'mission_merged',
  'mission_converged',
  'escalation',
  'run_merged',
  'run_converged',
] as const;

export type ZeroPiiPushKind = (typeof VALID_PUSH_KINDS)[number];

export interface ZeroPiiPushPayload {
  cell_id: string;
  kind: ZeroPiiPushKind;
  target_id: string;
}

export type PushRouteResult =
  | { ok: true; cell: CellConfig; targetPath: string }
  | { ok: false; error: string };

const CELL_ID_RE = /^[a-z0-9_-]{1,32}$/;
const TARGET_ID_RE = /^[a-zA-Z0-9._:-]{1,128}$/;

export function parseZeroPiiPushPayload(data: unknown): ZeroPiiPushPayload | null {
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    return null;
  }
  const rec = data as Record<string, unknown>;
  const rawCell = typeof rec.cell_id === 'string' ? rec.cell_id.trim().toLowerCase() : '';
  const rawKind = typeof rec.kind === 'string' ? rec.kind.trim() : '';
  const rawTarget = typeof rec.target_id === 'string' ? rec.target_id.trim() : '';

  if (!CELL_ID_RE.test(rawCell)) {
    return null;
  }
  if (!(VALID_PUSH_KINDS as readonly string[]).includes(rawKind)) {
    return null;
  }
  if (!TARGET_ID_RE.test(rawTarget) || rawTarget.includes('..')) {
    return null;
  }

  return {
    cell_id: rawCell,
    kind: rawKind as ZeroPiiPushKind,
    target_id: rawTarget,
  };
}

export function resolvePushTargetRoute(
  payload: ZeroPiiPushPayload,
  pairedCells: CellConfig[],
): PushRouteResult {
  const targetRegion = payload.cell_id.trim().toLowerCase();
  const matches = pairedCells.filter(
    (c) => c.cellRegion.trim().toLowerCase() === targetRegion,
  );
  if (matches.length === 0) {
    return { ok: false, error: `No paired cell matches region "${payload.cell_id}".` };
  }
  if (matches.length > 1) {
    return { ok: false, error: `Ambiguous region "${payload.cell_id}": multiple paired cells match.` };
  }
  const matchedCell = matches[0];

  const encodedId = encodeURIComponent(payload.target_id);
  switch (payload.kind) {
    case 'plan_approval':
    case 'clarification':
    case 'mission_escalated':
    case 'mission_merged':
    case 'mission_converged':
      return { ok: true, cell: matchedCell, targetPath: `/missions/${encodedId}` };
    case 'escalation':
    case 'run_merged':
    case 'run_converged':
      return { ok: true, cell: matchedCell, targetPath: `/runs/${encodedId}` };
    default:
      return { ok: false, error: `Unsupported push event kind.` };
  }
}
