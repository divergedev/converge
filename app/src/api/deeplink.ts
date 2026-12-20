import type { CellConfig } from '@/src/types/cell';

export type DeepLinkResult =
  | { ok: true; cell: CellConfig; targetPath: string }
  | { ok: false; error: string };

const EXACT_ROUTES: Record<string, string> = {
  '/inbox': '/(tabs)/inbox',
  '/missions': '/(tabs)/missions',
  '/floor': '/(tabs)/floor',
  '/catalog': '/(tabs)/catalog',
  '/ops': '/(tabs)/ops',
  '/pair': '/pair',
};

function normalizeTargetPath(rawPathname: string): string | null {
  if (!rawPathname || !rawPathname.startsWith('/')) {
    return null;
  }
  if (rawPathname.includes('..') || rawPathname.includes('\\') || rawPathname.includes('//')) {
    return null;
  }

  let normalized = rawPathname;
  if (normalized.startsWith('/ui/')) {
    normalized = normalized.slice(3);
  } else if (normalized.startsWith('/u/')) {
    normalized = normalized.slice(2);
  } else if (normalized === '/ui' || normalized === '/u') {
    return '/(tabs)/inbox';
  }

  if (normalized.endsWith('/') && normalized.length > 1) {
    normalized = normalized.slice(0, -1);
  }
  if (normalized === '/') {
    return '/(tabs)/inbox';
  }
  if (normalized in EXACT_ROUTES) {
    return EXACT_ROUTES[normalized];
  }

  for (const prefix of ['/missions/', '/runs/']) {
    if (normalized.startsWith(prefix)) {
      const id = normalized.slice(prefix.length);
      if (id && !id.includes('/') && !id.includes('.') && !/\s/.test(id)) {
        return `${prefix}${encodeURIComponent(decodeURIComponent(id))}`;
      }
      return null;
    }
  }

  return null;
}

function originHost(urlOrHost: string): string {
  try {
    return new URL(urlOrHost).host.toLowerCase();
  } catch {
    return urlOrHost.trim().toLowerCase();
  }
}

/**
 * Origin-first deep-link resolution:
 * 1. Match the link's host/origin against paired cells BEFORE looking at the target ID.
 * 2. Validate that the path is strictly allowlisted (no traversal, no multi-segment injection).
 */
export function resolveOriginFirstDeepLink(rawUrl: string, pairedCells: CellConfig[]): DeepLinkResult {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { ok: false, error: 'Empty deep link URL.' };
  }
  const schemeSep = trimmed.indexOf('://');
  if (schemeSep === -1) {
    return { ok: false, error: 'Malformed deep link URL.' };
  }
  const afterScheme = trimmed.slice(schemeSep + 3);
  const pathStart = afterScheme.indexOf('/');
  if (pathStart !== -1) {
    const rawPathPart = afterScheme.slice(pathStart).split(/[?#]/, 1)[0];
    if (
      rawPathPart.includes('..') ||
      /%2e%2e/i.test(rawPathPart) ||
      rawPathPart.includes('\\') ||
      rawPathPart.includes('//')
    ) {
      return { ok: false, error: 'Deep link path contains forbidden traversal or double-slash segment.' };
    }
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: 'Malformed deep link URL.' };
  }
  if (parsed.protocol !== 'https:') {
    return { ok: false, error: 'Deep links must use HTTPS.' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: 'Deep link must not contain embedded credentials.' };
  }
  if (parsed.pathname === '/auth/mobile/callback') {
    return { ok: false, error: 'OAuth callback handled by auth session.' };
  }

  const linkHost = parsed.host.toLowerCase();
  const matchedCell = pairedCells.find(
    (c) =>
      c.universalLinkHost.toLowerCase() === linkHost ||
      originHost(c.webBaseUrl) === linkHost ||
      originHost(c.apiBaseUrl) === linkHost,
  );
  if (!matchedCell) {
    return { ok: false, error: `No paired cell matches host "${linkHost}".` };
  }

  const targetPath = normalizeTargetPath(parsed.pathname);
  if (!targetPath) {
    return { ok: false, error: `Unsupported deep link path "${parsed.pathname}".` };
  }

  return {
    ok: true,
    cell: matchedCell,
    targetPath,
  };
}
