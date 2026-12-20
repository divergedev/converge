import type { AuthDiscoveryDocument, CellConfig, PairingPayload } from '@/src/types/cell';

export interface PairingValidationOptions {
  isDev?: boolean;
}

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]']);

export function isLoopbackHost(hostname: string): boolean {
  return LOOPBACK_HOSTS.has(hostname.toLowerCase());
}

export function normalizeOriginUrl(raw: string, opts: PairingValidationOptions = {}): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error('Server URL is required.');
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Server URL is not a valid URL.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Server URL must not contain embedded credentials.');
  }
  if (parsed.search || parsed.hash) {
    throw new Error('Server URL must not contain query parameters or fragments.');
  }
  const protocol = parsed.protocol.toLowerCase();
  if (protocol === 'https:') {
    return parsed.origin;
  }
  if (protocol === 'http:' && opts.isDev && isLoopbackHost(parsed.hostname)) {
    return parsed.origin;
  }
  throw new Error('Server URL must use HTTPS (HTTP loopback is allowed only in development builds).');
}

export function parsePairingInput(raw: string, opts: PairingValidationOptions = {}): PairingPayload {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error('Enter a pairing URL or JSON payload.');
  }

  if (trimmed.startsWith('{')) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      throw new Error('Pairing QR JSON could not be parsed.');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Pairing QR JSON must be an object.');
    }
    const obj = parsed as Record<string, unknown>;
    if (typeof obj.apiUrl !== 'string') {
      throw new Error('Pairing QR JSON is missing apiUrl.');
    }
    const apiUrl = normalizeOriginUrl(obj.apiUrl, opts);
    const webUrl = typeof obj.webUrl === 'string' && obj.webUrl.trim() ? normalizeOriginUrl(obj.webUrl, opts) : undefined;
    const region = typeof obj.region === 'string' && obj.region.trim() ? obj.region.trim().toLowerCase() : undefined;
    const displayName =
      typeof obj.displayName === 'string' && obj.displayName.trim() ? obj.displayName.trim() : undefined;
    return { apiUrl, webUrl, region, displayName };
  }

  return {
    apiUrl: normalizeOriginUrl(trimmed, opts),
  };
}

export function validateAuthDiscovery(
  doc: AuthDiscoveryDocument,
  fallbackApiBaseUrl: string,
  opts: PairingValidationOptions = {},
): CellConfig {
  if (!doc || typeof doc !== 'object') {
    throw new Error('Invalid /auth/config response.');
  }
  const issuer = normalizeOriginUrl(doc.issuer, opts);
  const mobileClientId = (doc.mobileClientId ?? '').trim();
  if (!mobileClientId) {
    throw new Error('/auth/config is missing mobileClientId.');
  }

  const apiBaseUrl = doc.apiBaseUrl ? normalizeOriginUrl(doc.apiBaseUrl, opts) : normalizeOriginUrl(fallbackApiBaseUrl, opts);
  const webBaseUrl = doc.webBaseUrl ? normalizeOriginUrl(doc.webBaseUrl, opts) : apiBaseUrl;

  const rawRedirect = (doc.redirectUri ?? '').trim();
  if (!rawRedirect) {
    throw new Error('/auth/config is missing redirectUri.');
  }
  let redirectParsed: URL;
  try {
    redirectParsed = new URL(rawRedirect);
  } catch {
    throw new Error('/auth/config redirectUri is not a valid URL.');
  }
  if (redirectParsed.username || redirectParsed.password) {
    throw new Error('/auth/config redirectUri must not contain embedded credentials.');
  }
  if (redirectParsed.protocol !== 'https:') {
    if (!(opts.isDev && redirectParsed.protocol === 'http:' && isLoopbackHost(redirectParsed.hostname))) {
      throw new Error('/auth/config redirectUri must use HTTPS.');
    }
  } else if (!opts.isDev && isLoopbackHost(redirectParsed.hostname)) {
    throw new Error('/auth/config redirectUri must not target loopback in production.');
  }
  if (!opts.isDev && isLoopbackHost(redirectParsed.hostname)) {
    throw new Error('/auth/config redirectUri must not target loopback in production.');
  }

  const scopes =
    Array.isArray(doc.scopes) && doc.scopes.length > 0
      ? doc.scopes.map((s) => s.trim()).filter(Boolean)
      : ['openid', 'profile', 'email', 'offline_access'];

  const cellRegion = (doc.cellRegion ?? 'default').trim().toLowerCase() || 'default';
  const displayName = (doc.displayName ?? `${cellRegion.toUpperCase()} (${new URL(apiBaseUrl).host})`).trim();
  const universalLinkHost = (doc.universalLinkHost ?? redirectParsed.host).trim().toLowerCase();

  return {
    id: apiBaseUrl,
    apiBaseUrl,
    webBaseUrl,
    universalLinkHost,
    issuer,
    mobileClientId,
    scopes,
    redirectUri: redirectParsed.toString(),
    cellRegion,
    displayName,
  };
}

export async function discoverCellConfig(
  pairingInput: string | PairingPayload,
  fetchImpl: typeof fetch = globalThis.fetch,
  opts: PairingValidationOptions = {},
): Promise<CellConfig> {
  const payload = typeof pairingInput === 'string' ? parsePairingInput(pairingInput, opts) : pairingInput;
  const apiBaseUrl = normalizeOriginUrl(payload.apiUrl, opts);
  const res = await fetchImpl(`${apiBaseUrl}/auth/config`, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    credentials: 'omit',
    redirect: 'error',
  });
  if (!res.ok) {
    throw new Error(`Auth discovery failed (${res.status}) at ${apiBaseUrl}/auth/config.`);
  }
  const doc = (await res.json()) as AuthDiscoveryDocument;
  const cfg = validateAuthDiscovery(
    {
      ...doc,
      apiBaseUrl: doc.apiBaseUrl ?? apiBaseUrl,
      webBaseUrl: doc.webBaseUrl ?? payload.webUrl,
      cellRegion: doc.cellRegion ?? payload.region,
      displayName: doc.displayName ?? payload.displayName,
    },
    apiBaseUrl,
    opts,
  );
  return cfg;
}
