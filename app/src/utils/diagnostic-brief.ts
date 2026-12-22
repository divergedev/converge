const BRIEF_ID_RE = /^[A-Za-z0-9._-]{3,128}$/;
const EXPORT_PATH_RE = /\/v1\/briefs\/([^/?#]+)\/export\/?$/;

export type DiagnosticBriefResolution =
  | { ok: true; url: string; defaultTitle: string }
  | { ok: false; error: string };

function isSafeBriefId(id: string): boolean {
  return BRIEF_ID_RE.test(id) && !id.includes('..');
}

function parseHttpUrl(raw: string): URL | null {
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    if (!parsed.host) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

/**
 * Validates and resolves a diagnostic brief reference (bare brief_id or full HTTP(S) export URL)
 * without embedding raw URLs or sensitive query parameters in the default title.
 */
export function resolveDiagnosticBriefInput(
  rawRef: string,
  enclaveUrl?: string,
): DiagnosticBriefResolution {
  const trimmed = rawRef.trim();
  if (!trimmed) {
    return { ok: false, error: 'Enter a brief_id or signed brief export URL.' };
  }

  if (/^https?:\/\//i.test(trimmed)) {
    const parsed = parseHttpUrl(trimmed);
    if (!parsed) {
      return { ok: false, error: 'Enter a valid HTTP(S) signed brief export URL.' };
    }
    const match = EXPORT_PATH_RE.exec(parsed.pathname);
    let defaultTitle = 'Signed Diagnostic Brief';
    if (match?.[1]) {
      try {
        const decoded = decodeURIComponent(match[1]);
        if (isSafeBriefId(decoded)) {
          defaultTitle = `Diagnostic Brief ${decoded}`;
        }
      } catch {
        // Keep generic title when path segment is not valid URI encoding.
      }
    }
    return { ok: true, url: trimmed, defaultTitle };
  }

  const trimmedEnclave = (enclaveUrl ?? '').trim();
  if (!trimmedEnclave) {
    return {
      ok: false,
      error: 'An enclave URL is required on this cell to attach by brief_id; paste a full signed export URL instead.',
    };
  }
  const baseUrl = parseHttpUrl(trimmedEnclave);
  if (!baseUrl) {
    return {
      ok: false,
      error: 'Configured diagnostic enclave URL is invalid; paste a full signed export URL instead.',
    };
  }
  if (!isSafeBriefId(trimmed)) {
    return {
      ok: false,
      error: 'Invalid brief_id format. Use 3–128 alphanumeric, dot, underscore, or hyphen characters.',
    };
  }

  const basePath = baseUrl.pathname.replace(/\/+$/, '');
  baseUrl.pathname = `${basePath}/v1/briefs/${encodeURIComponent(trimmed)}/export`;
  baseUrl.search = '';
  baseUrl.hash = '';
  return {
    ok: true,
    url: baseUrl.toString(),
    defaultTitle: `Diagnostic Brief ${trimmed}`,
  };
}
