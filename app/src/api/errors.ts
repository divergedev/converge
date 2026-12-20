import { Code, ConnectError } from '@connectrpc/connect';

export type ConvergeErrorKind =
  | 'NETBIRD_OR_CELL_UNREACHABLE'
  | 'REDIRECT_BLOCKED'
  | 'UNAUTHENTICATED'
  | 'HUMAN_CONFIRMATION_REQUIRED'
  | 'PASSKEY_REQUIRED'
  | 'FRESH_AUTH_REQUIRED'
  | 'PERMISSION_DENIED'
  | 'RATE_LIMITED'
  | 'INTERNAL';

export interface ParsedConvergeError {
  kind: ConvergeErrorKind;
  code: string;
  message: string;
  confirmationUrl?: string;
  retryable: boolean;
  requiresStepUp: boolean;
  requiresPasskey: boolean;
}

const CONFIRM_URL_RE = /\(confirm at:\s*([^)]+)\)/i;

export function isSafeHttpUrl(raw: string): boolean {
  try {
    const parsed = new URL(raw);
    return (parsed.protocol === 'https:' || parsed.protocol === 'http:') && !parsed.username && !parsed.password;
  } catch {
    return false;
  }
}

export function extractConfirmationUrl(rawMessage: string): string | undefined {
  const match = CONFIRM_URL_RE.exec(rawMessage);
  const candidate = match?.[1]?.trim();
  if (!candidate || !isSafeHttpUrl(candidate)) {
    return undefined;
  }
  return candidate;
}

export function parseConvergeError(err: unknown): ParsedConvergeError {
  const rawMessage =
    err instanceof ConnectError
      ? err.rawMessage || err.message
      : err instanceof Error
        ? err.message
        : String(err);

  const upper = rawMessage.toUpperCase();
  const connectCode = err instanceof ConnectError ? err.code : undefined;
  const codeLabel = connectCode !== undefined ? (Code[connectCode] ?? String(connectCode)) : 'UNKNOWN';
  const confirmationUrl = extractConfirmationUrl(rawMessage);

  // Explicit redirect blocking (`redirect: 'error'` on native when hitting an unexpected SSO 302).
  if (
    upper.includes('REDIRECT_BLOCKED') ||
    upper.includes('REDIRECT') && (upper.includes('ERROR') || upper.includes('NOT ALLOWED') || upper.includes('MODE'))
  ) {
    return {
      kind: 'REDIRECT_BLOCKED',
      code: 'REDIRECT_BLOCKED',
      message: 'Server returned an unexpected redirect instead of a Converge API response. Verify your cell API URL and VPN connection.',
      retryable: false,
      requiresStepUp: false,
      requiresPasskey: false,
    };
  }

  // Distinct passkey / phishing-resistant MFA step-up requirement.
  if (upper.includes('PASSKEY_REQUIRED')) {
    return {
      kind: 'PASSKEY_REQUIRED',
      code: 'PASSKEY_REQUIRED',
      message: rawMessage,
      confirmationUrl,
      retryable: false,
      requiresStepUp: true,
      requiresPasskey: true,
    };
  }

  // Fresh authentication window expired (auth_time older than policy threshold).
  if (upper.includes('FRESH_AUTH_REQUIRED')) {
    return {
      kind: 'FRESH_AUTH_REQUIRED',
      code: 'FRESH_AUTH_REQUIRED',
      message: rawMessage,
      confirmationUrl,
      retryable: false,
      requiresStepUp: true,
      requiresPasskey: false,
    };
  }

  // Interactive session / human confirmation gate.
  if (upper.includes('HUMAN_CONFIRMATION_REQUIRED')) {
    return {
      kind: 'HUMAN_CONFIRMATION_REQUIRED',
      code: 'HUMAN_CONFIRMATION_REQUIRED',
      message: rawMessage,
      confirmationUrl,
      retryable: false,
      requiresStepUp: false,
      requiresPasskey: false,
    };
  }

  // Unauthenticated / expired session.
  if (
    connectCode === Code.Unauthenticated ||
    upper.includes('UNAUTHENTICATED') ||
    upper.includes('SESSION_EXPIRED') ||
    upper.includes('INVALID_GRANT')
  ) {
    return {
      kind: 'UNAUTHENTICATED',
      code: codeLabel === 'UNKNOWN' ? 'UNAUTHENTICATED' : codeLabel,
      message: rawMessage || 'Your session has expired. Sign in again to continue.',
      retryable: false,
      requiresStepUp: true,
      requiresPasskey: false,
    };
  }

  // Rate limited.
  if (connectCode === Code.ResourceExhausted || upper.includes('RATE_LIMIT') || upper.includes('TOO MANY REQUESTS')) {
    return {
      kind: 'RATE_LIMITED',
      code: codeLabel === 'UNKNOWN' ? 'RESOURCE_EXHAUSTED' : codeLabel,
      message: rawMessage || 'Too many requests. Wait briefly and try again.',
      retryable: true,
      requiresStepUp: false,
      requiresPasskey: false,
    };
  }

  // Authorization denied.
  if (connectCode === Code.PermissionDenied || upper.includes('FORBIDDEN') || upper.includes('PERMISSION_DENIED')) {
    return {
      kind: 'PERMISSION_DENIED',
      code: codeLabel === 'UNKNOWN' ? 'PERMISSION_DENIED' : codeLabel,
      message: rawMessage || 'You do not have permission for this action.',
      confirmationUrl,
      retryable: false,
      requiresStepUp: false,
      requiresPasskey: false,
    };
  }

  // Network / VPN / DNS / TLS / cell unreachable.
  if (
    connectCode === Code.Unavailable ||
    upper.includes('NETWORK REQUEST FAILED') ||
    upper.includes('FAILED TO FETCH') ||
    upper.includes('ECONNREFUSED') ||
    upper.includes('ENOTFOUND') ||
    upper.includes('TIMED OUT') ||
    upper.includes('TIMEOUT') ||
    upper.includes('OFFLINE') ||
    upper.includes('UNREACHABLE') ||
    (err instanceof TypeError && !upper.includes('REDIRECT'))
  ) {
    return {
      kind: 'NETBIRD_OR_CELL_UNREACHABLE',
      code: codeLabel === 'UNKNOWN' ? 'UNAVAILABLE' : codeLabel,
      message: 'Cell unreachable. Check your VPN connection and network access, then retry.',
      retryable: true,
      requiresStepUp: false,
      requiresPasskey: false,
    };
  }

  return {
    kind: 'INTERNAL',
    code: codeLabel,
    message: rawMessage || 'Unexpected error.',
    confirmationUrl,
    retryable: connectCode === Code.DeadlineExceeded || connectCode === Code.Internal,
    requiresStepUp: false,
    requiresPasskey: false,
  };
}

const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/**
 * Pure-JS base64 encoder (no Node Buffer dependency; identical across Hermes, Chromium, and WebKit).
 */
export function bytesToBase64(bytes: Uint8Array): string {
  if (bytes.length === 0) {
    return '';
  }
  const chunks: string[] = [];
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const hasB1 = i + 1 < bytes.length;
    const hasB2 = i + 2 < bytes.length;
    const b1 = hasB1 ? bytes[i + 1] : 0;
    const b2 = hasB2 ? bytes[i + 2] : 0;
    const triple = (b0 << 16) | (b1 << 8) | b2;
    chunks.push(
      BASE64_ALPHABET[(triple >> 18) & 0x3f],
      BASE64_ALPHABET[(triple >> 12) & 0x3f],
      hasB1 ? BASE64_ALPHABET[(triple >> 6) & 0x3f] : '=',
      hasB2 ? BASE64_ALPHABET[triple & 0x3f] : '=',
    );
  }
  return chunks.join('');
}
