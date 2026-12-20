import type { CellConfig, TokenSet } from '@/src/types/cell';

const EXPIRY_LEEWAY_MS = 30_000;

export interface TokenStore {
  get(cellKey: string): Promise<TokenSet | null>;
  set(cellKey: string, tokens: TokenSet): Promise<void>;
  delete(cellKey: string): Promise<void>;
}

export class SessionExpiredError extends Error {
  readonly cellKey: string;

  constructor(cellKey: string, message = 'SESSION_EXPIRED: Your session has expired. Sign in again.') {
    super(message);
    this.name = 'SessionExpiredError';
    this.cellKey = cellKey;
  }
}

export type RefreshTokenFn = (cell: CellConfig, refreshToken: string) => Promise<TokenSet>;

export interface TokenManagerOptions {
  store: TokenStore;
  refreshFn: RefreshTokenFn;
  onSessionExpired?: (cellKey: string) => void;
  now?: () => number;
}

/**
 * Coordinates OAuth access/refresh tokens with a strict single-flight mutex per cellUrl.
 * Prevents concurrent 401/expiry bursts from double-spending rotating refresh tokens.
 */
export class TokenManager {
  private readonly store: TokenStore;
  private readonly refreshFn: RefreshTokenFn;
  private readonly onSessionExpired?: (cellKey: string) => void;
  private readonly now: () => number;
  private readonly inFlightRefresh = new Map<string, Promise<TokenSet>>();

  constructor(opts: TokenManagerOptions) {
    this.store = opts.store;
    this.refreshFn = opts.refreshFn;
    this.onSessionExpired = opts.onSessionExpired;
    this.now = opts.now ?? (() => Date.now());
  }

  async saveTokens(cellKey: string, tokens: TokenSet): Promise<void> {
    await this.store.set(cellKey, tokens);
  }

  async clearTokens(cellKey: string): Promise<void> {
    this.inFlightRefresh.delete(cellKey);
    await this.store.delete(cellKey);
  }

  async getStoredTokens(cellKey: string): Promise<TokenSet | null> {
    return this.store.get(cellKey);
  }

  async getValidAccessToken(cell: CellConfig, forceRefresh = false): Promise<string> {
    const cellKey = cell.apiBaseUrl;
    const stored = await this.store.get(cellKey);
    if (!stored) {
      throw new SessionExpiredError(cellKey, 'UNAUTHENTICATED: No active session for this cell.');
    }

    if (!forceRefresh && stored.expiresAtMs - this.now() > EXPIRY_LEEWAY_MS) {
      return stored.accessToken;
    }

    const existing = this.inFlightRefresh.get(cellKey);
    if (existing) {
      const refreshed = await existing;
      return refreshed.accessToken;
    }

    if (!stored.refreshToken) {
      await this.expire(cellKey);
      throw new SessionExpiredError(cellKey);
    }

    const promise = (async () => {
      try {
        const next = await this.refreshFn(cell, stored.refreshToken as string);
        await this.store.set(cellKey, next);
        return next;
      } catch (err) {
        await this.expire(cellKey);
        if (err instanceof SessionExpiredError) {
          throw err;
        }
        throw new SessionExpiredError(
          cellKey,
          err instanceof Error ? err.message : 'SESSION_EXPIRED: Failed to refresh session.',
        );
      } finally {
        this.inFlightRefresh.delete(cellKey);
      }
    })();

    this.inFlightRefresh.set(cellKey, promise);
    const refreshed = await promise;
    return refreshed.accessToken;
  }

  private async expire(cellKey: string): Promise<void> {
    await this.store.delete(cellKey);
    this.onSessionExpired?.(cellKey);
  }
}

export class MemoryTokenStore implements TokenStore {
  private readonly map = new Map<string, TokenSet>();

  async get(cellKey: string): Promise<TokenSet | null> {
    return this.map.get(cellKey) ?? null;
  }

  async set(cellKey: string, tokens: TokenSet): Promise<void> {
    this.map.set(cellKey, tokens);
  }

  async delete(cellKey: string): Promise<void> {
    this.map.delete(cellKey);
  }
}
