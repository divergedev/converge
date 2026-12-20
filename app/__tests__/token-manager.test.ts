import { MemoryTokenStore, SessionExpiredError, TokenManager } from '@/src/api/token-manager';
import type { CellConfig, TokenSet } from '@/src/types/cell';

const cell: CellConfig = {
  id: 'https://api.cell.example.com',
  apiBaseUrl: 'https://api.cell.example.com',
  webBaseUrl: 'https://studio.cell.example.com',
  universalLinkHost: 'events.cell.example.com',
  issuer: 'https://idp.example.com',
  mobileClientId: 'converge-mobile',
  scopes: ['openid', 'profile', 'email', 'offline_access'],
  redirectUri: 'https://events.cell.example.com/auth/mobile/callback',
  cellRegion: 'us',
  displayName: 'US Dev',
};

describe('TokenManager single-flight refresh mutex', () => {
  it('coalesces 10 concurrent expired-token requests into exactly 1 refresh POST', async () => {
    let nowMs = 1_000_000;
    const store = new MemoryTokenStore();
    await store.set(cell.apiBaseUrl, {
      accessToken: 'expired-access',
      refreshToken: 'rt-1',
      expiresAtMs: nowMs + 5_000, // within 30s leeway -> triggers refresh
    });

    let refreshCalls = 0;
    const manager = new TokenManager({
      store,
      now: () => nowMs,
      refreshFn: async (_cell, rt): Promise<TokenSet> => {
        refreshCalls += 1;
        expect(rt).toBe('rt-1');
        await new Promise((r) => setTimeout(r, 25));
        return {
          accessToken: 'fresh-access-2',
          refreshToken: 'rt-2',
          expiresAtMs: nowMs + 300_000,
        };
      },
    });

    const results = await Promise.all(
      Array.from({ length: 10 }, () => manager.getValidAccessToken(cell)),
    );

    expect(refreshCalls).toBe(1);
    expect(results).toEqual(Array(10).fill('fresh-access-2'));

    // Subsequent call uses cached rotated token without refreshing again.
    nowMs += 10_000;
    const next = await manager.getValidAccessToken(cell);
    expect(next).toBe('fresh-access-2');
    expect(refreshCalls).toBe(1);
  });

  it('purges tokens and invokes onSessionExpired on invalid_grant', async () => {
    const store = new MemoryTokenStore();
    await store.set(cell.apiBaseUrl, {
      accessToken: 'expired-access',
      refreshToken: 'rt-revoked',
      expiresAtMs: 0,
    });

    const expiredCells: string[] = [];
    const manager = new TokenManager({
      store,
      now: () => 1_000_000,
      onSessionExpired: (k) => expiredCells.push(k),
      refreshFn: async () => {
        throw new Error('invalid_grant');
      },
    });

    await expect(manager.getValidAccessToken(cell)).rejects.toBeInstanceOf(SessionExpiredError);
    expect(expiredCells).toEqual([cell.apiBaseUrl]);
    expect(await store.get(cell.apiBaseUrl)).toBeNull();
  });

  it('coalesces concurrent forceRefresh calls cleanly', async () => {
    const store = new MemoryTokenStore();
    await store.set(cell.apiBaseUrl, {
      accessToken: 'valid-but-401',
      refreshToken: 'rt-1',
      expiresAtMs: 10_000_000,
    });

    let refreshCalls = 0;
    const manager = new TokenManager({
      store,
      now: () => 1_000_000,
      refreshFn: async () => {
        refreshCalls += 1;
        await new Promise((r) => setTimeout(r, 10));
        return {
          accessToken: 'rotated-access',
          refreshToken: 'rt-2',
          expiresAtMs: 20_000_000,
        };
      },
    });

    const tokens = await Promise.all([
      manager.getValidAccessToken(cell, true),
      manager.getValidAccessToken(cell, true),
      manager.getValidAccessToken(cell, true),
    ]);
    expect(refreshCalls).toBe(1);
    expect(tokens).toEqual(['rotated-access', 'rotated-access', 'rotated-access']);
  });
});
