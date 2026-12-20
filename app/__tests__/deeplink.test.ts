import { resolveOriginFirstDeepLink } from '@/src/api/deeplink';
import type { CellConfig } from '@/src/types/cell';

const usCell: CellConfig = {
  id: 'https://api-us.example.com',
  apiBaseUrl: 'https://api-us.example.com',
  webBaseUrl: 'https://studio-us.example.com',
  universalLinkHost: 'events-us.example.com',
  issuer: 'https://idp.example.com',
  mobileClientId: 'converge-mobile',
  scopes: ['openid'],
  redirectUri: 'https://events-us.example.com/auth/mobile/callback',
  cellRegion: 'us',
  displayName: 'US',
};

const euCell: CellConfig = {
  id: 'https://api-eu.example.com',
  apiBaseUrl: 'https://api-eu.example.com',
  webBaseUrl: 'https://studio-eu.example.com',
  universalLinkHost: 'events-eu.example.com',
  issuer: 'https://idp-eu.example.com',
  mobileClientId: 'converge-mobile-eu',
  scopes: ['openid'],
  redirectUri: 'https://events-eu.example.com/auth/mobile/callback',
  cellRegion: 'eu',
  displayName: 'EU',
};

describe('origin-first deep-link routing', () => {
  it('routes matching EU origin to EU cell before resolving target ID', () => {
    const res = resolveOriginFirstDeepLink('https://events-eu.example.com/ui/missions/m-42', [usCell, euCell]);
    expect(res).toEqual({
      ok: true,
      cell: euCell,
      targetPath: '/missions/m-42',
    });
  });

  it('supports /u/ aliases and run workbench links', () => {
    expect(resolveOriginFirstDeepLink('https://events-us.example.com/u/runs/wf-99', [usCell])).toEqual({
      ok: true,
      cell: usCell,
      targetPath: '/runs/wf-99',
    });
    expect(resolveOriginFirstDeepLink('https://studio-us.example.com/ui/ops', [usCell])).toEqual({
      ok: true,
      cell: usCell,
      targetPath: '/(tabs)/ops',
    });
  });

  it('rejects unknown origins, HTTP, traversal, and multi-segment paths', () => {
    expect(resolveOriginFirstDeepLink('https://evil.example.com/ui/missions/m-1', [usCell]).ok).toBe(false);
    expect(resolveOriginFirstDeepLink('http://events-us.example.com/ui/inbox', [usCell]).ok).toBe(false);
    expect(resolveOriginFirstDeepLink('https://events-us.example.com/ui/missions/../ops', [usCell]).ok).toBe(false);
    expect(resolveOriginFirstDeepLink('https://events-us.example.com/ui//evil.com', [usCell]).ok).toBe(false);
    expect(resolveOriginFirstDeepLink('https://events-us.example.com/ui/missions/a/b', [usCell]).ok).toBe(false);
    expect(resolveOriginFirstDeepLink('https://events-us.example.com/auth/mobile/callback?code=abc', [usCell]).ok).toBe(false);
  });
});
