import { parsePairingInput, validateAuthDiscovery } from '@/src/api/pairing';

describe('pairing & /auth/config validation', () => {
  it('parses valid HTTPS QR JSON payloads', () => {
    const parsed = parsePairingInput(
      JSON.stringify({
        apiUrl: 'https://api.example.com/',
        webUrl: 'https://studio.example.com',
        region: 'EU',
        displayName: 'EU Cell',
      }),
    );
    expect(parsed).toEqual({
      apiUrl: 'https://api.example.com',
      webUrl: 'https://studio.example.com',
      region: 'eu',
      displayName: 'EU Cell',
    });
  });

  it('rejects HTTP URLs in production and allows loopback HTTP only in dev', () => {
    expect(() => parsePairingInput('http://api.example.com')).toThrow(/HTTPS/i);
    expect(() => parsePairingInput('http://127.0.0.1:8080', { isDev: false })).toThrow(/HTTPS/i);
    expect(parsePairingInput('http://127.0.0.1:8080', { isDev: true }).apiUrl).toBe('http://127.0.0.1:8080');
  });

  it('rejects embedded credentials and query/fragment secrets', () => {
    expect(() => parsePairingInput('https://user:pass@api.example.com')).toThrow(/credentials/i);
    expect(() => parsePairingInput('https://api.example.com?token=secret')).toThrow(/query/i);
    expect(() => parsePairingInput('https://api.example.com#secret')).toThrow(/fragment/i);
  });

  it('rejects loopback redirectUri in production auth discovery', () => {
    expect(() =>
      validateAuthDiscovery(
        {
          issuer: 'https://idp.example.com',
          mobileClientId: 'converge-mobile',
          redirectUri: 'http://127.0.0.1/callback',
        },
        'https://api.example.com',
        { isDev: false },
      ),
    ).toThrow(/HTTPS|loopback/i);

    expect(() =>
      validateAuthDiscovery(
        {
          issuer: 'https://idp.example.com',
          mobileClientId: 'converge-mobile',
          redirectUri: 'https://127.0.0.1/callback',
        },
        'https://api.example.com',
        { isDev: false },
      ),
    ).toThrow(/loopback/i);
  });

  it('validates complete production auth discovery document', () => {
    const cfg = validateAuthDiscovery(
      {
        issuer: 'https://idp.example.com',
        mobileClientId: 'converge-mobile',
        redirectUri: 'https://events.example.com/auth/mobile/callback',
        cellRegion: 'us',
        displayName: 'US Dev',
      },
      'https://api.example.com',
    );
    expect(cfg.apiBaseUrl).toBe('https://api.example.com');
    expect(cfg.universalLinkHost).toBe('events.example.com');
    expect(cfg.scopes).toEqual(['openid', 'profile', 'email', 'offline_access']);
  });
});
