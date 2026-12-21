import * as AuthSession from 'expo-auth-session';
import * as SecureStore from 'expo-secure-store';
import * as WebBrowser from 'expo-web-browser';
import { authAdapter } from '@/src/api/auth.native';
import { SessionExpiredError } from '@/src/api/token-manager';
import type { CellConfig } from '@/src/types/cell';

const CELL: CellConfig = {
  id: 'cell-us',
  apiBaseUrl: 'https://api.example.com',
  webBaseUrl: 'https://studio.example.com',
  issuer: 'https://id.example.com',
  mobileClientId: 'converge-mobile',
  redirectUri: 'https://events.example.com/auth/mobile/callback',
  universalLinkHost: 'events.example.com',
  scopes: ['openid', 'profile', 'offline_access'],
  cellRegion: 'us',
  displayName: 'US Example Cell',
};

describe('auth.native (PKCE, step-up, SecureStore & dev bypass)', () => {
  const originalDev = (globalThis as { __DEV__?: boolean }).__DEV__;
  const makeAuthUrlAsync = jest.fn();
  const parseReturnUrl = jest.fn();

  beforeEach(() => {
    jest.clearAllMocks();
    (globalThis as { __DEV__?: boolean }).__DEV__ = true;
    (AuthSession.fetchDiscoveryAsync as jest.Mock).mockResolvedValue({
      authorizationEndpoint: 'https://id.example.com/oauth/authorize',
      tokenEndpoint: 'https://id.example.com/oauth/token',
    });
    makeAuthUrlAsync.mockResolvedValue('https://id.example.com/oauth/authorize?state=abc');
    parseReturnUrl.mockReturnValue({ type: 'success', params: { code: 'auth-code-123' } });
    (AuthSession.AuthRequest as unknown as jest.Mock).mockImplementation((opts: Record<string, unknown>) => ({
      ...opts,
      codeVerifier: 'pkce-verifier-xyz',
      makeAuthUrlAsync,
      parseReturnUrl,
    }));
    (WebBrowser.openAuthSessionAsync as jest.Mock).mockResolvedValue({
      type: 'success',
      url: 'https://events.example.com/auth/mobile/callback?code=auth-code-123',
    });
    (AuthSession.exchangeCodeAsync as jest.Mock).mockResolvedValue({
      accessToken: 'access-tok-1',
      refreshToken: 'refresh-tok-1',
      idToken: 'id-tok-1',
      expiresIn: 600,
      scope: 'openid profile offline_access',
    });
  });

  afterEach(() => {
    (globalThis as { __DEV__?: boolean }).__DEV__ = originalDev;
  });

  it('signIn runs PKCE with preferUniversalLinks and stores tokens with WHEN_UNLOCKED_THIS_DEVICE_ONLY', async () => {
    const tokens = await authAdapter.signIn(CELL);

    expect(AuthSession.fetchDiscoveryAsync).toHaveBeenCalledWith('https://id.example.com');
    expect(AuthSession.AuthRequest).toHaveBeenCalledWith(
      expect.objectContaining({
        clientId: 'converge-mobile',
        redirectUri: CELL.redirectUri,
        responseType: AuthSession.ResponseType.Code,
        usePKCE: true,
        extraParams: {},
      }),
    );
    expect(WebBrowser.openAuthSessionAsync).toHaveBeenCalledWith(
      'https://id.example.com/oauth/authorize?state=abc',
      CELL.redirectUri,
      { preferUniversalLinks: true },
    );
    expect(AuthSession.exchangeCodeAsync).toHaveBeenCalledWith(
      expect.objectContaining({
        clientId: 'converge-mobile',
        code: 'auth-code-123',
        redirectUri: CELL.redirectUri,
        extraParams: { code_verifier: 'pkce-verifier-xyz' },
      }),
      expect.any(Object),
    );
    expect(SecureStore.setItemAsync).toHaveBeenCalledWith(
      'converge.tokens.v1.https___api.example.com',
      expect.stringContaining('"accessToken":"access-tok-1"'),
      { keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY },
    );
    expect(tokens?.accessToken).toBe('access-tok-1');
  });

  it('stepUp enforces prompt=login and max_age=0', async () => {
    await authAdapter.stepUp(CELL);

    expect(AuthSession.AuthRequest).toHaveBeenCalledWith(
      expect.objectContaining({
        extraParams: { prompt: 'login', max_age: '0' },
      }),
    );
  });

  it('throws on browser cancel or OAuth error without writing tokens to SecureStore', async () => {
    (WebBrowser.openAuthSessionAsync as jest.Mock).mockResolvedValueOnce({ type: 'cancel' });
    await expect(authAdapter.signIn(CELL)).rejects.toThrow('Authentication was canceled.');
    expect(SecureStore.setItemAsync).not.toHaveBeenCalled();

    parseReturnUrl.mockReturnValueOnce({
      type: 'error',
      params: { error_description: 'access_denied by IdP' },
    });
    await expect(authAdapter.signIn(CELL)).rejects.toThrow('access_denied by IdP');
    expect(SecureStore.setItemAsync).not.toHaveBeenCalled();
  });

  it('allows devBypassToken only on loopback hosts when __DEV__ is true', () => {
    const loopback: CellConfig = {
      ...CELL,
      apiBaseUrl: 'http://127.0.0.1:5273',
      devBypassToken: 'dev-secret',
    };
    const localhost: CellConfig = {
      ...CELL,
      apiBaseUrl: 'http://localhost:5273',
      devBypassToken: 'dev-secret',
    };
    const remote: CellConfig = {
      ...CELL,
      apiBaseUrl: 'https://api.example.com',
      devBypassToken: 'should-be-ignored',
    };

    expect(authAdapter.getDevBypassToken(loopback)).toBe('dev-secret');
    expect(authAdapter.getDevBypassToken(localhost)).toBe('dev-secret');
    expect(authAdapter.getDevBypassToken(remote)).toBeNull();

    (globalThis as { __DEV__?: boolean }).__DEV__ = false;
    expect(authAdapter.getDevBypassToken(loopback)).toBeNull();
  });

  it('deletes corrupted SecureStore JSON and throws SessionExpiredError from getValidAccessToken', async () => {
    (SecureStore.getItemAsync as jest.Mock).mockResolvedValueOnce('{bad-json');

    await expect(authAdapter.getValidAccessToken(CELL, false)).rejects.toBeInstanceOf(SessionExpiredError);
    expect(SecureStore.deleteItemAsync).toHaveBeenCalledWith('converge.tokens.v1.https___api.example.com');
  });
});
