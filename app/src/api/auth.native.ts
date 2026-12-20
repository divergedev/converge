import * as AuthSession from 'expo-auth-session';
import * as SecureStore from 'expo-secure-store';
import * as WebBrowser from 'expo-web-browser';
import { isLoopbackHost } from '@/src/api/pairing';
import { SessionExpiredError, TokenManager, type TokenStore } from '@/src/api/token-manager';
import type { AuthAdapter, SignInOptions } from '@/src/api/auth';
import type { CellConfig, TokenSet } from '@/src/types/cell';

WebBrowser.maybeCompleteAuthSession();

const KEY_PREFIX = 'converge.tokens.v1.';

function storageKey(cellKey: string): string {
  // SecureStore keys allow [a-zA-Z0-9._-] only.
  return `${KEY_PREFIX}${cellKey.replace(/[^a-zA-Z0-9._-]/g, '_')}`;
}

class SecureTokenStore implements TokenStore {
  async get(cellKey: string): Promise<TokenSet | null> {
    const raw = await SecureStore.getItemAsync(storageKey(cellKey), {
      keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
    });
    if (!raw) {
      return null;
    }
    try {
      return JSON.parse(raw) as TokenSet;
    } catch {
      await this.delete(cellKey);
      return null;
    }
  }

  async set(cellKey: string, tokens: TokenSet): Promise<void> {
    await SecureStore.setItemAsync(storageKey(cellKey), JSON.stringify(tokens), {
      keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
    });
  }

  async delete(cellKey: string): Promise<void> {
    await SecureStore.deleteItemAsync(storageKey(cellKey));
  }
}

async function discoverEndpoints(issuer: string): Promise<AuthSession.DiscoveryDocument> {
  return AuthSession.fetchDiscoveryAsync(issuer);
}

async function refreshWithOIDC(cell: CellConfig, refreshToken: string): Promise<TokenSet> {
  const discovery = await discoverEndpoints(cell.issuer);
  const res = await AuthSession.refreshAsync(
    {
      clientId: cell.mobileClientId,
      refreshToken,
      scopes: cell.scopes,
    },
    discovery,
  );
  if (!res.accessToken) {
    throw new SessionExpiredError(cell.apiBaseUrl, 'INVALID_GRANT: Refresh did not return an access token.');
  }
  const expiresInMs = (res.expiresIn ?? 300) * 1000;
  return {
    accessToken: res.accessToken,
    refreshToken: res.refreshToken ?? refreshToken,
    idToken: res.idToken,
    expiresAtMs: Date.now() + expiresInMs,
    scope: res.scope,
  };
}

let sessionExpiredListener: ((cellKey: string) => void) | undefined;

export function setNativeSessionExpiredListener(cb: ((cellKey: string) => void) | undefined): void {
  sessionExpiredListener = cb;
}

export const nativeTokenManager = new TokenManager({
  store: new SecureTokenStore(),
  refreshFn: refreshWithOIDC,
  onSessionExpired: (cellKey) => sessionExpiredListener?.(cellKey),
});

async function runPKCEFlow(cell: CellConfig, opts: SignInOptions = {}): Promise<TokenSet> {
  const discovery = await discoverEndpoints(cell.issuer);
  const extraParams: Record<string, string> = {};
  if (opts.promptLogin) {
    extraParams.prompt = 'login';
  }
  if (opts.maxAgeZero) {
    extraParams.max_age = '0';
  }

  const request = new AuthSession.AuthRequest({
    clientId: cell.mobileClientId,
    scopes: cell.scopes,
    redirectUri: cell.redirectUri,
    responseType: AuthSession.ResponseType.Code,
    usePKCE: true,
    extraParams,
  });

  const authUrl = await request.makeAuthUrlAsync(discovery);
  // Uses iOS 17.4+ ASWebAuthenticationSession.Callback.https(host:path:) when preferUniversalLinks is true.
  const browserResult = await WebBrowser.openAuthSessionAsync(authUrl, cell.redirectUri, {
    preferUniversalLinks: true,
  });
  if (browserResult.type !== 'success' || !browserResult.url) {
    throw new Error('Authentication was canceled.');
  }

  const parsed = request.parseReturnUrl(browserResult.url);
  if (parsed.type !== 'success' || !parsed.params?.code) {
    const errMsg = parsed.type === 'error' ? parsed.error?.message || parsed.params?.error_description : undefined;
    throw new Error(errMsg || 'Authentication did not return an authorization code.');
  }

  const tokenRes = await AuthSession.exchangeCodeAsync(
    {
      clientId: cell.mobileClientId,
      code: parsed.params.code,
      redirectUri: cell.redirectUri,
      extraParams: request.codeVerifier ? { code_verifier: request.codeVerifier } : undefined,
    },
    discovery,
  );

  const expiresInMs = (tokenRes.expiresIn ?? 300) * 1000;
  const tokens: TokenSet = {
    accessToken: tokenRes.accessToken,
    refreshToken: tokenRes.refreshToken,
    idToken: tokenRes.idToken,
    expiresAtMs: Date.now() + expiresInMs,
    scope: tokenRes.scope,
  };
  await nativeTokenManager.saveTokens(cell.apiBaseUrl, tokens);
  return tokens;
}

export const authAdapter: AuthAdapter = {
  async signIn(cell, opts) {
    return runPKCEFlow(cell, opts);
  },
  async stepUp(cell) {
    return runPKCEFlow(cell, { promptLogin: true, maxAgeZero: true });
  },
  async signOut(cell) {
    await nativeTokenManager.clearTokens(cell.apiBaseUrl);
  },
  async getValidAccessToken(cell, forceRefresh = false) {
    const devToken = this.getDevBypassToken(cell);
    if (devToken) {
      return devToken;
    }
    return nativeTokenManager.getValidAccessToken(cell, forceRefresh);
  },
  getDevBypassToken(cell) {
    if (!__DEV__ || !cell.devBypassToken) {
      return null;
    }
    try {
      const host = new URL(cell.apiBaseUrl).hostname;
      return isLoopbackHost(host) ? cell.devBypassToken : null;
    } catch {
      return null;
    }
  },
};
