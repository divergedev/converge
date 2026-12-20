import { Code, ConnectError, type Interceptor, type Transport } from '@connectrpc/connect';
import { createConnectTransport } from '@connectrpc/connect-web';
import { fetch as expoFetch } from 'expo/fetch';
import { authAdapter } from '@/src/api/auth.native';
import { SessionExpiredError } from '@/src/api/token-manager';
import type { TransportCallbacks } from '@/src/api/transport';
import type { CellConfig } from '@/src/types/cell';

function createNativeAuthInterceptor(cell: CellConfig, callbacks?: TransportCallbacks): Interceptor {
  return (next) => async (req) => {
    const devToken = authAdapter.getDevBypassToken(cell);
    if (devToken) {
      req.header.set('Authorization', `Bearer ${devToken}`);
      return next(req);
    }

    try {
      const token = await authAdapter.getValidAccessToken(cell, false);
      if (token) {
        req.header.set('Authorization', `Bearer ${token}`);
      }
    } catch (err) {
      if (err instanceof SessionExpiredError) {
        callbacks?.onUnauthorized?.(cell.apiBaseUrl);
        throw new ConnectError(err.message, Code.Unauthenticated);
      }
      throw err;
    }

    try {
      return await next(req);
    } catch (err) {
      // Single-flight reactive refresh retry on 401/Unauthenticated for unary calls.
      if (err instanceof ConnectError && err.code === Code.Unauthenticated && !req.stream) {
        try {
          const fresh = await authAdapter.getValidAccessToken(cell, true);
          if (fresh) {
            req.header.set('Authorization', `Bearer ${fresh}`);
            return await next(req);
          }
        } catch (refreshErr) {
          callbacks?.onUnauthorized?.(cell.apiBaseUrl);
          if (refreshErr instanceof SessionExpiredError) {
            throw new ConnectError(refreshErr.message, Code.Unauthenticated);
          }
          throw refreshErr;
        }
      }
      throw err;
    }
  };
}

export function createConvergeTransport(cell: CellConfig | null, callbacks?: TransportCallbacks): Transport {
  const baseUrl = cell?.apiBaseUrl ?? 'https://invalid.local';

  return createConnectTransport({
    baseUrl,
    useBinaryFormat: true,
    interceptors: cell ? [createNativeAuthInterceptor(cell, callbacks)] : [],
    fetch: async (input, init) => {
      try {
        return await (expoFetch as unknown as typeof fetch)(input as string, {
          ...init,
          credentials: 'omit',
          redirect: 'error',
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (msg.toLowerCase().includes('redirect')) {
          callbacks?.onRedirectBlocked?.(baseUrl);
          throw new ConnectError(
            'REDIRECT_BLOCKED: Unexpected redirect from API endpoint.',
            Code.FailedPrecondition,
          );
        }
        throw err;
      }
    },
  });
}
