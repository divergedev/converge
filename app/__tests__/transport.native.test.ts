import { create, toBinary } from '@bufbuild/protobuf';
import { Code, ConnectError, createClient } from '@connectrpc/connect';
import { fetch as expoFetch } from 'expo/fetch';
import { authAdapter } from '@/src/api/auth.native';
import { SessionExpiredError } from '@/src/api/token-manager';
import { createConvergeTransport } from '@/src/api/transport.native';
import { GetCallerIdentityResponseSchema } from '@/src/gen/converge/v1/auth_pb';
import { ConvergeService } from '@/src/gen/converge/v1/service_pb';
import type { CellConfig } from '@/src/types/cell';

jest.mock('expo/fetch', () => ({
  fetch: jest.fn(),
}));

jest.mock('@/src/api/auth.native', () => ({
  authAdapter: {
    getDevBypassToken: jest.fn(() => null),
    getValidAccessToken: jest.fn(),
  },
}));

const CELL: CellConfig = {
  id: 'cell-us',
  apiBaseUrl: 'https://api.example.com',
  webBaseUrl: 'https://studio.example.com',
  issuer: 'https://id.example.com',
  mobileClientId: 'converge-mobile',
  redirectUri: 'https://events.example.com/auth/mobile/callback',
  universalLinkHost: 'events.example.com',
  scopes: ['openid'],
  cellRegion: 'us',
  displayName: 'US Example Cell',
};

function okIdentityResponse(id: string): Response {
  const bytes = toBinary(
    GetCallerIdentityResponseSchema,
    create(GetCallerIdentityResponseSchema, {
      identity: { id, email: `${id}@example.com` },
    }),
  );
  return new Response(bytes as unknown as BodyInit, {
    status: 200,
    headers: { 'content-type': 'application/proto' },
  });
}

function unauthenticatedResponse(): Response {
  return new Response(JSON.stringify({ code: 'unauthenticated', message: 'token expired' }), {
    status: 401,
    headers: { 'content-type': 'application/json' },
  });
}

describe('transport.native (binary ConnectRPC, auth retry & redirect blocking)', () => {
  const mockFetch = expoFetch as unknown as jest.Mock;
  const mockGetToken = authAdapter.getValidAccessToken as jest.Mock;
  const mockGetDevToken = authAdapter.getDevBypassToken as jest.Mock;

  beforeEach(() => {
    jest.clearAllMocks();
    mockGetDevToken.mockReturnValue(null);
    mockGetToken.mockResolvedValue('tok-1');
  });

  it('sends binary application/proto with Bearer auth, credentials=omit, and redirect=error', async () => {
    mockFetch.mockResolvedValueOnce(okIdentityResponse('u1'));
    const client = createClient(ConvergeService, createConvergeTransport(CELL));

    const res = await client.getCallerIdentity({});

    expect(res.identity?.id).toBe('u1');
    expect(mockFetch).toHaveBeenCalledTimes(1);
    const [, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    const headers = new Headers(init.headers);
    expect(headers.get('authorization')).toBe('Bearer tok-1');
    expect(headers.get('content-type')).toBe('application/proto');
    expect(init.credentials).toBe('omit');
    expect(init.redirect).toBe('error');
  });

  it('retries a unary call once with force-refreshed Bearer token on HTTP 401', async () => {
    mockGetToken.mockResolvedValueOnce('tok-stale').mockResolvedValueOnce('tok-fresh');
    mockFetch.mockResolvedValueOnce(unauthenticatedResponse()).mockResolvedValueOnce(okIdentityResponse('u2'));
    const client = createClient(ConvergeService, createConvergeTransport(CELL));

    const res = await client.getCallerIdentity({});

    expect(res.identity?.id).toBe('u2');
    expect(mockGetToken).toHaveBeenNthCalledWith(1, CELL, false);
    expect(mockGetToken).toHaveBeenNthCalledWith(2, CELL, true);
    const [, retryInit] = mockFetch.mock.calls[1] as [string, RequestInit];
    expect(new Headers(retryInit.headers).get('authorization')).toBe('Bearer tok-fresh');
  });

  it('invokes onUnauthorized and throws ConnectError(Unauthenticated) when SessionExpiredError occurs', async () => {
    const onUnauthorized = jest.fn();
    mockGetToken.mockRejectedValueOnce(new SessionExpiredError(CELL.apiBaseUrl, 'INVALID_GRANT'));
    const client = createClient(ConvergeService, createConvergeTransport(CELL, { onUnauthorized }));

    await expect(client.getCallerIdentity({})).rejects.toMatchObject({
      code: Code.Unauthenticated,
    });
    expect(onUnauthorized).toHaveBeenCalledWith(CELL.apiBaseUrl);
    expect(mockFetch).not.toHaveBeenCalled();

    // Also verify reactive refresh failure on 401 triggers onUnauthorized.
    onUnauthorized.mockClear();
    mockGetToken
      .mockResolvedValueOnce('tok-stale')
      .mockRejectedValueOnce(new SessionExpiredError(CELL.apiBaseUrl, 'INVALID_GRANT'));
    mockFetch.mockResolvedValueOnce(unauthenticatedResponse());

    await expect(client.getCallerIdentity({})).rejects.toMatchObject({
      code: Code.Unauthenticated,
    });
    expect(onUnauthorized).toHaveBeenCalledWith(CELL.apiBaseUrl);
  });

  it('blocks API redirects and invokes onRedirectBlocked with REDIRECT_BLOCKED', async () => {
    const onRedirectBlocked = jest.fn();
    mockFetch.mockRejectedValueOnce(new TypeError('Unexpected redirect response'));
    const client = createClient(ConvergeService, createConvergeTransport(CELL, { onRedirectBlocked }));

    let caught: unknown;
    try {
      await client.getCallerIdentity({});
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(ConnectError);
    expect((caught as ConnectError).code).toBe(Code.FailedPrecondition);
    expect((caught as ConnectError).message).toContain('REDIRECT_BLOCKED');
    expect(onRedirectBlocked).toHaveBeenCalledWith(CELL.apiBaseUrl);
  });

  it('uses devBypassToken directly without calling getValidAccessToken', async () => {
    mockGetDevToken.mockReturnValueOnce('dev-tok');
    mockFetch.mockResolvedValueOnce(okIdentityResponse('dev-user'));
    const client = createClient(ConvergeService, createConvergeTransport(CELL));

    const res = await client.getCallerIdentity({});

    expect(res.identity?.id).toBe('dev-user');
    expect(mockGetToken).not.toHaveBeenCalled();
    const [, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(new Headers(init.headers).get('authorization')).toBe('Bearer dev-tok');
  });
});
