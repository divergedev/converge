import React from 'react';
import { Platform } from 'react-native';
import { act, render } from '@testing-library/react-native';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import * as Device from 'expo-device';
import * as Notifications from 'expo-notifications';
import * as SecureStore from 'expo-secure-store';
import { parseZeroPiiPushPayload, resolvePushTargetRoute } from '@/src/notifications/routing';
import {
  _resetPushStateForTests,
  unregisterPushDeviceForCell,
  usePushNotifications,
} from '@/src/notifications/use-push-notifications.native';
import { PushPlatform } from '@/src/gen/converge/v1/studio_pb';
import { useSessionStore } from '@/src/stores/session-store';
import type { CellConfig } from '@/src/types/cell';

const mockPush = jest.fn();
const mockRegisterPushDevice = jest.fn(async (_req: { pushToken: string; deviceId: string }) => ({ registered: true }));
const mockUnregisterPushDevice = jest.fn(async (_req?: unknown, _opts?: unknown) => ({ unregistered: true }));

jest.mock('expo-router', () => ({
  useRouter: () => ({ push: mockPush }),
}));

jest.mock('expo-constants', () => ({
  __esModule: true,
  default: { expoConfig: { version: '0.1.0' } },
}));

jest.mock('@/src/api/transport', () => ({
  createConvergeTransport: jest.fn(() => ({})),
}));

jest.mock('@connectrpc/connect', () => ({
  createClient: jest.fn(() => ({
    registerPushDevice: mockRegisterPushDevice,
    unregisterPushDevice: mockUnregisterPushDevice,
  })),
}));

const US_CELL: CellConfig = {
  id: 'https://us-api.example.com',
  apiBaseUrl: 'https://us-api.example.com',
  webBaseUrl: 'https://us-studio.example.com',
  universalLinkHost: 'us-events.example.com',
  issuer: 'https://id.example.com',
  mobileClientId: 'converge-mobile',
  scopes: ['openid'],
  redirectUri: 'https://us-events.example.com/auth/mobile/callback',
  cellRegion: 'us',
  displayName: 'US Cell',
};

const EU_CELL: CellConfig = {
  ...US_CELL,
  id: 'https://eu-api.example.com',
  apiBaseUrl: 'https://eu-api.example.com',
  webBaseUrl: 'https://eu-studio.example.com',
  universalLinkHost: 'eu-events.example.com',
  redirectUri: 'https://eu-events.example.com/auth/mobile/callback',
  cellRegion: 'eu',
  displayName: 'EU Cell',
};

function HookHost() {
  usePushNotifications();
  return null;
}

describe('Zero-PII push notification routing', () => {
  test('parseZeroPiiPushPayload accepts valid payloads and strips nothing extra', () => {
    const parsed = parseZeroPiiPushPayload({
      cell_id: 'EU',
      kind: 'plan_approval',
      target_id: 'mission_123',
      title: 'ignored-pii',
    });
    expect(parsed).toEqual({
      cell_id: 'eu',
      kind: 'plan_approval',
      target_id: 'mission_123',
    });
  });

  test('parseZeroPiiPushPayload rejects invalid, traversal, and non-object inputs', () => {
    expect(parseZeroPiiPushPayload(null)).toBeNull();
    expect(parseZeroPiiPushPayload([])).toBeNull();
    expect(parseZeroPiiPushPayload({ cell_id: 'us', kind: 'unknown', target_id: 'm1' })).toBeNull();
    expect(parseZeroPiiPushPayload({ cell_id: 'bad/cell', kind: 'escalation', target_id: 'r1' })).toBeNull();
    expect(parseZeroPiiPushPayload({ cell_id: 'us', kind: 'escalation', target_id: '../secret' })).toBeNull();
    expect(parseZeroPiiPushPayload({ cell_id: 'us', kind: 'escalation', target_id: 'a/b' })).toBeNull();
    expect(parseZeroPiiPushPayload({ cell_id: 'us', kind: 'escalation', target_id: '<script>' })).toBeNull();
  });

  test('resolvePushTargetRoute maps mission and run kinds and rejects unpaired cells', () => {
    expect(
      resolvePushTargetRoute({ cell_id: 'us', kind: 'plan_approval', target_id: 'm-1' }, [US_CELL, EU_CELL]),
    ).toEqual({ ok: true, cell: US_CELL, targetPath: '/missions/m-1' });
    expect(
      resolvePushTargetRoute({ cell_id: 'us', kind: 'clarification', target_id: 'm-2' }, [US_CELL]),
    ).toEqual({ ok: true, cell: US_CELL, targetPath: '/missions/m-2' });
    expect(
      resolvePushTargetRoute({ cell_id: 'us', kind: 'mission_escalated', target_id: 'm-3' }, [US_CELL, EU_CELL]),
    ).toEqual({ ok: true, cell: US_CELL, targetPath: '/missions/m-3' });
    expect(
      resolvePushTargetRoute({ cell_id: 'eu', kind: 'mission_merged', target_id: 'm-4' }, [US_CELL, EU_CELL]),
    ).toEqual({ ok: true, cell: EU_CELL, targetPath: '/missions/m-4' });
    expect(
      resolvePushTargetRoute({ cell_id: 'eu', kind: 'mission_converged', target_id: 'm-5' }, [US_CELL, EU_CELL]),
    ).toEqual({ ok: true, cell: EU_CELL, targetPath: '/missions/m-5' });
    expect(
      resolvePushTargetRoute({ cell_id: 'EU', kind: 'escalation', target_id: 'wf:r-1' }, [US_CELL, EU_CELL]),
    ).toEqual({ ok: true, cell: EU_CELL, targetPath: '/runs/wf%3Ar-1' });
    expect(
      resolvePushTargetRoute({ cell_id: 'eu', kind: 'run_merged', target_id: 'r-2' }, [US_CELL, EU_CELL]),
    ).toEqual({ ok: true, cell: EU_CELL, targetPath: '/runs/r-2' });
    expect(
      resolvePushTargetRoute({ cell_id: 'eu', kind: 'run_converged', target_id: 'r-3' }, [US_CELL, EU_CELL]),
    ).toEqual({ ok: true, cell: EU_CELL, targetPath: '/runs/r-3' });

    const missing = resolvePushTargetRoute({ cell_id: 'ap', kind: 'run_merged', target_id: 'r-9' }, [US_CELL]);
    expect(missing.ok).toBe(false);

    const dupUS: CellConfig = { ...US_CELL, id: 'https://us2.example.com', apiBaseUrl: 'https://us2.example.com' };
    const ambiguous = resolvePushTargetRoute({ cell_id: 'us', kind: 'escalation', target_id: 'r-1' }, [US_CELL, dupUS]);
    expect(ambiguous.ok).toBe(false);
  });
});

describe('usePushNotifications native lifecycle', () => {
  const originalOS = Platform.OS;
  let qc: QueryClient;

  const flush = () => new Promise<void>((resolve) => setImmediate(resolve));

  beforeEach(() => {
    jest.clearAllMocks();
    _resetPushStateForTests();
    qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    (Device as { isDevice: boolean }).isDevice = true;
    Object.defineProperty(Platform, 'OS', { configurable: true, value: 'android' });
    useSessionStore.setState({
      pairedCells: [US_CELL, EU_CELL],
      activeCellUrl: US_CELL.apiBaseUrl,
      principalId: 'alice',
      sessionEpoch: 1,
    });
    (SecureStore.getItemAsync as jest.Mock).mockResolvedValue(null);
    (Notifications.getPermissionsAsync as jest.Mock).mockResolvedValue({ status: 'undetermined' });
    (Notifications.requestPermissionsAsync as jest.Mock).mockResolvedValue({ status: 'granted' });
    (Notifications.getDevicePushTokenAsync as jest.Mock).mockResolvedValue({
      type: 'android',
      data: 'fcm-token-0123456789abcdef',
    });
    (Notifications.getLastNotificationResponseAsync as jest.Mock).mockResolvedValue(null);
  });

  afterEach(() => {
    Object.defineProperty(Platform, 'OS', { configurable: true, value: originalOS });
  });

  test('skips permission prompt and registration on simulator/emulator', async () => {
    (Device as { isDevice: boolean }).isDevice = false;
    await render(
      React.createElement(QueryClientProvider, { client: qc }, React.createElement(HookHost)),
    );
    await act(flush);

    expect(Notifications.getPermissionsAsync).not.toHaveBeenCalled();
    expect(Notifications.requestPermissionsAsync).not.toHaveBeenCalled();
    expect(mockRegisterPushDevice).not.toHaveBeenCalled();
  });

  test('sets Android PRIVATE channel, registers token, rotates token, and unregisters on removal', async () => {
    let tokenListener: ((t: { data: string }) => void) | undefined;
    (Notifications.addPushTokenListener as jest.Mock).mockImplementation((cb) => {
      tokenListener = cb;
      return { remove: jest.fn() };
    });

    await render(
      React.createElement(QueryClientProvider, { client: qc }, React.createElement(HookHost)),
    );
    await act(flush);
    await act(flush);

    expect(Notifications.setNotificationChannelAsync).toHaveBeenCalledWith(
      'converge_alerts',
      expect.objectContaining({
        importance: Notifications.AndroidImportance.HIGH,
        lockscreenVisibility: Notifications.AndroidNotificationVisibility.PRIVATE,
      }),
    );
    expect(mockRegisterPushDevice).toHaveBeenCalledWith({
      deviceId: '00000000-0000-4000-8000-000000000001',
      platform: PushPlatform.ANDROID,
      pushToken: 'fcm-token-0123456789abcdef',
      appVersion: '0.1.0',
    });

    // Simulate token rotation.
    (SecureStore.getItemAsync as jest.Mock).mockResolvedValue('00000000-0000-4000-8000-000000000001');
    await act(async () => {
      tokenListener?.({ data: 'fcm-token-rotated-9876543210' });
      await flush();
    });
    expect(mockRegisterPushDevice).toHaveBeenLastCalledWith({
      deviceId: '00000000-0000-4000-8000-000000000001',
      platform: PushPlatform.ANDROID,
      pushToken: 'fcm-token-rotated-9876543210',
      appVersion: '0.1.0',
    });

    // Unregister uses deviceId and latest registered token.
    await unregisterPushDeviceForCell(US_CELL);
    expect(mockUnregisterPushDevice).toHaveBeenCalledWith(
      {
        deviceId: '00000000-0000-4000-8000-000000000001',
        pushToken: 'fcm-token-rotated-9876543210',
      },
      expect.objectContaining({ signal: expect.any(AbortSignal) }),
    );
  });

  test('serializes registrations, uses single-flight deviceId, rotates all registered cells, and bounds stalled unregister', async () => {
    let tokenListener: ((t: { data: string }) => void) | undefined;
    (Notifications.addPushTokenListener as jest.Mock).mockImplementation((cb) => {
      tokenListener = cb;
      return { remove: jest.fn() };
    });

    // Delay first register RPC so rotation overlaps with initial registration.
    let resolveFirstReg!: () => void;
    const callOrder: string[] = [];
    mockRegisterPushDevice.mockImplementation(
      (req: { pushToken: string; deviceId: string }) =>
        new Promise((resolve) => {
          callOrder.push(`start:${req.pushToken}`);
          if (req.pushToken === 'fcm-token-initial-000000') {
            resolveFirstReg = () => {
              callOrder.push(`end:${req.pushToken}`);
              resolve({ registered: true });
            };
          } else {
            callOrder.push(`end:${req.pushToken}`);
            resolve({ registered: true });
          }
        }),
    );
    (Notifications.getDevicePushTokenAsync as jest.Mock).mockResolvedValue({
      type: 'android',
      data: 'fcm-token-initial-000000',
    });

    const view = await render(
      React.createElement(QueryClientProvider, { client: qc }, React.createElement(HookHost)),
    );
    await act(flush);
    await act(flush);

    // Fire overlapping rotation before first registration settles.
    await act(async () => {
      tokenListener?.({ data: 'fcm-token-rotated-111111' });
      await flush();
    });
    expect(callOrder).toEqual(['start:fcm-token-initial-000000']);

    await act(async () => {
      resolveFirstReg();
      await flush();
      await flush();
    });
    expect(callOrder).toEqual([
      'start:fcm-token-initial-000000',
      'end:fcm-token-initial-000000',
      'start:fcm-token-rotated-111111',
      'end:fcm-token-rotated-111111',
    ]);
    expect(SecureStore.setItemAsync).toHaveBeenCalledTimes(1);

    // Switch to EU so EU also registers, then rotate while EU is active and confirm both cells update.
    (Notifications.getDevicePushTokenAsync as jest.Mock).mockResolvedValue({
      type: 'android',
      data: 'fcm-token-eu-222222222',
    });
    await act(async () => {
      useSessionStore.setState({ activeCellUrl: EU_CELL.apiBaseUrl, principalId: 'alice', sessionEpoch: 2 });
      await flush();
      await flush();
    });
    mockRegisterPushDevice.mockClear();
    mockRegisterPushDevice.mockImplementationOnce(async () => {
      throw new Error('us cell offline');
    });
    mockRegisterPushDevice.mockResolvedValue({ registered: true });

    await act(async () => {
      tokenListener?.({ data: 'fcm-token-both-33333333' });
      await flush();
      await flush();
    });
    expect(mockRegisterPushDevice).toHaveBeenCalledTimes(2);

    // Unregister returns promptly even when RPC stalls indefinitely.
    mockUnregisterPushDevice.mockImplementation(() => new Promise(() => {}));
    const t0 = Date.now();
    await unregisterPushDeviceForCell(US_CELL, 40);
    expect(Date.now() - t0).toBeLessThan(1000);

    // After unregister marks US_CELL, new registrations for US_CELL are ignored until removed from pairedCells.
    mockRegisterPushDevice.mockClear();
    await act(async () => {
      tokenListener?.({ data: 'fcm-token-after-unreg-444' });
      await flush();
      await flush();
    });
    expect(mockRegisterPushDevice).toHaveBeenCalledTimes(1);

    await view.unmount();
  });

  test('routes cold-start and warm taps with cross-cell switching and ignores unpaired cells', async () => {
    let responseListener: ((r: unknown) => void) | undefined;
    (Notifications.addNotificationResponseReceivedListener as jest.Mock).mockImplementation((cb) => {
      responseListener = cb;
      return { remove: jest.fn() };
    });
    (Notifications.getLastNotificationResponseAsync as jest.Mock).mockResolvedValue({
      notification: {
        request: {
          content: {
            data: { cell_id: 'eu', kind: 'plan_approval', target_id: 'm-eu-42' },
          },
        },
      },
    });

    await render(
      React.createElement(QueryClientProvider, { client: qc }, React.createElement(HookHost)),
    );
    await act(flush);

    expect(useSessionStore.getState().activeCellUrl).toBe(EU_CELL.apiBaseUrl);
    expect(mockPush).toHaveBeenCalledWith('/missions/m-eu-42');

    // Warm tap back to US run.
    await act(async () => {
      responseListener?.({
        notification: {
          request: {
            content: {
              data: { cell_id: 'us', kind: 'escalation', target_id: 'run-7' },
            },
          },
        },
      });
    });
    expect(useSessionStore.getState().activeCellUrl).toBe(US_CELL.apiBaseUrl);
    expect(mockPush).toHaveBeenCalledWith('/runs/run-7');

    // Unpaired region ignored.
    mockPush.mockClear();
    await act(async () => {
      responseListener?.({
        notification: {
          request: {
            content: {
              data: { cell_id: 'ap', kind: 'run_merged', target_id: 'run-9' },
            },
          },
        },
      });
    });
    expect(mockPush).not.toHaveBeenCalled();
  });
});
