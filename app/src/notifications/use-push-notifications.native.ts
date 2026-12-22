import { useEffect, useRef } from 'react';
import { Platform } from 'react-native';
import Constants from 'expo-constants';
import * as Crypto from 'expo-crypto';
import * as Device from 'expo-device';
import * as Notifications from 'expo-notifications';
import { useRouter } from 'expo-router';
import * as SecureStore from 'expo-secure-store';
import { useQueryClient } from '@tanstack/react-query';
import { createClient } from '@connectrpc/connect';
import { createConvergeTransport } from '@/src/api/transport';
import { parseZeroPiiPushPayload, resolvePushTargetRoute } from '@/src/notifications/routing';
import { ConvergeService } from '@/src/gen/converge/v1/service_pb';
import { PushPlatform } from '@/src/gen/converge/v1/studio_pb';
import { useSessionStore } from '@/src/stores/session-store';
import type { CellConfig } from '@/src/types/cell';

const DEVICE_ID_STORAGE_KEY = 'converge.push.device_id.v1';

/**
 * Maximum wall-clock duration for best-effort push unregistration (including draining in-flight
 * registrations and authentication refresh) before cell removal proceeds.
 */
export const UNREGISTER_TIMEOUT_MS = 4000;

Notifications.setNotificationHandler({
  handleNotification: async () => ({
    shouldShowAlert: true,
    shouldPlaySound: true,
    shouldSetBadge: false,
    shouldShowBanner: true,
    shouldShowList: true,
  }),
});

let lastRegisteredTokenByCell = new Map<string, string>();
let registrationChainByCell = new Map<string, Promise<void>>();
let unregisteringCells = new Set<string>();
let deviceIdPromise: Promise<string> | null = null;

function getPushPlatformEnum(): PushPlatform {
  return Platform.OS === 'ios' ? PushPlatform.IOS : PushPlatform.ANDROID;
}

function getOrCreateDeviceId(): Promise<string> {
  if (deviceIdPromise) {
    return deviceIdPromise;
  }
  const init = (async () => {
    const existing = await SecureStore.getItemAsync(DEVICE_ID_STORAGE_KEY, {
      keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
    });
    if (existing && existing.trim()) {
      return existing.trim();
    }
    const generated = Crypto.randomUUID();
    await SecureStore.setItemAsync(DEVICE_ID_STORAGE_KEY, generated, {
      keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
    });
    return generated;
  })();

  deviceIdPromise = init.catch((err) => {
    deviceIdPromise = null;
    throw err;
  });
  return deviceIdPromise;
}

function registerTokenForCell(cell: CellConfig, pushToken: string): Promise<void> {
  const trimmed = pushToken.trim();
  const cellUrl = cell.apiBaseUrl;
  if (!trimmed || unregisteringCells.has(cellUrl)) {
    return Promise.resolve();
  }

  const prev = registrationChainByCell.get(cellUrl) ?? Promise.resolve();
  const task = prev
    .catch(() => {})
    .then(async () => {
      if (unregisteringCells.has(cellUrl)) {
        return;
      }
      const stillPaired = useSessionStore
        .getState()
        .pairedCells.some((c) => c.apiBaseUrl === cellUrl);
      if (!stillPaired) {
        return;
      }
      const deviceId = await getOrCreateDeviceId();
      if (unregisteringCells.has(cellUrl)) {
        return;
      }
      const client = createClient(ConvergeService, createConvergeTransport(cell));
      const appVersion = typeof Constants.expoConfig?.version === 'string' ? Constants.expoConfig.version : '';
      await client.registerPushDevice({
        deviceId,
        platform: getPushPlatformEnum(),
        pushToken: trimmed,
        appVersion,
      });
      if (!unregisteringCells.has(cellUrl)) {
        lastRegisteredTokenByCell.set(cellUrl, trimmed);
      }
    });

  const tracked = task
    .catch(() => {})
    .finally(() => {
      if (registrationChainByCell.get(cellUrl) === tracked) {
        registrationChainByCell.delete(cellUrl);
      }
    });
  registrationChainByCell.set(cellUrl, tracked);
  return task;
}

/**
 * Best-effort, bounded device token unregistration called before wiping Keychain credentials
 * on sign-out / cell removal. Blocks new registrations, drains accepted in-flight registrations,
 * and aborts cleanly if timeoutMs elapses.
 */
export async function unregisterPushDeviceForCell(
  cell: CellConfig,
  timeoutMs: number = UNREGISTER_TIMEOUT_MS,
): Promise<void> {
  const cellUrl = cell.apiBaseUrl;
  unregisteringCells.add(cellUrl);
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;

  const cleanupWork = (async () => {
    const pendingReg = registrationChainByCell.get(cellUrl);
    if (pendingReg) {
      await pendingReg.catch(() => {});
    }
    if (controller.signal.aborted) {
      return;
    }
    const deviceId = await SecureStore.getItemAsync(DEVICE_ID_STORAGE_KEY, {
      keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
    });
    if (controller.signal.aborted) {
      return;
    }
    const lastToken = lastRegisteredTokenByCell.get(cellUrl) ?? '';
    if (!deviceId && !lastToken) {
      return;
    }
    const client = createClient(ConvergeService, createConvergeTransport(cell));
    await client.unregisterPushDevice(
      {
        deviceId: deviceId?.trim() ?? '',
        pushToken: lastToken,
      },
      { signal: controller.signal },
    );
  })();

  const timeoutPromise = new Promise<void>((resolve) => {
    timer = setTimeout(() => {
      controller.abort();
      resolve();
    }, timeoutMs);
  });

  try {
    await Promise.race([cleanupWork.catch(() => {}), timeoutPromise]);
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
    lastRegisteredTokenByCell.delete(cellUrl);
    if (!useSessionStore.getState().pairedCells.some((c) => c.apiBaseUrl === cellUrl)) {
      unregisteringCells.delete(cellUrl);
    }
  }
}

export function _resetPushStateForTests(): void {
  lastRegisteredTokenByCell = new Map<string, string>();
  registrationChainByCell = new Map<string, Promise<void>>();
  unregisteringCells = new Set<string>();
  deviceIdPromise = null;
}

export function usePushNotifications(): void {
  const router = useRouter();
  const queryClient = useQueryClient();
  const pairedCells = useSessionStore((s) => s.pairedCells);
  const activeCellUrl = useSessionStore((s) => s.activeCellUrl);
  const principalId = useSessionStore((s) => s.principalId);
  const activeCell = useSessionStore((s) => s.getActiveCell());
  const handledColdStartRef = useRef(false);

  // Clear unregistering markers once the cell has actually left pairedCells so re-pairing works cleanly.
  useEffect(() => {
    if (unregisteringCells.size === 0) {
      return;
    }
    const pairedUrls = new Set(pairedCells.map((c) => c.apiBaseUrl));
    for (const url of Array.from(unregisteringCells)) {
      if (!pairedUrls.has(url)) {
        unregisteringCells.delete(url);
      }
    }
  }, [pairedCells]);

  useEffect(() => {
    const handleResponse = (response: Notifications.NotificationResponse | null | undefined) => {
      const data = response?.notification?.request?.content?.data;
      const payload = parseZeroPiiPushPayload(data);
      if (!payload) {
        return;
      }
      const state = useSessionStore.getState();
      const resolved = resolvePushTargetRoute(payload, state.pairedCells);
      if (!resolved.ok) {
        return;
      }
      if (state.activeCellUrl !== resolved.cell.apiBaseUrl) {
        state.switchCell(resolved.cell.apiBaseUrl, queryClient);
      }
      router.push(resolved.targetPath as never);
    };

    if (!handledColdStartRef.current && typeof Notifications.getLastNotificationResponseAsync === 'function') {
      handledColdStartRef.current = true;
      void Notifications.getLastNotificationResponseAsync()
        .then(handleResponse)
        .catch(() => {});
    }

    const sub = Notifications.addNotificationResponseReceivedListener(handleResponse);
    return () => sub.remove();
  }, [queryClient, router]);

  useEffect(() => {
    if (!activeCell || !activeCellUrl || !principalId) {
      return;
    }
    if (!Device.isDevice) {
      return;
    }

    let cancelled = false;
    const cellSnapshot = activeCell;

    const setup = async () => {
      if (Platform.OS === 'android') {
        await Notifications.setNotificationChannelAsync('converge_alerts', {
          name: 'Converge Alerts',
          importance: Notifications.AndroidImportance.HIGH,
          lockscreenVisibility: Notifications.AndroidNotificationVisibility.PRIVATE,
          sound: 'default',
        });
      }

      const existing = await Notifications.getPermissionsAsync();
      let status = existing.status;
      if (status !== 'granted') {
        const requested = await Notifications.requestPermissionsAsync();
        status = requested.status;
      }
      if (status !== 'granted' || cancelled) {
        return;
      }

      try {
        const tokenData = await Notifications.getDevicePushTokenAsync();
        if (!cancelled && typeof tokenData?.data === 'string') {
          await registerTokenForCell(cellSnapshot, tokenData.data);
        }
      } catch {
        // Non-fatal: device may be offline or push credentials unconfigured on this cell.
      }
    };

    void setup();

    const tokenSub = Notifications.addPushTokenListener((newToken) => {
      if (typeof newToken?.data !== 'string') {
        return;
      }
      const nextToken = newToken.data;
      const targets = useSessionStore
        .getState()
        .pairedCells.filter(
          (c) =>
            !unregisteringCells.has(c.apiBaseUrl) &&
            (c.apiBaseUrl === cellSnapshot.apiBaseUrl || lastRegisteredTokenByCell.has(c.apiBaseUrl)),
        );
      void Promise.allSettled(targets.map((target) => registerTokenForCell(target, nextToken)));
    });

    return () => {
      cancelled = true;
      tokenSub.remove();
    };
  }, [activeCell, activeCellUrl, principalId]);
}
