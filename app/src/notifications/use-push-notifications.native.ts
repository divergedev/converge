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

function getPushPlatformEnum(): PushPlatform {
  return Platform.OS === 'ios' ? PushPlatform.IOS : PushPlatform.ANDROID;
}

async function getOrCreateDeviceId(): Promise<string> {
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
}

async function registerTokenForCell(cell: CellConfig, pushToken: string): Promise<void> {
  const trimmed = pushToken.trim();
  if (!trimmed) {
    return;
  }
  const deviceId = await getOrCreateDeviceId();
  const client = createClient(ConvergeService, createConvergeTransport(cell));
  const appVersion = typeof Constants.expoConfig?.version === 'string' ? Constants.expoConfig.version : '';
  await client.registerPushDevice({
    deviceId,
    platform: getPushPlatformEnum(),
    pushToken: trimmed,
    appVersion,
  });
  lastRegisteredTokenByCell.set(cell.apiBaseUrl, trimmed);
}

/**
 * Best-effort device token unregistration called before wiping Keychain credentials on sign-out / cell removal.
 */
export async function unregisterPushDeviceForCell(cell: CellConfig): Promise<void> {
  const deviceId = await SecureStore.getItemAsync(DEVICE_ID_STORAGE_KEY, {
    keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
  });
  const lastToken = lastRegisteredTokenByCell.get(cell.apiBaseUrl) ?? '';
  if (!deviceId && !lastToken) {
    return;
  }
  try {
    const client = createClient(ConvergeService, createConvergeTransport(cell));
    await client.unregisterPushDevice({
      deviceId: deviceId?.trim() ?? '',
      pushToken: lastToken,
    });
  } finally {
    lastRegisteredTokenByCell.delete(cell.apiBaseUrl);
  }
}

export function _resetPushStateForTests(): void {
  lastRegisteredTokenByCell = new Map<string, string>();
}

export function usePushNotifications(): void {
  const router = useRouter();
  const queryClient = useQueryClient();
  const activeCellUrl = useSessionStore((s) => s.activeCellUrl);
  const principalId = useSessionStore((s) => s.principalId);
  const activeCell = useSessionStore((s) => s.getActiveCell());
  const handledColdStartRef = useRef(false);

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
      if (typeof newToken?.data === 'string') {
        void registerTokenForCell(cellSnapshot, newToken.data).catch(() => {});
      }
    });

    return () => {
      cancelled = true;
      tokenSub.remove();
    };
  }, [activeCell, activeCellUrl, principalId]);
}
