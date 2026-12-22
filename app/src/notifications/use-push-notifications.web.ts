import type { CellConfig } from '@/src/types/cell';

/**
 * Web no-op: keeps expo-notifications and expo-device out of the embedded /ui/ bundle
 * so strict CSP and Zero Browser Storage invariants remain untouched.
 */
export function usePushNotifications(): void {
  // No-op on web.
}

export async function unregisterPushDeviceForCell(_cell: CellConfig, _timeoutMs?: number): Promise<void> {
  // No-op on web.
}
