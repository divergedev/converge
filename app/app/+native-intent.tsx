/**
 * Intercept system URL intents before Expo Router resolves them.
 *
 * - OAuth callbacks (`/auth/mobile/callback`) are handled by `expo-web-browser`'s
 *   `Linking` listener on Android Custom Tabs; suppressing them here avoids
 *   flashing an "Unmatched Route" screen.
 * - HTTPS/HTTP App Links defer to `_layout.tsx`'s `resolveOriginFirstDeepLink`
 *   so origin validation and cell switching run before navigating to any ID.
 */
export function redirectSystemPath({
  path,
  initial,
}: {
  path: string;
  initial: boolean;
}): string | null {
  try {
    const parsed = path.includes('://') ? new URL(path) : new URL(path, 'https://local.invalid');
    if (parsed.pathname === '/auth/mobile/callback') {
      return initial ? '/(tabs)/inbox' : null;
    }
    if (path.startsWith('https://') || path.startsWith('http://')) {
      return initial ? '/(tabs)/inbox' : null;
    }
    return path;
  } catch {
    return initial ? '/(tabs)/inbox' : null;
  }
}
