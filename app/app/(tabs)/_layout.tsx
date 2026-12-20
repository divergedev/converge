import React from 'react';
import {
  Platform,
  Pressable,
  StyleSheet,
  Text,
  View,
  useWindowDimensions,
} from 'react-native';
import { Slot, usePathname, useRouter } from 'expo-router';
import { authAdapter } from '@/src/api/auth';
import { useCallerIdentity } from '@/src/api/queries';
import { CellPill } from '@/src/components/CellPill';
import { ConnectionBanner } from '@/src/components/ConnectionBanner';
import { useSessionStore } from '@/src/stores/session-store';
import { useTheme } from '@/src/theme/tokens';

const NAV_ITEMS = [
  { href: '/(tabs)/inbox', match: '/inbox', label: 'Inbox' },
  { href: '/(tabs)/missions', match: '/missions', label: 'Missions' },
  { href: '/(tabs)/floor', match: '/floor', label: 'Floor' },
  { href: '/(tabs)/catalog', match: '/catalog', label: 'Catalog' },
  { href: '/(tabs)/ops', match: '/ops', label: 'Ops' },
] as const;

export default function TabsLayout() {
  const theme = useTheme();
  const router = useRouter();
  const pathname = usePathname();
  const { width } = useWindowDimensions();
  const isWide = width >= 768;

  const activeCell = useSessionStore((s) => s.getActiveCell());
  const lastError = useSessionStore((s) => s.lastError);
  const setLastError = useSessionStore((s) => s.setLastError);
  const { data: identity, refetch: refetchIdentity } = useCallerIdentity();

  const handleBannerAction = async () => {
    if (!lastError) {
      return;
    }
    if (lastError.requiresStepUp && activeCell) {
      try {
        await authAdapter.stepUp(activeCell);
        setLastError(null);
        await refetchIdentity();
      } catch {
        // Keep alert visible on failed/canceled step-up.
      }
      return;
    }
    if (lastError.requiresStepUp && Platform.OS === 'web') {
      void authAdapter.stepUp({
        id: 'web',
        apiBaseUrl: typeof window !== 'undefined' ? window.location.origin : '',
        webBaseUrl: lastError.confirmationUrl ?? identity?.sessionRefreshUrl ?? '',
        universalLinkHost: '',
        issuer: '',
        mobileClientId: '',
        scopes: [],
        redirectUri: '',
        cellRegion: identity?.cellRegion ?? '',
        displayName: '',
      });
      return;
    }
    setLastError(null);
    await refetchIdentity();
  };

  return (
    <View style={[styles.shell, { backgroundColor: theme.bg }]}>
      <View
        style={[
          styles.header,
          { backgroundColor: theme.surface, borderBottomColor: theme.border },
        ]}
      >
        <View style={styles.headerLeft}>
          <Text style={[styles.brand, { color: theme.text }]}>Converge</Text>
          <CellPill cell={activeCell} onPress={() => router.push('/pair')} />
        </View>
        {identity ? (
          <Text style={[styles.identity, { color: theme.textMuted }]} numberOfLines={1}>
            {identity.email || identity.id}
          </Text>
        ) : null}
      </View>

      <View style={[styles.body, isWide ? styles.bodyWide : styles.bodyNarrow]}>
        {isWide ? (
          <View
            accessibilityRole="tablist"
            style={[styles.rail, { backgroundColor: theme.surface, borderRightColor: theme.border }]}
          >
            {NAV_ITEMS.map((item) => {
              const active = pathname === item.match || pathname.startsWith(`${item.match}/`);
              return (
                <Pressable
                  key={item.href}
                  accessibilityRole="tab"
                  accessibilityState={{ selected: active }}
                  onPress={() => router.replace(item.href as never)}
                  style={[
                    styles.railItem,
                    active ? { backgroundColor: theme.surfaceAlt } : undefined,
                  ]}
                >
                  <Text
                    style={[
                      styles.navText,
                      { color: active ? theme.primary : theme.textMuted, fontWeight: active ? '700' : '500' },
                    ]}
                  >
                    {item.label}
                  </Text>
                </Pressable>
              );
            })}
          </View>
        ) : null}

        <View style={styles.content}>
          <View style={styles.bannerWrap}>
            <ConnectionBanner
              error={lastError}
              onAction={() => void handleBannerAction()}
              onDismiss={() => setLastError(null)}
            />
          </View>
          <Slot />
        </View>
      </View>

      {!isWide ? (
        <View
          accessibilityRole="tablist"
          style={[styles.tabBar, { backgroundColor: theme.surface, borderTopColor: theme.border }]}
        >
          {NAV_ITEMS.map((item) => {
            const active = pathname === item.match || pathname.startsWith(`${item.match}/`);
            return (
              <Pressable
                key={item.href}
                accessibilityRole="tab"
                accessibilityState={{ selected: active }}
                onPress={() => router.replace(item.href as never)}
                style={styles.tabItem}
              >
                <Text
                  style={[
                    styles.tabText,
                    { color: active ? theme.primary : theme.textMuted, fontWeight: active ? '700' : '500' },
                  ]}
                >
                  {item.label}
                </Text>
              </Pressable>
            );
          })}
        </View>
      ) : null}
    </View>
  );
}

const styles = StyleSheet.create({
  shell: {
    flex: 1,
  },
  header: {
    minHeight: 56,
    paddingHorizontal: 16,
    paddingVertical: 10,
    borderBottomWidth: 1,
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: 12,
  },
  headerLeft: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 12,
    flex: 1,
  },
  brand: {
    fontSize: 17,
    fontWeight: '800',
  },
  identity: {
    fontSize: 12,
    maxWidth: 220,
  },
  body: {
    flex: 1,
  },
  bodyWide: {
    flexDirection: 'row',
  },
  bodyNarrow: {
    flexDirection: 'column',
  },
  rail: {
    width: 196,
    borderRightWidth: 1,
    padding: 12,
    gap: 6,
  },
  railItem: {
    borderRadius: 8,
    paddingHorizontal: 12,
    paddingVertical: 10,
  },
  navText: {
    fontSize: 14,
  },
  content: {
    flex: 1,
  },
  bannerWrap: {
    paddingHorizontal: 16,
    paddingTop: 12,
  },
  tabBar: {
    flexDirection: 'row',
    borderTopWidth: 1,
    paddingVertical: 10,
    paddingBottom: Platform.OS === 'ios' ? 20 : 10,
  },
  tabItem: {
    flex: 1,
    alignItems: 'center',
    justifyContent: 'center',
  },
  tabText: {
    fontSize: 12,
  },
});
