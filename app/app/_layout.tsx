import React, { useEffect, useMemo } from 'react';
import { AppState, Platform, StyleSheet, View } from 'react-native';
import { Stack, useRouter } from 'expo-router';
import * as Linking from 'expo-linking';
import { StatusBar } from 'expo-status-bar';
import { QueryClientProvider } from '@tanstack/react-query';
import { SafeAreaProvider } from 'react-native-safe-area-context';
import { resolveOriginFirstDeepLink } from '@/src/api/deeplink';
import { createConvergeQueryClient } from '@/src/api/query-client';
import { PrivacyVeil } from '@/src/components/PrivacyVeil';
import { usePushNotifications } from '@/src/notifications/use-push-notifications';
import { useSessionStore } from '@/src/stores/session-store';
import { useTheme } from '@/src/theme/tokens';

function PushNotificationBridge() {
  usePushNotifications();
  return null;
}

export default function RootLayout() {
  const router = useRouter();
  const theme = useTheme();
  const queryClient = useMemo(() => createConvergeQueryClient(), []);

  const activeCellUrl = useSessionStore((s) => s.activeCellUrl);
  const sessionEpoch = useSessionStore((s) => s.sessionEpoch);
  const privacyVeilVisible = useSessionStore((s) => s.privacyVeilVisible);
  const biometricLocked = useSessionStore((s) => s.biometricLocked);
  const markBackgrounded = useSessionStore((s) => s.markBackgrounded);
  const markForegrounded = useSessionStore((s) => s.markForegrounded);
  const setBiometricLocked = useSessionStore((s) => s.setBiometricLocked);

  useEffect(() => {
    if (Platform.OS === 'web') {
      return;
    }
    const sub = AppState.addEventListener('change', (state) => {
      if (state === 'active') {
        const hasSession = Boolean(useSessionStore.getState().activeCellUrl);
        markForegrounded(Date.now(), hasSession);
      } else {
        markBackgrounded(Date.now());
      }
    });
    return () => sub.remove();
  }, [markBackgrounded, markForegrounded]);

  useEffect(() => {
    const handleUrl = (url: string | null) => {
      if (!url) {
        return;
      }
      const state = useSessionStore.getState();
      const res = resolveOriginFirstDeepLink(url, state.pairedCells);
      if (!res.ok) {
        return;
      }
      if (state.activeCellUrl !== res.cell.apiBaseUrl) {
        state.switchCell(res.cell.apiBaseUrl, queryClient);
      }
      router.push(res.targetPath as never);
    };

    void Linking.getInitialURL().then(handleUrl);
    const sub = Linking.addEventListener('url', ({ url }) => handleUrl(url));
    return () => sub.remove();
  }, [queryClient, router]);

  const handleUnlock = async () => {
    if (Platform.OS === 'web') {
      setBiometricLocked(false);
      return;
    }
    try {
      const LocalAuth = await import('expo-local-authentication');
      const hasHw = await LocalAuth.hasHardwareAsync();
      const enrolled = await LocalAuth.isEnrolledAsync();
      if (!hasHw || !enrolled) {
        setBiometricLocked(false);
        return;
      }
      const result = await LocalAuth.authenticateAsync({
        promptMessage: 'Unlock Converge',
      });
      if (result.success) {
        setBiometricLocked(false);
      }
    } catch {
      // Remain locked if biometric prompt fails unexpectedly.
    }
  };

  const sessionKey = `${activeCellUrl ?? 'web'}:${sessionEpoch}`;

  return (
    <SafeAreaProvider>
      <QueryClientProvider client={queryClient}>
        <PushNotificationBridge />
        <StatusBar style={theme.isDark ? 'light' : 'dark'} />
        <View key={sessionKey} style={[styles.root, { backgroundColor: theme.bg }]}>
          <Stack
            screenOptions={{
              headerStyle: { backgroundColor: theme.surface },
              headerTintColor: theme.text,
              contentStyle: { backgroundColor: theme.bg },
            }}
          >
            <Stack.Screen name="(tabs)" options={{ headerShown: false }} />
            <Stack.Screen name="pair" options={{ title: 'Cells & Pairing' }} />
            <Stack.Screen name="missions/[id]" options={{ title: 'Mission Workspace' }} />
            <Stack.Screen name="runs/[id]" options={{ title: 'Run Workbench' }} />
          </Stack>
          <PrivacyVeil
            visible={privacyVeilVisible}
            locked={biometricLocked}
            onUnlock={handleUnlock}
          />
        </View>
      </QueryClientProvider>
    </SafeAreaProvider>
  );
}

const styles = StyleSheet.create({
  root: {
    flex: 1,
  },
});
