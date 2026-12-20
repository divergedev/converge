import React from 'react';
import { Platform } from 'react-native';
import { authAdapter } from '@/src/api/auth';
import { useCallerIdentity } from '@/src/api/queries';
import { ConnectionBanner } from '@/src/components/ConnectionBanner';
import { useSessionStore } from '@/src/stores/session-store';

export function SessionErrorBanner() {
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
    <ConnectionBanner
      error={lastError}
      onAction={() => void handleBannerAction()}
      onDismiss={() => setLastError(null)}
    />
  );
}
