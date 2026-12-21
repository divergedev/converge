import { QueryClient } from '@tanstack/react-query';
import { fireEvent, render } from '@testing-library/react-native';
import React from 'react';
import { Platform } from 'react-native';
import { PrivacyVeil } from '@/src/components/PrivacyVeil';
import { BIOMETRIC_IDLE_TIMEOUT_MS, useSessionStore } from '@/src/stores/session-store';
import { useUIStore } from '@/src/stores/ui-store';
import type { CellConfig } from '@/src/types/cell';

const US_CELL: CellConfig = {
  id: 'cell-us',
  apiBaseUrl: 'https://us.api.example.com',
  webBaseUrl: 'https://us.studio.example.com',
  issuer: 'https://id.example.com',
  mobileClientId: 'converge-mobile',
  redirectUri: 'https://events.example.com/auth/mobile/callback',
  universalLinkHost: 'events.example.com',
  scopes: ['openid'],
  cellRegion: 'us',
  displayName: 'US',
};

const EU_CELL: CellConfig = {
  ...US_CELL,
  id: 'cell-eu',
  apiBaseUrl: 'https://eu.api.example.com',
  webBaseUrl: 'https://eu.studio.example.com',
  cellRegion: 'eu',
  displayName: 'EU',
};

describe('PrivacyVeil, biometric idle timeout, and RAM cache purge', () => {
  const originalOS = Platform.OS;

  beforeEach(() => {
    Object.defineProperty(Platform, 'OS', { value: 'ios', configurable: true });
    useSessionStore.setState({
      pairedCells: [US_CELL, EU_CELL],
      activeCellUrl: US_CELL.apiBaseUrl,
      principalId: 'user-1',
      sessionEpoch: 1,
      privacyVeilVisible: false,
      biometricLocked: false,
      lastBackgroundedAt: null,
      lastError: null,
    });
    useUIStore.getState().resetTransientState();
  });

  afterEach(() => {
    Object.defineProperty(Platform, 'OS', { value: originalOS, configurable: true });
  });

  it('PrivacyVeil renders nothing when unlocked/visible=false and gates Unlock button to native', async () => {
    const onUnlock = jest.fn();
    const hidden = await render(<PrivacyVeil visible={false} locked={false} onUnlock={onUnlock} />);
    expect(hidden.queryByLabelText('Converge session protected')).toBeNull();

    const veiled = await render(<PrivacyVeil visible locked={false} onUnlock={onUnlock} />);
    expect(veiled.getByText('Content hidden while app is inactive.')).toBeTruthy();
    expect(veiled.queryByLabelText('Unlock with biometrics')).toBeNull();

    const lockedNative = await render(<PrivacyVeil visible locked onUnlock={onUnlock} />);
    expect(lockedNative.getByText('Session locked after inactivity.')).toBeTruthy();
    await fireEvent.press(lockedNative.getByLabelText('Unlock with biometrics'));
    expect(onUnlock).toHaveBeenCalledTimes(1);

    Object.defineProperty(Platform, 'OS', { value: 'web', configurable: true });
    const lockedWeb = await render(<PrivacyVeil visible locked onUnlock={onUnlock} />);
    expect(lockedWeb.queryByLabelText('Unlock with biometrics')).toBeNull();
  });

  it('enforces BIOMETRIC_IDLE_TIMEOUT_MS grace window only when requiresBiometrics is true', () => {
    useSessionStore.getState().markBackgrounded(1_000);
    expect(useSessionStore.getState().privacyVeilVisible).toBe(true);

    // 1ms before timeout -> unlocks cleanly.
    useSessionStore.getState().markForegrounded(1_000 + BIOMETRIC_IDLE_TIMEOUT_MS - 1, true);
    expect(useSessionStore.getState().privacyVeilVisible).toBe(false);
    expect(useSessionStore.getState().biometricLocked).toBe(false);

    // Unpaired session past timeout -> stays unlocked.
    useSessionStore.getState().markBackgrounded(2_000);
    useSessionStore.getState().markForegrounded(2_000 + BIOMETRIC_IDLE_TIMEOUT_MS + 10_000, false);
    expect(useSessionStore.getState().biometricLocked).toBe(false);

    // Paired session at exact timeout -> locks.
    useSessionStore.getState().markBackgrounded(3_000);
    useSessionStore.getState().markForegrounded(3_000 + BIOMETRIC_IDLE_TIMEOUT_MS, true);
    expect(useSessionStore.getState().privacyVeilVisible).toBe(false);
    expect(useSessionStore.getState().biometricLocked).toBe(true);
  });

  it('purges QueryClient RAM cache and mission drafts on switchCell, removeCell, and signOut', () => {
    const qc = new QueryClient();
    const seed = () => {
      qc.setQueryData(['missions'], [{ id: 'm1' }]);
      useUIStore.getState().setMissionDraft('m1', 'sensitive draft');
    };

    seed();
    const epochBeforeSwitch = useSessionStore.getState().sessionEpoch;
    useSessionStore.getState().switchCell(EU_CELL.apiBaseUrl, qc);
    expect(qc.getQueryData(['missions'])).toBeUndefined();
    expect(useUIStore.getState().missionDrafts).toEqual({});
    expect(useSessionStore.getState().sessionEpoch).toBe(epochBeforeSwitch + 1);

    seed();
    const epochBeforeSignOut = useSessionStore.getState().sessionEpoch;
    useSessionStore.getState().signOut(qc);
    expect(qc.getQueryData(['missions'])).toBeUndefined();
    expect(useUIStore.getState().missionDrafts).toEqual({});
    expect(useSessionStore.getState().sessionEpoch).toBe(epochBeforeSignOut + 1);

    seed();
    const epochBeforeRemove = useSessionStore.getState().sessionEpoch;
    useSessionStore.getState().removeCell(EU_CELL.apiBaseUrl, qc);
    expect(qc.getQueryData(['missions'])).toBeUndefined();
    expect(useUIStore.getState().missionDrafts).toEqual({});
    expect(useSessionStore.getState().activeCellUrl).toBe(US_CELL.apiBaseUrl);
    expect(useSessionStore.getState().sessionEpoch).toBe(epochBeforeRemove + 1);
  });
});
