import type { QueryClient } from '@tanstack/react-query';
import { create } from 'zustand';
import type { ParsedConvergeError } from '@/src/api/errors';
import { useUIStore } from '@/src/stores/ui-store';
import type { CellConfig } from '@/src/types/cell';

export const BIOMETRIC_IDLE_TIMEOUT_MS = 5 * 60 * 1000;

export interface SessionState {
  pairedCells: CellConfig[];
  activeCellUrl: string | null;
  principalId: string | null;
  sessionEpoch: number;
  privacyVeilVisible: boolean;
  biometricLocked: boolean;
  lastBackgroundedAt: number | null;
  lastError: ParsedConvergeError | null;
  addOrUpdateCell: (cell: CellConfig, queryClient: QueryClient, activate?: boolean) => void;
  removeCell: (apiBaseUrl: string, queryClient: QueryClient) => void;
  switchCell: (apiBaseUrl: string, queryClient: QueryClient) => void;
  setPrincipalId: (principalId: string | null, expectedCellUrl?: string | null, expectedEpoch?: number) => void;
  signOut: (queryClient: QueryClient) => void;
  setPrivacyVeilVisible: (visible: boolean) => void;
  setBiometricLocked: (locked: boolean) => void;
  markBackgrounded: (atMs: number) => void;
  markForegrounded: (atMs: number, requiresBiometrics: boolean) => void;
  setLastError: (err: ParsedConvergeError | null) => void;
  getActiveCell: () => CellConfig | null;
}

export const useSessionStore = create<SessionState>((set, get) => ({
  pairedCells: [],
  activeCellUrl: null,
  principalId: null,
  sessionEpoch: 0,
  privacyVeilVisible: false,
  biometricLocked: false,
  lastBackgroundedAt: null,
  lastError: null,

  addOrUpdateCell(cell, queryClient, activate = true) {
    const normRegion = cell.cellRegion.trim().toLowerCase();
    const conflict = get().pairedCells.find(
      (c) => c.apiBaseUrl !== cell.apiBaseUrl && c.cellRegion.trim().toLowerCase() === normRegion,
    );
    if (conflict) {
      throw new Error(
        `Region "${normRegion}" is already paired to ${conflict.apiBaseUrl}. Remove that cell before pairing a different origin for the same region.`,
      );
    }
    const existing = get().pairedCells.filter((c) => c.apiBaseUrl !== cell.apiBaseUrl);
    const nextCells = [...existing, cell];
    if (activate) {
      queryClient.clear();
      useUIStore.getState().resetTransientState();
      set((s) => ({
        pairedCells: nextCells,
        activeCellUrl: cell.apiBaseUrl,
        principalId: null,
        sessionEpoch: s.sessionEpoch + 1,
        lastError: null,
      }));
    } else {
      set({ pairedCells: nextCells });
    }
  },

  removeCell(apiBaseUrl, queryClient) {
    const nextCells = get().pairedCells.filter((c) => c.apiBaseUrl !== apiBaseUrl);
    if (get().activeCellUrl === apiBaseUrl) {
      queryClient.clear();
      useUIStore.getState().resetTransientState();
      set((s) => ({
        pairedCells: nextCells,
        activeCellUrl: nextCells[0]?.apiBaseUrl ?? null,
        principalId: null,
        sessionEpoch: s.sessionEpoch + 1,
        lastError: null,
      }));
    } else {
      set({ pairedCells: nextCells });
    }
  },

  switchCell(apiBaseUrl, queryClient) {
    if (get().activeCellUrl === apiBaseUrl) {
      return;
    }
    const target = get().pairedCells.find((c) => c.apiBaseUrl === apiBaseUrl);
    if (!target) {
      return;
    }
    queryClient.clear();
    useUIStore.getState().resetTransientState();
    set((s) => ({
      activeCellUrl: target.apiBaseUrl,
      principalId: null,
      sessionEpoch: s.sessionEpoch + 1,
      lastError: null,
    }));
  },

  setPrincipalId(principalId, expectedCellUrl, expectedEpoch) {
    const state = get();
    if (expectedCellUrl !== undefined && state.activeCellUrl !== expectedCellUrl) {
      return;
    }
    if (expectedEpoch !== undefined && state.sessionEpoch !== expectedEpoch) {
      return;
    }
    const prev = state.principalId;
    if (prev !== null && prev !== principalId) {
      useUIStore.getState().resetTransientState();
      set((s) => ({ principalId, sessionEpoch: s.sessionEpoch + 1 }));
      return;
    }
    set({ principalId });
  },

  signOut(queryClient) {
    queryClient.clear();
    useUIStore.getState().resetTransientState();
    set((s) => ({
      principalId: null,
      sessionEpoch: s.sessionEpoch + 1,
      lastError: null,
      biometricLocked: false,
    }));
  },

  setPrivacyVeilVisible(visible) {
    set({ privacyVeilVisible: visible });
  },

  setBiometricLocked(locked) {
    set({ biometricLocked: locked });
  },

  markBackgrounded(atMs) {
    set({ privacyVeilVisible: true, lastBackgroundedAt: atMs });
  },

  markForegrounded(atMs, requiresBiometrics) {
    const bgAt = get().lastBackgroundedAt;
    const expired = bgAt !== null && atMs - bgAt >= BIOMETRIC_IDLE_TIMEOUT_MS;
    set({
      privacyVeilVisible: false,
      lastBackgroundedAt: null,
      biometricLocked: get().biometricLocked || (requiresBiometrics && expired),
    });
  },

  setLastError(err) {
    set({ lastError: err });
  },

  getActiveCell() {
    const { pairedCells, activeCellUrl } = get();
    if (!activeCellUrl) {
      return null;
    }
    return pairedCells.find((c) => c.apiBaseUrl === activeCellUrl) ?? null;
  },
}));
