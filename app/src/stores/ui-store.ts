import { create } from 'zustand';

export interface UIState {
  missionSearch: string;
  catalogSearch: string;
  missionDrafts: Record<string, string>;
  setMissionSearch: (q: string) => void;
  setCatalogSearch: (q: string) => void;
  setMissionDraft: (missionId: string, text: string) => void;
  clearMissionDraft: (missionId: string) => void;
  resetTransientState: () => void;
}

export const useUIStore = create<UIState>((set) => ({
  missionSearch: '',
  catalogSearch: '',
  missionDrafts: {},

  setMissionSearch: (missionSearch) => set({ missionSearch }),
  setCatalogSearch: (catalogSearch) => set({ catalogSearch }),
  setMissionDraft: (missionId, text) =>
    set((s) => ({
      missionDrafts: { ...s.missionDrafts, [missionId]: text },
    })),
  clearMissionDraft: (missionId) =>
    set((s) => {
      const next = { ...s.missionDrafts };
      delete next[missionId];
      return { missionDrafts: next };
    }),
  resetTransientState: () =>
    set({
      missionSearch: '',
      catalogSearch: '',
      missionDrafts: {},
    }),
}));
