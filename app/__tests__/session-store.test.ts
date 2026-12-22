import { QueryClient } from '@tanstack/react-query';
import { useSessionStore } from '@/src/stores/session-store';
import { useUIStore } from '@/src/stores/ui-store';
import type { CellConfig } from '@/src/types/cell';

const CELL_A: CellConfig = {
  id: 'https://a.example.com',
  apiBaseUrl: 'https://a.example.com',
  webBaseUrl: 'https://web-a.example.com',
  universalLinkHost: 'events-a.example.com',
  issuer: 'https://id.example.com',
  mobileClientId: 'converge-mobile',
  scopes: ['openid'],
  redirectUri: 'https://events-a.example.com/auth/mobile/callback',
  cellRegion: 'us',
  displayName: 'Cell A',
};

const CELL_B: CellConfig = {
  ...CELL_A,
  id: 'https://b.example.com',
  apiBaseUrl: 'https://b.example.com',
  webBaseUrl: 'https://web-b.example.com',
  universalLinkHost: 'events-b.example.com',
  redirectUri: 'https://events-b.example.com/auth/mobile/callback',
  cellRegion: 'eu',
  displayName: 'Cell B',
};

describe('useSessionStore.setPrincipalId stale-session guard', () => {
  beforeEach(() => {
    useUIStore.getState().resetTransientState();
    useSessionStore.setState({
      pairedCells: [],
      activeCellUrl: null,
      principalId: null,
      sessionEpoch: 0,
      lastError: null,
    });
  });

  it('ignores stale identity responses from a previous cell or session epoch', () => {
    const qc = new QueryClient();
    useSessionStore.getState().addOrUpdateCell(CELL_A, qc, true);
    const epochA = useSessionStore.getState().sessionEpoch;

    useSessionStore.getState().addOrUpdateCell(CELL_B, qc, true);
    const epochB = useSessionStore.getState().sessionEpoch;

    useSessionStore.getState().setPrincipalId('user-b', CELL_B.apiBaseUrl, epochB);
    useUIStore.getState().setMissionDraft('mis-1', 'keep this draft');

    // Stale response from Cell A arrives late.
    useSessionStore.getState().setPrincipalId('user-a', CELL_A.apiBaseUrl, epochA);
    expect(useSessionStore.getState().principalId).toBe('user-b');
    expect(useSessionStore.getState().sessionEpoch).toBe(epochB);
    expect(useUIStore.getState().missionDrafts['mis-1']).toBe('keep this draft');

    // Stale epoch on the same cell is also ignored.
    useSessionStore.getState().setPrincipalId('user-old', CELL_B.apiBaseUrl, epochB - 1);
    expect(useSessionStore.getState().principalId).toBe('user-b');
    expect(useSessionStore.getState().sessionEpoch).toBe(epochB);
    expect(useUIStore.getState().missionDrafts['mis-1']).toBe('keep this draft');
  });

  it('hydrates first identity without bumping epoch, and resets state when principal changes', () => {
    const qc = new QueryClient();
    useSessionStore.getState().addOrUpdateCell(CELL_A, qc, true);
    const epoch0 = useSessionStore.getState().sessionEpoch;

    useSessionStore.getState().setPrincipalId('user-1', CELL_A.apiBaseUrl, epoch0);
    expect(useSessionStore.getState().principalId).toBe('user-1');
    expect(useSessionStore.getState().sessionEpoch).toBe(epoch0);

    useUIStore.getState().setMissionDraft('mis-2', 'draft for user-1');
    useSessionStore.getState().setPrincipalId('user-2', CELL_A.apiBaseUrl, epoch0);
    expect(useSessionStore.getState().principalId).toBe('user-2');
    expect(useSessionStore.getState().sessionEpoch).toBe(epoch0 + 1);
    expect(useUIStore.getState().missionDrafts['mis-2']).toBeUndefined();
  });

  it('rejects a second origin reusing a paired cellRegion while allowing same-origin replacement', () => {
    const qc = new QueryClient();
    useSessionStore.getState().addOrUpdateCell(CELL_A, qc, true);

    expect(() =>
      useSessionStore.getState().addOrUpdateCell(
        {
          ...CELL_A,
          id: 'https://other-us.example.com',
          apiBaseUrl: 'https://other-us.example.com',
          cellRegion: 'US',
        },
        qc,
        true,
      ),
    ).toThrow(/already paired/);

    // Same apiBaseUrl replacement succeeds.
    expect(() =>
      useSessionStore.getState().addOrUpdateCell(
        { ...CELL_A, displayName: 'Cell A Updated' },
        qc,
        true,
      ),
    ).not.toThrow();
    expect(useSessionStore.getState().pairedCells).toHaveLength(1);
    expect(useSessionStore.getState().pairedCells[0].displayName).toBe('Cell A Updated');
  });
});
