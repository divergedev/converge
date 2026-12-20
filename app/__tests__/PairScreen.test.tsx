import { fireEvent, render, waitFor } from '@testing-library/react-native';
import React from 'react';
import { Platform } from 'react-native';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import PairScreen from '@/app/pair';
import { authAdapter } from '@/src/api/auth';
import { useSessionStore } from '@/src/stores/session-store';

const mockReplace = jest.fn();

jest.mock('expo-router', () => ({
  useRouter: () => ({ replace: mockReplace, push: jest.fn() }),
}));

jest.mock('@/src/api/auth', () => ({
  authAdapter: {
    signIn: jest.fn(),
    signOut: jest.fn(),
    stepUp: jest.fn(),
    getAccessToken: jest.fn(),
  },
}));

describe('PairScreen anti-phishing trust confirmation', () => {
  const originalFetch = globalThis.fetch;
  const originalOS = Platform.OS;

  beforeEach(() => {
    jest.clearAllMocks();
    Object.defineProperty(Platform, 'OS', { value: 'ios', configurable: true });
    useSessionStore.setState({
      pairedCells: [],
      activeCellUrl: null,
      principalId: null,
      sessionEpoch: 0,
      lastError: null,
    });
    globalThis.fetch = jest.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        issuer: 'https://id.example.com',
        mobileClientId: 'converge-mobile',
        apiBaseUrl: 'https://api.example.com',
        webBaseUrl: 'https://studio.example.com',
        redirectUri: 'https://events.example.com/auth/mobile/callback',
        universalLinkHost: 'events.example.com',
        cellRegion: 'us',
        displayName: 'US Dev Cell',
      }),
    }) as unknown as typeof fetch;
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    Object.defineProperty(Platform, 'OS', { value: originalOS, configurable: true });
  });

  it('requires explicit Trust & Sign In before launching PKCE or activating cell', async () => {
    const qc = new QueryClient();
    const view = await render(
      <QueryClientProvider client={qc}>
        <PairScreen />
      </QueryClientProvider>,
    );

    await fireEvent.changeText(
      view.getByLabelText('Pairing JSON or API URL'),
      JSON.stringify({ apiUrl: 'https://api.example.com', region: 'us' }),
    );
    await fireEvent.press(view.getByLabelText('Discover and connect cell'));

    await waitFor(() => {
      expect(view.getByText('Confirm Cell Trust')).toBeTruthy();
    });
    expect(view.getByText(/API Endpoint: https:\/\/api\.example\.com/)).toBeTruthy();
    expect(view.getByText(/OIDC Issuer: https:\/\/id\.example\.com/)).toBeTruthy();
    expect(view.getByText(/Redirect URI: https:\/\/events\.example\.com\/auth\/mobile\/callback/)).toBeTruthy();
    expect(view.getByText(/Region: US/)).toBeTruthy();
    expect(authAdapter.signIn).not.toHaveBeenCalled();
    expect(useSessionStore.getState().pairedCells).toHaveLength(0);

    // Cancel clears confirmation without modifying paired cells or launching sign-in.
    await fireEvent.press(view.getByLabelText('Cancel cell pairing'));
    expect(view.queryByText('Confirm Cell Trust')).toBeNull();
    expect(authAdapter.signIn).not.toHaveBeenCalled();
    expect(useSessionStore.getState().pairedCells).toHaveLength(0);

    // Discover again and confirm Trust & Sign In.
    (authAdapter.signIn as jest.Mock).mockResolvedValueOnce(undefined);
    await fireEvent.press(view.getByLabelText('Discover and connect cell'));
    await waitFor(() => {
      expect(view.getByLabelText('Trust & Sign In')).toBeTruthy();
    });
    await fireEvent.press(view.getByLabelText('Trust & Sign In'));

    await waitFor(() => {
      expect(authAdapter.signIn).toHaveBeenCalledTimes(1);
      expect(useSessionStore.getState().activeCellUrl).toBe('https://api.example.com');
      expect(mockReplace).toHaveBeenCalledWith('/(tabs)/inbox');
    });
  });

  it('keeps previous active cell untouched if native signIn fails after Trust & Sign In', async () => {
    const existing = {
      id: 'https://existing.example.com',
      apiBaseUrl: 'https://existing.example.com',
      webBaseUrl: 'https://existing-web.example.com',
      universalLinkHost: 'existing-events.example.com',
      issuer: 'https://id.example.com',
      mobileClientId: 'converge-mobile',
      scopes: ['openid'],
      redirectUri: 'https://existing-events.example.com/auth/mobile/callback',
      cellRegion: 'eu',
      displayName: 'Existing EU',
    };
    useSessionStore.setState({
      pairedCells: [existing],
      activeCellUrl: existing.apiBaseUrl,
      sessionEpoch: 1,
    });
    (authAdapter.signIn as jest.Mock).mockRejectedValueOnce(new Error('User canceled sign-in'));

    const qc = new QueryClient();
    const view = await render(
      <QueryClientProvider client={qc}>
        <PairScreen />
      </QueryClientProvider>,
    );

    await fireEvent.changeText(
      view.getByLabelText('Pairing JSON or API URL'),
      'https://api.example.com',
    );
    await fireEvent.press(view.getByLabelText('Discover and connect cell'));
    await waitFor(() => {
      expect(view.getByLabelText('Trust & Sign In')).toBeTruthy();
    });
    await fireEvent.press(view.getByLabelText('Trust & Sign In'));

    await waitFor(() => {
      expect(view.getByText('User canceled sign-in')).toBeTruthy();
    });
    expect(useSessionStore.getState().activeCellUrl).toBe(existing.apiBaseUrl);
    expect(useSessionStore.getState().pairedCells).toHaveLength(1);
    expect(mockReplace).not.toHaveBeenCalled();
  });

  it('ignores stale Trust & Sign In completion when sessionEpoch changes mid-signIn', async () => {
    const existing = {
      id: 'https://existing.example.com',
      apiBaseUrl: 'https://existing.example.com',
      webBaseUrl: 'https://existing-web.example.com',
      universalLinkHost: 'existing-events.example.com',
      issuer: 'https://id.example.com',
      mobileClientId: 'converge-mobile',
      scopes: ['openid'],
      redirectUri: 'https://existing-events.example.com/auth/mobile/callback',
      cellRegion: 'eu',
      displayName: 'Existing EU',
    };
    useSessionStore.setState({
      pairedCells: [existing],
      activeCellUrl: existing.apiBaseUrl,
      sessionEpoch: 2,
    });
    let resolveSignIn!: () => void;
    (authAdapter.signIn as jest.Mock).mockImplementationOnce(
      () =>
        new Promise<void>((resolve) => {
          resolveSignIn = resolve;
        }),
    );

    const qc = new QueryClient();
    const view = await render(
      <QueryClientProvider client={qc}>
        <PairScreen />
      </QueryClientProvider>,
    );

    await fireEvent.changeText(
      view.getByLabelText('Pairing JSON or API URL'),
      'https://api.example.com',
    );
    await fireEvent.press(view.getByLabelText('Discover and connect cell'));
    await waitFor(() => {
      expect(view.getByLabelText('Trust & Sign In')).toBeTruthy();
    });
    await fireEvent.press(view.getByLabelText('Trust & Sign In'));

    // Simulate a concurrent session switch advancing sessionEpoch while signIn is in flight.
    useSessionStore.setState({ sessionEpoch: 3, activeCellUrl: existing.apiBaseUrl });
    resolveSignIn();

    await waitFor(() => {
      expect(authAdapter.signIn).toHaveBeenCalledTimes(1);
    });
    expect(useSessionStore.getState().activeCellUrl).toBe(existing.apiBaseUrl);
    expect(useSessionStore.getState().pairedCells).toHaveLength(1);
    expect(mockReplace).not.toHaveBeenCalled();
  });
});
