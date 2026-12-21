import { fireEvent, render, waitFor } from '@testing-library/react-native';
import React from 'react';
import OpsScreen from '@/app/(tabs)/ops';

const mockSubmitMutateAsync = jest.fn();
const noopMutation = () => ({ mutateAsync: jest.fn(async () => ({})), isPending: false });

jest.mock('expo-router', () => ({
  useRouter: () => ({ push: jest.fn(), replace: jest.fn() }),
}));

jest.mock('@/src/api/queries', () => {
  const actual = jest.requireActual('@/src/api/queries') as typeof import('@/src/api/queries');
  return {
    formatTimestamp: () => '2026-12-20T00:00:00Z',
    generateWorkOrderRunId: actual.generateWorkOrderRunId,
    useCallerIdentity: () => ({
      data: {
        id: 'user-1',
        capabilities: {
          canWriteFlags: true,
          canResetCanary: true,
          canVerifyAudit: true,
          canSubmitTask: true,
          interactiveWebSession: true,
          elevationHints: {},
        },
      },
    }),
    useConnectedOAuth: () => ({ data: { accounts: [], availableConnectors: [], dataRegion: 'us' }, refetch: jest.fn() }),
    useControlFlags: () => ({ data: { paused: false, autoMergePaused: false } }),
    useExplainAuthz: noopMutation,
    useFactorySummary: () => ({ data: null }),
    useResetCanaryCircuit: noopMutation,
    useRevokeConnectedOAuth: noopMutation,
    useSetControlFlags: noopMutation,
    useStartOAuthConnect: noopMutation,
    useSubmitWorkOrder: () => ({ mutateAsync: mockSubmitMutateAsync, isPending: false }),
    useVerifyAuditChain: noopMutation,
  };
});

describe('OpsScreen work-order runId idempotency and rotation', () => {
  beforeEach(() => {
    jest.clearAllMocks();
  });

  it('retains runId on identical retry after failure and rotates on edit or success', async () => {
    mockSubmitMutateAsync
      .mockRejectedValueOnce(new Error('network timeout'))
      .mockRejectedValueOnce(new Error('still failing'))
      .mockRejectedValueOnce(new Error('edited payload failed'))
      .mockResolvedValueOnce({ workflowId: 'wf-42' })
      .mockResolvedValueOnce({ workflowId: 'wf-43' });

    const { getByPlaceholderText, getByRole, getByText } = await render(<OpsScreen />);
    await fireEvent.changeText(getByPlaceholderText('Repository path'), 'org/service');
    await fireEvent.changeText(getByPlaceholderText('Team'), 'platform');
    await fireEvent.changeText(getByPlaceholderText('Intent summary'), 'Fix flaky retry test');

    const submitBtn = getByRole('button', { name: 'Submit Work Order' });

    // Attempt 1 fails -> shows inline error alert without unhandled rejection.
    await fireEvent.press(submitBtn);
    await waitFor(() => {
      expect(getByText('network timeout')).toBeTruthy();
    });
    const firstRunId = (mockSubmitMutateAsync.mock.calls[0]?.[0] as { runId: string }).runId;
    expect(firstRunId).toMatch(/^run-/);

    // Attempt 2 retries identical payload -> must preserve exact runId.
    await fireEvent.press(submitBtn);
    await waitFor(() => {
      expect(getByText('still failing')).toBeTruthy();
    });
    const retryRunId = (mockSubmitMutateAsync.mock.calls[1]?.[0] as { runId: string }).runId;
    expect(retryRunId).toBe(firstRunId);

    // Editing payload rotates runId.
    await fireEvent.changeText(getByPlaceholderText('Intent summary'), 'Fix flaky retry test v2');
    await fireEvent.press(submitBtn);
    await waitFor(() => {
      expect(getByText('edited payload failed')).toBeTruthy();
    });
    const editedRunId = (mockSubmitMutateAsync.mock.calls[2]?.[0] as { runId: string }).runId;
    expect(editedRunId).toMatch(/^run-/);
    expect(editedRunId).not.toBe(firstRunId);

    // Success displays dispatched workflow, clears error, and rotates runId for the next order.
    await fireEvent.press(submitBtn);
    await waitFor(() => {
      expect(getByText('Dispatched workflow: wf-42 →')).toBeTruthy();
    });
    const succeededRunId = (mockSubmitMutateAsync.mock.calls[3]?.[0] as { runId: string }).runId;
    expect(succeededRunId).toBe(editedRunId);

    await fireEvent.press(submitBtn);
    await waitFor(() => {
      expect(getByText('Dispatched workflow: wf-43 →')).toBeTruthy();
    });
    const nextOrderRunId = (mockSubmitMutateAsync.mock.calls[4]?.[0] as { runId: string }).runId;
    expect(nextOrderRunId).toMatch(/^run-/);
    expect(nextOrderRunId).not.toBe(succeededRunId);
  });
});
