import { fireEvent, render, waitFor } from '@testing-library/react-native';
import React from 'react';
import MissionWorkspaceScreen from '@/app/missions/[id]';
import { MissionState } from '@/src/gen/converge/v1/mission_pb';

const mockRefetch = jest.fn(async () => ({}));
const mockClearLiveSummary = jest.fn();
const mockApproveMutateAsync = jest.fn(async () => ({}));
const mockAttachMutateAsync = jest.fn(async () => ({}));
const mockUseCallerIdentity = jest.fn();

const mockUseMissionDetail = jest.fn();
const mockUseMissionStream = jest.fn();

const noopMutation = () => ({ mutateAsync: jest.fn(async () => ({})), isPending: false });

jest.mock('expo-router', () => ({
  useLocalSearchParams: () => ({ id: 'mission-1' }),
  useRouter: () => ({ push: jest.fn(), replace: jest.fn() }),
}));

jest.mock('@/src/api/queries', () => ({
  formatTimestamp: () => '2026-12-20T00:00:00Z',
  useCallerIdentity: () => mockUseCallerIdentity(),
  useMissionDetail: (...args: unknown[]) => mockUseMissionDetail(...args),
  useMissionStream: (...args: unknown[]) => mockUseMissionStream(...args),
  useApprovePlan: () => ({ mutateAsync: mockApproveMutateAsync, isPending: false }),
  useSendMissionChat: noopMutation,
  useAnswerClarification: noopMutation,
  useAttachMissionSource: () => ({ mutateAsync: mockAttachMutateAsync, isPending: false }),
  useMarkMissionReady: noopMutation,
  usePreviewWorkOrder: noopMutation,
  useRevisePlan: noopMutation,
  useCreateReviewThread: noopMutation,
  useSteerTask: noopMutation,
  useControlRollout: noopMutation,
  useApproveAndMerge: noopMutation,
  useProposeFactoryRule: noopMutation,
}));

function makeDetail(state: MissionState, sha: string) {
  return {
    data: {
      summary: {
        missionId: 'mission-1',
        title: 'Harden Token Refresh',
        state,
        activeSpecSha256: sha,
        targetRepos: ['org/app'],
      },
      messages: [],
      specVersions: [
        {
          version: 1,
          specSha256: sha,
          draft: { problemStatement: 'Tighten refresh handling', targetRepos: ['org/app'] },
          plan: { steps: [] },
        },
      ],
      runs: [],
    },
    isLoading: false,
    refetch: mockRefetch,
  };
}

describe('MissionWorkspace plan approval SHA binding & drift guards', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    mockUseCallerIdentity.mockReturnValue({
      data: {
        id: 'user-1',
        diagnosticEnclaveUrl: 'https://diag-enclave.regional.example.internal',
        capabilities: {
          canApprovePlan: true,
          canSteerTask: true,
          canFleetRollout: true,
          canMergeChange: true,
          canProposeRule: true,
          elevationHints: {},
        },
      },
    });
    mockUseMissionStream.mockReturnValue({
      liveMessages: [],
      liveSummary: null,
      connected: true,
      reconnect: jest.fn(),
      clearLiveSummary: mockClearLiveSummary,
    });
  });

  it('approves with displayedSha when in PLAN_REVIEW and no drift exists', async () => {
    mockUseMissionDetail.mockReturnValue(makeDetail(MissionState.PLAN_REVIEW, 'sha-v1-aaaa11112222'));
    const { getByText, getByLabelText } = await render(<MissionWorkspaceScreen />);

    await fireEvent.press(getByText('Plan & Flight Check'));
    await fireEvent.press(getByLabelText('Approve: Approve Plan & Execute'));

    await waitFor(() => {
      expect(mockApproveMutateAsync).toHaveBeenCalledWith({
        missionId: 'mission-1',
        expectedSpecSha256: 'sha-v1-aaaa11112222',
        comment: 'Verified spec and execution plan',
      });
    });
  });

  it('blocks approval on spec drift and clears liveSummary on Reload Spec', async () => {
    mockUseMissionDetail.mockReturnValue(makeDetail(MissionState.PLAN_REVIEW, 'sha-v1-aaaa11112222'));
    mockUseMissionStream.mockReturnValue({
      liveMessages: [],
      liveSummary: {
        missionId: 'mission-1',
        title: 'Harden Token Refresh',
        state: MissionState.PLAN_REVIEW,
        activeSpecSha256: 'sha-v2-bbbb33334444',
        targetRepos: ['org/app'],
      },
      connected: true,
      reconnect: jest.fn(),
      clearLiveSummary: mockClearLiveSummary,
    });

    const { getByText, getByLabelText } = await render(<MissionWorkspaceScreen />);
    await fireEvent.press(getByText('Plan & Flight Check'));

    expect(getByText(/Specification updated remotely/)).toBeTruthy();
    await fireEvent.press(getByLabelText('Approve: Approve Plan & Execute'));
    expect(mockApproveMutateAsync).not.toHaveBeenCalled();

    await fireEvent.press(getByText('Reload Spec'));
    await waitFor(() => {
      expect(mockRefetch).toHaveBeenCalledTimes(1);
      expect(mockClearLiveSummary).toHaveBeenCalledTimes(1);
    });
  });

  it('blocks plan approval when mission state is not PLAN_REVIEW', async () => {
    mockUseMissionDetail.mockReturnValue(makeDetail(MissionState.EXECUTING, 'sha-v1-aaaa11112222'));
    const { getByText, getByLabelText } = await render(<MissionWorkspaceScreen />);

    await fireEvent.press(getByText('Plan & Flight Check'));
    expect(getByText('Plan approval is available only while mission state is PLAN_REVIEW.')).toBeTruthy();

    await fireEvent.press(getByLabelText('Approve: Approve Plan & Execute'));
    expect(mockApproveMutateAsync).not.toHaveBeenCalled();
  });

  it('shows regional diagnostic enclave link and attaches signed brief by brief_id', async () => {
    mockUseMissionDetail.mockReturnValue(makeDetail(MissionState.CLARIFYING, 'sha-v1-aaaa11112222'));
    const { getByText, getByLabelText, queryByLabelText } = await render(<MissionWorkspaceScreen />);

    await fireEvent.press(getByText('Sources'));
    expect(getByText('Open Regional Diagnostic Enclave')).toBeTruthy();

    await fireEvent.press(getByText('Diagnostic Brief'));
    expect(queryByLabelText('Source inline content')).toBeNull();

    await fireEvent.changeText(getByLabelText('Signed brief ID or URL'), 'diag-brief-01');
    await fireEvent.press(getByText('Attach Signed Brief'));

    await waitFor(() => {
      expect(mockAttachMutateAsync).toHaveBeenCalledWith({
        missionId: 'mission-1',
        kind: 'diagnostic_brief',
        url: 'https://diag-enclave.regional.example.internal/v1/briefs/diag-brief-01/export',
        title: 'Diagnostic Brief diag-brief-01',
        content: '',
      });
    });
  });

  it('hides diagnostic enclave link and Diagnostic Brief option when diagnosticEnclaveUrl is absent', async () => {
    mockUseCallerIdentity.mockReturnValue({
      data: {
        id: 'user-1',
        diagnosticEnclaveUrl: '',
        capabilities: {
          canApprovePlan: true,
          canSteerTask: true,
          canFleetRollout: true,
          canMergeChange: true,
          canProposeRule: true,
          elevationHints: {},
        },
      },
    });
    mockUseMissionDetail.mockReturnValue(makeDetail(MissionState.CLARIFYING, 'sha-v1-aaaa11112222'));
    const { getByText, queryByText } = await render(<MissionWorkspaceScreen />);

    await fireEvent.press(getByText('Sources'));
    expect(queryByText('Open Regional Diagnostic Enclave')).toBeNull();
    expect(queryByText('Diagnostic Brief')).toBeNull();
  });
});
