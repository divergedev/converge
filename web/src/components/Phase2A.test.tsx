import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { Capabilities } from '../gen/converge/v1/auth_pb.js';
import { FactorySummary, RunDetail, RunEvent, RunSummary } from '../gen/converge/v1/studio_pb.js';
import { LiveFloorView } from './LiveFloorView.js';
import { RunWorkbench } from './RunWorkbench.js';

function makeDetail(state: string) {
  return new RunDetail({
    summary: new RunSummary({
      workflowId: 'wf-phase2a-1',
      missionId: 'mission-2a',
      repoPath: 'org/svc',
      state,
      dataRegion: 'us',
      team: 'platform',
    }),
  });
}

describe('Phase 2A: live telemetry, pause/resume brake, and steer controls', () => {
  it('renders structured sandbox_progress telemetry in the Live Events tab', () => {
    const events = [
      new RunEvent({
        seq: 1n,
        workflowId: 'wf-phase2a-1',
        eventType: 'sandbox_progress',
        payloadJson: JSON.stringify({
          event_type: 'test_completed',
          turn: 3,
          command_class: 'go-test',
          exit_code: 0,
          files_touched_count: 2,
          input_tokens: 1500,
          output_tokens: 320,
          cache_read_ratio: 0.72,
          spend_cents_usd: 45,
          directory: 'pkg/api',
        }),
      }),
    ];

    render(
      <RunWorkbench
        detail={makeDetail('RUNNING')}
        events={events}
        streaming
        capabilities={new Capabilities({ canPauseTask: true, canSteerTask: true })}
        loading={false}
        onClose={vi.fn()}
        onLoadDiff={vi.fn()}
        onLoadArtifact={vi.fn()}
        onStartStream={vi.fn()}
        onVerifyAudit={vi.fn()}
        onAbortTask={vi.fn()}
        onRedactContent={vi.fn()}
      />,
    );

    fireEvent.click(screen.getByRole('tab', { name: 'Live Events' }));

    expect(screen.getByText('test_completed')).toBeInTheDocument();
    expect(screen.getByText('Turn 3')).toBeInTheDocument();
    expect(screen.getByText('go-test')).toBeInTheDocument();
    expect(screen.getByText('exit 0')).toBeInTheDocument();
    expect(screen.getByText('2 files')).toBeInTheDocument();
    expect(screen.getByText('tokens 1500 in / 320 out')).toBeInTheDocument();
    expect(screen.getByText('cache 72%')).toBeInTheDocument();
    expect(screen.getByText('$0.45')).toBeInTheDocument();
    expect(screen.getByText('pkg/api')).toBeInTheDocument();
  });

  it('gates Pause and Resume on capabilities and PAUSED state', async () => {
    const onControlTask = vi.fn().mockResolvedValue(undefined);

    const { rerender } = render(
      <RunWorkbench
        detail={makeDetail('RUNNING')}
        events={[]}
        streaming={false}
        capabilities={new Capabilities({ canPauseTask: false, canSteerTask: false })}
        loading={false}
        onClose={vi.fn()}
        onLoadDiff={vi.fn()}
        onLoadArtifact={vi.fn()}
        onStartStream={vi.fn()}
        onVerifyAudit={vi.fn()}
        onAbortTask={vi.fn()}
        onRedactContent={vi.fn()}
        onControlTask={onControlTask}
      />,
    );

    expect(screen.getByRole('button', { name: 'Pause' })).toBeDisabled();

    rerender(
      <RunWorkbench
        detail={makeDetail('RUNNING')}
        events={[]}
        streaming={false}
        capabilities={new Capabilities({ canPauseTask: true, canSteerTask: false })}
        loading={false}
        onClose={vi.fn()}
        onLoadDiff={vi.fn()}
        onLoadArtifact={vi.fn()}
        onStartStream={vi.fn()}
        onVerifyAudit={vi.fn()}
        onAbortTask={vi.fn()}
        onRedactContent={vi.fn()}
        onControlTask={onControlTask}
      />,
    );

    fireEvent.click(screen.getByRole('button', { name: 'Pause' }));
    fireEvent.change(screen.getByLabelText('Pause Reason'), { target: { value: 'checking_diff' } });
    fireEvent.click(screen.getByRole('button', { name: 'Confirm Pause' }));

    await waitFor(() => {
      expect(onControlTask).toHaveBeenCalledWith({
        workflowId: 'wf-phase2a-1',
        missionId: 'mission-2a',
        action: 'pause',
        reason: 'checking_diff',
      });
    });

    rerender(
      <RunWorkbench
        detail={makeDetail('PAUSED')}
        events={[]}
        streaming={false}
        capabilities={new Capabilities({ canPauseTask: true, canSteerTask: true })}
        loading={false}
        onClose={vi.fn()}
        onLoadDiff={vi.fn()}
        onLoadArtifact={vi.fn()}
        onStartStream={vi.fn()}
        onVerifyAudit={vi.fn()}
        onAbortTask={vi.fn()}
        onRedactContent={vi.fn()}
        onControlTask={onControlTask}
      />,
    );

    fireEvent.click(screen.getByRole('button', { name: 'Resume' }));
    fireEvent.change(screen.getByLabelText(/Resume Instructions/i), { target: { value: 'keep going' } });
    fireEvent.click(screen.getByRole('button', { name: 'Confirm Resume' }));

    await waitFor(() => {
      expect(onControlTask).toHaveBeenCalledWith({
        workflowId: 'wf-phase2a-1',
        missionId: 'mission-2a',
        action: 'resume',
        reason: 'operator_resume',
        instructions: 'keep going',
      });
    });
  });

  it('defaults Steer Task dialog to queued mode and supports Interrupt & steer now toggle', async () => {
    const onSteerTask = vi.fn().mockResolvedValue(undefined);

    render(
      <RunWorkbench
        detail={makeDetail('RUNNING')}
        events={[]}
        streaming={false}
        capabilities={new Capabilities({ canSteerTask: true })}
        loading={false}
        onClose={vi.fn()}
        onLoadDiff={vi.fn()}
        onLoadArtifact={vi.fn()}
        onStartStream={vi.fn()}
        onVerifyAudit={vi.fn()}
        onAbortTask={vi.fn()}
        onRedactContent={vi.fn()}
        onSteerTask={onSteerTask}
      />,
    );

    // Default queued mode (preemptCurrent: false).
    fireEvent.click(screen.getByRole('button', { name: 'Steer Task' }));
    fireEvent.change(screen.getByLabelText('Steering Instructions'), { target: { value: 'add unit tests' } });
    expect(screen.getByLabelText(/Interrupt & steer now/i)).not.toBeChecked();
    fireEvent.click(screen.getByRole('button', { name: 'Queue Steering' }));

    await waitFor(() => {
      expect(onSteerTask).toHaveBeenCalledWith({
        workflowId: 'wf-phase2a-1',
        missionId: 'mission-2a',
        instructions: 'add unit tests',
        preemptCurrent: false,
      });
    });

    // Explicit interrupt toggle (preemptCurrent: true).
    fireEvent.click(screen.getByRole('button', { name: 'Steer Task' }));
    fireEvent.change(screen.getByLabelText('Steering Instructions'), { target: { value: 'switch strategy' } });
    fireEvent.click(screen.getByLabelText(/Interrupt & steer now/i));
    fireEvent.click(screen.getByRole('button', { name: 'Interrupt & Steer' }));

    await waitFor(() => {
      expect(onSteerTask).toHaveBeenCalledWith({
        workflowId: 'wf-phase2a-1',
        missionId: 'mission-2a',
        instructions: 'switch strategy',
        preemptCurrent: true,
      });
    });
  });

  it('displays Paused KPI card and PAUSED kanban column in LiveFloorView', () => {
    const summary = new FactorySummary({
      activeRuns: 4,
      pausedRuns: 2,
      escalatedRuns: 1,
      waitingApprovalRuns: 0,
      mergedRuns: 3,
      spendCentsUsd: 250n,
      avgAttempts: 1.5,
    });
    const runs = [
      new RunSummary({
        workflowId: 'wf-paused-1',
        repoPath: 'org/svc',
        state: 'PAUSED',
      }),
    ];

    render(
      <LiveFloorView
        summary={summary}
        runs={runs}
        selectedWorkflowId=""
        filters={{ state: '', team: '', repoPath: '', dataRegion: '' }}
        loading={false}
        onFiltersChange={vi.fn()}
        onApplyFilters={vi.fn()}
        onSelectRun={vi.fn()}
      />,
    );

    expect(screen.getByText('Paused')).toBeInTheDocument();
    expect(screen.getByText('2')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Kanban' }));
    expect(screen.getByRole('heading', { name: 'PAUSED (1)' })).toBeInTheDocument();
  });
});
