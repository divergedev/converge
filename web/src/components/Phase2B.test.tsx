import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { Capabilities } from '../gen/converge/v1/auth_pb.js';
import { CheckpointSummary, TaskStateSnapshot } from '../gen/converge/v1/converge_pb.js';
import { RunDetail, RunSummary } from '../gen/converge/v1/studio_pb.js';
import { RunWorkbench } from './RunWorkbench.js';

function makeDetail(state: string, checkpoint?: CheckpointSummary) {
  return new RunDetail({
    summary: new RunSummary({
      workflowId: 'wf-phase2b-1',
      missionId: 'mission-2b',
      repoPath: 'org/svc',
      state,
      dataRegion: 'us',
      team: 'platform',
    }),
    snapshot: new TaskStateSnapshot({
      runId: 'run-2b',
      repoPath: 'org/svc',
      state,
      checkpoint,
    }),
  });
}

describe('Phase 2B: WIP checkpoint pause/resume controls', () => {
  it('defaults preserveCheckpoint=false and passes true when checked on Pause', async () => {
    const onControlTask = vi.fn().mockResolvedValue(undefined);
    render(
      <RunWorkbench
        detail={makeDetail('BUILDING')}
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

    fireEvent.click(screen.getByRole('button', { name: 'Pause' }));
    const checkbox = screen.getByLabelText(/Preserve WIP checkpoint/i);
    expect(checkbox).not.toBeChecked();
    fireEvent.click(checkbox);
    expect(checkbox).toBeChecked();
    fireEvent.change(screen.getByLabelText('Pause Reason'), { target: { value: 'inspect_wip' } });
    fireEvent.click(screen.getByRole('button', { name: 'Confirm Pause' }));

    await waitFor(() =>
      expect(onControlTask).toHaveBeenCalledWith({
        workflowId: 'wf-phase2b-1',
        missionId: 'mission-2b',
        action: 'pause',
        reason: 'inspect_wip',
        preserveCheckpoint: true,
      }),
    );
  });

  it('displays saved checkpoint metadata on Resume and respects keepWip toggle', async () => {
    const onControlTask = vi.fn().mockResolvedValue(undefined);
    const chk = new CheckpointSummary({
      uri: 'runs/run-2b/wip.patch',
      sha256: '0123456789abcdef0123456789abcdef',
      baseSha: 'main1',
      diffBytes: 512,
      filesChanged: ['pkg/foo.go', 'pkg/bar.go'],
    });
    render(
      <RunWorkbench
        detail={makeDetail('PAUSED', chk)}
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
    expect(screen.getByText('0123456789ab')).toBeInTheDocument();
    expect(screen.getByText(/512 bytes · 2 file\(s\)/)).toBeInTheDocument();
    expect(screen.getByText(/pkg\/foo\.go, pkg\/bar\.go/)).toBeInTheDocument();

    const keepCheckbox = screen.getByLabelText(/Keep WIP checkpoint on resume/i);
    expect(keepCheckbox).toBeChecked();
    fireEvent.click(keepCheckbox);
    expect(keepCheckbox).not.toBeChecked();

    fireEvent.click(screen.getByRole('button', { name: 'Confirm Resume' }));
    await waitFor(() =>
      expect(onControlTask).toHaveBeenCalledWith({
        workflowId: 'wf-phase2b-1',
        missionId: 'mission-2b',
        action: 'resume',
        reason: 'operator_resume',
        instructions: undefined,
        keepWip: false,
      }),
    );
  });
});
