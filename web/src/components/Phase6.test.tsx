import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { Capabilities, StudioCellInfo } from '../gen/converge/v1/auth_pb.js';
import { ApproveAndMergeResponse } from '../gen/converge/v1/mission_pb.js';
import {
  CommentOnChangeResponse,
  DiffFile,
  RunDetail,
  RunDiff,
  RunSummary,
} from '../gen/converge/v1/studio_pb.js';
import { CellSwitcher } from './CellSwitcher.js';
import { DiffViewer } from './DiffViewer.js';
import { RunWorkbench } from './RunWorkbench.js';

describe('Phase 6: CellSwitcher, DiffViewer, and RunWorkbench review UX', () => {
  it('renders single-cell pill when only one cell is available', () => {
    render(
      <CellSwitcher
        currentRegion="us"
        currentDisplayName="US (us-central1)"
        cells={[new StudioCellInfo({ region: 'us', displayName: 'US (us-central1)', current: true })]}
      />,
    );
    expect(screen.getByText('Region: US (us-central1)')).toBeInTheDocument();
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
  });

  it('supports keyboard navigation and safe-URL filtering in multi-cell CellSwitcher', () => {
    render(
      <CellSwitcher
        currentRegion="us"
        currentDisplayName="US (us-central1)"
        cells={[
          new StudioCellInfo({ region: 'us', displayName: 'US (us-central1)', current: true }),
          new StudioCellInfo({
            region: 'eu',
            displayName: 'EU (europe-west4)',
            studioUrl: 'https://studio.eu.example.com',
            current: false,
          }),
          new StudioCellInfo({
            region: 'bad',
            displayName: 'Bad Cell',
            studioUrl: 'javascript:alert(1)',
            current: false,
          }),
        ]}
      />,
    );

    const trigger = screen.getByRole('button', { name: /Region: US \(us-central1\)/i });
    fireEvent.keyDown(trigger, { key: 'ArrowDown' });

    const menu = screen.getByRole('menu');
    expect(menu).toBeInTheDocument();
    const euLink = screen.getByRole('menuitem', { name: /EU \(europe-west4\)/i });
    expect(euLink).toHaveAttribute('href', 'https://studio.eu.example.com');
    expect(screen.queryByText('Bad Cell')).not.toBeInTheDocument();

    fireEvent.keyDown(menu, { key: 'Escape' });
    expect(screen.queryByRole('menu')).not.toBeInTheDocument();
    expect(trigger).toHaveFocus();
  });

  it('renders structured diff lines, validates inline comment form, and submits comments', async () => {
    const onCommentOnChange = vi.fn().mockResolvedValue(
      new CommentOnChangeResponse({
        commentId: 'cmt-1',
        postedToVcs: true,
        message: 'Review comment posted to VCS and recorded in Converge Studio.',
      }),
    );

    const diff = new RunDiff({
      workflowId: 'wf-diff-1',
      repoPath: 'org/svc',
      baseSha: 'base123',
      headSha: 'head456',
      totalFiles: 1,
      files: [
        new DiffFile({
          path: 'pkg/svc/handler.go',
          status: 'modified',
          additions: 1,
          deletions: 1,
          patch: '@@ -10,2 +10,2 @@\n-oldLine()\n+newLine()',
        }),
      ],
    });

    render(
      <DiffViewer
        workflowId="wf-diff-1"
        diff={diff}
        canComment
        loading={false}
        onCommentOnChange={onCommentOnChange}
      />,
    );

    expect(screen.getByText('pkg/svc/handler.go')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Comment on file/i }));

    // Empty submit triggers inline validation error without calling handler.
    fireEvent.click(screen.getByRole('button', { name: /Post comment/i }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/Enter a review comment/i);
    expect(onCommentOnChange).not.toHaveBeenCalled();

    // Fill and submit valid comment.
    const textarea = screen.getByRole('textbox', { name: /Comment/i });
    fireEvent.change(textarea, { target: { value: 'Check error handling here.' } });
    fireEvent.change(screen.getByLabelText(/Line number/i), { target: { value: '12' } });
    fireEvent.click(screen.getByLabelText(/Request changes/i));
    fireEvent.click(screen.getByRole('button', { name: /Post comment/i }));

    await waitFor(() => {
      expect(onCommentOnChange).toHaveBeenCalledWith({
        workflowId: 'wf-diff-1',
        filePath: 'pkg/svc/handler.go',
        line: 12,
        body: 'Check error handling here.',
        expectedHeadSha: 'head456',
        requestChanges: true,
      });
    });
    expect(await screen.findByRole('status')).toHaveTextContent(/posted to VCS/i);
  });

  it('wires Approve & Merge confirmation dialog in RunWorkbench', async () => {
    const onApproveAndMerge = vi.fn().mockResolvedValue(undefined);
    const detail = new RunDetail({
      summary: new RunSummary({
        workflowId: 'wf-merge-1',
        repoPath: 'org/svc',
        state: 'WAITING_REVIEW',
        changeId: '77',
        headSha: 'head777',
        dataRegion: 'us',
        team: 'platform',
      }),
    });
    const diff = new RunDiff({
      workflowId: 'wf-merge-1',
      headSha: 'head777',
      totalFiles: 0,
      files: [],
    });

    render(
      <RunWorkbench
        detail={detail}
        diff={diff}
        events={[]}
        streaming={false}
        mergeResult={new ApproveAndMergeResponse({ merged: false, requiresManualForgeMerge: true, message: 'Manual merge needed.' })}
        capabilities={new Capabilities({ canMergeChange: true, canSteerTask: true })}
        loading={false}
        onClose={vi.fn()}
        onLoadDiff={vi.fn()}
        onLoadArtifact={vi.fn()}
        onStartStream={vi.fn()}
        onVerifyAudit={vi.fn()}
        onAbortTask={vi.fn()}
        onRedactContent={vi.fn()}
        onApproveAndMerge={onApproveAndMerge}
      />,
    );

    expect(screen.getByText(/Manual Forge Merge Required/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Approve & Merge/i }));
    fireEvent.click(screen.getByRole('button', { name: /Confirm Merge/i }));

    await waitFor(() => {
      expect(onApproveAndMerge).toHaveBeenCalledWith({
        missionId: '',
        workflowId: 'wf-merge-1',
        repoPath: 'org/svc',
        changeId: '77',
        expectedHeadSha: 'head777',
        comment: '',
      });
    });
  });
});
