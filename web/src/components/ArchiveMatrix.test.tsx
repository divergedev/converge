import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { AttemptCellSummary } from '../gen/converge/v1/converge_pb.js';
import { ArchiveMatrix } from './ArchiveMatrix.js';

describe('ArchiveMatrix', () => {
  it('collapses deduplicated aliases and invokes promote/fork callbacks', async () => {
    const user = userEvent.setup();
    const onPromote = vi.fn();
    const onFork = vi.fn();

    const cells = [
      new AttemptCellSummary({
        cellId: 'aaaa1111bbbb2222',
        strategy: 'minimal_fix',
        modelRung: 'flash',
        dispatchSeq: 1,
        status: 'PUBLISHED',
        preverifyOk: true,
        postCiStatus: 'PASSED',
        diffLines: 14,
        spendCents: 20,
      }),
      new AttemptCellSummary({
        cellId: 'cccc3333dddd4444',
        strategy: 'test_first',
        modelRung: 'flash',
        dispatchSeq: 2,
        status: 'CANDIDATE',
        aliasOf: 'aaaa1111bbbb2222',
      }),
      new AttemptCellSummary({
        cellId: 'eeee5555ffff6666',
        strategy: 'refactor',
        modelRung: 'pro',
        dispatchSeq: 3,
        status: 'CANDIDATE',
        preverifyOk: true,
        diffLines: 42,
        spendCents: 55,
      }),
    ];

    render(
      <ArchiveMatrix
        cells={cells}
        canPromote
        canSteer
        onPromoteCell={onPromote}
        onForkFromCell={onFork}
      />,
    );

    expect(screen.getByText(/also produced by: test_first/i)).toBeInTheDocument();
    expect(screen.getByText(/1 deduplicated alias/i)).toBeInTheDocument();
    expect(screen.getAllByText('preverify')).toHaveLength(2);
    expect(screen.getByText('ci:passed')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Promote Cell' }));
    expect(onPromote).toHaveBeenCalledWith('eeee5555ffff6666');

    const forkButtons = screen.getAllByRole('button', { name: /Fork & Steer/i });
    await user.click(forkButtons[0]);
    expect(onFork).toHaveBeenCalledWith('aaaa1111bbbb2222');
  });
});
