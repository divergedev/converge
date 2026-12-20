import { fireEvent, render } from '@testing-library/react-native';
import React from 'react';
import { create } from '@bufbuild/protobuf';
import { DiffViewer, classifyDiffLine } from '@/src/components/DiffViewer';
import {
  CommentOnChangeResponseSchema,
  DiffFileSchema,
  RunDiffSchema,
} from '@/src/gen/converge/v1/studio_pb';

describe('DiffViewer', () => {
  it('classifies diff lines accurately', () => {
    expect(classifyDiffLine('@@ -1,2 +1,3 @@')).toBe('hunk');
    expect(classifyDiffLine('diff --git a/a.go b/a.go')).toBe('meta');
    expect(classifyDiffLine('--- a/a.go')).toBe('meta');
    expect(classifyDiffLine('+++ b/a.go')).toBe('meta');
    expect(classifyDiffLine('index 123..456 100644')).toBe('meta');
    expect(classifyDiffLine('+added line')).toBe('add');
    expect(classifyDiffLine('-removed line')).toBe('del');
    expect(classifyDiffLine(' context line')).toBe('ctx');
  });

  it('validates empty comment body and submits valid review comments with head SHA', async () => {
    const onCommentOnChange = jest.fn().mockResolvedValue(
      create(CommentOnChangeResponseSchema, {
        postedToVcs: true,
        message: 'Comment posted to VCS.',
      }),
    );

    const diff = create(RunDiffSchema, {
      baseSha: 'abc111',
      headSha: 'def222',
      totalFiles: 1,
      files: [
        create(DiffFileSchema, {
          path: 'pkg/api/server.go',
          status: 'modified',
          additions: 2,
          deletions: 1,
          patch: '@@ -1,2 +1,3 @@\n-old\n+new\n+more',
        }),
      ],
    });

    const { getByText, getByLabelText, findByText } = await render(
      <DiffViewer
        workflowId="wf-123"
        diff={diff}
        canComment
        loading={false}
        onCommentOnChange={onCommentOnChange}
      />,
    );

    expect(getByText(/pkg\/api\/server\.go/)).toBeTruthy();
    expect(getByText('+2')).toBeTruthy();
    expect(getByText('-1')).toBeTruthy();

    await fireEvent.press(getByText('Comment on file'));
    await fireEvent.press(getByText('Post comment'));
    expect(getByText('Enter a review comment before submitting.')).toBeTruthy();
    expect(onCommentOnChange).not.toHaveBeenCalled();

    await fireEvent.changeText(getByLabelText('Line number for comment on pkg/api/server.go'), '42');
    await fireEvent.changeText(getByLabelText('Review comment for pkg/api/server.go'), 'Looks clean, one nit.');
    await fireEvent.press(getByText('Request changes'));
    await fireEvent.press(getByText('Post comment'));

    expect(onCommentOnChange).toHaveBeenCalledWith({
      workflowId: 'wf-123',
      filePath: 'pkg/api/server.go',
      line: 42,
      body: 'Looks clean, one nit.',
      expectedHeadSha: 'def222',
      requestChanges: true,
    });
    expect(await findByText('Comment posted to VCS.')).toBeTruthy();
  });

  it('disables comment composer and displays hint when canComment is false', async () => {
    const diff = create(RunDiffSchema, {
      totalFiles: 1,
      files: [
        create(DiffFileSchema, {
          path: 'pkg/auth/policy.go',
          status: 'modified',
          additions: 1,
          deletions: 0,
          patch: '+allow',
        }),
      ],
    });

    const { getByText } = await render(
      <DiffViewer
        workflowId="wf-456"
        diff={diff}
        canComment={false}
        commentHint="Requires reviewer role"
        loading={false}
        onCommentOnChange={jest.fn()}
      />,
    );

    expect(getByText('Requires reviewer role')).toBeTruthy();
  });
});
