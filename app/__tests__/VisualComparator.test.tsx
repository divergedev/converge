import { fireEvent, render } from '@testing-library/react-native';
import React from 'react';
import { create } from '@bufbuild/protobuf';
import {
  VisualComparator,
  clampPercent,
  formatAnchorRef,
  isRasterArtifact,
  mapTapToContainedImagePercent,
} from '@/src/components/VisualComparator';
import { RunArtifactSchema } from '@/src/gen/converge/v1/studio_pb';

const TINY_PNG = new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10]);

describe('VisualComparator', () => {
  it('accepts only image/png and image/webp raster artifacts', () => {
    expect(isRasterArtifact(create(RunArtifactSchema, { contentType: 'image/png', data: TINY_PNG }))).toBe(true);
    expect(isRasterArtifact(create(RunArtifactSchema, { contentType: 'image/webp', data: TINY_PNG }))).toBe(true);
    expect(isRasterArtifact(create(RunArtifactSchema, { contentType: 'image/svg+xml', data: TINY_PNG }))).toBe(false);
    expect(isRasterArtifact(create(RunArtifactSchema, { contentType: 'text/html', data: TINY_PNG }))).toBe(false);
  });

  it('clamps coordinates across boundary and non-finite inputs', () => {
    const cases: Array<[number, number]> = [
      [-500, 0],
      [-1, 0],
      [0, 0],
      [50, 50],
      [100, 100],
      [500, 100],
      [Number.NaN, 0],
      [Number.POSITIVE_INFINITY, 0],
      [Number.NEGATIVE_INFINITY, 0],
    ];
    for (const [input, want] of cases) {
      expect(clampPercent(input)).toBe(want);
      expect(formatAnchorRef('shot-1', input, input)).toBe(`shot-1@x=${want},y=${want}`);
    }
    expect(formatAnchorRef('  ', 42, 73)).toBe('preview@x=42,y=73');
  });

  it('maps taps relative to letterboxed resizeMode=contain image rect', () => {
    // Square 1000x1000 image inside 400x220 stage renders at x=[90..310], y=[0..220].
    expect(mapTapToContainedImagePercent(145, 110, 400, 220, 1000, 1000)).toEqual({ x: 25, y: 50 });
    // Taps in letterbox margin clamp cleanly to [0, 100].
    expect(mapTapToContainedImagePercent(10, 0, 400, 220, 1000, 1000)).toEqual({ x: 0, y: 0 });
    expect(mapTapToContainedImagePercent(390, 220, 400, 220, 1000, 1000)).toEqual({ x: 100, y: 100 });
    // Unknown natural image dimensions fall back to stage bounds.
    expect(mapTapToContainedImagePercent(100, 55, 400, 220, 0, 0)).toEqual({ x: 25, y: 25 });
  });

  it('renders PNG/WebP comparison, toggles Split mode, and submits annotation with optional steer', async () => {
    const onAnnotate = jest.fn().mockResolvedValue(undefined);
    const preview = create(RunArtifactSchema, {
      artifactId: 'preview-shot',
      name: 'preview.png',
      contentType: 'image/png',
      sha256: 'deadbeef',
      data: TINY_PNG,
    });
    const design = create(RunArtifactSchema, {
      artifactId: 'design-spec',
      name: 'design.webp',
      contentType: 'image/webp',
      sha256: 'cafebabe',
      data: TINY_PNG,
    });

    const { getByText, getByLabelText } = await render(
      <VisualComparator
        workflowId="wf-visual"
        missionId="mis-1"
        expectedHeadSha="abc123"
        previewArtifact={preview}
        designSpecArtifact={design}
        canSteerTask
        loading={false}
        onAnnotateScreenshot={onAnnotate}
      />,
    );

    await fireEvent.press(getByText('Split'));
    expect(getByText('Split Position (50%)')).toBeTruthy();

    await fireEvent.press(getByLabelText('Increase split position by 10 percent'));
    expect(getByText('Split Position (60%)')).toBeTruthy();

    await fireEvent.changeText(getByLabelText('Pin X percent'), '25');
    await fireEvent.changeText(getByLabelText('Pin Y percent'), '75');
    await fireEvent.changeText(getByLabelText('Screenshot Annotation / Fix Note'), 'Tighten button padding');
    await fireEvent.press(getByText('Also steer active task'));
    await fireEvent.press(getByText('Annotate Screenshot'));

    expect(onAnnotate).toHaveBeenCalledWith({
      missionId: 'mis-1',
      workflowId: 'wf-visual',
      anchorRef: 'preview-shot@x=25,y=75',
      body: 'Tighten button padding',
      alsoSteer: true,
      expectedHeadSha: 'abc123',
    });
  });
});
