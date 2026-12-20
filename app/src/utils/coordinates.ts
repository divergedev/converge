/**
 * Clamps a numeric coordinate percentage into [min, max] rounded to an integer.
 * Non-finite inputs fall back to min.
 */
export function clampPercent(val: number, min = 0, max = 100): number {
  if (!Number.isFinite(val)) {
    return min;
  }
  return Math.max(min, Math.min(max, Math.round(val)));
}

/**
 * Formats a screenshot coordinate annotation anchor reference.
 */
export function formatAnchorRef(artifactId: string | undefined, x: number, y: number): string {
  const key = artifactId?.trim() || 'preview';
  return `${key}@x=${clampPercent(x)},y=${clampPercent(y)}`;
}

export interface ContainedRect {
  left: number;
  top: number;
  width: number;
  height: number;
}

/**
 * Computes the rendered image rectangle inside a stage using resizeMode="contain".
 * Falls back to the full stage rectangle if natural dimensions are unknown.
 */
export function computeContainedImageRect(
  stageW: number,
  stageH: number,
  imgW: number,
  imgH: number,
): ContainedRect {
  if (stageW <= 0 || stageH <= 0) {
    return { left: 0, top: 0, width: 0, height: 0 };
  }
  if (imgW <= 0 || imgH <= 0) {
    return { left: 0, top: 0, width: stageW, height: stageH };
  }
  const stageAspect = stageW / stageH;
  const imgAspect = imgW / imgH;
  if (imgAspect > stageAspect) {
    const height = stageW / imgAspect;
    return { left: 0, top: (stageH - height) / 2, width: stageW, height };
  }
  const width = stageH * imgAspect;
  return { left: (stageW - width) / 2, top: 0, width, height: stageH };
}

/**
 * Maps a tap coordinate on a stage view to clamped [0, 100] percentages within the
 * displayed resizeMode="contain" image rectangle.
 */
export function mapTapToContainedImagePercent(
  tapX: number,
  tapY: number,
  stageW: number,
  stageH: number,
  imgW: number,
  imgH: number,
): { x: number; y: number } {
  const rect = computeContainedImageRect(stageW, stageH, imgW, imgH);
  if (rect.width <= 0 || rect.height <= 0) {
    return { x: 0, y: 0 };
  }
  return {
    x: clampPercent(((tapX - rect.left) / rect.width) * 100),
    y: clampPercent(((tapY - rect.top) / rect.height) * 100),
  };
}
