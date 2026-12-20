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
