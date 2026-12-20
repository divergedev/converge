export interface QrScannerPanelProps {
  onScanned: (data: string) => void;
  onCancel: () => void;
}

/**
 * Base platform fallback for TypeScript module resolution.
 * Metro resolves QrScannerPanel.native.tsx on iOS/Android and QrScannerPanel.web.tsx on Web.
 */
export function QrScannerPanel(_props: QrScannerPanelProps) {
  return null;
}
