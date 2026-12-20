import { render } from '@testing-library/react-native';
import React from 'react';
import { Platform } from 'react-native';
import { encode } from 'uqr';
import { parsePairingInput } from '@/src/api/pairing';
import { QrCodeGraphic, buildPairingPayloadJson, qrMatrixToSvgPath } from '@/src/components/QrPairModal';

describe('QrPairModal helpers', () => {
  const originalOS = Platform.OS;

  afterEach(() => {
    Object.defineProperty(Platform, 'OS', { value: originalOS, configurable: true });
  });

  it('builds strictly zero-secret pairing JSON accepted by parsePairingInput', () => {
    const raw = buildPairingPayloadJson({
      apiUrl: 'https://factory-api.example.com',
      region: 'US',
      displayName: 'US (dev)',
    });
    const obj = JSON.parse(raw) as Record<string, unknown>;
    expect(Object.keys(obj).sort()).toEqual(['apiUrl', 'displayName', 'region']);
    expect(parsePairingInput(raw)).toEqual({
      apiUrl: 'https://factory-api.example.com',
      region: 'us',
      displayName: 'US (dev)',
      webUrl: undefined,
    });
  });

  it('encodes QR matrix into a pure SVG path with no inline style attributes', async () => {
    const payload = buildPairingPayloadJson({
      apiUrl: 'https://factory-api.example.com',
      region: 'us',
    });
    const matrix = encode(payload, { ecc: 'M', border: 2 });
    const { size, path } = qrMatrixToSvgPath(matrix.data);
    expect(size).toBeGreaterThan(20);
    expect(path.startsWith('M')).toBe(true);
    expect(path).not.toContain('style=');

    Object.defineProperty(Platform, 'OS', { value: 'web', configurable: true });
    const rendered = await render(<QrCodeGraphic value={payload} dimension={200} />);
    const serialized = JSON.stringify(rendered.toJSON());
    expect(serialized).not.toContain('"style"');
    expect(serialized).toContain('Cell pairing QR code');
  });
});
