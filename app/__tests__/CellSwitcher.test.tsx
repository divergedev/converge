import { fireEvent, render } from '@testing-library/react-native';
import React from 'react';
import { Platform } from 'react-native';
import { create } from '@bufbuild/protobuf';
import { CellSwitcher, filterValidStudioCells } from '@/src/components/CellSwitcher';
import { StudioCellInfoSchema } from '@/src/gen/converge/v1/auth_pb';

describe('CellSwitcher', () => {
  const originalOS = Platform.OS;

  afterEach(() => {
    Object.defineProperty(Platform, 'OS', { value: originalOS, configurable: true });
  });

  it('filters out unsafe studioUrl entries while preserving current cell', () => {
    const cells = [
      create(StudioCellInfoSchema, { region: 'us', displayName: 'US Dev', studioUrl: '', current: true }),
      create(StudioCellInfoSchema, {
        region: 'eu',
        displayName: 'EU Dev',
        studioUrl: 'https://eu.example.com',
        current: false,
      }),
      create(StudioCellInfoSchema, {
        region: 'bad',
        displayName: 'Evil',
        studioUrl: 'javascript:alert(1)',
        current: false,
      }),
    ];

    const filtered = filterValidStudioCells(cells);
    expect(filtered.map((c) => c.region)).toEqual(['us', 'eu']);
  });

  it('renders single-cell badge on web and opens menu for multi-cell', async () => {
    Object.defineProperty(Platform, 'OS', { value: 'web', configurable: true });

    const single = await render(
      <CellSwitcher
        currentRegion="us"
        currentDisplayName="US (dev)"
        cells={[create(StudioCellInfoSchema, { region: 'us', displayName: 'US (dev)', current: true })]}
        activeCell={null}
        onPressPair={jest.fn()}
      />,
    );
    expect(single.getByText('Region: US (dev)')).toBeTruthy();

    const multi = await render(
      <CellSwitcher
        currentRegion="us"
        currentDisplayName="US (dev)"
        cells={[
          create(StudioCellInfoSchema, { region: 'us', displayName: 'US (dev)', current: true }),
          create(StudioCellInfoSchema, {
            region: 'eu',
            displayName: 'EU (dev)',
            studioUrl: 'https://eu.example.com',
            current: false,
          }),
        ]}
        activeCell={null}
        onPressPair={jest.fn()}
      />,
    );

    await fireEvent.press(multi.getByLabelText('Region: US (dev). Switch cell.'));
    expect(multi.getByText(/US \(dev\) \(current\)/)).toBeTruthy();
    expect(multi.getByText(/EU \(dev\)/)).toBeTruthy();
  });
});
