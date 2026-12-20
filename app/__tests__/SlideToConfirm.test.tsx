import { fireEvent, render } from '@testing-library/react-native';
import React from 'react';
import { SlideToConfirm } from '@/src/components/SlideToConfirm';

describe('SlideToConfirm', () => {
  it('blocks confirmation when required reason is blank and fires when provided', async () => {
    const onConfirm = jest.fn();
    const { getByLabelText } = await render(
      <SlideToConfirm
        label="Pause Factory"
        confirmLabel="Confirm"
        requireReason
        reasonPlaceholder="Audit reason"
        onConfirm={onConfirm}
      />,
    );

    const btn = getByLabelText('Confirm: Pause Factory');
    await fireEvent.press(btn);
    expect(onConfirm).not.toHaveBeenCalled();

    await fireEvent.changeText(getByLabelText('Audit reason'), 'incident response');
    await fireEvent.press(btn);
    expect(onConfirm).toHaveBeenCalledTimes(1);
    expect(onConfirm).toHaveBeenCalledWith('incident response');
  });
});
