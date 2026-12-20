import { Code, ConnectError } from '@connectrpc/connect';
import { parseConvergeError } from '@/src/api/errors';

describe('parseConvergeError', () => {
  it('classifies all 9 operational error modes', () => {
    expect(parseConvergeError(new ConnectError('down', Code.Unavailable)).kind).toBe('NETBIRD_OR_CELL_UNREACHABLE');
    expect(parseConvergeError(new ConnectError('REDIRECT_BLOCKED: 302', Code.FailedPrecondition)).kind).toBe(
      'REDIRECT_BLOCKED',
    );
    expect(parseConvergeError(new ConnectError('expired', Code.Unauthenticated)).kind).toBe('UNAUTHENTICATED');

    const human = parseConvergeError(
      new ConnectError('HUMAN_CONFIRMATION_REQUIRED: web required (confirm at: https://studio.example.com/ui/ops)', Code.PermissionDenied),
    );
    expect(human.kind).toBe('HUMAN_CONFIRMATION_REQUIRED');
    expect(human.confirmationUrl).toBe('https://studio.example.com/ui/ops');

    const passkey = parseConvergeError(new ConnectError('PASSKEY_REQUIRED: need hwk', Code.PermissionDenied));
    expect(passkey.kind).toBe('PASSKEY_REQUIRED');
    expect(passkey.requiresPasskey).toBe(true);
    expect(passkey.requiresStepUp).toBe(true);

    const fresh = parseConvergeError(new ConnectError('FRESH_AUTH_REQUIRED: >15m', Code.PermissionDenied));
    expect(fresh.kind).toBe('FRESH_AUTH_REQUIRED');
    expect(fresh.requiresStepUp).toBe(true);
    expect(fresh.requiresPasskey).toBe(false);

    expect(parseConvergeError(new ConnectError('no role', Code.PermissionDenied)).kind).toBe('PERMISSION_DENIED');
    expect(parseConvergeError(new ConnectError('slow down', Code.ResourceExhausted)).kind).toBe('RATE_LIMITED');
    expect(parseConvergeError(new ConnectError('boom', Code.Internal)).kind).toBe('INTERNAL');
  });

  it('drops unsafe confirmation URLs', () => {
    const parsed = parseConvergeError(
      new ConnectError('HUMAN_CONFIRMATION_REQUIRED (confirm at: javascript:alert(1))', Code.PermissionDenied),
    );
    expect(parsed.confirmationUrl).toBeUndefined();
  });
});
