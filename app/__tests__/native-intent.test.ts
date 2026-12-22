import { redirectSystemPath } from '@/app/+native-intent';

describe('redirectSystemPath', () => {
  it('suppresses OAuth mobile callback intents when app is already running', () => {
    expect(
      redirectSystemPath({
        path: 'https://events.example.com/auth/mobile/callback?code=abc',
        initial: false,
      }),
    ).toBeNull();
    expect(
      redirectSystemPath({
        path: '/auth/mobile/callback?code=abc',
        initial: false,
      }),
    ).toBeNull();
  });

  it('lands on inbox for cold-start OAuth mobile callback intents', () => {
    expect(
      redirectSystemPath({
        path: 'https://events.example.com/auth/mobile/callback?code=abc',
        initial: true,
      }),
    ).toBe('/(tabs)/inbox');
  });

  it('defers HTTPS App Links to origin-first deep link handler', () => {
    expect(
      redirectSystemPath({
        path: 'https://events.example.com/ui/missions/m-1',
        initial: false,
      }),
    ).toBeNull();
    expect(
      redirectSystemPath({
        path: 'https://events.example.com/ui/missions/m-1',
        initial: true,
      }),
    ).toBe('/(tabs)/inbox');
  });

  it('passes internal routes through unchanged', () => {
    expect(redirectSystemPath({ path: '/(tabs)/ops', initial: false })).toBe('/(tabs)/ops');
    expect(redirectSystemPath({ path: '/missions/m-1', initial: false })).toBe('/missions/m-1');
  });
});
