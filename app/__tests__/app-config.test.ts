import { buildExpoConfig } from '@/app.config';

function findPlugin(plugins: unknown[] | undefined, name: string) {
  return (plugins ?? []).find((entry) =>
    Array.isArray(entry) ? entry[0] === name : entry === name,
  );
}

describe('buildExpoConfig', () => {
  it('returns vendor-neutral hardened defaults with expo-notifications configured', () => {
    const cfg = buildExpoConfig({}, {});

    expect(cfg.name).toBe('Converge');
    expect(cfg.slug).toBe('converge');
    expect(cfg.scheme).toBe('converge');
    expect(cfg.ios?.bundleIdentifier).toBe('io.divergedev.converge');
    expect(cfg.ios?.associatedDomains).toBeUndefined();
    expect(cfg.android?.package).toBe('io.divergedev.converge');
    expect(cfg.android?.allowBackup).toBe(false);
    expect(cfg.android?.googleServicesFile).toBeUndefined();
    expect(cfg.android?.intentFilters).toBeUndefined();
    expect(cfg.experiments?.typedRoutes).toBe(true);
    expect(cfg.experiments?.baseUrl).toBe('/ui');
    expect(cfg.extra?.allowLocalDevAuth).toBe(false);
    expect(cfg.updates).toBeUndefined();

    expect(findPlugin(cfg.plugins, 'expo-updates')).toBeUndefined();
    expect(findPlugin(cfg.plugins, 'expo-secure-store')).toEqual([
      'expo-secure-store',
      { configureAndroidBackup: false },
    ]);
    expect(findPlugin(cfg.plugins, 'expo-camera')).toEqual([
      'expo-camera',
      {
        cameraPermission: 'Scan a Converge cell pairing QR code from Studio.',
        microphonePermission: false,
        recordAudioAndroid: false,
      },
    ]);
    expect(findPlugin(cfg.plugins, 'expo-notifications')).toEqual([
      'expo-notifications',
      {
        mode: 'development',
        defaultChannel: 'converge_alerts',
        enableBackgroundRemoteNotifications: false,
      },
    ]);
  });

  it('applies trimmed env overrides for branding, universal links, and push config', () => {
    const cfg = buildExpoConfig({}, {
      CONVERGE_APP_NAME: '  Example Studio  ',
      CONVERGE_APP_SLUG: 'example-studio',
      CONVERGE_APP_SCHEME: 'example-converge',
      CONVERGE_IOS_BUNDLE_ID: 'com.example.converge',
      CONVERGE_ANDROID_PACKAGE: 'com.example.converge.app',
      CONVERGE_ASSOCIATED_DOMAIN: ' events.example.com ',
      CONVERGE_ANDROID_GOOGLE_SERVICES_FILE: ' ./google-services.json ',
      CONVERGE_IOS_APS_ENVIRONMENT: 'production',
      CONVERGE_ALLOW_LOCAL_DEV_AUTH: '1',
    });

    expect(cfg.name).toBe('Example Studio');
    expect(cfg.slug).toBe('example-studio');
    expect(cfg.scheme).toBe('example-converge');
    expect(cfg.ios?.bundleIdentifier).toBe('com.example.converge');
    expect(cfg.ios?.associatedDomains).toEqual(['applinks:events.example.com']);
    expect(cfg.android?.package).toBe('com.example.converge.app');
    expect(cfg.android?.googleServicesFile).toBe('./google-services.json');
    expect(cfg.android?.intentFilters).toEqual([
      {
        action: 'VIEW',
        autoVerify: true,
        data: [
          { scheme: 'https', host: 'events.example.com', pathPrefix: '/auth/mobile/callback' },
          { scheme: 'https', host: 'events.example.com', pathPrefix: '/ui/' },
        ],
        category: ['BROWSABLE', 'DEFAULT'],
      },
    ]);
    expect(findPlugin(cfg.plugins, 'expo-notifications')).toEqual([
      'expo-notifications',
      {
        mode: 'production',
        defaultChannel: 'converge_alerts',
        enableBackgroundRemoteNotifications: false,
      },
    ]);
    expect(cfg.extra?.allowLocalDevAuth).toBe(true);
  });

  it('rejects invalid CONVERGE_IOS_APS_ENVIRONMENT values', () => {
    expect(() =>
      buildExpoConfig({}, { CONVERGE_IOS_APS_ENVIRONMENT: 'staging' }),
    ).toThrow(/CONVERGE_IOS_APS_ENVIRONMENT/);
  });
});
