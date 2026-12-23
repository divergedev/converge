import type { ConfigContext, ExpoConfig } from 'expo/config';

type IosApsEnvironment = 'development' | 'production';

function readEnv(env: Record<string, string | undefined>, key: string, fallback = ''): string {
  const value = env[key];
  if (typeof value !== 'string') {
    return fallback;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : fallback;
}

function readIosApsEnvironment(env: Record<string, string | undefined>): IosApsEnvironment {
  const value = readEnv(env, 'CONVERGE_IOS_APS_ENVIRONMENT', 'development');
  if (value === 'development' || value === 'production') {
    return value;
  }
  throw new Error(
    `Invalid CONVERGE_IOS_APS_ENVIRONMENT="${value}": expected "development" or "production".`,
  );
}

export function buildExpoConfig(
  config: Partial<ExpoConfig> = {},
  env: Record<string, string | undefined> = process.env,
): ExpoConfig {
  const appName = readEnv(env, 'CONVERGE_APP_NAME', 'Converge');
  const appSlug = readEnv(env, 'CONVERGE_APP_SLUG', 'converge');
  const appScheme = readEnv(env, 'CONVERGE_APP_SCHEME', 'converge');
  const iosBundleIdentifier = readEnv(env, 'CONVERGE_IOS_BUNDLE_ID', 'io.divergedev.converge');
  const androidPackage = readEnv(env, 'CONVERGE_ANDROID_PACKAGE', 'io.divergedev.converge');
  const associatedDomain = readEnv(env, 'CONVERGE_ASSOCIATED_DOMAIN');
  const googleServicesFile = readEnv(env, 'CONVERGE_ANDROID_GOOGLE_SERVICES_FILE');
  const iosApsEnvironment = readIosApsEnvironment(env);

  const associatedDomains = associatedDomain ? [`applinks:${associatedDomain}`] : undefined;
  const intentFilters = associatedDomain
    ? [
        {
          action: 'VIEW',
          autoVerify: true,
          data: [
            { scheme: 'https', host: associatedDomain, pathPrefix: '/auth/mobile/callback' },
            { scheme: 'https', host: associatedDomain, pathPrefix: '/ui/' },
          ],
          category: ['BROWSABLE', 'DEFAULT'],
        },
      ]
    : undefined;

  return {
    ...config,
    name: appName,
    slug: appSlug,
    version: '0.1.0',
    scheme: appScheme,
    orientation: 'default',
    userInterfaceStyle: 'automatic',
    platforms: ['ios', 'android', 'web'],
    ios: {
      supportsTablet: true,
      bundleIdentifier: iosBundleIdentifier,
      ...(associatedDomains ? { associatedDomains } : {}),
      infoPlist: {
        NSFaceIDUsageDescription: 'Unlock your Converge session and confirm high-assurance actions.',
        NSCameraUsageDescription: 'Scan a Converge cell pairing QR code from Studio.',
      },
    },
    android: {
      package: androidPackage,
      allowBackup: false,
      ...(googleServicesFile ? { googleServicesFile } : {}),
      ...(intentFilters ? { intentFilters } : {}),
    },
    web: {
      bundler: 'metro',
      output: 'single',
    },
    plugins: [
      'expo-router',
      ['expo-secure-store', { configureAndroidBackup: false }],
      [
        'expo-camera',
        {
          cameraPermission: 'Scan a Converge cell pairing QR code from Studio.',
          microphonePermission: false,
          recordAudioAndroid: false,
        },
      ],
      [
        'expo-notifications',
        {
          mode: iosApsEnvironment,
          defaultChannel: 'converge_alerts',
          enableBackgroundRemoteNotifications: false,
        },
      ],
    ],
    experiments: {
      typedRoutes: true,
      baseUrl: '/ui',
    },
    extra: {
      allowLocalDevAuth: env.CONVERGE_ALLOW_LOCAL_DEV_AUTH === '1',
    },
  };
}

export default ({ config }: ConfigContext): ExpoConfig => buildExpoConfig(config, process.env);
