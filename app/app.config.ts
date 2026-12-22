import type { ConfigContext, ExpoConfig } from 'expo/config';

const appName = process.env.CONVERGE_APP_NAME ?? 'Converge';
const appSlug = process.env.CONVERGE_APP_SLUG ?? 'converge';
const appScheme = process.env.CONVERGE_APP_SCHEME ?? 'converge';
const iosBundleIdentifier = process.env.CONVERGE_IOS_BUNDLE_ID ?? 'io.divergedev.converge';
const androidPackage = process.env.CONVERGE_ANDROID_PACKAGE ?? 'io.divergedev.converge';
const associatedDomain = process.env.CONVERGE_ASSOCIATED_DOMAIN ?? '';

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

export default ({ config }: ConfigContext): ExpoConfig => ({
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
  ],
  experiments: {
    typedRoutes: true,
    baseUrl: '/ui',
  },
  extra: {
    allowLocalDevAuth: Boolean(process.env.CONVERGE_ALLOW_LOCAL_DEV_AUTH === '1'),
  },
});
