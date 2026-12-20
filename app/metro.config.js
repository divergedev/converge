const { getDefaultConfig } = require('@expo/metro-config');

const config = getDefaultConfig(__dirname);

const webEmptyModules = new Set([
  'expo-camera',
  'expo-local-authentication',
  'expo-secure-store',
  'expo-haptics',
]);

const defaultResolveRequest = config.resolver?.resolveRequest;

config.resolver.resolveRequest = (context, moduleName, platform) => {
  if (platform === 'web') {
    for (const mod of webEmptyModules) {
      if (moduleName === mod || moduleName.startsWith(`${mod}/`)) {
        return { type: 'empty' };
      }
    }
  }
  if (defaultResolveRequest) {
    return defaultResolveRequest(context, moduleName, platform);
  }
  return context.resolveRequest(context, moduleName, platform);
};

module.exports = config;
