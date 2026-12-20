import fs from 'node:fs';
import path from 'node:path';

const BANNED_DEP_PATTERNS = [
  'expo-updates',
  'async-storage',
  'persist-client',
  'reanimated',
  'worklets',
  'firebase',
  'crashlytics',
];

const appRoot = path.resolve(import.meta.dirname, '..');
const outDir = path.resolve(appRoot, process.argv[2] || 'dist-web');
const publicDir = path.join(appRoot, 'public');

function fail(msg) {
  console.error(`[post-export-web] ERROR: ${msg}`);
  process.exit(1);
}

// 1. Hard-ban prohibited dependencies (zero OTA, zero disk query cache, zero 3P telemetry).
const pkgJson = JSON.parse(fs.readFileSync(path.join(appRoot, 'package.json'), 'utf8'));
const allDeps = { ...pkgJson.dependencies, ...pkgJson.devDependencies };
for (const dep of Object.keys(allDeps)) {
  for (const banned of BANNED_DEP_PATTERNS) {
    if (dep.toLowerCase().includes(banned)) {
      fail(`banned dependency detected in package.json: ${dep}`);
    }
  }
}

// 2. Locate single emitted web JS bundle.
const webJsDir = path.join(outDir, '_expo', 'static', 'js', 'web');
if (!fs.existsSync(webJsDir)) {
  fail(`missing emitted JS directory: ${webJsDir}`);
}
const jsFiles = fs.readdirSync(webJsDir).filter((f) => f.endsWith('.js') && !f.endsWith('.map'));
if (jsFiles.length !== 1) {
  fail(`expected exactly 1 web JS bundle (EXPO_NO_BUNDLE_SPLITTING=1), found ${jsFiles.length}: ${jsFiles.join(', ')}`);
}
const bundleRelPath = `_expo/static/js/web/${jsFiles[0]}`;

// 3. Remove source maps so they cannot be embedded or served.
function removeMaps(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      removeMaps(full);
    } else if (entry.name.toLowerCase().endsWith('.map')) {
      fs.rmSync(full, { force: true });
    }
  }
}
removeMaps(outDir);

// 3b. Remove unused Expo export metadata so only served runtime assets are embedded.
fs.rmSync(path.join(outDir, 'metadata.json'), { force: true });

// 4. Copy static CSP-safe assets (reset.css, 0-byte rnw-empty.css, manifest.webmanifest).
for (const file of ['reset.css', 'rnw-empty.css', 'manifest.webmanifest']) {
  const src = path.join(publicDir, file);
  const dst = path.join(outDir, file);
  fs.copyFileSync(src, dst);
}

const rnwEmptyStat = fs.statSync(path.join(outDir, 'rnw-empty.css'));
if (rnwEmptyStat.size !== 0) {
  fail(`rnw-empty.css must be 0 bytes for react-native-web CSP CSSOM sink, got ${rnwEmptyStat.size} bytes`);
}

// 5. Render strict-CSP index.html and forbid inline <style> or non-src <script>.
const template = fs.readFileSync(path.join(publicDir, 'index.html'), 'utf8');
const html = template.replace('__BUNDLE__', bundleRelPath);

if (/<style[\s>]/i.test(html)) {
  fail('rendered index.html must not contain any inline <style> tags');
}
for (const match of html.matchAll(/<script\b([^>]*)>/gi)) {
  const attrs = match[1] || '';
  if (!/\bsrc\s*=\s*["'][^"']+["']/i.test(attrs)) {
    fail(`rendered index.html contains an inline <script> tag: <script${attrs}>`);
  }
}
if (!html.includes('id="react-native-stylesheet"')) {
  fail('rendered index.html missing #react-native-stylesheet CSSOM link');
}
if (!html.includes('name="color-scheme" content="light dark"')) {
  fail('rendered index.html missing color-scheme meta');
}

fs.writeFileSync(path.join(outDir, 'index.html'), html, 'utf8');
console.log(`[post-export-web] OK: ${bundleRelPath} (rnw-empty.css=0B, strict CSP checks passed)`);
