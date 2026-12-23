# Converge Universal App (iOS, Android & Embedded Web)

Vendor-neutral Expo universal app for Converge Studio (`//go:embed` web at `/ui/`) and native mobile clients over OIDC PKCE + Universal Links.

## Security Posture
- **Zero OTA JS updates:** `expo-updates` / `eas update` are intentionally excluded; ship signed native binaries via `eas build --local` or self-hosted CI runners.
- **Memory-only operational cache:** TanStack Query is strictly memory-only with no `AsyncStorage` persistence and zero browser storage (`localStorage`, `sessionStorage`, `IndexedDB`).
- **Strict CSP & Trusted Types:** Web exports target Converge's `style-src 'self'`, `script-src 'self'`, `require-trusted-types-for 'script'` headers using pre-linked `public/rnw-empty.css` and `public/reset.css`.

## Branding & Universal Link Configuration (`app.config.ts`)
| Env Variable | Default | Purpose |
| :--- | :--- | :--- |
| `CONVERGE_APP_NAME` | `Converge` | Display name |
| `CONVERGE_APP_SLUG` | `converge` | Expo slug |
| `CONVERGE_APP_SCHEME` | `converge` | Custom URI scheme (dev fallback) |
| `CONVERGE_IOS_BUNDLE_ID` | `io.divergedev.converge` | iOS bundle identifier |
| `CONVERGE_ANDROID_PACKAGE` | `io.divergedev.converge` | Android application ID |
| `CONVERGE_ASSOCIATED_DOMAIN` | *(unset)* | Host serving Universal Links / App Links |
| `CONVERGE_ANDROID_GOOGLE_SERVICES_FILE` | *(unset)* | Optional path to Firebase `google-services.json` for Android FCM |
| `CONVERGE_IOS_APS_ENVIRONMENT` | `development` | iOS `aps-environment` entitlement (`development` or `production`) |
| `CONVERGE_ALLOW_LOCAL_DEV_AUTH` | *(unset)* | Set `1` for `__DEV__` local auth only |

When `CONVERGE_ASSOCIATED_DOMAIN` is configured, host these static manifests over HTTPS (no redirects):
- `/.well-known/apple-app-site-association` (covering `/auth/mobile/callback`, `/ui/inbox`, `/ui/missions/*`, `/ui/runs/*`, `/ui/ops`)
- `/.well-known/assetlinks.json` (matching `CONVERGE_ANDROID_PACKAGE` and release signing SHA-256 fingerprint)

## Local Build & Verification Commands
From the repository root:
```bash
# Typecheck, unit tests, and property-based tests
npm --prefix app run typecheck
make app-test
make app-test-properties

# Rebuild embedded /ui/ bundle and run Chromium + WebKit E2E / Axe checks
make app-embed-web
make app-web-e2e

# Native iOS prebuild & CocoaPods (use Ruby >= 2.7 on macOS to avoid system Ruby 2.6 warnings)
CONVERGE_ASSOCIATED_DOMAIN=events.example.com \
  CONVERGE_IOS_BUNDLE_ID=com.example.converge \
  npx --prefix app expo prebuild --platform ios --clean --no-install
cd app/ios && LC_ALL=en_US.UTF-8 LANG=en_US.UTF-8 pod install

# On Xcode 26.3 / Swift 6.2 against expo-modules-core 57.0.26, override SWIFT_VERSION=5.0:
# xcodebuild -workspace Converge.xcworkspace -scheme Converge -configuration Release \
#   -sdk iphonesimulator -destination 'platform=iOS Simulator,name=iPhone 17 Pro' \
#   CODE_SIGNING_ALLOWED=NO ARCHS=arm64 ONLY_ACTIVE_ARCH=YES SWIFT_VERSION=5.0 build

# Native Android prebuild & Gradle APK build (requires JDK 17 + Android SDK)
export JAVA_HOME=/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home
export ANDROID_HOME="$HOME/Library/Android/sdk"
export PATH="$ANDROID_HOME/platform-tools:$JAVA_HOME/bin:$PATH"
CONVERGE_ASSOCIATED_DOMAIN=events.example.com \
  CONVERGE_ANDROID_PACKAGE=com.example.converge \
  npx --prefix app expo prebuild --platform android --clean
(cd app/android && ./gradlew assembleRelease)   # or assembleDebug
# Extract signing certificate SHA-256 fingerprint for /.well-known/assetlinks.json:
"$ANDROID_HOME/build-tools/36.0.0/apksigner" verify --print-certs app/android/app/build/outputs/apk/release/app-release.apk

# Local signed/internal binary build (no cloud OTA)
npx eas-cli build --local --profile preview --platform ios
npx eas-cli build --local --profile preview --platform android
```

## Reproducible CI Builds
- **Android (`.github/workflows/mobile-android.yml`):** `workflow_dispatch` builds `arm64-v8a` APK or AAB artifacts with optional `ANDROID_GOOGLE_SERVICES_JSON_BASE64` and release signing secrets (`ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, optional `ANDROID_KEY_PASSWORD`), emits `sha256sums.txt`, and cleans up temporary secrets with `if: always()`.
- **iOS Simulator (`.github/workflows/mobile-ios.yml`):** `workflow_dispatch` runs `expo prebuild` + `pod install` on `macos-15`, enforces security/entitlement invariants (`NSMicrophoneUsageDescription` absent, zero `expo-updates`/`EXUpdates`, matching `aps-environment` and optional `applinks:` domain), builds the Simulator `.app`, and uploads a checksummed tarball.
