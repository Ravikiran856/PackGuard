# PackGuard Flutter Release & Web Dashboard Hosting Guide

> Note: `flutter` CLI is not installed on this machine, so release builds were not executed locally. Run these commands on a machine with Flutter SDK and Android Studio / Xcode installed.

---

## 1. Android Signing Checklist (Never Commit Keys)

Verify `.gitignore` excludes `*.jks`, `*.keystore`, `key.properties`, and `google-services.json`.

1. **Generate an upload keystore (local only, back up securely):**
   ```bash
   keytool -genkey -v -keystore packguard-upload.jks -keyalg RSA -keysize 2048 -validity 10000 -alias packguard
   ```
2. **Create `packguard_flutter/android/key.properties` (never commit):**
   ```properties
   storePassword=<your-store-password>
   keyPassword=<your-key-password>
   keyAlias=packguard
   storeFile=/absolute/path/to/packguard-upload.jks
   ```
3. **Firebase config:** Place your Firebase project's `google-services.json` at `packguard_flutter/android/app/google-services.json` (and `GoogleService-Info.plist` for iOS).

---

## 2. Release Build Commands

```bash
cd packguard_flutter
flutter pub get
flutter analyze
flutter test

# Build release APK pointing at your hosted backend
flutter build apk --release --dart-define=API_BASE_URL=https://your-packguard-backend.run.app/api/v1

# Build Play Store App Bundle (AAB)
flutter build appbundle --release --dart-define=API_BASE_URL=https://your-packguard-backend.run.app/api/v1
```

Outputs:
- APK: `build/app/outputs/flutter-apk/app-release.apk`
- AAB: `build/app/outputs/bundle/release/app-release.aab`

---

## 3. Web Dashboard Hosting (`packguard_web.html`)

- The backend serves `packguard_web.html` automatically at `GET /`.
- If hosting the web dashboard separately (e.g. Firebase Hosting, Cloudflare Pages, or Netlify), deploy `packguard_web.html` as `index.html` and add its `https://...` origin to `CORS_ALLOWED_ORIGINS` on the backend.
