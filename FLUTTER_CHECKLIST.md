# PackGuard Flutter Verification Checklist

> **Environment Note:** The `flutter` CLI was not installed on the build machine used for Phase 2 & Phase 3 Step (a), so the Flutter app changes were authored statically and have **not yet been compiled or tested with Dart/Flutter**.

---

## 1. Exact Commands to Run on Your Machine

From the repository root:

```bash
cd packguard_flutter
flutter pub get
flutter analyze
flutter test
flutter build apk --debug
```

To point a real device or debug APK at a specific backend URL (instead of the Android emulator default `http://10.0.2.2:8000/api/v1`):

```bash
flutter run --dart-define=API_BASE_URL=http://<YOUR_LAN_IP_OR_HOST>:8000/api/v1
```

---

## 2. Riskiest Files to Check First

Inspect and test these files in priority order during `flutter analyze` and on-device testing:

### Priority 1 — FCM Push Notifications & Initialization
1. **[packguard_flutter/lib/core/notifications/notification_service.dart](packguard_flutter/lib/core/notifications/notification_service.dart)**
   - Registers device FCM token via `POST /v1/devices/fcm` (`approvalsRepositoryProvider.registerFcmToken`), listens to foreground `approval_request` pushes, and opens `showApprovalSheet(context, approvalId: ...)`.
   - **Check:** Verify `context.mounted` safety before `showApprovalSheet` / `ScaffoldMessenger.of(context)` after cold-start `getInitialMessage()`, and verify real Firebase Messaging works once real `google-services.json` is placed locally.
2. **[packguard_flutter/lib/main.dart](packguard_flutter/lib/main.dart)** & **[packguard_flutter/android/app/google-services.json](packguard_flutter/android/app/google-services.json)**
   - Repo currently holds a dummy placeholder `google-services.json` (`packguard-demo`). Replace it locally (do **not** commit real credentials if private) with your Firebase Console Android config when testing live FCM.

### Priority 2 — `local_auth` Biometric & PIN Gate
3. **[packguard_flutter/android/app/src/main/kotlin/com/packguard/packguard/MainActivity.kt](packguard_flutter/android/app/src/main/kotlin/com/packguard/packguard/MainActivity.kt)**
   - Changed from `FlutterActivity` to `FlutterFragmentActivity` (mandatory for Android `local_auth` biometric prompt). Verify Kotlin compilation under Android Gradle plugin / `compileSdk 34`.
4. **[packguard_flutter/lib/features/sessions/application/sessions_providers.dart](packguard_flutter/lib/features/sessions/application/sessions_providers.dart)** & **[packguard_flutter/lib/features/approvals/application/approvals_providers.dart](packguard_flutter/lib/features/approvals/application/approvals_providers.dart)**
   - Calls `LocalAuthentication().authenticate(localizedReason: ..., options: AuthenticationOptions(biometricOnly: false, stickyAuth: true))`.
   - **Check:** Confirm `local_auth: ^2.3.0` API compatibility in `pubspec.yaml` (`AuthenticationOptions` parameters) and verify behavior on an Android emulator that has a screen lock/PIN enrolled.

### Priority 3 — Polling Timers, Riverpod State & Route Wiring
5. **[packguard_flutter/lib/features/sessions/presentation/widgets/session_control_card.dart](packguard_flutter/lib/features/sessions/presentation/widgets/session_control_card.dart)** & **[packguard_flutter/lib/features/approvals/presentation/widgets/approval_sheet.dart](packguard_flutter/lib/features/approvals/presentation/widgets/approval_sheet.dart)**
   - Uses 1-second `Timer.periodic` for live countdown rendering (`HH:MM:SS` / `M:SS`) and custom canvas `_RiskGaugePainter`. Verify timer disposal (`mounted` checks) and layout overflow on smaller phone viewports.
6. **[packguard_flutter/lib/features/policy/presentation/policy_screen.dart](packguard_flutter/lib/features/policy/presentation/policy_screen.dart)** & **[packguard_flutter/lib/features/history/presentation/scan_history_screen.dart](packguard_flutter/lib/features/history/presentation/scan_history_screen.dart)**
   - Verify `SegmentedButton<bool>`, `auditEntriesProvider` filter updates, and `DateFormat` import in `scan_history_screen.dart`.
7. **[packguard_flutter/lib/core/routing/app_router.dart](packguard_flutter/lib/core/routing/app_router.dart)**
   - Verify `/policy` route registration and settings navigation.

### Priority 4 — Android Manifest, Permissions & Cleartext Traffic
8. **[packguard_flutter/android/app/src/main/AndroidManifest.xml](packguard_flutter/android/app/src/main/AndroidManifest.xml)**
   - Contains `INTERNET`, `POST_NOTIFICATIONS`, `USE_BIOMETRIC`, and `android:usesCleartextTraffic="true"` (for local HTTP dev against `10.0.2.2:8000`).
   - **Action for Production:** Set `android:usesCleartextTraffic="false"` (or use a release-only manifest/network security config) when pointing to an HTTPS Cloud Run / Render URL.
9. **[packguard_flutter/android/app/build.gradle](packguard_flutter/android/app/build.gradle)**
   - Verify `minSdkVersion 23`, `com.google.gms.google-services`, and release `signingConfig` before building a release bundle.
