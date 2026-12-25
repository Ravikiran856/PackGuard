# PackGuard Mobile (Android)

> **AI-Driven Open-Source Package Risk Scanner & Supply-Chain Visualization Client**

PackGuard Mobile is an analyst-grade Android application built with Flutter for identifying malicious PyPI packages, detecting supply-chain vulnerabilities, and exploring recursive dependency trees. Designed to pair seamlessly with the [PackGuard FastAPI Backend](../packguard_backend/), it features a high-contrast dark cybersecurity aesthetic (`#0D1117` GitHub void background with electric neon risk indicators).

---

## Table of Contents

- [Key Features](#key-features)
- [Architecture & Tech Stack](#architecture--tech-stack)
- [Project Directory Structure](#project-directory-structure)
- [Design System & Theme Tokens](#design-system--theme-tokens)
- [Setup & Getting Started](#setup--getting-started)
  - [Prerequisites](#prerequisites)
  - [API Endpoint Configuration](#api-endpoint-configuration)
  - [Firebase & Auth Configuration](#firebase--auth-configuration)
  - [Run the App](#run-the-app)
- [Screen Walkthrough & Navigation](#screen-walkthrough--navigation)
- [Testing & Quality Assurance](#testing--quality-assurance)

---

## Key Features

- **Cybersecurity Analytics Dashboard:**
  - Real-time scan statistics (Total Scans, Safe, Suspicious, High Risk detections).
  - Historical risk distribution trends visualized via interactive `fl_chart` curves.
  - Recent scan logs with one-tap rerun and immediate drill-down.

- **Multi-Modal Package Ingestion:**
  - **Single PyPI Package Scan:** Dynamic search with real-time PyPI package name autocomplete.
  - **Batch Requirements File:** Upload `requirements.txt` via native Android file picker to audit complex dependency sets in parallel.
  - **Binary Archive Analysis:** Direct upload and static inspection of Python wheel (`.whl`), zip (`.zip`), and tarball archives.

- **Real-Time Live Scan Pipeline:**
  - Animated multi-stage diagnostic pipeline tracking PyPI metadata extraction, AST static code analysis, Random Forest risk scoring, and CVE queries.
  - Concurrent background processing synced with the backend API response.

- **Comprehensive Security Results:**
  - Custom canvas **Risk Gauge** speedometer interpolating package threat levels (0–100 score).
  - Categorical risk triage badges (`Safe`, `Suspicious`, `High Risk`).
  - Expandable vulnerability breakdown cards detailing AST findings (e.g., suspicious `exec`/`eval`, network reverse shells, base64 obfuscation).
  - One-tap PDF security report generation and native Android share sheet export (`share_plus`).

- **Interactive Recursive Dependency Graph:**
  - Algorithmic BFS hierarchy layer assignment (Root $\rightarrow$ Direct $\rightarrow$ Transitive dependencies up to depth 3).
  - Interactive 2D canvas with pan, pinch-to-zoom (`InteractiveViewer`), and custom Bezier edge rendering.
  - In-degree, degree centrality, and blast-radius indicators per dependency node.
  - Modal bottom sheet displaying granular risk details and 1-tap scanning of nested dependencies.

- **Scan History with Offline Resilience:**
  - Infinite-scrolling historical scan log with server-side cursor pagination.
  - Reactive risk-level filtering (`All`, `Safe`, `Suspicious`, `High Risk`).
  - Automatic fallback to local `SharedPreferences` cache when offline.

- **Authentication & Notifications:**
  - Dual-mode authentication: Firebase Auth (Email/Password + Google Sign-In) with fallback to local **Dev Auth Bypass** (`dev:<uid>:<email>`).
  - Firebase Cloud Messaging (FCM) integration for background re-scan notifications and risk drift alerts.

---

## Architecture & Tech Stack

| Layer | Technology | Purpose |
|---|---|---|
| **Framework** | Flutter 3.x (Dart 3.3+) | Cross-platform mobile development (Target: Android) |
| **State Management** | `flutter_riverpod` (^2.5.1) | Reactive, compile-safe state with `Notifier` and `AsyncNotifier` |
| **Navigation & Routing** | `go_router` (^14.2.0) | Declarative routing with `StatefulShellRoute.indexedStack` persistent bottom bar |
| **Networking** | `dio` (^5.4.3) | HTTP client with automatic `Bearer` token injection and timeout guards |
| **Authentication** | `firebase_auth`, `google_sign_in` | Cloud authentication with local dev bypass fallback |
| **Push Notifications** | `firebase_messaging` | Push alerts for package security drift and background rescans |
| **Offline Persistence** | `hive`, `shared_preferences` | Local caching of scan history and user settings |
| **Data Visualization** | `fl_chart` (^0.68.0) | Interactive security charts and risk trend visualization |
| **File Management** | `file_picker`, `path_provider`, `share_plus` | Uploading requirements/archives and exporting PDF reports |

---

## Project Directory Structure

```text
packguard_flutter/
├── android/                        # Native Android configuration
│   ├── app/
│   │   ├── google-services.json    # Firebase service configuration
│   │   └── src/main/AndroidManifest.xml
│   └── build.gradle
├── assets/                         # Static assets (animations, icons, images)
├── lib/
│   ├── main.dart                   # Application entry point with ProviderScope
│   ├── app.dart                    # MaterialApp.router configuration & theme bindings
│   ├── core/
│   │   ├── constants/              # API endpoints and application constants
│   │   ├── network/                # Dio client, interceptors, and ApiResult wrapper
│   │   ├── notifications/          # FCM and local notification services
│   │   ├── routing/                # GoRouter setup with auth guard & shell routes
│   │   ├── session/                # Authenticated session and token providers
│   │   ├── theme/                  # Dark cybersecurity colors, typography, and themes
│   │   └── widgets/                # Reusable UI (buttons, text fields, risk badges, loaders)
│   ├── features/
│   │   ├── auth/                   # Login, signup, and authentication repositories
│   │   ├── dashboard/              # Metrics overview and risk trend chart
│   │   ├── graph/                  # Recursive dependency graph canvas and node details
│   │   ├── history/                # Paginated scan history with offline caching
│   │   ├── onboarding/             # Splash screen and session check
│   │   ├── results/                # Risk gauge, vulnerability breakdown, PDF report export
│   │   ├── scan/                   # Package search, file upload, and live scan progress
│   │   ├── settings/               # Analyst profile, push notification toggles, sign-out
│   │   └── shell/                  # MainShell scaffold with 4-tab bottom navigation
│   └── shared_models/              # Universal domain models (e.g., RiskLevel)
└── pubspec.yaml                    # Flutter project dependencies and metadata
```

---

## Design System & Theme Tokens

PackGuard features an analyst-grade dark cybersecurity design palette:

| Token | Hex | Role |
|---|---|---|
| **Background** | `#0D1117` | Deep GitHub-style void background |
| **Surface** | `#161B22` | Card, container, and dialog background |
| **Surface Elevated** | `#1F2630` | Modals and elevated sheets |
| **Border** | `#30363D` | Subtle dividers and card outlines |
| **Safe (Low Risk)** | `#00FF9C` | Electric neon green for verified safe packages |
| **Suspicious** | `#FFB020` | Vibrant amber for medium-risk anomalies |
| **High Risk** | `#FF4757` | Vivid alert red for severe vulnerabilities and malware |
| **Text Primary** | `#E6EDF3` | High-contrast readable typography |

---

## Setup & Getting Started

### Prerequisites

1. **Flutter SDK:** Version `3.3.0` or higher installed ([flutter.dev](https://flutter.dev)).
2. **Android SDK:** Android Studio with an Android 10+ (API level 29+) emulator or connected physical device.
3. **PackGuard Backend:** The FastAPI backend running on port `8000`.

### API Endpoint Configuration

The API base URL is defined in `lib/core/constants/api_endpoints.dart`:
- **Android Emulator:** `http://10.0.2.2:8000/api/v1` (default emulator loopback alias)
- **Physical Device:** Point to your host workstation's local IP (e.g., `http://192.168.1.100:8000/api/v1`).

To pass a custom backend URL at run time without modifying source code:
```bash
flutter run --dart-define=API_BASE_URL=http://<YOUR_LOCAL_IP>:8000/api/v1
```

### Firebase & Auth Configuration

1. **Production Mode (Firebase):**
   - Place your `google-services.json` file inside `android/app/`.
   - Enable **Email/Password** and **Google Sign-In** inside your Firebase project console.
2. **Development Mode (Dev Auth Bypass):**
   - If Firebase credentials are not supplied, the app automatically supports dev bypass authentication matching the backend `ALLOW_DEV_AUTH_BYPASS=true` configuration.
   - Simply log in using any credentials; the app injects `dev:<uid>:<email>` bearer tokens.

### Run the App

1. Ensure the PackGuard backend is active:
   ```bash
   cd ../packguard_backend
   uvicorn main:app --reload --port 8000
   ```

2. Install dependencies and start the mobile application:
   ```bash
   cd packguard_flutter
   flutter pub get
   flutter run
   ```

3. To assemble a standalone release APK:
   ```bash
   flutter build apk --release
   ```
   The generated APK will be at `build/app/outputs/flutter-apk/app-release.apk`.

---

## Screen Walkthrough & Navigation

```mermaid
flowchart TD
    Splash["/splash (Splash Screen)"] --> AuthCheck{Authenticated?}
    AuthCheck -- No --> Login["/login (Login / Dev Bypass)"]
    Login <--> Signup["/signup (Create Account)"]
    AuthCheck -- Yes --> Shell["Main Shell (Persistent Bottom Nav)"]
    Login --> Shell

    subgraph BottomNavTabs ["Persistent Bottom Navigation"]
        Shell --> Dashboard["/dashboard (Analytics & Trends)"]
        Shell --> ScanInput["/scan (Package & File Ingestion)"]
        Shell --> History["/history (Paginated History)"]
        Shell --> Settings["/settings (Analyst Profile & Config)"]
    end

    ScanInput --> Progress["/scan/progress (Live Pipeline Simulation)"]
    Progress --> Results["/scan/results (Risk Gauge & Report Export)"]
    Results --> Graph["/scan/graph/:packageName (Interactive Dependency Tree)"]
    History --> Results
```

---

## Testing & Quality Assurance

Run Flutter unit and widget tests:

```bash
flutter test
```

Analyze code for style and lints:

```bash
flutter analyze
```
