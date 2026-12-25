# PackGuard

> **AI-Driven PyPI Package Risk Scanner & Laptop-to-Phone Install Gate (Phases 1–3)**

PackGuard protects developers and engineering teams from malicious PyPI packages, dependency confusion, typosquatting, slopsquatting, and supply-chain compromises. Every `pip install` or `python -m pip install` on a linked workstation is gated through a time-boxed phone session, cryptographic Ed25519 request authentication, a local PEP 503 PyPI proxy, static AST + Random Forest ML + OSV.dev inspection, and interactive biometric approvals.

---

## Table of Contents

1. [Architecture Overview](#architecture-overview)
2. [Complete Repository Structure](#complete-repository-structure)
3. [Backend API Reference](#backend-api-reference)
4. [Laptop Agent CLI Reference](#laptop-agent-cli-reference)
5. [Flutter Mobile App Screens & Routes](#flutter-mobile-app-screens--routes)
6. [Environment Variables & Runtime Profiles](#environment-variables--runtime-profiles)
7. [Setup & Quickstart Guides](#setup--quickstart-guides)
8. [Security Controls & Threat Model](#security-controls--threat-model)
9. [Testing, Evaluation & Verification Status](#testing-evaluation--verification-status)
10. [Documentation Index](#documentation-index)

---

## Architecture Overview

```mermaid
flowchart LR
    subgraph Laptop ["Developer Workstation"]
        PipCLI["pip install / python -m pip"] --> Shim["PackGuard Shim (pip_shim.py)"]
        PipCLI -->|"via pip.ini / pip.conf"| Proxy["Local PEP 503 Proxy (127.0.0.1:8765)"]
        Shim <-->|"Shared decision cache (no double-scan)"| Proxy
        Shim -->|Dry-run resolution| Tree["Names + Versions + SHA-256"]
        Keychain["OS Keychain (Ed25519 Private Key + Session JWT Cache)"] -.->|"Signs body + timestamp + nonce"| Shim
        Keychain -.-> Proxy
    end

    subgraph Backend ["PackGuard Backend (FastAPI)"]
        Tree -->|"POST /v1/decisions/batch"| AuthVerify["Ed25519 Signature & Nonce Replay Guard"]
        AuthVerify --> SessCheck{"SESSION_REQUIRED?\nActive session?"}
        SessCheck -->|No| Reject403["403 SESSION_REQUIRED / Proxy 503"]
        SessCheck -->|Yes| PolicyLoad["Load User Policy (/v1/policy)"]
        PolicyLoad --> Engine["AST + Random Forest + Typosquat + OSV.dev"]
        Engine --> Verdict{"Decision Engine\n(strict | approval)"}
        Verdict -->|"< threshold"| Allow["ALLOW"]
        Verdict -->|"threshold..59 (approval mode)"| Pending["PENDING_APPROVAL + FCM Push"]
        Verdict -->|">= 60 / MAL-* / typosquat / hash mismatch"| Block["BLOCK (Never Approvable)"]
        Pending -->|SSE /v1/agent/events: decision_ready| Shim
        Pending --> AuditLog["Append-only audit_log"]
        Allow --> AuditLog
        Block --> AuditLog
    end

    subgraph Mobile ["Phone App (Flutter) & Web UI"]
        PhoneSession["Session Toggle + Biometric/PIN + Kill Switch"] -->|"POST/DELETE /v1/sessions"| Backend
        FCM["FCM Notification"] --> ApprovalSheet["Approval Sheet (Gauge + Findings + Biometric)"]
        ApprovalSheet -->|"POST /v1/approvals/{id}"| Backend
        PolicyUI["Policy Screen (Slider, Mode, Allow/Deny Lists)"] -->|"GET/PUT /v1/policy"| Backend
        HistoryUI["Audit History (Laptop, Package, Verdict Filters)"] -->|"GET /v1/audit"| Backend
    end
```

Devices never communicate directly; the laptop agent and phone app authenticate independently to the backend, and the laptop agent only sends package names, versions, and file SHA-256 digests.

---

## Complete Repository Structure

### Root Files & Directories
- **[packguard_backend/](file:///c:/Users/Admin/OneDrive/Desktop/packguard/packguard_backend/):** FastAPI backend (`main.py`), ML model (`ml/train_model.py`, `ml/artifacts/risk_random_forest.pkl`), static analysis & typosquat/slopsquat engines, OSV.dev CVE/malware lookup, Firebase/in-memory store, Dockerfile, and 100-test `pytest` suite.
- **[packguard_agent/](file:///c:/Users/Admin/OneDrive/Desktop/packguard/packguard_agent/):** Installable Python CLI (`packguard`, `pip-shim`, `packguard-pip`), `pip` wrapper, Ed25519 request signer (`signing.py`), offline-capable session JWT verifier (`jwt_verify.py`, `session.py`), approval countdown waiter (`approval.py`), shared decision cache (`decision_cache.py`), localhost PEP 503 PyPI proxy (`proxy.py`), PyInstaller build (`dist/packguard.exe`), and 22-test `pytest` suite.
- **[packguard_flutter/](file:///c:/Users/Admin/OneDrive/Desktop/packguard/packguard_flutter/):** Cross-platform Flutter mobile app (Android APK verified) with Riverpod state management, `go_router` navigation, Firebase Auth + Google Sign-In, FCM push notifications, `local_auth` biometric/PIN gates, interactive risk gauge, and dependency graph visualization.
- **[packguard_web.html](file:///c:/Users/Admin/OneDrive/Desktop/packguard/packguard_web.html):** Dark-mode web UI for manual package scans and monitoring laptop install feeds.
- **[evaluation/](file:///c:/Users/Admin/OneDrive/Desktop/packguard/evaluation/):** Reproducible static-only benchmark harness ([run.py](file:///c:/Users/Admin/OneDrive/Desktop/packguard/evaluation/run.py), [datasets.py](file:///c:/Users/Admin/OneDrive/Desktop/packguard/evaluation/datasets.py), [report.md](file:///c:/Users/Admin/OneDrive/Desktop/packguard/evaluation/report.md), `results.csv`).
- **[scripts/](file:///c:/Users/Admin/OneDrive/Desktop/packguard/scripts/):** Operational utilities — [set_profile.py](file:///c:/Users/Admin/OneDrive/Desktop/packguard/scripts/set_profile.py) (`dev` / `secure` profile switcher), [prewarm.py](file:///c:/Users/Admin/OneDrive/Desktop/packguard/scripts/prewarm.py) (cache pre-warming), and [benchmark_perf.py](file:///c:/Users/Admin/OneDrive/Desktop/packguard/scripts/benchmark_perf.py) (cold vs. cached scan benchmark).
- **[.github/workflows/build-apk.yml](file:///c:/Users/Admin/OneDrive/Desktop/packguard/.github/workflows/build-apk.yml):** GitHub Actions CI workflow for building the Android APK.
- **[demo_install_gate.py](file:///c:/Users/Admin/OneDrive/Desktop/packguard/demo_install_gate.py)** & **[demo_phase2.py](file:///c:/Users/Admin/OneDrive/Desktop/packguard/demo_phase2.py):** End-to-end automated Phase 1 and Phase 2 demonstration scripts.
- **[calibrate.py](file:///c:/Users/Admin/OneDrive/Desktop/packguard/calibrate.py)** & **[risk_rank.py](file:///c:/Users/Admin/OneDrive/Desktop/packguard/risk_rank.py):** False-positive calibration and risk-ranking scripts.
- **[docker-compose.yml](file:///c:/Users/Admin/OneDrive/Desktop/packguard/docker-compose.yml)** & **[firestore.rules](file:///c:/Users/Admin/OneDrive/Desktop/packguard/firestore.rules):** Container orchestration and Firestore security rules.

---

## Backend API Reference

Routes are registered in [router.py](file:///c:/Users/Admin/OneDrive/Desktop/packguard/packguard_backend/app/api/v1/router.py) and mounted under `/v1` (and `/api/v1` when `API_V1_PREFIX=/api/v1`):

| Module | Prefix / Purpose |
| :--- | :--- |
| `health` | `/v1/health`, `/v1/ready` — Liveness & Firestore readiness checks |
| `auth` | `/v1/auth/*` — Firebase ID token verification (or `dev:<uid>:<email>` when `ALLOW_DEV_AUTH_BYPASS=true`) |
| `packages` | `/v1/packages/*` — Package metadata lookup & autocomplete |
| `scans` | `/v1/scans/*` — Manual package & `requirements.txt` scanning, rescan checks, history |
| `graph` | `/v1/graph/*` — Dependency tree & graph centrality analysis |
| `link` | `/v1/link/start`, `/v1/link/confirm`, `/v1/link/poll` — 6-digit laptop linking & Ed25519 key registration |
| `agents` | `/v1/agents/*` — Linked workstation management & revocation |
| `sessions` | `/v1/sessions`, `/v1/sessions/current`, `DELETE /v1/sessions` — Time-boxed EdDSA session JWTs & Kill Switch |
| `agent_events` | `/v1/agent/events` — SSE / long-poll stream (`decision_ready`, `session_ended`) |
| `approvals` | `/v1/approvals`, `/v1/approvals/{id}/decide`, `/v1/devices/fcm` — Phone approval queue & FCM registration |
| `policy` | `GET/PUT /v1/policy` — Per-user threshold, `strict`/`approval` mode, fail mode, allowlist & denylist |
| `audit` | `GET /v1/audit` — Immutable append-only security audit log |
| `decisions` | `POST /v1/decisions/batch` — Pre-install batch evaluation gate for `pip_shim` and `LocalPyPIProxy` |
| `installs` | `/v1/installs/*` — Install history & per-install finding details |

---

## Laptop Agent CLI Reference

Entry point defined in [pyproject.toml](file:///c:/Users/Admin/OneDrive/Desktop/packguard/packguard_agent/pyproject.toml): `packguard` (`packguard_agent.cli:main`), `pip-shim`, `packguard-pip` (`packguard_agent.pip_shim:main`).

| Command | Description |
| :--- | :--- |
| `packguard login` | Generates an Ed25519 keypair in OS keychain, displays a 6-digit code (`XXX-XXX`), and polls until linked |
| `packguard logout` | Removes linked credentials from the local keychain |
| `packguard status` | Shows backend URL, linked account, active session status, and remaining session time |
| `packguard install-shim [--proxy --port 8765]` | Installs `~/.packguard/bin` `pip` wrapper shim and optionally configures `pip.ini`/`pip.conf` (backing up originals) |
| `packguard uninstall-shim` | Removes the `pip` shim and restores original `pip.ini`/`pip.conf` |
| `packguard proxy start \| status \| stop` | Manages the localhost-only (`127.0.0.1`) PEP 503 PyPI proxy |
| `packguard pip <args>` | Runs `pip` directly through the PackGuard security gate |
| `packguard config` | Configures backend API URL and local agent settings |

---

## Flutter Mobile App Screens & Routes

Defined in [app_router.dart](file:///c:/Users/Admin/OneDrive/Desktop/packguard/packguard_flutter/lib/core/routing/app_router.dart):

| Route | Screen | Purpose |
| :--- | :--- | :--- |
| `/splash` | `SplashScreen` | Branded boot screen; restores session & routes to `/dashboard` or `/login` |
| `/login`, `/signup` | `LoginScreen`, `SignupScreen` | Firebase email/password & Google Sign-In |
| `/dashboard` | `DashboardScreen` | Home overview, risk trends, recent scans, active session control & kill switch |
| `/scan` | `ScanInputScreen` | Package name autocomplete & `requirements.txt` upload |
| `/scan/progress` | `LiveScanProgressScreen` | Live scan progress |
| `/scan/results` | `ResultsScreen` | Risk gauge, expandable AST/CVE findings, reasons |
| `/scan/graph/:packageName` | `DependencyGraphScreen` | Interactive dependency & centrality graph |
| `/devices` | `DevicesScreen` | Linked laptops & 6-digit **Add laptop** linking dialog |
| `/policy` | `PolicyScreen` | Risk threshold slider, approval mode toggle, allowlist/denylist editor |
| `/installs/:installId` | `InstallDetailScreen` | Per-install package verdicts & findings |
| `/history` | `ScanHistoryScreen` | Filterable scan & audit history |
| `/settings` | `SettingsScreen` | Account, theme, notifications & security preferences |

---

## Environment Variables & Runtime Profiles

### Backend Settings (`packguard_backend/app/core/config.py`)

| Variable | Default | Description |
| :--- | :--- | :--- |
| `ENVIRONMENT` | `development` | `development` or `production` (enforces strict CORS, disables dev auth bypass, requires secret) |
| `API_V1_PREFIX` | `/api/v1` | Secondary mount prefix (API is always mounted at `/v1` as well) |
| `ALLOW_DEV_AUTH_BYPASS` | `false` | Enables `Bearer dev:<uid>:<email>` in development when Firebase credentials are absent |
| `SESSION_REQUIRED` | `false` | Set `true` to reject `/v1/decisions/batch` (`403 SESSION_REQUIRED`) without an active phone session |
| `SESSION_MAX_DURATION_SECONDS` | `28800` | Maximum allowed session duration (`8h`) |
| `SESSION_JWT_SECRET` | `None` | Required when `SESSION_REQUIRED=true` or `ENVIRONMENT=production` (>= 32 high-entropy chars) |
| `POLICY_MODE` | `strict` | `strict` blocks `>= threshold`; `approval` routes `threshold..59` (no hard rules) to phone approval |
| `INSTALL_GATE_THRESHOLD` | `20.0` | Risk score threshold (`0–100`) |
| `APPROVAL_TIMEOUT_SECONDS` | `120` | Seconds before an unanswered phone approval defaults to `DENY` |
| `FAIL_MODE` | `closed` | `closed` blocks on scan/network errors; `open` permits on transient errors |
| `ALLOW_BEARER_AGENT_FALLBACK` | `true` | Set `false` to require Ed25519 request signatures and disable Bearer-only fallback |
| `REQUEST_SIGNATURE_MAX_SKEW_SECONDS` | `300` | Allowed clock skew window for signed agent requests |
| `SCAN_ITEM_TIMEOUT_SECONDS` | `90.0` | Per-package scan timeout |
| `PYPI_TIMEOUT_SECONDS` / `OSV_TIMEOUT_SECONDS` | `30.0` / `8.0` | Upstream PyPI and OSV.dev HTTP timeouts |
| `CORS_ALLOWED_ORIGINS` | `http://localhost:3000,http://127.0.0.1:8000` | Comma-separated allowed origins (wildcard `*` rejected in `production`) |
| `MAX_REQUEST_BODY_BYTES` | `2097152` | Request size cap (`2 MiB`, returns HTTP `413`) |

### Agent Variables
- `PACKGUARD_API_URL`: Backend base URL (default `http://127.0.0.1:8000`)
- `PACKGUARD_SESSION_REQUIRED`: Agent-side fail-closed session enforcement (`false` by default)
- `PACKGUARD_PROXY_PORT`: Localhost-only (`127.0.0.1`) port for `packguard proxy` (default `8765`)
- `PACKGUARD_PYPI_SIMPLE_URL`: Upstream PEP 503 index (default `https://pypi.org/simple`)
- `PACKGUARD_DECISION_TIMEOUT`: Decision request timeout in seconds (default `120`)

### Switching Profiles (`dev` vs `secure`)
Use [scripts/set_profile.py](file:///c:/Users/Admin/OneDrive/Desktop/packguard/scripts/set_profile.py):

| Profile | `SESSION_REQUIRED` | `POLICY_MODE` | `ALLOW_BEARER_AGENT_FALLBACK` | `ALLOW_DEV_AUTH_BYPASS` |
| :--- | :---: | :---: | :---: | :---: |
| **`dev`** | `false` | `strict` | `true` | `true` |
| **`secure`** | `true` | `approval` | `false` | `false` |

```powershell
python scripts/set_profile.py dev
python scripts/set_profile.py secure
```

Generate `SESSION_JWT_SECRET` locally before using `secure` / `SESSION_REQUIRED=true`:
```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```
Paste the output only into your local `packguard_backend/.env` — **never commit `.env`, `google-services.json`, `key.properties`, or keystores**.

---

## Setup & Quickstart Guides

### 1. Backend (`packguard_backend`)
```powershell
cd packguard_backend
pip install -r requirements.txt
copy .env.example .env
# Optional first-time ML retrain: python ml/train_model.py
python -m uvicorn main:app --host 0.0.0.0 --port 8000
```

### 2. Laptop Agent (`packguard_agent`)
```powershell
cd packguard_agent
pip install -e .          # or: pipx install ./packguard_agent
packguard login           # Displays 6-digit code (XXX-XXX) & polls backend
packguard status          # Shows linked account, backend URL, and session status
packguard install-shim --proxy --port 8765
packguard proxy start
```
Prebuilt Windows binary & distributions are in `packguard_agent/dist/` (`packguard.exe`, `packguard_agent-1.0.0-py3-none-any.whl`, `packguard_agent-1.0.0.tar.gz`).

### 3. Flutter Mobile App (`packguard_flutter`)
- Place `google-services.json` in `packguard_flutter/android/app/`.
- Verified toolchain on Windows: **Flutter `3.50.2`** (installed outside OneDrive at `C:\src\flutter`), **OpenJDK 17** (`flutter config --jdk-dir=...`), **Gradle `9.5.0`**, **AGP `9.3.1`**, **Kotlin `2.4.20`**, **Android `compileSdk 36`**, **NDK `28.2.13676358`**.
```powershell
cd packguard_flutter
flutter pub get
flutter analyze
flutter test
flutter build apk --debug
# Output: build\app\outputs\flutter-apk\app-debug.apk
```

### 4. Web UI
Open [packguard_web.html](file:///c:/Users/Admin/OneDrive/Desktop/packguard/packguard_web.html) while the backend is running on port `8000`.

---

## Security Controls & Threat Model

- **Hard Security Rules (Never Approvable -> `BLOCK`):**
  1. SHA-256 hash mismatch between expected index digest and downloaded PyPI artifact.
  2. OSV.dev malware advisory (`MAL-*` in vulnerability ID or aliases).
  3. Typosquatting targeting top popular PyPI packages.
  4. High-risk ML/static score `>= 60.0` or user policy denylist match.
- **Interactive Approval Band (`threshold <= score < 60`, `approval` mode):**
  - Sends FCM push notification (`POST /v1/devices/fcm`), pauses `pip` with a 2-minute countdown (`APPROVAL_TIMEOUT_SECONDS=120`), and requires biometric verification on the phone. Approvals are scoped strictly to `(uid, name==version+sha256)`. Unanswered requests default to `DENY`.
- **Cryptographic & Transport Hardening:**
  - Ed25519 request signatures (`X-PackGuard-Key-Id`, `Timestamp`, `Nonce`, `Signature`) with nonce replay protection and timestamp skew window (`300s`).
  - Archive extraction safety guards against Zip Slip, symlinks, nested archive depth, decompression bombs, and oversized files (`MAX_FILE_MB=50`).
  - Request body size limit (`2 MiB` -> HTTP `413`), per-IP/user rate limiting (`slowapi`), and log redaction for tokens/secrets.
- **Enterprise Note:** No static + ML scanner guarantees 100% detection of novel attacks, and local root/admin users can bypass user-space shims. For teams, pair PackGuard with read-only managed `pip` configuration and egress firewall rules routing PyPI traffic through a centralized proxy.

---

## Testing, Evaluation & Verification Status

### Automated Test Suites & Verified Runs
- **Backend (`packguard_backend`):** `python -m pytest -v` -> **100/100 passed**
- **Laptop Agent (`packguard_agent`):** `python -m pytest -v` -> **22/22 passed**
- **Phase 2 Demo (`demo_phase2.py`):** `python demo_phase2.py` -> **7/7 steps passed** (session gate, ALLOW, PENDING_APPROVAL -> biometric approve, BLOCK `MAL-*`, Kill Switch, real `pip install` via proxy, 7 audit log events)
- **Flutter (`packguard_flutter`):** `flutter analyze` -> **0 errors**; `flutter test` -> **1/1 passed**; `flutter build apk --debug` -> **`app-debug.apk` built**
- **Agent Packaging:** Built `packguard_agent-1.0.0.tar.gz`, `packguard_agent-1.0.0-py3-none-any.whl`, and `packguard.exe` (`packguard.exe --help` verified)
- **Live End-to-End Verification:** Verified live `uvicorn` (`ENVIRONMENT=development`, `SESSION_REQUIRED=false`), Ed25519 device linking, `PackGuardProxyServer` blocking `six` (`HTTP 403`), `PUT /v1/policy` allowlisting `idna`, and real `pip install idna` from PyPI.
- **Dependency Audit (`pip-audit`):** Audited global Python 3.13 environment (`certifi 2026.7.22`, `pillow 12.3.0`, `pip 26.0.1`, plus unrelated global `django`/`sqlparse` reported advisories; `packguard-agent 1.0.0` skipped as local package).

### Static Detection Evaluation (`python -m evaluation.run`)
Generates [evaluation/report.md](file:///c:/Users/Admin/OneDrive/Desktop/packguard/evaluation/report.md) and [evaluation/results.csv](file:///c:/Users/Admin/OneDrive/Desktop/packguard/evaluation/results.csv) across **105 Benign PyPI + 47 Malicious** packages (9 Windows archive skips):

| Threshold | TP | FP | TN | FN | Precision | Recall | FPR | F1 |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **20 (current)** | 47 | 94 | 11 | 0 | 33.3% | 100.0% | 89.5% | 0.5000 |
| **35 (max F1)** | 42 | 49 | 56 | 5 | 46.2% | 89.4% | 46.7% | 0.6087 |
| 55 | 18 | 7 | 98 | 29 | 72.0% | 38.3% | 6.7% | 0.5000 |
| 70 | 17 | 1 | 104 | 30 | 94.4% | 36.2% | 0.9% | 0.5231 |

> **Train/Test Note:** `risk_random_forest.pkl` in [train_model.py](file:///c:/Users/Admin/OneDrive/Desktop/packguard/packguard_backend/ml/train_model.py) was trained on a 50-row synthetic distribution (`generate_synthetic_dataset(n_rows=50)`), so there is zero train/test leakage with the real PyPI/DataDog evaluation set, though the synthetic `safe` distribution causes popular libraries with docs URLs or `setup.py` hooks to score `>= 20.0`.

---

## Documentation Index

- **Security & Threat Model:** [SECURITY.md](file:///c:/Users/Admin/OneDrive/Desktop/packguard/SECURITY.md), [firestore.rules](file:///c:/Users/Admin/OneDrive/Desktop/packguard/firestore.rules), [FIRESTORE_RULES_TEST_PLAN.md](file:///c:/Users/Admin/OneDrive/Desktop/packguard/FIRESTORE_RULES_TEST_PLAN.md)
- **Hosting & Deployment:** [HOSTING.md](file:///c:/Users/Admin/OneDrive/Desktop/packguard/HOSTING.md), [Dockerfile](file:///c:/Users/Admin/OneDrive/Desktop/packguard/packguard_backend/Dockerfile), [docker-compose.yml](file:///c:/Users/Admin/OneDrive/Desktop/packguard/docker-compose.yml), [.env.production.example](file:///c:/Users/Admin/OneDrive/Desktop/packguard/packguard_backend/.env.production.example)
- **Agent & Mobile Release:** [packguard_agent/README.md](file:///c:/Users/Admin/OneDrive/Desktop/packguard/packguard_agent/README.md), [FLUTTER_CHECKLIST.md](file:///c:/Users/Admin/OneDrive/Desktop/packguard/FLUTTER_CHECKLIST.md), [FLUTTER_RELEASE.md](file:///c:/Users/Admin/OneDrive/Desktop/packguard/FLUTTER_RELEASE.md)
- **Performance & Evaluation:** [evaluation/report.md](file:///c:/Users/Admin/OneDrive/Desktop/packguard/evaluation/report.md), [scripts/prewarm.py](file:///c:/Users/Admin/OneDrive/Desktop/packguard/scripts/prewarm.py), [scripts/benchmark_perf.py](file:///c:/Users/Admin/OneDrive/Desktop/packguard/scripts/benchmark_perf.py)
