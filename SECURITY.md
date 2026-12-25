# PackGuard Security Policy & Threat Model

## 1. Threat Model

### Assets Protected
- **Developer workstations:** Prevent execution of malicious `setup.py` / wheel code during `pip install`.
- **User accounts & device credentials:** Firebase Auth ID tokens, Ed25519 agent keys, `pg_live_*` agent tokens, and short-lived `session_jwt` tokens.
- **Policy & audit integrity:** Per-user policy (`threshold`, `mode`, `allowlist`, `denylist`), mobile approval records, and immutable audit logs.

### Trust Boundaries
1. **Untrusted PyPI / sdist / wheel archives** -> Downloaded into isolated temp directories (`archive_safety.py`), never executed or imported on the backend, and scanned statically with zip-slip, symlink, bomb, size, file-count, depth, and timeout limits.
2. **Developer laptop (`packguard_agent`) -> Backend (`packguard_backend`)** -> Authenticated via Ed25519 request signatures (`X-PackGuard-Key-Id`, `X-PackGuard-Timestamp`, `X-PackGuard-Nonce`, `X-PackGuard-Signature`) with anti-replay nonces and skew checks. Agents never access Firestore directly.
3. **Mobile app (`packguard_flutter`) -> Backend & Firestore** -> Authenticated via Firebase Auth; Firestore security rules (`firestore.rules`) restrict reads to the owner's own UID and deny all client writes to `scan_cache`, `link_requests`, `approvals`, `audit_log`, and `policy`.

---

## 2. Security Controls Implemented

- **Pre-install interception:** `pip` shim and localhost-only PyPI proxy (`127.0.0.1`) block packages before download/wheel build when no active session exists or when risk exceeds policy.
- **Session & Kill-Switch Gate:** Short-lived HMAC/Ed25519 `session_jwt` tokens bound to `agent_id`; ending a session on mobile pushes a real-time SSE `session_ended` event to clear local caches immediately.
- **SHA-256-Bound Mobile Approvals:** Borderline (`20–59`) approvals are bound to the exact package `sha256` and expire with fail-closed `DENY` defaults. High-risk (`>= 60`) and hard-rule blocks (`MAL-*`, SHA-256 mismatch, typosquat) are non-approvable and never bypassed by user allowlists.
- **Abuse Controls:** Single-use `device_code` polling, 5-attempt lockout on `/v1/link/confirm`, anti-replay nonces, per-IP and per-user/agent `slowapi` rate limits, and `MAX_REQUEST_BODY_BYTES` request size caps.
- **Production Startup Guardrails:** When `ENVIRONMENT=production`, startup refuses `ALLOW_DEV_AUTH_BYPASS=true`, wildcard `CORS_ALLOWED_ORIGINS=*`, and weak/placeholder `SESSION_JWT_SECRET` values.
- **Secret-Redacting Structured Logging:** `SecretRedactingFilter` strips `Bearer` tokens, JWTs, and secret/token key-value pairs from logs.

---

## 3. Known Bypasses & Limitations

1. **Full Local Admin / Root Control:** A user with local machine privileges can remove the `pip` shim, unset `pip.ini`, or invoke `python -m pip` directly outside the proxy. PackGuard defends developers against accidental/supply-chain compromise, not a malicious local root user.
2. **`--index-url` Override Before Proxy Configuration:** Until the local PyPI proxy is configured in `pip.ini`, passing `pip install --index-url ...` can bypass PyPI index checks (the shim warns on custom `--index-url` flags).
3. **Static & ML Detection Gaps:**
   - Encrypted or runtime-fetched payloads without static indicators cannot be unpacked statically.
   - Because `risk_random_forest.pkl` was trained on a 50-row synthetic dataset (`train_model.py`), benign popular libraries currently show an `89.5%` false-positive rate at threshold `20.0` (see `evaluation/report.md`).

---

## 4. Dependency Audit (`packguard_backend/requirements.txt`)

Audited 26 pinned backend dependencies against OSV.dev (`POST /v1/querybatch`):
- **`python-multipart==0.0.9`** — 16 OSV advisories (`GHSA-59g5-xgcq-4qw3`, `GHSA-5rvq-cxj2-64vf`, `GHSA-6jv3-5f52-599m`, `GHSA-mj87-hwqh-73pj`, `GHSA-pp6c-gr5w-3c5g`, etc.). **Action:** Upgrade `python-multipart>=0.0.22` in production deployments.
- **`weasyprint==62.2`** — 8 OSV advisories (`GHSA-983w-rhvv-gwmv`, `GHSA-jf6q-chmf-3h3v`, `GHSA-jhhc-3hcp-qhm5`, `GHSA-r543-q48m-4c9j`, `PYSEC-2026-2034`). **Action:** Only used for server-side PDF export of PackGuard's own scan reports; upgrade to latest `weasyprint` in container builds with matching Pango/Cairo libraries.
- **`pytest==8.2.2`** — 2 OSV advisories (`GHSA-6w46-j5rx-g56g`, `PYSEC-2026-1845`, dev/test-only; local test environment runs `pytest 9.1.1`).
