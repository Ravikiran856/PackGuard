# Firestore Security Rules Test Plan

> Note: `firebase` CLI / Firebase Emulator Suite is not installed on this host, so automated emulator execution could not be run locally. Run the steps below in any environment with Node.js + `firebase-tools`.

## 1. Automated Emulator Setup

```bash
npm install -g firebase-tools
firebase emulators:start --only firestore
```

## 2. Verification Matrix (Must All Pass)

| # | Actor | Operation | Path | Expected |
|---|---|---|---|---|
| 1 | Unauthenticated | `get` | `/users/alice` | **DENY** |
| 2 | User `alice` | `get` | `/users/alice/installs/inst1` | **ALLOW** |
| 3 | User `alice` | `get` | `/users/bob/installs/inst1` | **DENY** |
| 4 | User `alice` | `create/update` | `/users/alice/audit_log/e1` | **DENY** (server-only) |
| 5 | User `alice` | `create/update` | `/users/alice/policy/default` | **DENY** (must use `/v1/policy`) |
| 6 | User `alice` | `create/update` | `/scan_cache/abc123` | **DENY** |
| 7 | User `alice` | `get` | `/scan_cache/abc123` | **DENY** |
| 8 | User `alice` | `get/write` | `/link_requests/code1` | **DENY** |
| 9 | User `alice` | `get` | `/approvals/appr1` (`uid == "alice"`) | **ALLOW** |
| 10 | User `alice` | `get` | `/approvals/appr2` (`uid == "bob"`) | **DENY** |
| 11 | User `alice` | `update` | `/approvals/appr1` (`status: "approved"`) | **DENY** (must use `/v1/approvals/{id}/respond`) |
| 12 | User `alice` | `write` | `/users/alice/fcm_tokens/tok1` | **ALLOW** |
| 13 | Agent (no Firebase Auth) | any | any Firestore path | **DENY** |
