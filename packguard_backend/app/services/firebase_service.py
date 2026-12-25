"""Firestore persistence with in-memory fallback for local development."""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from app.core.config import Settings
from app.core.security import _init_firebase

logger = logging.getLogger(__name__)

# Shared in-memory store for local dev (survives across requests when Firebase
# credentials are not configured). Module-level so all FirebaseService instances
# read/write the same data.
_MEMORY: Dict[str, Any] = {
    "users": {},
    "scans": {},
    "scan_results": {},
    "dependency_graphs": {},
    "package_scan_cache": {},
    "notifications_log": {},
    "link_requests": {},
    "agents": {},
    "sessions": {},
    "approvals": {},
    "fcm_tokens": {},
    "used_nonces": {},
    "policies": {},
    "audit_log": [],
    "scan_cache": {},
    "installs": {},
    "confirm_attempts": {},
}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class FirebaseService:
    """Read/write scan data to Firestore (or in-memory store in dev mode)."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._db = None
        self._memory = _MEMORY
        if settings.firebase_credentials_path:
            _init_firebase(settings)
            from firebase_admin import firestore

            self._db = firestore.client()

    @property
    def using_firestore(self) -> bool:
        return self._db is not None

    # ------------------------------------------------------------------ users
    async def upsert_user(
        self,
        uid: str,
        email: Optional[str],
        display_name: Optional[str],
    ) -> Dict[str, Any]:
        now = _utcnow()
        doc = {
            "uid": uid,
            "email": email or "",
            "displayName": display_name,
            "createdAt": now,
            "fcmTokens": [],
            "settings": {"notifyOnRescan": True, "theme": "dark"},
        }
        if self._db:
            ref = self._db.collection("users").document(uid)
            existing = ref.get()
            if existing.exists:
                ref.update({"email": doc["email"], "displayName": doc["displayName"]})
                data = existing.to_dict() or {}
                data.update({"email": doc["email"], "displayName": doc["displayName"]})
                return data
            ref.set(doc)
            return doc

        if uid not in self._memory["users"]:
            self._memory["users"][uid] = doc
        else:
            self._memory["users"][uid].update(
                {"email": doc["email"], "displayName": doc["displayName"]}
            )
        return self._memory["users"][uid]

    async def get_user(self, uid: str) -> Optional[Dict[str, Any]]:
        if self._db:
            snap = self._db.collection("users").document(uid).get()
            return snap.to_dict() if snap.exists else None
        return self._memory["users"].get(uid)

    # ------------------------------------------------------------------ scans
    async def create_scan(
        self,
        uid: str,
        scan_type: str,
        input_package_name: Optional[str] = None,
        input_file_name: Optional[str] = None,
        package_count: int = 1,
        extra_fields: Optional[Dict[str, Any]] = None,
    ) -> str:
        scan_id = str(uuid.uuid4())
        now = _utcnow()
        doc = {
            "scanId": scan_id,
            "uid": uid,
            "type": scan_type,
            "status": "analyzing",
            "inputPackageName": input_package_name,
            "inputFileName": input_file_name,
            "createdAt": now,
            "completedAt": None,
            "packageCount": package_count,
            "overallRiskLevel": None,
            "resultRefs": [],
        }
        if extra_fields:
            doc.update(extra_fields)
        if self._db:
            self._db.collection("users").document(uid).collection("scans").document(
                scan_id
            ).set(doc)
        else:
            self._memory["scans"][(uid, scan_id)] = doc
        return scan_id

    async def complete_scan(
        self,
        uid: str,
        scan_id: str,
        result_refs: List[str],
        overall_risk_level: str,
        overall_risk_score: Optional[float] = None,
        extra_fields: Optional[Dict[str, Any]] = None,
    ) -> None:
        now = _utcnow()
        updates = {
            "status": "completed",
            "completedAt": now,
            "resultRefs": result_refs,
            "overallRiskLevel": overall_risk_level,
        }
        if overall_risk_score is not None:
            updates["overallRiskScore"] = float(overall_risk_score)
        if extra_fields:
            updates.update(extra_fields)
        if self._db:
            self._db.collection("users").document(uid).collection("scans").document(
                scan_id
            ).set(updates, merge=True)
        else:
            key = (uid, scan_id)
            if key in self._memory["scans"]:
                self._memory["scans"][key].update(updates)

    async def get_scan_by_idempotency_key(
        self, uid: str, idempotency_key: str
    ) -> Optional[Dict[str, Any]]:
        if not idempotency_key:
            return None
        if self._db:
            docs = (
                self._db.collection("users")
                .document(uid)
                .collection("scans")
                .where("idempotencyKey", "==", idempotency_key)
                .limit(1)
                .stream()
            )
            for d in docs:
                return d.to_dict()
            return None
        for (k_uid, _), doc in self._memory["scans"].items():
            if k_uid == uid and doc.get("idempotencyKey") == idempotency_key:
                return doc
        return None

    async def fail_scan(self, uid: str, scan_id: str, reason: str) -> None:
        updates = {"status": "failed", "failureReason": reason, "completedAt": _utcnow()}
        if self._db:
            self._db.collection("users").document(uid).collection("scans").document(
                scan_id
            ).set(updates, merge=True)
        else:
            key = (uid, scan_id)
            if key in self._memory["scans"]:
                self._memory["scans"][key].update(updates)

    async def get_scan(self, uid: str, scan_id: str) -> Optional[Dict[str, Any]]:
        if self._db:
            snap = (
                self._db.collection("users")
                .document(uid)
                .collection("scans")
                .document(scan_id)
                .get()
            )
            return snap.to_dict() if snap.exists else None
        return self._memory["scans"].get((uid, scan_id))

    async def list_scans(
        self,
        uid: str,
        limit: int = 20,
        cursor: Optional[str] = None,
        risk_level: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], Optional[str]]:
        if self._db:
            query = (
                self._db.collection("users")
                .document(uid)
                .collection("scans")
                .order_by("createdAt", direction="DESCENDING")
            )
            if risk_level:
                query = query.where("overallRiskLevel", "==", risk_level)
            if cursor:
                cursor_doc = (
                    self._db.collection("users")
                    .document(uid)
                    .collection("scans")
                    .document(cursor)
                    .get()
                )
                if cursor_doc.exists:
                    query = query.start_after(cursor_doc)
            docs = query.limit(limit + 1).stream()
            items = [d.to_dict() for d in docs]
        else:
            items = [
                v for k, v in self._memory["scans"].items() if k[0] == uid
            ]
            items.sort(key=lambda x: x.get("createdAt", _utcnow()), reverse=True)
            if risk_level:
                items = [i for i in items if i.get("overallRiskLevel") == risk_level]
            if cursor:
                idx = next(
                    (i for i, it in enumerate(items) if it["scanId"] == cursor), -1
                )
                items = items[idx + 1 :] if idx >= 0 else items
            items = items[: limit + 1]

        next_cursor = None
        if len(items) > limit:
            next_cursor = items[limit - 1]["scanId"]
            items = items[:limit]
        return items, next_cursor

    # ----------------------------------------------------------- scan results
    async def save_scan_result(
        self,
        uid: str,
        scan_id: str,
        result_doc: Dict[str, Any],
    ) -> str:
        result_id = result_doc.get("resultId") or str(uuid.uuid4())
        result_doc["resultId"] = result_id
        if self._db:
            self._db.collection("users").document(uid).collection("scans").document(
                scan_id
            ).collection("scan_results").document(result_id).set(result_doc)
        else:
            self._memory["scan_results"][(uid, scan_id, result_id)] = result_doc
        return result_id

    async def get_scan_results(
        self, uid: str, scan_id: str
    ) -> List[Dict[str, Any]]:
        if self._db:
            docs = (
                self._db.collection("users")
                .document(uid)
                .collection("scans")
                .document(scan_id)
                .collection("scan_results")
                .stream()
            )
            return [d.to_dict() for d in docs]
        return [
            v
            for k, v in self._memory["scan_results"].items()
            if k[0] == uid and k[1] == scan_id
        ]

    async def get_scan_result_by_id(
        self, uid: str, scan_id: str, result_id: str
    ) -> Optional[Dict[str, Any]]:
        if self._db:
            snap = (
                self._db.collection("users")
                .document(uid)
                .collection("scans")
                .document(scan_id)
                .collection("scan_results")
                .document(result_id)
                .get()
            )
            return snap.to_dict() if snap.exists else None
        return self._memory["scan_results"].get((uid, scan_id, result_id))

    # ------------------------------------------------------ dependency graphs
    async def save_dependency_graph(self, graph_doc: Dict[str, Any]) -> str:
        graph_id = graph_doc.get("graphId") or str(uuid.uuid4())
        graph_doc["graphId"] = graph_id
        if self._db:
            self._db.collection("dependency_graphs").document(graph_id).set(graph_doc)
        else:
            self._memory["dependency_graphs"][graph_id] = graph_doc
        return graph_id

    async def get_dependency_graph(self, graph_id: str) -> Optional[Dict[str, Any]]:
        if self._db:
            snap = self._db.collection("dependency_graphs").document(graph_id).get()
            return snap.to_dict() if snap.exists else None
        return self._memory["dependency_graphs"].get(graph_id)

    # -------------------------------------------------------- package cache
    async def get_package_cache(
        self, package_name: str, version: str
    ) -> Optional[Dict[str, Any]]:
        key = f"{package_name}_{version}"
        if self._db:
            snap = self._db.collection("package_scan_cache").document(key).get()
            return snap.to_dict() if snap.exists else None
        return self._memory["package_scan_cache"].get(key)

    async def upsert_package_cache(
        self,
        package_name: str,
        version: str,
        risk_score: float,
        risk_level: str,
        uid: str,
    ) -> None:
        key = f"{package_name}_{version}"
        now = _utcnow()
        if self._db:
            ref = self._db.collection("package_scan_cache").document(key)
            snap = ref.get()
            if snap.exists:
                data = snap.to_dict() or {}
                watched = set(data.get("watchedByUids", []))
                watched.add(uid)
                ref.update(
                    {
                        "lastScannedAt": now,
                        "riskScore": risk_score,
                        "riskLevel": risk_level,
                        "watchedByUids": list(watched),
                    }
                )
            else:
                ref.set(
                    {
                        "packageName": package_name,
                        "version": version,
                        "lastScannedAt": now,
                        "riskScore": risk_score,
                        "riskLevel": risk_level,
                        "watchedByUids": [uid],
                    }
                )
        else:
            existing = self._memory["package_scan_cache"].get(key, {})
            watched = set(existing.get("watchedByUids", []))
            watched.add(uid)
            self._memory["package_scan_cache"][key] = {
                "packageName": package_name,
                "version": version,
                "lastScannedAt": now,
                "riskScore": risk_score,
                "riskLevel": risk_level,
                "watchedByUids": list(watched),
            }

    async def list_watched_packages(self) -> List[Dict[str, Any]]:
        if self._db:
            return [d.to_dict() for d in self._db.collection("package_scan_cache").stream()]
        return list(self._memory["package_scan_cache"].values())

    async def log_notification_event(
        self, uid: str, event: Dict[str, Any]
    ) -> None:
        event_id = event.get("eventId") or str(uuid.uuid4())
        event["eventId"] = event_id
        if self._db:
            self._db.collection("notifications_log").document(uid).collection(
                "events"
            ).document(event_id).set(event)
        else:
            self._memory["notifications_log"].setdefault(uid, {})[event_id] = event

    # -------------------------------------------------------- link requests
    async def create_link_request(
        self,
        hostname: str,
        os_name: str,
        device_code_hash: str,
        user_code: str,
        expires_in: int = 600,
        public_key: Optional[str] = None,
        key_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        now = _utcnow()
        from datetime import timedelta
        expires_at = now + timedelta(seconds=expires_in)
        doc = {
            "deviceCodeHash": device_code_hash,
            "userCode": user_code.upper().strip(),
            "hostname": hostname,
            "os": os_name,
            "publicKey": public_key,
            "keyId": key_id,
            "status": "pending",
            "createdAt": now,
            "expiresAt": expires_at,
            "uid": None,
            "userEmail": None,
            "agentId": None,
            "agentToken": None,
            "consumed": False,
        }
        if self._db:
            self._db.collection("link_requests").document(device_code_hash).set(doc)
        else:
            self._memory["link_requests"][device_code_hash] = doc
        return doc

    async def get_link_request_by_device_code_hash(
        self, device_code_hash: str
    ) -> Optional[Dict[str, Any]]:
        if self._db:
            snap = self._db.collection("link_requests").document(device_code_hash).get()
            return snap.to_dict() if snap.exists else None
        return self._memory["link_requests"].get(device_code_hash)

    async def get_link_request_by_user_code(
        self, user_code: str
    ) -> Optional[Dict[str, Any]]:
        normalized = user_code.upper().replace("-", "").strip()
        now = _utcnow()
        if self._db:
            docs = (
                self._db.collection("link_requests")
                .where("status", "==", "pending")
                .stream()
            )
            for d in docs:
                data = d.to_dict()
                c = (data.get("userCode") or "").replace("-", "").strip().upper()
                if c == normalized:
                    return data
            return None
        for doc in self._memory["link_requests"].values():
            c = (doc.get("userCode") or "").replace("-", "").strip().upper()
            if c == normalized and doc.get("status") == "pending":
                if doc.get("expiresAt") and doc["expiresAt"] < now:
                    doc["status"] = "expired"
                    return None
                return doc
        return None

    async def approve_link_request(
        self,
        user_code: str,
        uid: str,
        user_email: str,
        agent_id: str,
        agent_token: str,
    ) -> Optional[Dict[str, Any]]:
        normalized = user_code.upper().replace("-", "").strip()
        now = _utcnow()
        target_hash = None
        if self._db:
            docs = (
                self._db.collection("link_requests")
                .where("status", "==", "pending")
                .stream()
            )
            for d in docs:
                data = d.to_dict()
                if (data.get("userCode") or "").replace("-", "").strip().upper() == normalized:
                    target_hash = d.id
                    break
            if not target_hash:
                return None
            updates = {
                "status": "approved",
                "uid": uid,
                "userEmail": user_email,
                "agentId": agent_id,
                "agentToken": agent_token,
                "approvedAt": now,
            }
            ref = self._db.collection("link_requests").document(target_hash)
            ref.update(updates)
            updated = ref.get().to_dict()
            return updated
        else:
            for h, doc in self._memory["link_requests"].items():
                if (doc.get("userCode") or "").replace("-", "").strip().upper() == normalized:
                    if doc.get("status") != "pending":
                        return None
                    if doc.get("expiresAt") and doc["expiresAt"] < now:
                        doc["status"] = "expired"
                        return None
                    doc.update({
                        "status": "approved",
                        "uid": uid,
                        "userEmail": user_email,
                        "agentId": agent_id,
                        "agentToken": agent_token,
                        "approvedAt": now,
                    })
                    return doc
        return None

    async def consume_link_request_token(
        self, device_code_hash: str
    ) -> Tuple[str, Optional[str], Optional[str]]:
        now = _utcnow()
        doc = await self.get_link_request_by_device_code_hash(device_code_hash)
        if not doc:
            return "denied", None, None

        if doc.get("status") == "pending":
            if doc.get("expiresAt") and doc["expiresAt"] < now:
                if self._db:
                    self._db.collection("link_requests").document(device_code_hash).update({"status": "expired"})
                else:
                    doc["status"] = "expired"
                return "expired", None, None
            return "pending", None, None

        if doc.get("status") == "approved":
            token = doc.get("agentToken")
            email = doc.get("userEmail")
            if not token or doc.get("consumed", False):
                return "approved", None, email
            updates = {"agentToken": None, "consumed": True}
            if self._db:
                self._db.collection("link_requests").document(device_code_hash).update(updates)
            else:
                doc.update(updates)
            return "approved", token, email

        return doc.get("status", "denied"), None, None

    # -------------------------------------------------------- rate limit / lockout
    async def check_confirm_lockout(
        self, uid: str, max_attempts: int = 5, lockout_minutes: int = 15
    ) -> bool:
        now = _utcnow()
        record = self._memory["confirm_attempts"].get(uid)
        if not record:
            return False
        if record.get("lockedUntil") and record["lockedUntil"] > now:
            return True
        if record.get("lockedUntil") and record["lockedUntil"] <= now:
            self._memory["confirm_attempts"][uid] = {"attempts": 0, "lockedUntil": None}
            return False
        return False

    async def record_confirm_attempt(
        self, uid: str, success: bool, max_attempts: int = 5, lockout_minutes: int = 15
    ) -> None:
        now = _utcnow()
        from datetime import timedelta
        record = self._memory["confirm_attempts"].setdefault(uid, {"attempts": 0, "lockedUntil": None})
        if success:
            self._memory["confirm_attempts"][uid] = {"attempts": 0, "lockedUntil": None}
            return
        record["attempts"] += 1
        if record["attempts"] >= max_attempts:
            record["lockedUntil"] = now + timedelta(minutes=lockout_minutes)

    # -------------------------------------------------------- agents
    async def create_agent(
        self,
        agent_id: str,
        uid: str,
        hostname: str,
        os_name: str,
        token_hash: str,
        public_key: Optional[str] = None,
        key_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        now = _utcnow()
        doc = {
            "agentId": agent_id,
            "uid": uid,
            "hostname": hostname,
            "os": os_name,
            "tokenHash": token_hash,
            "publicKey": public_key,
            "keyId": key_id,
            "createdAt": now,
            "lastSeen": now,
            "revoked": False,
        }
        if self._db:
            self._db.collection("agents").document(agent_id).set(doc)
        else:
            self._memory["agents"][agent_id] = doc
        return doc

    async def get_agent_by_key_id(self, key_id: str) -> Optional[Dict[str, Any]]:
        if self._db:
            docs = self._db.collection("agents").where("keyId", "==", key_id).stream()
            fallback_revoked: Optional[Dict[str, Any]] = None
            for d in docs:
                data = d.to_dict()
                if not data.get("revoked", False):
                    return data
                if fallback_revoked is None:
                    fallback_revoked = data
            return fallback_revoked
        fallback_revoked = None
        for a in self._memory["agents"].values():
            if a.get("keyId") == key_id:
                if not a.get("revoked", False):
                    return a
                if fallback_revoked is None:
                    fallback_revoked = a
        return fallback_revoked

    async def get_agent(self, agent_id: str) -> Optional[Dict[str, Any]]:
        if self._db:
            snap = self._db.collection("agents").document(agent_id).get()
            return snap.to_dict() if snap.exists else None
        return self._memory["agents"].get(agent_id)

    async def get_agent_by_token_hash(self, token_hash: str) -> Optional[Dict[str, Any]]:
        if self._db:
            docs = self._db.collection("agents").where("tokenHash", "==", token_hash).limit(1).stream()
            for d in docs:
                return d.to_dict()
            return None
        for a in self._memory["agents"].values():
            if a.get("tokenHash") == token_hash:
                return a
        return None

    async def list_user_agents(self, uid: str) -> List[Dict[str, Any]]:
        if self._db:
            docs = self._db.collection("agents").where("uid", "==", uid).stream()
            return [d.to_dict() for d in docs]
        return [a for a in self._memory["agents"].values() if a.get("uid") == uid]

    async def revoke_agent(self, uid: str, agent_id: str) -> bool:
        agent = await self.get_agent(agent_id)
        if not agent or agent.get("uid") != uid:
            return False
        if self._db:
            self._db.collection("agents").document(agent_id).update({"revoked": True})
        else:
            if agent_id in self._memory["agents"]:
                self._memory["agents"][agent_id]["revoked"] = True
        return True

    async def touch_agent_last_seen(self, agent_id: str) -> None:
        now = _utcnow()
        if self._db:
            self._db.collection("agents").document(agent_id).update({"lastSeen": now})
        else:
            if agent_id in self._memory["agents"]:
                self._memory["agents"][agent_id]["lastSeen"] = now

    # -------------------------------------------------------- scan cache by sha256
    async def get_scan_cache_by_sha256(
        self,
        sha256: str,
        *,
        model_version: Optional[str] = None,
        rules_version: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        normalized = sha256.lower().strip()
        if self._db:
            snap = self._db.collection("scan_cache").document(normalized).get()
            doc = snap.to_dict() if snap.exists else None
        else:
            doc = self._memory["scan_cache"].get(normalized)

        if not doc:
            return None
        if model_version and doc.get("modelVersion") and doc.get("modelVersion") != model_version:
            return None
        if rules_version and doc.get("rulesVersion") and doc.get("rulesVersion") != rules_version:
            return None
        return doc

    async def save_scan_cache_by_sha256(self, sha256: str, cache_doc: Dict[str, Any]) -> None:
        normalized = sha256.lower().strip()
        now = _utcnow()
        cache_doc["sha256"] = normalized
        cache_doc["cachedAt"] = now
        if self._db:
            self._db.collection("scan_cache").document(normalized).set(cache_doc)
        else:
            self._memory["scan_cache"][normalized] = cache_doc

    # -------------------------------------------------------- installs
    async def save_install(self, uid: str, install_doc: Dict[str, Any]) -> str:
        install_id = install_doc.get("installId") or str(uuid.uuid4())
        install_doc["installId"] = install_id
        install_doc["uid"] = uid
        if not install_doc.get("timestamp"):
            install_doc["timestamp"] = _utcnow()
        if self._db:
            self._db.collection("users").document(uid).collection("installs").document(install_id).set(install_doc)
        else:
            self._memory["installs"][(uid, install_id)] = install_doc
        return install_id

    async def get_install(self, uid: str, install_id: str) -> Optional[Dict[str, Any]]:
        if self._db:
            snap = self._db.collection("users").document(uid).collection("installs").document(install_id).get()
            return snap.to_dict() if snap.exists else None
        return self._memory["installs"].get((uid, install_id))

    async def list_installs(
        self, uid: str, limit: int = 20, cursor: Optional[str] = None
    ) -> Tuple[List[Dict[str, Any]], Optional[str]]:
        if self._db:
            query = (
                self._db.collection("users")
                .document(uid)
                .collection("installs")
                .order_by("timestamp", direction="DESCENDING")
            )
            if cursor:
                cursor_doc = (
                    self._db.collection("users")
                    .document(uid)
                    .collection("installs")
                    .document(cursor)
                    .get()
                )
                if cursor_doc.exists:
                    query = query.start_after(cursor_doc)
            docs = query.limit(limit + 1).stream()
            items = [d.to_dict() for d in docs]
        else:
            items = [v for k, v in self._memory["installs"].items() if k[0] == uid]
            items.sort(key=lambda x: x.get("timestamp", _utcnow()), reverse=True)
            if cursor:
                idx = next((i for i, it in enumerate(items) if it["installId"] == cursor), -1)
                items = items[idx + 1 :] if idx >= 0 else items
            items = items[: limit + 1]

        next_cursor = None
        if len(items) > limit:
            next_cursor = items[limit - 1]["installId"]
            items = items[:limit]
        return items, next_cursor

    # -------------------------------------------------------- sessions (Phase 2)
    async def create_session(
        self,
        session_id: str,
        agent_id: str,
        uid: str,
        started_at: datetime,
        expires_at: datetime,
        token: str,
    ) -> Dict[str, Any]:
        doc: Dict[str, Any] = {
            "session_id": session_id,
            "agent_id": agent_id,
            "uid": uid,
            "started_at": started_at,
            "expires_at": expires_at,
            "ended_at": None,
            "ended_by": None,
            "token": token,
        }
        if self._db:
            self._db.collection("sessions").document(session_id).set(doc)
        else:
            self._memory["sessions"][session_id] = doc
        return doc

    async def get_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        if self._db:
            snap = self._db.collection("sessions").document(session_id).get()
            return snap.to_dict() if snap.exists else None
        return self._memory["sessions"].get(session_id)

    async def get_active_session_for_agent(self, agent_id: str) -> Optional[Dict[str, Any]]:
        now = _utcnow()
        candidates: List[Dict[str, Any]] = []
        if self._db:
            docs = (
                self._db.collection("sessions")
                .where("agent_id", "==", agent_id)
                .where("ended_at", "==", None)
                .stream()
            )
            candidates = [d.to_dict() for d in docs]
        else:
            candidates = [
                dict(s)
                for s in self._memory["sessions"].values()
                if s.get("agent_id") == agent_id and s.get("ended_at") is None
            ]

        active: List[Dict[str, Any]] = []
        for sess in candidates:
            exp = sess.get("expires_at")
            if isinstance(exp, datetime):
                if exp.tzinfo is None:
                    exp = exp.replace(tzinfo=timezone.utc)
                if exp <= now:
                    await self.end_session(sess["session_id"], ended_by="expired")
                    continue
            active.append(sess)

        if not active:
            return None
        active.sort(key=lambda s: s.get("started_at") or now, reverse=True)
        return active[0]

    async def list_active_sessions_for_user(self, uid: str) -> List[Dict[str, Any]]:
        now = _utcnow()
        candidates: List[Dict[str, Any]] = []
        if self._db:
            docs = (
                self._db.collection("sessions")
                .where("uid", "==", uid)
                .where("ended_at", "==", None)
                .stream()
            )
            candidates = [d.to_dict() for d in docs]
        else:
            candidates = [
                dict(s)
                for s in self._memory["sessions"].values()
                if s.get("uid") == uid and s.get("ended_at") is None
            ]

        active: List[Dict[str, Any]] = []
        for sess in candidates:
            exp = sess.get("expires_at")
            if isinstance(exp, datetime):
                if exp.tzinfo is None:
                    exp = exp.replace(tzinfo=timezone.utc)
                if exp <= now:
                    await self.end_session(sess["session_id"], ended_by="expired")
                    continue
            active.append(sess)
        active.sort(key=lambda s: s.get("started_at") or now, reverse=True)
        return active

    async def end_session(
        self, session_id: str, ended_by: str = "user"
    ) -> Optional[Dict[str, Any]]:
        now = _utcnow()
        updates = {"ended_at": now, "ended_by": ended_by}
        if self._db:
            ref = self._db.collection("sessions").document(session_id)
            snap = ref.get()
            if not snap.exists:
                return None
            ref.update(updates)
            data = snap.to_dict() or {}
            data.update(updates)
            return data
        sess = self._memory["sessions"].get(session_id)
        if not sess:
            return None
        sess.update(updates)
        return dict(sess)

    async def end_all_agent_sessions(
        self, agent_id: str, ended_by: str = "kill_switch"
    ) -> List[Dict[str, Any]]:
        now = _utcnow()
        ended: List[Dict[str, Any]] = []
        if self._db:
            docs = (
                self._db.collection("sessions")
                .where("agent_id", "==", agent_id)
                .where("ended_at", "==", None)
                .stream()
            )
            for d in docs:
                res = await self.end_session(d.id, ended_by=ended_by)
                if res:
                    ended.append(res)
        else:
            for sid, sess in list(self._memory["sessions"].items()):
                if sess.get("agent_id") == agent_id and sess.get("ended_at") is None:
                    sess["ended_at"] = now
                    sess["ended_by"] = ended_by
                    ended.append(dict(sess))
        return ended

    # -------------------------------------------------------- FCM tokens (Phase 2)
    async def register_fcm_token(
        self,
        uid: str,
        fcm_token: str,
        device_name: Optional[str] = None,
        platform: str = "android",
    ) -> int:
        clean_tok = fcm_token.strip()
        if self._db:
            ref = self._db.collection("users").document(uid)
            snap = ref.get()
            tokens: List[str] = []
            if snap.exists:
                tokens = list((snap.to_dict() or {}).get("fcmTokens") or [])
            if clean_tok not in tokens:
                tokens.append(clean_tok)
            ref.set({"fcmTokens": tokens}, merge=True)
            return len(tokens)

        bucket = self._memory["fcm_tokens"].setdefault(uid, [])
        if clean_tok not in bucket:
            bucket.append(clean_tok)
        user_doc = self._memory["users"].get(uid)
        if user_doc is not None:
            user_doc["fcmTokens"] = list(bucket)
        return len(bucket)

    async def get_user_fcm_tokens(self, uid: str) -> List[str]:
        if self._db:
            snap = self._db.collection("users").document(uid).get()
            if snap.exists:
                return list((snap.to_dict() or {}).get("fcmTokens") or [])
            return []
        return list(self._memory["fcm_tokens"].get(uid, []))

    # -------------------------------------------------------- approvals (Phase 2)
    async def create_approval(self, doc: Dict[str, Any]) -> Dict[str, Any]:
        approval_id = doc["approval_id"]
        if self._db:
            self._db.collection("approvals").document(approval_id).set(doc)
        else:
            self._memory["approvals"][approval_id] = doc
        return dict(doc)

    async def _expire_if_needed(self, doc: Dict[str, Any]) -> Dict[str, Any]:
        if doc.get("status") != "pending":
            return doc
        exp = doc.get("expires_at")
        if isinstance(exp, datetime):
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            now = _utcnow()
            if exp <= now:
                updates = {
                    "status": "denied",
                    "decided_at": now,
                    "decided_by": "timeout",
                }
                if self._db:
                    self._db.collection("approvals").document(doc["approval_id"]).update(updates)
                else:
                    if doc["approval_id"] in self._memory["approvals"]:
                        self._memory["approvals"][doc["approval_id"]].update(updates)
                doc.update(updates)
        return doc

    async def get_approval(self, approval_id: str) -> Optional[Dict[str, Any]]:
        if self._db:
            snap = self._db.collection("approvals").document(approval_id).get()
            if not snap.exists:
                return None
            return await self._expire_if_needed(snap.to_dict() or {})
        raw = self._memory["approvals"].get(approval_id)
        if not raw:
            return None
        return await self._expire_if_needed(dict(raw))

    async def list_approvals(
        self, uid: str, status_filter: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        now = _utcnow()
        if self._db:
            docs = self._db.collection("approvals").where("uid", "==", uid).stream()
            items = [d.to_dict() for d in docs]
        else:
            items = [dict(a) for a in self._memory["approvals"].values() if a.get("uid") == uid]

        resolved: List[Dict[str, Any]] = []
        for item in items:
            item = await self._expire_if_needed(item)
            if status_filter and item.get("status") != status_filter:
                continue
            resolved.append(item)

        resolved.sort(key=lambda a: a.get("requested_at") or now, reverse=True)
        return resolved

    async def list_approvals_for_install(self, install_id: str) -> List[Dict[str, Any]]:
        if self._db:
            docs = self._db.collection("approvals").where("install_id", "==", install_id).stream()
            items = [d.to_dict() for d in docs]
        else:
            items = [
                dict(a)
                for a in self._memory["approvals"].values()
                if a.get("install_id") == install_id
            ]
        return [await self._expire_if_needed(it) for it in items]

    async def get_approved_item_match(
        self, uid: str, name: str, version: str, sha256: str
    ) -> Optional[Dict[str, Any]]:
        """Lookup prior user approval strictly scoped to (uid, name, version, sha256)."""
        clean_name = name.strip().lower().replace("_", "-")
        clean_sha = sha256.strip().lower()
        if not clean_sha:
            return None
        if self._db:
            docs = (
                self._db.collection("approvals")
                .where("uid", "==", uid)
                .where("name", "==", clean_name)
                .where("version", "==", version)
                .where("sha256", "==", clean_sha)
                .where("status", "==", "approved")
                .limit(1)
                .stream()
            )
            for d in docs:
                return d.to_dict()
            return None

        for a in self._memory["approvals"].values():
            if (
                a.get("uid") == uid
                and a.get("name") == clean_name
                and a.get("version") == version
                and a.get("sha256") == clean_sha
                and a.get("status") == "approved"
            ):
                return dict(a)
        return None

    async def decide_approval(
        self, approval_id: str, new_status: str, decided_by: str
    ) -> Optional[Dict[str, Any]]:
        now = _utcnow()
        updates = {
            "status": new_status,
            "decided_at": now,
            "decided_by": decided_by,
        }
        if self._db:
            ref = self._db.collection("approvals").document(approval_id)
            snap = ref.get()
            if not snap.exists:
                return None
            ref.update(updates)
            data = snap.to_dict() or {}
            data.update(updates)
            return data
        item = self._memory["approvals"].get(approval_id)
        if not item:
            return None
        item.update(updates)
        return dict(item)

    async def update_install_verdict(
        self, uid: str, install_id: str, verdict: str, item_updates: Optional[Dict[str, str]] = None
    ) -> Optional[Dict[str, Any]]:
        if self._db:
            ref = (
                self._db.collection("users")
                .document(uid)
                .collection("installs")
                .document(install_id)
            )
            snap = ref.get()
            if not snap.exists:
                return None
            doc = snap.to_dict() or {}
        else:
            doc = self._memory["installs"].get((uid, install_id))
            if not doc:
                return None

        doc["verdict"] = verdict
        if item_updates:
            for it in doc.get("items", []):
                aid = it.get("approval_id")
                if aid and aid in item_updates:
                    it["verdict"] = item_updates[aid]

        if self._db:
            ref.set(doc)
        return doc

    # -------------------------------------------------------- replay nonces (Phase 2)
    async def check_and_store_nonce(
        self, key_id: str, nonce: str, ttl_seconds: int = 600
    ) -> bool:
        """
        Verify a request nonce has not been seen before and record it atomically.
        Returns True if fresh and stored; False if replayed.
        """
        import time

        now = time.time()
        composite = f"{key_id}:{nonce}"
        if self._db:
            ref = self._db.collection("used_nonces").document(composite)
            snap = ref.get()
            if snap.exists:
                exp = float((snap.to_dict() or {}).get("expires_at", 0.0))
                if exp > now:
                    return False
            ref.set({"key_id": key_id, "nonce": nonce, "expires_at": now + ttl_seconds})
            return True

        store = self._memory["used_nonces"]
        # Prune expired entries
        expired_keys = [k for k, v in store.items() if float(v) <= now]
        for k in expired_keys:
            store.pop(k, None)
        if composite in store:
            return False
        store[composite] = now + ttl_seconds
        return True

    # -------------------------------------------------------- per-user policy (Phase 2)
    @staticmethod
    def _default_policy_dict(settings: Settings) -> Dict[str, Any]:
        max_sec = int(getattr(settings, "session_max_duration_seconds", 28800))
        if max_sec <= 1800:
            max_sess = "30m"
        elif max_sec <= 3600:
            max_sess = "1h"
        elif max_sec <= 14400:
            max_sess = "4h"
        else:
            max_sess = "8h"
        return {
            "threshold": float(settings.install_gate_threshold),
            "mode": str(getattr(settings, "policy_mode", "strict")),
            "fail_mode": str(getattr(settings, "fail_mode", "closed")),
            "allowlist": [],
            "denylist": [],
            "max_session": max_sess,
        }

    @staticmethod
    def _normalize_pkg_list(pkgs: Optional[List[str]]) -> List[str]:
        if not pkgs:
            return []
        cleaned = [p.strip().lower().replace("_", "-") for p in pkgs if p and p.strip()]
        return list(dict.fromkeys(cleaned))

    async def get_user_policy(self, uid: str, settings: Settings) -> Dict[str, Any]:
        defaults = self._default_policy_dict(settings)
        stored: Optional[Dict[str, Any]] = None
        if self._db:
            snap = self._db.collection("policies").document(uid).get()
            stored = snap.to_dict() if snap.exists else None
        else:
            stored = self._memory["policies"].get(uid)

        if not stored:
            return defaults
        merged = dict(defaults)
        for k in ("threshold", "mode", "fail_mode", "allowlist", "denylist", "max_session"):
            if k in stored and stored[k] is not None:
                merged[k] = stored[k]
        merged["allowlist"] = self._normalize_pkg_list(merged.get("allowlist"))
        merged["denylist"] = self._normalize_pkg_list(merged.get("denylist"))
        return merged

    async def upsert_user_policy(
        self, uid: str, updates: Dict[str, Any], settings: Settings
    ) -> Dict[str, Any]:
        current = await self.get_user_policy(uid, settings)
        for k, v in updates.items():
            if v is not None:
                current[k] = v
        current["allowlist"] = self._normalize_pkg_list(current.get("allowlist"))
        current["denylist"] = self._normalize_pkg_list(current.get("denylist"))
        current["updated_at"] = _utcnow()
        if self._db:
            self._db.collection("policies").document(uid).set(current)
        else:
            self._memory["policies"][uid] = dict(current)
        return current

    # -------------------------------------------------------- append-only audit log (Phase 2)
    async def append_audit_log(
        self,
        uid: str,
        event_type: str,
        *,
        agent_id: Optional[str] = None,
        hostname: Optional[str] = None,
        package_name: Optional[str] = None,
        version: Optional[str] = None,
        verdict: Optional[str] = None,
        actor: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Append an immutable audit log entry (no update/delete operations supported)."""
        entry_id = str(uuid.uuid4())
        entry = {
            "entry_id": entry_id,
            "uid": uid,
            "event_type": event_type,
            "agent_id": agent_id,
            "hostname": hostname,
            "package_name": package_name.strip().lower().replace("_", "-") if package_name else None,
            "version": version,
            "verdict": verdict,
            "actor": actor or uid,
            "details": dict(details or {}),
            "timestamp": _utcnow(),
        }
        if self._db:
            self._db.collection("audit_log").document(entry_id).set(entry)
        else:
            self._memory["audit_log"].append(entry)
        return dict(entry)

    async def list_audit_logs(
        self,
        uid: str,
        *,
        agent_id: Optional[str] = None,
        hostname: Optional[str] = None,
        package_name: Optional[str] = None,
        verdict: Optional[str] = None,
        event_type: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        if self._db:
            docs = self._db.collection("audit_log").where("uid", "==", uid).stream()
            rows = [d.to_dict() for d in docs]
        else:
            rows = [dict(r) for r in self._memory["audit_log"] if r.get("uid") == uid]

        pkg_q = package_name.strip().lower().replace("_", "-") if package_name else None
        verdict_q = verdict.strip().upper() if verdict else None
        host_q = hostname.strip().lower() if hostname else None

        filtered: List[Dict[str, Any]] = []
        for r in rows:
            if agent_id and r.get("agent_id") != agent_id:
                continue
            if host_q and host_q not in (r.get("hostname") or "").lower():
                continue
            if pkg_q:
                pname = (r.get("package_name") or "").lower()
                reqs = " ".join(str(x).lower() for x in (r.get("details") or {}).get("requested", []))
                if pkg_q not in pname and pkg_q not in reqs:
                    continue
            if verdict_q and (r.get("verdict") or "").upper() != verdict_q:
                continue
            if event_type and r.get("event_type") != event_type:
                continue
            filtered.append(r)

        filtered.sort(key=lambda x: x.get("timestamp") or _utcnow(), reverse=True)
        return filtered[:limit]
