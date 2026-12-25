"""FCM push notification dispatcher with local audit logging fallback."""

from __future__ import annotations

import logging
from typing import Any, Dict, List

from app.core.config import Settings
from app.services.firebase_service import FirebaseService

logger = logging.getLogger(__name__)


async def send_approval_push_notification(
    *,
    firebase: FirebaseService,
    settings: Settings,
    uid: str,
    approval_doc: Dict[str, Any],
) -> int:
    """
    Send an FCM push notification to all registered phone tokens for `uid`
    when a package install enters PENDING_APPROVAL.
    Always logs to notifications_log for auditing and local/offline testing.
    Returns count of tokens targeted.
    """
    tokens: List[str] = await firebase.get_user_fcm_tokens(uid)
    pkg = f"{approval_doc['name']}=={approval_doc['version']}"
    score = float(approval_doc.get("score", 0.0))
    hostname = approval_doc.get("hostname") or "linked laptop"

    data_payload = {
        "type": "approval_request",
        "approval_id": str(approval_doc["approval_id"]),
        "install_id": str(approval_doc["install_id"]),
        "package_name": str(approval_doc["name"]),
        "version": str(approval_doc["version"]),
        "sha256": str(approval_doc["sha256"]),
        "score": f"{score:.1f}",
        "hostname": str(hostname),
        "parent": str(approval_doc.get("parent") or ""),
    }

    title = f"Approval Needed: {pkg}"
    body = f"{hostname} wants to install {pkg} (risk score {score:.0f}/100)"

    dispatched = 0
    if tokens and firebase.using_firestore and settings.firebase_credentials_path:
        try:
            from firebase_admin import messaging

            for tok in tokens:
                msg = messaging.Message(
                    notification=messaging.Notification(title=title, body=body),
                    data=data_payload,
                    token=tok,
                )
                messaging.send(msg)
                dispatched += 1
        except Exception as exc:
            logger.warning("FCM send failed (logged locally): %s", exc)
    else:
        dispatched = len(tokens)

    # Always record in notifications_log
    await firebase.log_notification_event(
        uid,
        {
            "type": "approval_request",
            "title": title,
            "body": body,
            "data": data_payload,
            "tokens_targeted": len(tokens),
        },
    )
    return dispatched
