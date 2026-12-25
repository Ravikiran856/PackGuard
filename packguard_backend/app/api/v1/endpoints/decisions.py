"""Batch install decision endpoint for laptop pip install gate."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import logging
import os
import uuid
from typing import Annotated, Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status

from app.api.v1.endpoints.approvals import recompute_install_verdict
from app.core.config import Settings, get_settings
from app.core.jwt_tokens import SessionJWTError, get_verify_key_b64, verify_session_jwt
from app.core.rate_limit import limiter, user_or_agent_key
from app.deps import CurrentAgent, get_firebase_service, get_pypi_client, get_scan_service
from app.schemas.decision import (
    BatchDecisionRequest,
    BatchDecisionResponse,
    DecisionItemResult,
    FindingSnippet,
)
from app.services.firebase_service import FirebaseService
from app.services.notification_service import send_approval_push_notification
from app.services.pypi_client import PackageNotFoundError, PyPIClient, PyPIError, PyPITimeoutError
from app.services.scan_service import ScanService
from app.services.static_analysis.typosquat_detector import is_typosquat
from app.services.typosquat.top_packages import get_trusted_packages

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/decisions", tags=["decisions"])

# Track active approval timeout tasks so test teardown can cancel cleanly
_APPROVAL_TIMER_TASKS: set[asyncio.Task] = set()


def cancel_pending_approval_timers() -> None:
    for task in list(_APPROVAL_TIMER_TASKS):
        if not task.done():
            task.cancel()
    _APPROVAL_TIMER_TASKS.clear()


async def _approval_timeout_worker(
    firebase: FirebaseService,
    uid: str,
    install_id: str,
    agent_id: str,
    approval_ids: List[str],
    timeout_seconds: float,
) -> None:
    try:
        await asyncio.sleep(max(0.05, timeout_seconds))
        changed = False
        for aid in approval_ids:
            doc = await firebase.get_approval(aid)
            if doc and doc.get("status") == "pending":
                await firebase.decide_approval(aid, new_status="denied", decided_by="timeout")
                changed = True
            elif doc and doc.get("decided_by") == "timeout":
                changed = True
        if changed:
            await recompute_install_verdict(firebase, uid, install_id, agent_id)
    except asyncio.CancelledError:
        pass
    except Exception as exc:
        logger.debug("Approval timeout worker error: %s", exc)


def _check_hard_rules(
    package_name: str,
    known_vulns: List[Dict[str, Any]],
    typo_flagged: bool,
    typo_match: Optional[str],
    sha256_match: bool,
) -> Optional[str]:
    """
    Evaluate non-negotiable hard security rules:
      1. sha256 mismatch between expected hash and downloaded PyPI artifact.
      2. OSV.dev malware advisory (MAL-* in CVE/OSV ID or aliases).
      3. Typosquat targeting a top popular PyPI package.
    """
    if not sha256_match:
        return "SHA-256 hash mismatch: downloaded PyPI artifact does not match expected hash"

    for vuln in (known_vulns or []):
        cve_id = str(vuln.get("cve_id") or vuln.get("id") or "").upper()
        aliases = [str(a).upper() for a in vuln.get("aliases", [])]
        summary = str(vuln.get("summary") or "").lower()
        if cve_id.startswith("MAL-") or any(a.startswith("MAL-") for a in aliases):
            return f"Known malicious package advisory ({cve_id})"
        if "malicious" in summary or "malware" in summary or "backdoor" in summary:
            return f"OSV advisory indicates malicious payload ({cve_id})"

    if typo_flagged and typo_match:
        return f"Typosquatting risk: package name is dangerously similar to trusted package '{typo_match}'"

    return None


@router.post("/batch", response_model=BatchDecisionResponse, status_code=status.HTTP_200_OK)
@limiter.limit("30/minute", key_func=user_or_agent_key)
async def evaluate_install_batch(
    request: Request,
    body: BatchDecisionRequest,
    agent: CurrentAgent,
    firebase: Annotated[FirebaseService, Depends(get_firebase_service)],
    scan_service: Annotated[ScanService, Depends(get_scan_service)],
    pypi: Annotated[PyPIClient, Depends(get_pypi_client)],
    settings: Annotated[Settings, Depends(get_settings)],
    x_packguard_session: Annotated[Optional[str], Header(alias="X-PackGuard-Session")] = None,
) -> BatchDecisionResponse:
    """
    Evaluate an entire pip install dependency tree before installation.
    Runs sha256 cache check, PyPI download & verification, AST analysis,
    Random Forest inference, typosquatting check, and OSV malware lookup.
    """
    # Validate explicitly presented session JWT (if provided) so stolen/wrong-agent tokens are rejected
    if x_packguard_session:
        try:
            verify_key = get_verify_key_b64(settings)
            claims = verify_session_jwt(
                x_packguard_session, verify_key, expected_agent_id=agent.agent_id
            )
            sess_doc = await firebase.get_session(str(claims.get("session_id", "")))
            if not sess_doc or sess_doc.get("ended_at") is not None:
                raise SessionJWTError("Session has been ended")
        except SessionJWTError as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "code": "SESSION_REQUIRED",
                    "message": f"Invalid or ended session: {exc}",
                },
            ) from exc

    # Phase 2: Session enforcement when SESSION_REQUIRED=true
    if getattr(settings, "session_required", False):
        active_session = await firebase.get_active_session_for_agent(agent.agent_id)
        if not active_session:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "code": "SESSION_REQUIRED",
                    "message": "Open PackGuard on your phone and start a session.",
                },
            )

    # 0. Idempotency check: prevent duplicate scan/install records on retry
    if body.idempotency_key:
        existing_scan = await firebase.get_scan_by_idempotency_key(
            agent.uid, body.idempotency_key
        )
        if existing_scan and isinstance(existing_scan.get("batchResponse"), dict):
            return BatchDecisionResponse.model_validate(existing_scan["batchResponse"])

    user_policy = await firebase.get_user_policy(agent.uid, settings)
    effective_mode = str(user_policy.get("mode", getattr(settings, "policy_mode", "strict")))
    effective_fail_mode = str(user_policy.get("fail_mode", settings.fail_mode))
    allowlist_set = set(user_policy.get("allowlist") or [])
    denylist_set = set(user_policy.get("denylist") or [])

    trusted = set(get_trusted_packages())
    threshold = (
        float(body.threshold)
        if body.threshold is not None
        else float(user_policy.get("threshold", settings.install_gate_threshold))
    )
    install_id = str(uuid.uuid4())

    worker_sem = asyncio.Semaphore(max(1, settings.scan_worker_concurrency))

    item_result_docs: Dict[str, Dict[str, Any]] = {}

    def _effective_risk_label(score_val: float, item_verdict: str) -> str:
        if score_val >= 60.0:
            return "high_risk"
        if score_val >= 20.0 or item_verdict == "BLOCK":
            return "suspicious"
        return "safe"

    async def _evaluate_item(item) -> DecisionItemResult:
        async with worker_sem:
            clean_name = item.name.strip().lower().replace("_", "-")
            expected_sha = item.sha256.strip().lower()
            built_result_doc: Optional[Dict[str, Any]] = None

            # 1. Check SHA-256 cache in database (keyed/validated against model + rules version)
            cached = await firebase.get_scan_cache_by_sha256(
                expected_sha,
                model_version=settings.model_version,
                rules_version=settings.rules_version,
            )
            if cached:
                logger.info("Scan cache hit for %s==%s (sha256=%s...)", clean_name, item.version, expected_sha[:8])
                score = float(cached.get("riskScore", 0.0))
                hard_rule = cached.get("hardRuleTriggered")
                findings_raw = cached.get("findings", [])
                reasons = list(cached.get("reasons", []))
                scan_id = cached.get("scanId")

                # Check if needs_build penalty should be applied
                if item.needs_build and not cached.get("needsBuildPenaltyApplied"):
                    score = min(100.0, score + 10.0)
                    reasons.append("Source distribution (sdist) requires build/compilation (+10 penalty)")
            else:
                # 2. Cache miss: Backend downloads from PyPI and verifies hash (bounded timeout)
                scan_id = None
                try:
                    async def _scan_uncached():
                        analysis, downloaded = await scan_service.analyze_package(clean_name, item.version)
                        archive_files = [
                            os.path.join(downloaded.temp_root, f)
                            for f in os.listdir(downloaded.temp_root)
                            if os.path.isfile(os.path.join(downloaded.temp_root, f))
                        ]
                        sha256_match = True
                        if archive_files and expected_sha:
                            with open(archive_files[0], "rb") as fh:
                                actual_sha = hashlib.sha256(fh.read()).hexdigest().lower()
                            if actual_sha != expected_sha:
                                try:
                                    meta = await pypi._get_json(f"{settings.pypi_base_url}/{clean_name}/{item.version}/json")
                                    valid_hashes = {
                                        entry.get("digests", {}).get("sha256", "").lower()
                                        for entry in meta.get("urls", [])
                                    }
                                    if expected_sha not in valid_hashes:
                                        logger.warning(
                                            "SHA256 mismatch for %s: expected %s, got %s (not in PyPI release: %s)",
                                            clean_name,
                                            expected_sha,
                                            actual_sha,
                                            valid_hashes,
                                        )
                                        sha256_match = False
                                except Exception:
                                    sha256_match = False
                        pypi.cleanup(downloaded)
                        return analysis, sha256_match

                    analysis, sha256_match = await asyncio.wait_for(
                        _scan_uncached(),
                        timeout=settings.scan_item_timeout_seconds,
                    )

                    score = float(analysis.prediction.risk_score)
                    reasons = list(analysis.prediction.explanation)
                    findings_raw = list(analysis.prediction.findings)

                    if item.needs_build:
                        score = min(100.0, score + 10.0)
                        reasons.append("Source distribution (sdist) requires build/compilation (+10 penalty)")

                    typo_flagged, _, typo_match = is_typosquat(clean_name, trusted)
                    hard_rule = _check_hard_rules(
                        package_name=clean_name,
                        known_vulns=analysis.known_vulnerabilities,
                        typo_flagged=typo_flagged,
                        typo_match=typo_match,
                        sha256_match=sha256_match,
                    )

                    await firebase.save_scan_cache_by_sha256(
                        expected_sha,
                        {
                            "packageName": clean_name,
                            "version": analysis.package_version,
                            "riskScore": score,
                            "riskLabel": analysis.prediction.risk_label,
                            "findings": findings_raw,
                            "reasons": reasons,
                            "knownVulnerabilities": analysis.known_vulnerabilities,
                            "hardRuleTriggered": hard_rule,
                            "needsBuildPenaltyApplied": item.needs_build,
                            "modelVersion": settings.model_version,
                            "rulesVersion": settings.rules_version,
                        },
                    )

                    built_result_doc = scan_service._build_result_doc(analysis)
                    built_result_doc["sha256"] = expected_sha

                except asyncio.TimeoutError:
                    if effective_fail_mode == "open":
                        score = 0.0
                        hard_rule = None
                        findings_raw = []
                        reasons = [f"Scan timed out after {settings.scan_item_timeout_seconds}s (fail-open permitted)"]
                    else:
                        score = 90.0
                        hard_rule = f"Scan timed out after {settings.scan_item_timeout_seconds}s"
                        findings_raw = []
                        reasons = [f"Scan timed out in fail-closed mode after {settings.scan_item_timeout_seconds}s"]
                except PackageNotFoundError:
                    score = 85.0
                    hard_rule = f"Package '{clean_name}' not found on PyPI"
                    findings_raw = []
                    reasons = [f"Package '{clean_name}' does not exist on official PyPI"]
                except (PyPITimeoutError, PyPIError) as exc:
                    if effective_fail_mode == "open":
                        score = 0.0
                        hard_rule = None
                        findings_raw = []
                        reasons = [f"PyPI network error (fail-open permitted): {exc}"]
                    else:
                        score = 90.0
                        hard_rule = f"PyPI verification failed: {exc}"
                        findings_raw = []
                        reasons = [f"PyPI network error in fail-closed mode: {exc}"]
                except Exception as exc:
                    logger.exception("Analysis error for package %s", clean_name)
                    score = 90.0
                    hard_rule = f"Analysis error: {exc}"
                    findings_raw = []
                    reasons = [f"Analysis failed: {exc}"]

            # 3. Decision policy evaluation (user denylist/allowlist + threshold + mode)
            if clean_name in denylist_set and not hard_rule:
                hard_rule = f"Package '{clean_name}' is blocked by user policy denylist"
                reasons.append(hard_rule)

            approval_id: Optional[str] = None
            is_allowlisted = False
            if hard_rule:
                verdict = "BLOCK"
            elif clean_name in allowlist_set:
                verdict = "ALLOW"
                is_allowlisted = True
                reasons.append("Allowlisted by user policy")
            elif score >= 60.0:
                # High-risk (>= 60) is ALWAYS blocked and can NEVER be approved
                verdict = "BLOCK"
            elif score >= threshold:
                if effective_mode == "approval":
                    # Check prior approval scoped strictly to (uid, name==version+sha256)
                    matched = await firebase.get_approved_item_match(
                        agent.uid, clean_name, item.version, expected_sha
                    )
                    if matched:
                        verdict = "ALLOW"
                        reasons.append("Approved by user for exact package version and SHA-256")
                    else:
                        verdict = "PENDING_APPROVAL"
                        approval_id = str(uuid.uuid4())
                else:
                    verdict = "BLOCK"
            else:
                verdict = "ALLOW"

            # Format top findings (up to 5)
            top_findings: List[FindingSnippet] = [
                FindingSnippet(
                    category=str(f.get("category", "General")),
                    title=f.get("title"),
                    file_path=f.get("file_path"),
                    line_number=f.get("line_number"),
                    severity=f.get("severity", "medium"),
                    code_snippet=f.get("code_snippet"),
                )
                for f in findings_raw[:5]
            ]

            if built_result_doc is None:
                built_result_doc = {
                    "resultId": str(uuid.uuid4()),
                    "packageName": clean_name,
                    "packageVersion": item.version,
                    "riskScore": score,
                    "riskLabel": _effective_risk_label(score, verdict),
                    "explanation": reasons,
                    "findings": findings_raw,
                    "knownVulnerabilities": (cached or {}).get("knownVulnerabilities", []),
                    "cveLookupStatus": "ok",
                    "dependencyTree": [item.parent] if item.parent else [],
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "sha256": expected_sha,
                }
            built_result_doc["verdict"] = verdict
            built_result_doc["hardRuleTriggered"] = hard_rule
            built_result_doc["agentId"] = agent.agent_id
            built_result_doc["hostname"] = agent.hostname
            item_key = f"{clean_name}=={item.version}@{expected_sha}"
            item_result_docs[item_key] = built_result_doc

            return DecisionItemResult(
                name=clean_name,
                version=item.version,
                score=score,
                verdict=verdict,
                top_findings=top_findings,
                reasons=reasons,
                hard_rule_triggered=hard_rule,
                scan_id=scan_id,
                approval_id=approval_id,
                sha256=expected_sha,
                parent=item.parent,
                allowlisted=is_allowlisted,
            )

    item_results: List[DecisionItemResult] = list(
        await asyncio.gather(*[_evaluate_item(item) for item in body.items])
    )

    # 4. Overall verdict: ALLOW only if EVERY item is ALLOW
    overall_verdict = "ALLOW"
    if any(res.verdict == "BLOCK" for res in item_results):
        overall_verdict = "BLOCK"
    elif any(res.verdict == "PENDING_APPROVAL" for res in item_results):
        overall_verdict = "PENDING_APPROVAL"

    highest_risk = max((res.score for res in item_results), default=0.0)

    # 4b. Support user forced install override (--force)
    is_forced = bool(body.force)
    if is_forced and overall_verdict != "ALLOW":
        logger.warning(
            "Forced override requested by agent %s for packages %s (original verdict: %s)",
            agent.agent_id,
            body.requested,
            overall_verdict,
        )
        overall_verdict = "ALLOW"

    # 4c. If install is PENDING_APPROVAL (and not overridden/blocked), create approval docs & send FCM
    pending_approval_ids: List[str] = []
    timeout_sec = int(getattr(settings, "approval_timeout_seconds", 120))
    if overall_verdict == "PENDING_APPROVAL" and not is_forced:
        req_at = datetime.now(timezone.utc)
        exp_at = req_at + timedelta(seconds=timeout_sec)
        for res in item_results:
            if res.verdict != "PENDING_APPROVAL" or not res.approval_id:
                continue
            dep_path = (
                [res.parent, f"{res.name}=={res.version}"]
                if res.parent and res.parent != res.name
                else [f"{res.name}=={res.version}"]
            )
            approval_doc = {
                "approval_id": res.approval_id,
                "install_id": install_id,
                "agent_id": agent.agent_id,
                "uid": agent.uid,
                "name": res.name,
                "item_name": res.name,
                "version": res.version,
                "sha256": res.sha256 or "",
                "status": "pending",
                "requested_at": req_at,
                "decided_at": None,
                "decided_by": None,
                "expires_at": exp_at,
                "approvable": True,
                "score": res.score,
                "top_findings": [f.model_dump() for f in res.top_findings],
                "reasons": list(res.reasons),
                "parent": res.parent,
                "dependency_path": dep_path,
                "hostname": agent.hostname,
            }
            await firebase.create_approval(approval_doc)
            pending_approval_ids.append(res.approval_id)
            await send_approval_push_notification(
                firebase=firebase,
                settings=settings,
                uid=agent.uid,
                approval_doc=approval_doc,
            )

        if pending_approval_ids:
            timer_task = asyncio.create_task(
                _approval_timeout_worker(
                    firebase=firebase,
                    uid=agent.uid,
                    install_id=install_id,
                    agent_id=agent.agent_id,
                    approval_ids=list(pending_approval_ids),
                    timeout_seconds=float(timeout_sec),
                )
            )
            _APPROVAL_TIMER_TASKS.add(timer_task)
            timer_task.add_done_callback(_APPROVAL_TIMER_TASKS.discard)

    # 5. Save audit record under users/{uid}/installs/{install_id}
    install_doc = {
        "installId": install_id,
        "uid": agent.uid,
        "agentId": agent.agent_id,
        "hostname": agent.hostname,
        "requested": body.requested,
        "verdict": overall_verdict,
        "threshold": threshold,
        "highestRisk": highest_risk,
        "packageCount": len(item_results),
        "forced": is_forced,
        "items": [res.model_dump() for res in item_results],
    }
    await firebase.save_install(agent.uid, install_doc)

    # 5b. Append immutable audit log entry for blocks, force overrides, and allowed installs
    primary_pkg = (
        body.requested[0]
        if body.requested
        else (item_results[0].name if item_results else None)
    )
    primary_ver = item_results[0].version if item_results else None
    if is_forced:
        await firebase.append_audit_log(
            agent.uid,
            "force_override",
            agent_id=agent.agent_id,
            hostname=agent.hostname,
            package_name=primary_pkg,
            version=primary_ver,
            verdict="ALLOW",
            actor=agent.agent_id,
            details={"install_id": install_id, "requested": body.requested, "highest_risk": highest_risk},
        )
    elif overall_verdict == "BLOCK":
        blocked_names = [it.name for it in item_results if it.verdict == "BLOCK"]
        await firebase.append_audit_log(
            agent.uid,
            "install_blocked",
            agent_id=agent.agent_id,
            hostname=agent.hostname,
            package_name=blocked_names[0] if blocked_names else primary_pkg,
            version=primary_ver,
            verdict="BLOCK",
            actor=agent.agent_id,
            details={
                "install_id": install_id,
                "requested": body.requested,
                "blocked": blocked_names,
                "highest_risk": highest_risk,
            },
        )
    elif overall_verdict == "ALLOW":
        allowlisted_pkgs = [it.name for it in item_results if it.allowlisted]
        await firebase.append_audit_log(
            agent.uid,
            "install_allowed",
            agent_id=agent.agent_id,
            hostname=agent.hostname,
            package_name=primary_pkg,
            version=primary_ver,
            verdict="ALLOW",
            actor=agent.agent_id,
            details={
                "install_id": install_id,
                "requested": body.requested,
                "highest_risk": highest_risk,
                "allowlisted": bool(allowlisted_pkgs),
                "allowlisted_packages": allowlisted_pkgs,
            },
        )

    # 6. Persist batch CLI evaluation in users/{uid}/scans so mobile Scan History and Dashboard graph see every ALLOWED/BLOCKED run
    batch_risk_level = _effective_risk_label(highest_risk, overall_verdict)
    scan_extra: Dict[str, Any] = {
        "agentId": agent.agent_id,
        "hostname": agent.hostname,
        "sourceDevice": agent.hostname,
        "installId": install_id,
        "verdict": overall_verdict,
        "policyDecision": overall_verdict,
        "threshold": threshold,
        "requestedPackages": list(body.requested),
    }
    if body.idempotency_key:
        scan_extra["idempotencyKey"] = body.idempotency_key

    batch_scan_id = await firebase.create_scan(
        agent.uid,
        scan_type="cli_install",
        input_package_name=primary_pkg,
        package_count=len(item_results),
        extra_fields=scan_extra,
    )
    result_refs: List[str] = []
    for res in item_results:
        res.scan_id = batch_scan_id
        item_key = f"{res.name}=={res.version}@{res.sha256 or ''}"
        rdoc = item_result_docs.get(item_key)
        if rdoc is not None:
            rdoc["scanId"] = batch_scan_id
            ref_id = await firebase.save_scan_result(agent.uid, batch_scan_id, rdoc)
            result_refs.append(ref_id)

    logger.info(
        "Batch decision complete for agent %s (%s): %s (highest_risk=%.1f, count=%d)",
        agent.agent_id,
        agent.hostname,
        overall_verdict,
        highest_risk,
        len(item_results),
    )

    msg = "All packages cleared"
    if overall_verdict == "PENDING_APPROVAL":
        msg = f"Waiting for phone approval ({timeout_sec}s timeout)"
    elif overall_verdict != "ALLOW":
        msg = f"Blocked by PackGuard policy (threshold: {threshold})"

    response_obj = BatchDecisionResponse(
        install_id=install_id,
        verdict=overall_verdict,
        threshold=threshold,
        highest_risk=highest_risk,
        items=item_results,
        message=msg,
        scan_id=batch_scan_id,
        persisted=True,
        pending_approval_ids=pending_approval_ids,
        approval_timeout_seconds=timeout_sec if pending_approval_ids else None,
    )
    await firebase.complete_scan(
        agent.uid,
        batch_scan_id,
        result_refs,
        batch_risk_level,
        overall_risk_score=highest_risk,
        extra_fields={
            "verdict": overall_verdict,
            "policyDecision": overall_verdict,
            "batchResponse": response_obj.model_dump(),
        },
    )
    return response_obj
