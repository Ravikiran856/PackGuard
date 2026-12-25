"""Phase 3 Step (e): Performance tests for bounded parallel batch scanning, timeouts, and cache invalidation."""

from __future__ import annotations

import asyncio
import time
from types import SimpleNamespace

import pytest

from app.core.config import get_settings
from app.services.firebase_service import _MEMORY


def _link_bearer_agent(client, auth_headers):
    start = client.post("/v1/link/start", json={"hostname": "perf-host", "os": "Linux"}).json()
    client.post("/v1/link/confirm", json={"user_code": start["user_code"]}, headers=auth_headers)
    poll = client.get(f"/v1/link/poll?device_code={start['device_code']}").json()
    return poll["agent_token"]


def test_parallel_batch_scanning_bounded_pool_and_timeout(client, auth_headers, monkeypatch):
    """Uncached items in /v1/decisions/batch run concurrently and respect per-item timeouts."""
    settings = get_settings()
    monkeypatch.setattr(settings, "session_required", False)
    monkeypatch.setattr(settings, "scan_worker_concurrency", 4)
    monkeypatch.setattr(settings, "scan_item_timeout_seconds", 0.4)

    token = _link_bearer_agent(client, auth_headers)

    from app.services.scan_service import ScanService

    async def fake_analyze(self, name, version=None):
        if name == "slow-pkg":
            await asyncio.sleep(2.0)
        else:
            await asyncio.sleep(0.15)
        fake_analysis = SimpleNamespace(
            package_name=name,
            package_version=version or "1.0.0",
            known_vulnerabilities=[],
            prediction=SimpleNamespace(
                risk_score=5.0,
                risk_label="safe",
                explanation=["Clean"],
                findings=[],
            ),
            metadata={},
            features={},
        )
        fake_dl = SimpleNamespace(temp_root=__import__("tempfile").mkdtemp())
        return fake_analysis, fake_dl

    monkeypatch.setattr(ScanService, "analyze_package", fake_analyze)
    monkeypatch.setattr(
        ScanService,
        "_build_result_doc",
        lambda self, res: {"resultId": f"res-{res.package_name}", "packageName": res.package_name},
    )

    # 1. Parallelism check: 4 fast items sleeping 0.15s each -> < 0.45s total
    t0 = time.perf_counter()
    r1 = client.post(
        "/v1/decisions/batch",
        json={
            "requested": ["p1"],
            "items": [
                {"name": f"fast-{i}", "version": "1.0.0", "sha256": f"sha_fast_{i}", "filename": "a.whl"}
                for i in range(4)
            ],
        },
        headers={"Authorization": f"Bearer {token}"},
    )
    elapsed = time.perf_counter() - t0
    assert r1.status_code == 200
    assert elapsed < 0.55, f"Expected parallel scan (<0.55s), took {elapsed:.2f}s"

    # 2. Per-item timeout check: slow-pkg exceeds 0.4s -> handled cleanly as BLOCK (fail-closed)
    r2 = client.post(
        "/v1/decisions/batch",
        json={
            "requested": ["slow-pkg"],
            "items": [
                {"name": "slow-pkg", "version": "1.0.0", "sha256": "sha_slow_1", "filename": "s.whl"},
                {"name": "fast-ok", "version": "1.0.0", "sha256": "sha_fast_ok", "filename": "f.whl"},
            ],
        },
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r2.status_code == 200
    by_name = {it["name"]: it for it in r2.json()["items"]}
    assert by_name["slow-pkg"]["verdict"] == "BLOCK"
    assert "timed out" in (by_name["slow-pkg"]["hard_rule_triggered"] or "").lower()
    assert by_name["fast-ok"]["verdict"] == "ALLOW"

    client.app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_scan_cache_invalidated_on_model_or_rules_version_change():
    """Cached entries must miss when modelVersion or rulesVersion changes."""
    from app.deps import get_firebase_service

    fb = get_firebase_service()
    _MEMORY["scan_cache"].clear()
    await fb.save_scan_cache_by_sha256(
        "sha_ver_test",
        {
            "packageName": "six",
            "version": "1.16.0",
            "riskScore": 5.0,
            "modelVersion": "rf_v1.0",
            "rulesVersion": "rules_v1.1",
        },
    )

    hit = await fb.get_scan_cache_by_sha256("sha_ver_test", model_version="rf_v1.0", rules_version="rules_v1.1")
    assert hit is not None

    miss_model = await fb.get_scan_cache_by_sha256("sha_ver_test", model_version="rf_v2.0", rules_version="rules_v1.1")
    assert miss_model is None

    miss_rules = await fb.get_scan_cache_by_sha256("sha_ver_test", model_version="rf_v1.0", rules_version="rules_v1.2")
    assert miss_rules is None
