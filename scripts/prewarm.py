#!/usr/bin/env python3
"""
scripts/prewarm.py
==================
Pre-warms PackGuard's `scan_cache` for the top 500-1000 PyPI packages, keyed
by SHA-256 and invalidated whenever `MODEL_VERSION` or `RULES_VERSION` changes.

Usage:
    python scripts/prewarm.py --limit 500 --concurrency 8 --timeout 45
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
import time
import uuid
from pathlib import Path
from typing import List

import httpx

ROOT_DIR = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT_DIR / "packguard_backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ.setdefault("ALLOW_DEV_AUTH_BYPASS", "true")
os.environ.setdefault("DEBUG", "false")

from app.core.config import get_settings  # noqa: E402
from app.deps import get_firebase_service, get_pypi_client, get_risk_model, get_scan_service  # noqa: E402
from app.services.static_analysis.typosquat_detector import is_typosquat  # noqa: E402
from app.services.typosquat.top_packages import get_trusted_packages  # noqa: E402

TOP_PYPI_URL = "https://hugovk.dev/top-pypi-packages/top-pypi-packages-30-days.min.json"


def fetch_top_packages(limit: int = 500) -> List[str]:
    try:
        resp = httpx.get(TOP_PYPI_URL, timeout=15.0, follow_redirects=True)
        resp.raise_for_status()
        rows = resp.json().get("rows", [])
        pkgs = [str(r["project"]).strip().lower().replace("_", "-") for r in rows if r.get("project")]
        if pkgs:
            return pkgs[:limit]
    except Exception as exc:
        print(f"[prewarm] Falling back to bundled trusted list ({exc})", flush=True)
    return sorted(get_trusted_packages())[:limit]


async def prewarm_one(
    idx: int,
    total: int,
    pkg_name: str,
    settings,
    pypi,
    firebase,
    scan_service,
    trusted: set[str],
    sem: asyncio.Semaphore,
    timeout_s: float,
) -> str:
    async with sem:
        try:
            meta = await pypi._get_json(f"{settings.pypi_base_url}/{pkg_name}/json")
            version = (meta.get("info") or {}).get("version", "")
            urls = meta.get("urls") or []
            sha256 = ""
            for entry in urls:
                if str(entry.get("filename", "")).endswith(".whl"):
                    sha256 = (entry.get("digests") or {}).get("sha256", "").lower()
                    break
            if not sha256 and urls:
                sha256 = (urls[0].get("digests") or {}).get("sha256", "").lower()
            if not sha256:
                return "skip"

            existing = await firebase.get_scan_cache_by_sha256(
                sha256,
                model_version=settings.model_version,
                rules_version=settings.rules_version,
            )
            if existing:
                return "hit"

            async def _run():
                analysis, downloaded = await scan_service.analyze_package(pkg_name, version)
                pypi.cleanup(downloaded)
                return analysis

            analysis = await asyncio.wait_for(_run(), timeout=timeout_s)
            typo_flagged, _, typo_match = is_typosquat(pkg_name, trusted)
            hard_rule = None
            for vuln in (analysis.known_vulnerabilities or []):
                vid = str(vuln.get("id", "")).upper()
                if vid.startswith("MAL-"):
                    hard_rule = f"Known malware advisory ({vuln.get('id')})"
                    break
            if not hard_rule and typo_flagged and typo_match:
                hard_rule = f"Typosquatting risk targeting '{typo_match}'"

            await firebase.save_scan_cache_by_sha256(
                sha256,
                {
                    "packageName": pkg_name,
                    "version": analysis.package_version,
                    "riskScore": float(analysis.prediction.risk_score),
                    "riskLabel": analysis.prediction.risk_label,
                    "findings": list(analysis.prediction.findings),
                    "reasons": list(analysis.prediction.explanation),
                    "knownVulnerabilities": analysis.known_vulnerabilities,
                    "hardRuleTriggered": hard_rule,
                    "scanId": str(uuid.uuid4()),
                    "needsBuildPenaltyApplied": False,
                    "modelVersion": settings.model_version,
                    "rulesVersion": settings.rules_version,
                },
            )
            if idx % 25 == 0 or idx == total:
                print(f"[prewarm {idx}/{total}] cached {pkg_name}=={version} (score={analysis.prediction.risk_score})", flush=True)
            return "warmed"
        except Exception:
            return "error"


async def main_async(limit: int, concurrency: int, timeout_s: float) -> None:
    settings = get_settings()
    pypi = get_pypi_client(settings)
    firebase = get_firebase_service()
    risk_model = get_risk_model()
    scan_service = get_scan_service(settings, pypi, firebase, risk_model)
    trusted = set(get_trusted_packages())

    packages = fetch_top_packages(limit)
    print(
        f"Pre-warming {len(packages)} packages "
        f"(model={settings.model_version}, rules={settings.rules_version}, concurrency={concurrency}, timeout={timeout_s}s)...",
        flush=True,
    )
    t0 = time.perf_counter()
    sem = asyncio.Semaphore(concurrency)
    results = await asyncio.gather(*[
        prewarm_one(i + 1, len(packages), pkg, settings, pypi, firebase, scan_service, trusted, sem, timeout_s)
        for i, pkg in enumerate(packages)
    ])
    elapsed = time.perf_counter() - t0
    counts = {k: results.count(k) for k in ("warmed", "hit", "skip", "error")}
    print(f"Pre-warm finished in {elapsed:.1f}s: {counts}", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Pre-warm PackGuard scan_cache for top PyPI packages.")
    parser.add_argument("--limit", type=int, default=500, help="Number of top PyPI packages (500-1000).")
    parser.add_argument("--concurrency", type=int, default=8, help="Concurrent worker count.")
    parser.add_argument("--timeout", type=float, default=45.0, help="Per-package timeout in seconds.")
    args = parser.parse_args()
    asyncio.run(main_async(args.limit, args.concurrency, args.timeout))


if __name__ == "__main__":
    main()
