#!/usr/bin/env python3
"""
calibrate.py
============
PackGuard Phase 2 Calibration Benchmark.

Measures real-world baseline risk scores and false-positive rates by scanning
12 established, widely-used PyPI packages through the existing analysis pipeline:
  - requests, flask, numpy, pandas, django, urllib3,
  - setuptools, pytest, boto3, cryptography, pillow, scipy

Outputs a structured assessment table and provides an analysis of which
AST rules and ML features trigger risk score elevation on benign packages.
"""

from __future__ import annotations

import asyncio
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

# Ensure packguard_backend is on the Python path
ROOT_DIR = Path(__file__).resolve().parent
BACKEND_DIR = ROOT_DIR / "packguard_backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

# Ensure required environment configuration is active
os.environ.setdefault("ALLOW_DEV_AUTH_BYPASS", "true")
os.environ.setdefault("DEBUG", "false")

from app.core.config import get_settings
from app.deps import get_firebase_service, get_pypi_client, get_risk_model, get_scan_service

TARGET_PACKAGES = [
    "requests",
    "flask",
    "numpy",
    "pandas",
    "django",
    "urllib3",
    "setuptools",
    "pytest",
    "boto3",
    "cryptography",
    "pillow",
    "scipy",
    "matplotlib",
    "sqlalchemy",
    "fastapi",
    "pydantic",
    "httpx",
    "click",
    "rich",
    "pyyaml",
    "jinja2",
    "certifi",
    "packaging",
    "wheel",
    "typing-extensions",
    "idna",
    "charset-normalizer",
    "beautifulsoup4",
    "werkzeug",
    "uvicorn",
    "starlette",
    "celery",
]

THRESHOLD = 20.0


async def _scan_one(
    idx: int,
    total: int,
    pkg_name: str,
    scan_service,
    pypi,
    sem: asyncio.Semaphore,
) -> Dict[str, Any]:
    async with sem:
        start_time = time.time()
        downloaded = None
        try:
            analysis, downloaded = await scan_service.analyze_package(pkg_name)
            elapsed = time.time() - start_time
            score = float(analysis.prediction.risk_score)
            verdict = "ALLOW" if score < THRESHOLD else "BLOCK (FP)"
            top_reasons = list(analysis.prediction.explanation[:3])
            findings = list(analysis.prediction.findings or [])
            print(f"[{idx:02d}/{total:02d}] {pkg_name:<20} Done ({elapsed:4.1f}s) -> Score: {score:4.1f}/100 [{verdict}]", flush=True)
            return {
                "package": pkg_name,
                "version": analysis.package_version,
                "score": score,
                "verdict": verdict,
                "elapsed": elapsed,
                "top_reasons": top_reasons,
                "findings": findings,
                "features": dict(analysis.features),
                "error": None,
            }
        except Exception as exc:
            elapsed = time.time() - start_time
            print(f"[{idx:02d}/{total:02d}] {pkg_name:<20} FAILED ({elapsed:4.1f}s) -> {exc}", flush=True)
            return {
                "package": pkg_name,
                "version": "unknown",
                "score": -1.0,
                "verdict": "ERROR",
                "elapsed": elapsed,
                "top_reasons": [str(exc)],
                "findings": [],
                "features": {},
                "error": str(exc),
            }
        finally:
            if downloaded:
                pypi.cleanup(downloaded)


async def run_calibration() -> List[Dict[str, Any]]:
    settings = get_settings()
    pypi = get_pypi_client(settings)
    firebase = get_firebase_service()
    risk_model = get_risk_model()
    scan_service = get_scan_service(settings, pypi, firebase, risk_model)

    print("=" * 80)
    print("           PACKGUARD REAL-WORLD PACKAGE RISK CALIBRATION BENCHMARK")
    print(f"  Target Packages: {len(TARGET_PACKAGES)}  |  Security Policy Threshold: {THRESHOLD:.1f}")
    print("=" * 80)
    print()

    sem = asyncio.Semaphore(2)
    tasks = [
        _scan_one(idx, len(TARGET_PACKAGES), pkg, scan_service, pypi, sem)
        for idx, pkg in enumerate(TARGET_PACKAGES, 1)
    ]
    results = list(await asyncio.gather(*tasks))

    # Sequential retry for any transient PyPI timeouts so >=30 packages succeed
    retry_sem = asyncio.Semaphore(1)
    for i, res in enumerate(results):
        if res["score"] < 0:
            pkg = res["package"]
            print(f"[RETRY] Retrying '{pkg}' sequentially...", flush=True)
            results[i] = await _scan_one(i + 1, len(TARGET_PACKAGES), pkg, scan_service, pypi, retry_sem)

    return results


def print_report(results: List[Dict[str, Any]]) -> None:
    print("\n" + "=" * 90)
    print(f"{'PACKAGE':<16} {'VERSION':<12} {'SCORE':<8} {'VERDICT':<12} {'KEY CONTRIBUTORS / FINDINGS'}")
    print("-" * 90)

    over_threshold = 0
    under_threshold = 0

    for r in results:
        pkg = r["package"]
        ver = r["version"]
        score_str = f"{r['score']:.1f}" if r["score"] >= 0 else "N/A"
        verdict = r["verdict"]

        if r["score"] >= 0:
            if r["score"] >= THRESHOLD:
                over_threshold += 1
            else:
                under_threshold += 1

        reasons = r["top_reasons"]
        reason_summary = reasons[0] if reasons else "No specific findings"
        if len(reason_summary) > 48:
            reason_summary = reason_summary[:45] + "..."

        print(f"{pkg:<16} {ver:<12} {score_str:<8} {verdict:<12} {reason_summary}")
        for extra in reasons[1:]:
            truncated = extra[:60] + "..." if len(extra) > 63 else extra
            print(f"{'':<16} {'':<12} {'':<8} {'':<12}   ↳ {truncated}")

    print("=" * 90)
    total = len(results)
    evaluated = over_threshold + under_threshold
    fp_rate = (over_threshold / evaluated) * 100 if evaluated > 0 else 0
    print(f"\nCalibration Summary:")
    print(f"  - Total Target Packages:     {total} (Evaluated: {evaluated})")
    if evaluated > 0:
        print(f"  - Clean Passes (< {THRESHOLD}):     {under_threshold} ({(under_threshold/evaluated)*100:.1f}%)")
        print(f"  - Blocked (>= {THRESHOLD}):         {over_threshold} ({fp_rate:.1f}% false-positive rate)")

    # Aggregate top rules / features causing scores >= threshold
    from collections import Counter
    rule_counts: Counter[str] = Counter()
    test_dir_hits = 0
    setup_hooks = 0
    for r in results:
        if r["score"] < THRESHOLD:
            continue
        for f in r.get("findings", []):
            title = str(f.get("title") or f.get("category") or "Unknown")
            # Strip trailing code snippet/detail after colon for clean grouping
            rule_name = title.split(":", 1)[0].strip()
            rule_counts[rule_name] += 1
            fp = str(f.get("file_path") or "").lower().replace("\\", "/")
            if any(seg in fp for seg in ("/test", "tests/", "benchmark", "example", "doc/", "docs/")):
                test_dir_hits += 1
            if "setup.py" in fp:
                setup_hooks += 1

    if rule_counts:
        print("\nTop Triggered Rules Across False Positives (>= threshold):")
        for rule, cnt in rule_counts.most_common(12):
            print(f"  - {rule:<52} {cnt} hits")
        print(f"  - Findings located in tests/docs/examples/benchmarks:   {test_dir_hits}")
        print(f"  - Findings located in setup.py:                         {setup_hooks}")
    print("=" * 90 + "\n")


if __name__ == "__main__":
    import argparse
    import json

    parser = argparse.ArgumentParser()
    parser.add_argument("--save-json", help="Optional path to save calibration results JSON")
    args = parser.parse_args()

    benchmark_results = asyncio.run(run_calibration())
    print_report(benchmark_results)
    if args.save_json:
        Path(args.save_json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.save_json).write_text(json.dumps(benchmark_results, indent=2, default=str), encoding="utf-8")
