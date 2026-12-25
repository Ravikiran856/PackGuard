"""Reproducible detection-quality evaluation runner (`python -m evaluation.run`)."""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import httpx

ROOT_DIR = Path(__file__).resolve().parent.parent
BACKEND_DIR = ROOT_DIR / "packguard_backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ.setdefault("ALLOW_DEV_AUTH_BYPASS", "true")
os.environ.setdefault("DEBUG", "false")

from app.core.config import get_settings  # noqa: E402
from app.deps import get_firebase_service, get_pypi_client, get_risk_model, get_scan_service  # noqa: E402
from app.services.cve_lookup import lookup_package_cves  # noqa: E402
from app.services.static_analysis.feature_extractor import extract_features  # noqa: E402
from app.services.static_analysis.metadata_features import extract_metadata_from_json  # noqa: E402
from app.services.static_analysis.typosquat_detector import is_typosquat  # noqa: E402
from app.services.typosquat.top_packages import get_trusted_packages  # noqa: E402
from evaluation.datasets import (  # noqa: E402
    BENIGN_PACKAGES,
    DATADOG_RAW_BASE,
    SYNTHETIC_FIXTURES,
    list_datadog_malicious_zips,
    safe_extract_zip_bytes,
)

CURRENT_THRESHOLD = 20.0
THRESHOLD_GRID = [10.0, 15.0, 20.0, 25.0, 30.0, 35.0, 40.0, 45.0, 50.0, 55.0, 60.0, 65.0, 70.0, 75.0, 80.0]


def _check_hard_rule(pkg_name: str, known_vulns: List[Dict[str, Any]], trusted: set[str]) -> Optional[str]:
    for vuln in (known_vulns or []):
        vid = str(vuln.get("id", "")).upper()
        aliases = [str(a).upper() for a in vuln.get("aliases", [])]
        if vid.startswith("MAL-") or any(a.startswith("MAL-") for a in aliases):
            return f"OSV malware advisory ({vuln.get('id')})"
    typo_flagged, _, typo_match = is_typosquat(pkg_name, trusted)
    if typo_flagged and typo_match:
        return f"Typosquatting risk targeting '{typo_match}'"
    return None


async def _scan_benign_one(
    idx: int,
    total: int,
    pkg_name: str,
    scan_service,
    pypi,
    trusted: set[str],
    sem: asyncio.Semaphore,
) -> Dict[str, Any]:
    async with sem:
        t0 = time.time()
        last_err = ""
        for attempt in range(2):
            downloaded = None
            try:
                analysis, downloaded = await scan_service.analyze_package(pkg_name)
                score = float(analysis.prediction.risk_score)
                hard_rule = _check_hard_rule(pkg_name, analysis.known_vulnerabilities, trusted)
                top_reasons = list(analysis.prediction.explanation[:3])
                elapsed = round(time.time() - t0, 2)
                print(f"[BENIGN {idx:03d}/{total:03d}] {pkg_name:<22} score={score:5.1f} ({elapsed}s)", flush=True)
                return {
                    "sample_id": pkg_name,
                    "package": pkg_name,
                    "version": analysis.package_version,
                    "dataset": "pypi_benign",
                    "ground_truth": "benign",
                    "score": score,
                    "hard_rule": hard_rule or "",
                    "top_reason": "; ".join(top_reasons) if top_reasons else "Clean",
                    "elapsed_s": elapsed,
                    "error": "",
                }
            except Exception as exc:
                last_err = str(exc)
                await asyncio.sleep(0.5)
            finally:
                if downloaded:
                    pypi.cleanup(downloaded)
        elapsed = round(time.time() - t0, 2)
        print(f"[BENIGN {idx:03d}/{total:03d}] {pkg_name:<22} FAILED: {last_err[:80]}", flush=True)
        return {
            "sample_id": pkg_name,
            "package": pkg_name,
            "version": "unknown",
            "dataset": "pypi_benign",
            "ground_truth": "benign",
            "score": None,
            "hard_rule": "",
            "top_reason": "",
            "elapsed_s": elapsed,
            "error": last_err,
        }


async def _scan_datadog_one(
    idx: int,
    total: int,
    pkg_name: str,
    version: str,
    rel_path: str,
    risk_model,
    trusted: set[str],
    sem: asyncio.Semaphore,
) -> Dict[str, Any]:
    async with sem:
        t0 = time.time()
        url = DATADOG_RAW_BASE + rel_path
        try:
            async with httpx.AsyncClient(timeout=25.0) as client:
                resp = await client.get(url)
                resp.raise_for_status()
                zip_bytes = resp.content

            # Static-only extraction in an isolated temp folder, never executed/imported
            with tempfile.TemporaryDirectory(prefix="pg_eval_mal_") as tmpdir:
                safe_extract_zip_bytes(zip_bytes, tmpdir)
                static_feats = extract_features(tmpdir, trusted)

                # Optional static metadata JSON bundled by DataDog (never executed)
                pkg_json_data = None
                for candidate in Path(tmpdir).rglob("package_info-*.json"):
                    try:
                        parsed = json.loads(candidate.read_text(encoding="utf-8", errors="ignore"))
                        pkg_json_data = parsed if isinstance(parsed, dict) else None
                    except Exception:
                        pkg_json_data = None
                    break

                meta_feats = extract_metadata_from_json(pkg_json_data)
                combined = dict(static_feats)
                combined.update(meta_feats)
                pred = risk_model.predict(combined, findings=static_feats.findings)

            # Also check OSV MAL-* advisories & typosquat hard rules
            vulns_res = await lookup_package_cves(pkg_name, version)
            vulns = vulns_res[0] if isinstance(vulns_res, tuple) else vulns_res
            hard_rule = _check_hard_rule(pkg_name, vulns, trusted)
            score = float(pred.risk_score)
            top_reasons = list(pred.explanation[:3])
            elapsed = round(time.time() - t0, 2)
            print(
                f"[MALWARE {idx:02d}/{total:02d}] {pkg_name:<22} score={score:5.1f} hard={bool(hard_rule)} ({elapsed}s)",
                flush=True,
            )
            return {
                "sample_id": f"{pkg_name}@{version}",
                "package": pkg_name,
                "version": version,
                "dataset": "datadog_malicious",
                "ground_truth": "malicious",
                "score": score,
                "hard_rule": hard_rule or "",
                "top_reason": "; ".join(top_reasons) if top_reasons else "No static findings",
                "elapsed_s": elapsed,
                "error": "",
            }
        except Exception as exc:
            elapsed = round(time.time() - t0, 2)
            print(f"[MALWARE {idx:02d}/{total:02d}] {pkg_name:<22} FAILED: {str(exc)[:80]}", flush=True)
            return {
                "sample_id": f"{pkg_name}@{version}",
                "package": pkg_name,
                "version": version,
                "dataset": "datadog_malicious",
                "ground_truth": "malicious",
                "score": None,
                "hard_rule": "",
                "top_reason": "",
                "elapsed_s": elapsed,
                "error": str(exc),
            }


def _scan_synthetic_fixtures(risk_model, trusted: set[str]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for key, spec in SYNTHETIC_FIXTURES.items():
        pkg_name = spec["package"]
        with tempfile.TemporaryDirectory(prefix="pg_eval_synth_") as tmpdir:
            root = Path(tmpdir)
            for rel, content in spec["files"].items():
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")
            static_feats = extract_features(str(root), trusted)
            meta_feats = extract_metadata_from_json(None)
            combined = dict(static_feats)
            combined.update(meta_feats)
            pred = risk_model.predict(combined, findings=static_feats.findings)
            hard_rule = _check_hard_rule(pkg_name, [], trusted)
            rows.append(
                {
                    "sample_id": key,
                    "package": pkg_name,
                    "version": "0.0.0-synth",
                    "dataset": f"synthetic:{spec['attack_class']}",
                    "ground_truth": "malicious",
                    "score": float(pred.risk_score),
                    "hard_rule": hard_rule or "",
                    "top_reason": "; ".join(pred.explanation[:3]) if pred.explanation else "No static findings",
                    "elapsed_s": 0.0,
                    "error": "",
                }
            )
    return rows


def _compute_metrics(rows: List[Dict[str, Any]], threshold: float, include_hard_rules: bool) -> Dict[str, Any]:
    tp = fp = tn = fn = 0
    for r in rows:
        score = r["score"]
        if score is None:
            continue
        predicted_malicious = (score >= threshold) or (include_hard_rules and bool(r["hard_rule"]))
        is_mal = r["ground_truth"] == "malicious"
        if is_mal and predicted_malicious:
            tp += 1
        elif is_mal and not predicted_malicious:
            fn += 1
        elif not is_mal and predicted_malicious:
            fp += 1
        else:
            tn += 1

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    return {
        "threshold": threshold,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "fpr": round(fpr, 4),
        "f1": round(f1, 4),
    }


def _write_csv(rows: List[Dict[str, Any]], out_csv: Path) -> None:
    fieldnames = [
        "sample_id", "package", "version", "dataset", "ground_truth",
        "score", "hard_rule", "verdict_at_20", "top_reason", "elapsed_s", "error",
    ]
    with open(out_csv, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for r in rows:
            row = dict(r)
            if row["score"] is None:
                row["verdict_at_20"] = "ERROR"
            elif row["score"] >= CURRENT_THRESHOLD or row["hard_rule"]:
                row["verdict_at_20"] = "BLOCK"
            else:
                row["verdict_at_20"] = "ALLOW"
            writer.writerow(row)


def _write_report(
    rows: List[Dict[str, Any]],
    out_md: Path,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    valid = [r for r in rows if r["score"] is not None]
    benign_valid = [r for r in valid if r["ground_truth"] == "benign"]
    mal_valid = [r for r in valid if r["ground_truth"] == "malicious"]
    errors = [r for r in rows if r["score"] is None]

    m_score_only = _compute_metrics(valid, CURRENT_THRESHOLD, include_hard_rules=False)
    m_full = _compute_metrics(valid, CURRENT_THRESHOLD, include_hard_rules=True)

    curve_score_only = [_compute_metrics(valid, t, include_hard_rules=False) for t in THRESHOLD_GRID]
    curve_full = [_compute_metrics(valid, t, include_hard_rules=True) for t in THRESHOLD_GRID]

    best_score_only = max(curve_score_only, key=lambda x: (x["f1"], -x["fpr"]))
    best_full = max(curve_full, key=lambda x: (x["f1"], -x["fpr"]))

    fps = [r for r in benign_valid if r["score"] >= CURRENT_THRESHOLD or r["hard_rule"]]
    fns_full = [r for r in mal_valid if r["score"] < CURRENT_THRESHOLD and not r["hard_rule"]]
    fns_score = [r for r in mal_valid if r["score"] < CURRENT_THRESHOLD]

    lines: List[str] = [
        "# PackGuard Detection-Quality Evaluation Report",
        "",
        f"- **Benign packages evaluated:** {len(benign_valid)} (requested {len([r for r in rows if r['ground_truth'] == 'benign'])})",
        f"- **Malicious samples evaluated:** {len(mal_valid)} "
        f"({len([r for r in mal_valid if r['dataset'] == 'datadog_malicious'])} real DataDog PyPI malware + "
        f"{len([r for r in mal_valid if r['dataset'].startswith('synthetic:')])} synthetic attack fixtures)",
        f"- **Fetch/scan errors skipped from metrics:** {len(errors)}",
        f"- **Current threshold:** `{CURRENT_THRESHOLD}`",
        "",
        "## 1. Confusion Matrix & Metrics at Current Threshold (`20.0`)",
        "",
        "### A. Full PackGuard Engine (ML/Static Score >= 20.0 OR Hard Rules: OSV `MAL-*` / Typosquat)",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| True Positives (TP) | {m_full['tp']} |",
        f"| False Positives (FP) | {m_full['fp']} |",
        f"| True Negatives (TN) | {m_full['tn']} |",
        f"| False Negatives (FN) | {m_full['fn']} |",
        f"| Detection Rate (Recall) | {m_full['recall'] * 100:.1f}% |",
        f"| Precision | {m_full['precision'] * 100:.1f}% |",
        f"| False-Positive Rate (FPR) | {m_full['fpr'] * 100:.1f}% |",
        f"| F1 Score | {m_full['f1']:.4f} |",
        "",
        "### B. Static + ML Score Only (`score >= 20.0`, excluding hard rules)",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| True Positives (TP) | {m_score_only['tp']} |",
        f"| False Positives (FP) | {m_score_only['fp']} |",
        f"| True Negatives (TN) | {m_score_only['tn']} |",
        f"| False Negatives (FN) | {m_score_only['fn']} |",
        f"| Detection Rate (Recall) | {m_score_only['recall'] * 100:.1f}% |",
        f"| Precision | {m_score_only['precision'] * 100:.1f}% |",
        f"| False-Positive Rate (FPR) | {m_score_only['fpr'] * 100:.1f}% |",
        f"| F1 Score | {m_score_only['f1']:.4f} |",
        "",
        "## 2. Precision / Recall Curve Across Thresholds",
        "",
        "### Full Engine (Score >= T or Hard Rule)",
        "",
        "| Threshold | TP | FP | TN | FN | Precision | Recall | FPR | F1 |",
        "|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for c in curve_full:
        lines.append(
            f"| {c['threshold']:.0f} | {c['tp']} | {c['fp']} | {c['tn']} | {c['fn']} | "
            f"{c['precision']*100:.1f}% | {c['recall']*100:.1f}% | {c['fpr']*100:.1f}% | {c['f1']:.4f} |"
        )
    lines.extend([
        "",
        f"**Recommended threshold (Full Engine, max F1):** `{best_full['threshold']:.0f}` "
        f"(Precision={best_full['precision']*100:.1f}%, Recall={best_full['recall']*100:.1f}%, "
        f"FPR={best_full['fpr']*100:.1f}%, F1={best_full['f1']:.4f})",
        "",
        f"**Recommended threshold (Score-only, max F1):** `{best_score_only['threshold']:.0f}` "
        f"(Precision={best_score_only['precision']*100:.1f}%, Recall={best_score_only['recall']*100:.1f}%, "
        f"FPR={best_score_only['fpr']*100:.1f}%, F1={best_score_only['f1']:.4f})",
        "",
        "## 3. Missed Malware (False Negatives at Threshold 20.0)",
        "",
        f"- **Full Engine missed:** {len(fns_full)}",
        f"- **Score-only missed:** {len(fns_score)}",
        "",
    ])
    if fns_score:
        lines.append("| Sample | Dataset | Score | Hard Rule | Reason / Findings |")
        lines.append("|---|---|---:|---|---|")
        for r in fns_score:
            lines.append(
                f"| `{r['sample_id']}` | {r['dataset']} | {r['score']:.1f} | {r['hard_rule'] or 'None'} | {r['top_reason']} |"
            )
    else:
        lines.append("None — 100% of evaluated malware samples scored >= 20.0.")

    lines.extend([
        "",
        f"## 4. False Positives on Benign Packages at Threshold 20.0 ({len(fps)} total)",
        "",
        "| Package | Version | Score | Top Reason |",
        "|---|---|---:|---|",
    ])
    for r in sorted(fps, key=lambda x: -x["score"]):
        lines.append(f"| `{r['package']}` | {r['version']} | {r['score']:.1f} | {r['top_reason']} |")

    lines.extend([
        "",
        "## 5. Honest Limitations & Train/Test Leakage Check",
        "",
        "1. **Training vs. Evaluation Data (No Real-Sample Leakage, Synthetic Model Limit):** "
        "Inspecting `packguard_backend/ml/train_model.py` shows the current Random Forest artifact "
        "(`risk_random_forest.pkl`) was trained on a 50-row synthetic distribution (`generate_synthetic_dataset(n_rows=50)`), "
        "NOT on real PyPI packages or DataDog malware samples. Therefore, there is **zero train/test leakage** with the "
        "100+ PyPI benign packages or the DataDog malware set. However, because the RF was trained on synthetic features "
        "(where `safe` samples had `external_url_count` ~ Poisson(0.3) and `has_file_system_access` ~ 0.2), real-world "
        "popular packages with documentation URLs or file I/O are pushed above `20.0`, causing high FPR at low thresholds.",
        "2. **Dataset Size:** This evaluation covers ~105 popular PyPI packages and ~50 DataDog malicious PyPI packages "
        "plus 6 synthetic attack fixtures. It does not cover all PyPI packages or private internal packages.",
        "3. **Static-Only Limitation:** Dynamic/runtime-only payloads (e.g. encrypted payloads decrypted via external C2 keys) "
        "cannot be unpacked statically, though network+exec and obfuscation indicators still flag suspicious patterns.",
    ])

    out_md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return m_full, best_full


async def main_async(
    benign_limit: int,
    malicious_limit: int,
    concurrency: int,
    reuse_benign_csv: Optional[str] = None,
) -> None:
    settings = get_settings()
    pypi = get_pypi_client(settings)
    firebase = get_firebase_service()
    risk_model = get_risk_model()
    scan_service = get_scan_service(settings, pypi, firebase, risk_model)
    trusted = get_trusted_packages()

    benign_list = BENIGN_PACKAGES[:benign_limit]
    print(f"Listing up to {malicious_limit} real malicious PyPI samples from DataDog dataset...", flush=True)
    mal_specs = list_datadog_malicious_zips(limit=malicious_limit)
    print(f"Found {len(mal_specs)} DataDog malicious samples; scanning {len(benign_list)} benign + {len(mal_specs)} malicious + {len(SYNTHETIC_FIXTURES)} synthetic...", flush=True)

    sem = asyncio.Semaphore(concurrency)
    benign_rows: List[Dict[str, Any]] = []
    if reuse_benign_csv and Path(reuse_benign_csv).exists():
        with open(reuse_benign_csv, "r", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                if row.get("ground_truth") == "benign" and row.get("score") not in (None, ""):
                    benign_rows.append({
                        "sample_id": row["sample_id"],
                        "package": row["package"],
                        "version": row["version"],
                        "dataset": row["dataset"],
                        "ground_truth": "benign",
                        "score": float(row["score"]),
                        "hard_rule": row.get("hard_rule", ""),
                        "top_reason": row.get("top_reason", ""),
                        "elapsed_s": float(row.get("elapsed_s") or 0.0),
                        "error": row.get("error", ""),
                    })
        print(f"Reused {len(benign_rows)} benign rows from {reuse_benign_csv}.", flush=True)

    mal_tasks = [
        _scan_datadog_one(i + 1, len(mal_specs), pkg, ver, path, risk_model, trusted, sem)
        for i, (pkg, ver, path) in enumerate(mal_specs)
    ]

    if benign_rows:
        mal_rows = await asyncio.gather(*mal_tasks)
    else:
        benign_tasks = [
            _scan_benign_one(i + 1, len(benign_list), pkg, scan_service, pypi, trusted, sem)
            for i, pkg in enumerate(benign_list)
        ]
        benign_rows, mal_rows = await asyncio.gather(
            asyncio.gather(*benign_tasks),
            asyncio.gather(*mal_tasks),
        )
    synth_rows = _scan_synthetic_fixtures(risk_model, trusted)

    all_rows = list(benign_rows) + list(mal_rows) + synth_rows
    out_dir = Path(__file__).resolve().parent
    out_csv = out_dir / "results.csv"
    out_md = out_dir / "report.md"

    _write_csv(all_rows, out_csv)
    m_full, best_full = _write_report(all_rows, out_md)

    print("\n=== EVALUATION COMPLETE ===", flush=True)
    print(f"CSV:    {out_csv}", flush=True)
    print(f"Report: {out_md}", flush=True)
    print(
        f"At threshold 20.0 (Full Engine): Recall={m_full['recall']*100:.1f}%, "
        f"Precision={m_full['precision']*100:.1f}%, FPR={m_full['fpr']*100:.1f}%, F1={m_full['f1']:.4f}",
        flush=True,
    )
    print(
        f"Recommended threshold (max F1): {best_full['threshold']:.0f} -> "
        f"Recall={best_full['recall']*100:.1f}%, Precision={best_full['precision']*100:.1f}%, "
        f"FPR={best_full['fpr']*100:.1f}%, F1={best_full['f1']:.4f}",
        flush=True,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Run PackGuard detection-quality evaluation.")
    parser.add_argument("--benign-limit", type=int, default=105, help="Number of benign PyPI packages to scan.")
    parser.add_argument("--malicious-limit", type=int, default=50, help="Number of DataDog malicious samples to scan.")
    parser.add_argument("--concurrency", type=int, default=6, help="Max concurrent package scans.")
    parser.add_argument("--reuse-benign-csv", type=str, default=None, help="Optional CSV to reuse previously scanned benign rows.")
    args = parser.parse_args()
    asyncio.run(main_async(args.benign_limit, args.malicious_limit, args.concurrency, args.reuse_benign_csv))


if __name__ == "__main__":
    main()
