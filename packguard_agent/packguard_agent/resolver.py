"""Dry-run pip dependency tree resolution without installing or executing code."""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


def extract_requested_packages(args: List[str]) -> List[str]:
    """Parse root packages from command line arguments (e.g. ['flask>=2.0', '-r', 'req.txt'])."""
    requested: List[str] = []
    skip_next = False
    for i, arg in enumerate(args):
        if skip_next:
            skip_next = False
            continue
        if arg in ("-r", "--requirement", "-c", "--constraint"):
            if i + 1 < len(args):
                req_path = args[i + 1]
                skip_next = True
                if os.path.exists(req_path):
                    try:
                        with open(req_path, "r", encoding="utf-8") as f:
                            for line in f:
                                line = line.strip()
                                if line and not line.startswith("#"):
                                    name = re.split(r"[><=~;\[]", line)[0].strip()
                                    if name:
                                        requested.append(name.lower().replace("_", "-"))
                    except Exception:
                        pass
            continue
        if arg.startswith(("-", "--")):
            continue
        # Positional package specifier: 'flask[async]>=2.0'
        pkg_name = re.split(r"[><=~;\[]", arg)[0].strip()
        if pkg_name:
            requested.append(pkg_name.lower().replace("_", "-"))

    return list(dict.fromkeys(requested))


def _parse_report(report_path: str, default_parent: Optional[str] = None) -> List[Dict[str, Any]]:
    """Parse JSON report from pip install --report into normalized decision items."""
    with open(report_path, "r", encoding="utf-8") as fh:
        data = json.load(fh)

    items: List[Dict[str, Any]] = []
    for entry in data.get("install", []):
        metadata = entry.get("metadata", {})
        download_info = entry.get("download_info", {})
        archive_info = download_info.get("archive_info", {})
        hashes = archive_info.get("hashes", {})

        name = metadata.get("name", "").lower().replace("_", "-")
        version = metadata.get("version", "")

        url = download_info.get("url", "")
        filename = os.path.basename(url.split("#")[0].split("?")[0]) if url else f"{name}-{version}.whl"
        sha256 = hashes.get("sha256", "")

        is_sdist = not (filename.endswith(".whl") or filename.endswith(".egg"))
        needs_build = bool(entry.get("is_direct") or is_sdist)

        items.append({
            "name": name,
            "version": version,
            "sha256": sha256,
            "filename": filename,
            "needs_build": needs_build,
            "parent": default_parent,
        })

    return items


def resolve_dependency_tree(args: List[str]) -> Tuple[List[str], List[Dict[str, Any]]]:
    """
    Run `pip install --dry-run --report <tmp>` without installing and without
    executing setup.py.
    Retries allowing sdists if wheel-only resolution fails.
    """
    requested = extract_requested_packages(args)
    parent_label = requested[0] if requested else None

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp_file:
        report_file = tmp_file.name

    try:
        # Prevent recursive invocation by signaling that this subcall is dry-run
        env = os.environ.copy()
        env["_PACKGUARD_REAL_PIP"] = "1"

        # 1. Try wheel-only dry-run first
        cmd_wheel = [
            sys.executable,
            "-m",
            "pip",
            "install",
            "--dry-run",
            "--ignore-installed",
            "--report",
            report_file,
            "--only-binary=:all:",
            *args,
        ]

        logger.debug("Executing dry-run wheel resolution: %s", " ".join(cmd_wheel))
        proc = subprocess.run(cmd_wheel, capture_output=True, text=True, env=env)

        if proc.returncode == 0 and os.path.exists(report_file) and os.path.getsize(report_file) > 0:
            return requested, _parse_report(report_file, parent_label)

        # 2. Wheel-only failed (sdists needed). Retry without --only-binary=:all:
        logger.debug("Wheel-only resolution failed, retrying with sdist support...")
        cmd_sdist = [
            sys.executable,
            "-m",
            "pip",
            "install",
            "--dry-run",
            "--ignore-installed",
            "--report",
            report_file,
            *args,
        ]
        proc2 = subprocess.run(cmd_sdist, capture_output=True, text=True, env=env)
        if proc2.returncode != 0:
            err_msg = proc2.stderr or proc2.stdout or "pip dry-run resolution failed"
            raise RuntimeError(f"Dependency resolution error: {err_msg.strip()}")

        if os.path.exists(report_file) and os.path.getsize(report_file) > 0:
            return requested, _parse_report(report_file, parent_label)

        raise RuntimeError("No resolution report produced by pip")
    finally:
        if os.path.exists(report_file):
            try:
                os.remove(report_file)
            except Exception:
                pass
