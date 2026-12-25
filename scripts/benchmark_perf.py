#!/usr/bin/env python3
"""
scripts/benchmark_perf.py
=========================
Measures real cold vs. cached scan timings for a small dependency tree (flask)
and a large dependency tree (pandas) through PackGuard's parallel decision engine.
"""

from __future__ import annotations

import asyncio
import os
import secrets
import sys
import time
from pathlib import Path
from typing import Dict, List

ROOT_DIR = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT_DIR / "packguard_backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ.setdefault("ALLOW_DEV_AUTH_BYPASS", "true")
os.environ.setdefault("DEBUG", "false")

from fastapi.testclient import TestClient  # noqa: E402
from app.core.config import get_settings  # noqa: E402
from app.deps import get_pypi_client  # noqa: E402
from app.services import firebase_service as fb_mod  # noqa: E402
from main import create_app  # noqa: E402

TREES: Dict[str, List[str]] = {
    "flask": ["flask", "werkzeug", "jinja2", "click", "itsdangerous", "markupsafe", "blinker"],
    "pandas": ["pandas", "numpy", "python-dateutil", "pytz", "tzdata", "six"],
}


async def _resolve_items(pkgs: List[str]) -> List[Dict]:
    settings = get_settings()
    pypi = get_pypi_client(settings)
    items = []
    for pkg in pkgs:
        meta = await pypi._get_json(f"{settings.pypi_base_url}/{pkg}/json")
        ver = (meta.get("info") or {}).get("version", "")
        urls = meta.get("urls") or []
        chosen = next((u for u in urls if str(u.get("filename", "")).endswith(".whl")), urls[0])
        items.append({
            "name": pkg,
            "version": ver,
            "sha256": (chosen.get("digests") or {}).get("sha256", "").lower(),
            "filename": chosen.get("filename", f"{pkg}.whl"),
            "needs_build": False,
        })
    return items


def main() -> None:
    app = create_app()
    client = TestClient(app)
    auth = {"Authorization": "Bearer dev:bench-user:bench@example.com"}

    start = client.post("/v1/link/start", json={"hostname": "bench", "os": "Linux"}).json()
    client.post("/v1/link/confirm", json={"user_code": start["user_code"]}, headers=auth)
    token = client.get(f"/v1/link/poll?device_code={start['device_code']}").json()["agent_token"]
    agent_headers = {"Authorization": f"Bearer {token}"}

    for tree_name, pkgs in TREES.items():
        items = asyncio.run(_resolve_items(pkgs))
        fb_mod._MEMORY["scan_cache"].clear()

        t0 = time.perf_counter()
        r_cold = client.post(
            "/v1/decisions/batch",
            json={"requested": [tree_name], "items": items},
            headers=agent_headers,
        )
        cold_s = time.perf_counter() - t0
        assert r_cold.status_code == 200, r_cold.text

        t1 = time.perf_counter()
        r_cached = client.post(
            "/v1/decisions/batch",
            json={"requested": [tree_name], "items": items},
            headers=agent_headers,
        )
        cached_s = time.perf_counter() - t1
        assert r_cached.status_code == 200, r_cached.text

        speedup = cold_s / max(cached_s, 1e-6)
        print(
            f"{tree_name:8s} ({len(items)} pkgs): cold={cold_s:6.2f}s | cached={cached_s:6.4f}s | speedup={speedup:6.1f}x",
            flush=True,
        )


if __name__ == "__main__":
    main()
