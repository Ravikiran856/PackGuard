"""Shared thread-safe decision cache used by both pip_shim and the local PyPI proxy.

Prevents double-scanning when `pip_shim` has already evaluated a batch via
`/v1/decisions/batch` and `pip` subsequently downloads the archive through
the local PEP 503 proxy.
"""

from __future__ import annotations

import json
import threading
import time
from typing import Any, Dict, List, Optional

from packguard_agent import config as agent_config

_LOCK = threading.Lock()
_MEMORY_CACHE: Dict[str, Dict[str, Any]] = {}
DEFAULT_TTL_SECONDS = 600.0


def _cache_file():
    return agent_config._CONFIG_DIR / "decisions_cache.json"


def _make_key(name: str, version: str, sha256: str) -> str:
    clean_name = name.strip().lower().replace("_", "-")
    return f"{clean_name}=={version.strip()}+{sha256.strip().lower()}"


def _load_all() -> Dict[str, Any]:
    mem_bucket = _MEMORY_CACHE.setdefault(str(_cache_file()), {})
    path = _cache_file()
    if not path.exists():
        return dict(mem_bucket)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    return dict(mem_bucket)


def _save_all(data: Dict[str, Any]) -> None:
    path = _cache_file()
    _MEMORY_CACHE[str(path)] = dict(data)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    except OSError:
        # In-memory cache remains active if home config dir is non-writable
        pass


def get_cached_decision(
    name: str,
    version: str,
    sha256: str,
    *,
    now_ts: Optional[float] = None,
) -> Optional[Dict[str, Any]]:
    """Return cached decision dict {verdict, score, reason, install_id} if valid and unexpired."""
    if not sha256:
        return None
    key = _make_key(name, version, sha256)
    now = time.time() if now_ts is None else now_ts
    with _LOCK:
        store = _load_all()
        entry = store.get(key)
        if not entry:
            return None
        expires_at = float(entry.get("expires_at", 0.0))
        if expires_at <= now:
            store.pop(key, None)
            _save_all(store)
            return None
        return dict(entry)


def put_cached_decision(
    name: str,
    version: str,
    sha256: str,
    *,
    verdict: str,
    score: float,
    reason: str,
    install_id: str = "",
    ttl_seconds: float = DEFAULT_TTL_SECONDS,
    now_ts: Optional[float] = None,
) -> None:
    """Cache terminal decision (ALLOW or BLOCK) keyed by exact name==version+sha256."""
    if verdict not in ("ALLOW", "BLOCK") or not sha256:
        return
    key = _make_key(name, version, sha256)
    now = time.time() if now_ts is None else now_ts
    with _LOCK:
        store = _load_all()
        # Prune expired entries opportunistically
        store = {k: v for k, v in store.items() if float(v.get("expires_at", 0.0)) > now}
        store[key] = {
            "name": name.strip().lower().replace("_", "-"),
            "version": version.strip(),
            "sha256": sha256.strip().lower(),
            "verdict": verdict,
            "score": float(score),
            "reason": reason,
            "install_id": install_id,
            "cached_at": now,
            "expires_at": now + ttl_seconds,
        }
        _save_all(store)


def save_batch_decisions(
    batch_decision: Dict[str, Any],
    items: Optional[List[Dict[str, Any]]] = None,
    ttl_seconds: float = DEFAULT_TTL_SECONDS,
) -> None:
    """Persist item decisions returned from /v1/decisions/batch into shared cache."""
    install_id = str(batch_decision.get("install_id") or "")
    sha_by_pair: Dict[tuple[str, str], str] = {}
    for req_item in items or []:
        n = str(req_item.get("name") or "").strip().lower().replace("_", "-")
        v = str(req_item.get("version") or "").strip()
        s = str(req_item.get("sha256") or "").strip().lower()
        if n and v and s:
            sha_by_pair[(n, v)] = s

    for res in batch_decision.get("items", []):
        verdict = str(res.get("verdict") or "")
        if verdict not in ("ALLOW", "BLOCK"):
            continue
        name = str(res.get("name") or "").strip().lower().replace("_", "-")
        version = str(res.get("version") or "").strip()
        sha = str(res.get("sha256") or sha_by_pair.get((name, version), "")).strip().lower()
        if not sha:
            continue
        reason = (
            res.get("hard_rule_triggered")
            or (res.get("reasons") or [None])[0]
            or ("Allowed by PackGuard" if verdict == "ALLOW" else "Blocked by PackGuard policy")
        )
        put_cached_decision(
            name,
            version,
            sha,
            verdict=verdict,
            score=float(res.get("score", 0.0)),
            reason=str(reason),
            install_id=install_id,
            ttl_seconds=ttl_seconds,
        )


def clear_decision_cache() -> None:
    with _LOCK:
        path = _cache_file()
        _MEMORY_CACHE.pop(str(path), None)
        if path.exists():
            try:
                path.unlink()
            except Exception:
                pass
