"""Build dependency graphs with per-node risk scores for visualization."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from app.core.config import Settings
from app.services.centrality import BLAST_RADIUS_SCOPE, compute_graph_centrality
from app.services.firebase_service import FirebaseService
from app.services.pypi_client import PackageNotFoundError, PyPIClient
from app.services.scan_service import ScanService

logger = logging.getLogger(__name__)

RISK_COLORS = {
    "safe": "#15803D",
    "suspicious": "#B45309",
    "high_risk": "#B91C1C",
    "unknown": "#64748B",
}


def _norm_pkg(name: str) -> str:
    return name.strip().lower().replace("_", "-")


def _extract_dep_name_and_spec(raw_dep: str) -> Tuple[str, str]:
    raw_spec = raw_dep.split(";")[0].strip()
    clean_dep = raw_spec.split()[0].split("[")[0].strip()
    for op in ("==", ">=", "<=", "~=", "!=", ">", "<"):
        if op in clean_dep:
            clean_dep = clean_dep.split(op, 1)[0].strip()
    return _norm_pkg(clean_dep), raw_spec


class DependencyGraphBuilder:
    def __init__(
        self,
        settings: Settings,
        pypi: PyPIClient,
        scan_service: ScanService,
        firebase: FirebaseService,
    ) -> None:
        self._settings = settings
        self._pypi = pypi
        self._scan_service = scan_service
        self._firebase = firebase
        self._inflight: Dict[str, asyncio.Task[Dict[str, Any]]] = {}

    async def build_graph(
        self,
        package_name: str,
        version: Optional[str] = None,
        max_depth: Optional[int] = None,
    ) -> Dict[str, Any]:
        depth_limit = max_depth or self._settings.dependency_graph_max_depth
        inflight_key = f"{_norm_pkg(package_name)}@{version or 'latest'}:d{depth_limit}"
        existing_task = self._inflight.get(inflight_key)
        if existing_task is not None and not existing_task.done():
            return await existing_task

        task = asyncio.create_task(
            self._build_graph_impl(package_name, version=version, max_depth=max_depth)
        )
        self._inflight[inflight_key] = task
        try:
            return await task
        finally:
            if self._inflight.get(inflight_key) is task:
                self._inflight.pop(inflight_key, None)

    async def _build_graph_impl(
        self,
        package_name: str,
        version: Optional[str] = None,
        max_depth: Optional[int] = None,
    ) -> Dict[str, Any]:
        depth_limit = max_depth or self._settings.dependency_graph_max_depth
        max_nodes = 45
        per_item_timeout = min(15.0, float(getattr(self._settings, "scan_item_timeout_seconds", 15.0)))
        total_budget_seconds = 25.0
        started_monotonic = time.monotonic()
        worker_sem = asyncio.Semaphore(max(1, min(4, getattr(self._settings, "scan_worker_concurrency", 4))))

        root_meta = await self._pypi.fetch_metadata(package_name, version)
        graph_id = hashlib.sha256(
            f"{root_meta.name}:{root_meta.version}:d{depth_limit}".encode()
        ).hexdigest()[:16]

        # Fast path: return cached graph if fresh (< 1 hour) and complete schema present
        try:
            cached_graph = await self._firebase.get_dependency_graph(graph_id)
            if cached_graph and isinstance(cached_graph.get("nodes"), list) and cached_graph["nodes"]:
                gen_at = cached_graph.get("generatedAt")
                is_fresh = True
                if isinstance(gen_at, datetime):
                    gen_utc = gen_at if gen_at.tzinfo else gen_at.replace(tzinfo=timezone.utc)
                    is_fresh = (datetime.now(timezone.utc) - gen_utc) < timedelta(hours=1)
                if is_fresh and all("riskScore" in n for n in cached_graph["nodes"]):
                    norm_edges = [
                        {
                            "source": e.get("source") or e.get("from", ""),
                            "target": e.get("target") or e.get("to", ""),
                        }
                        for e in (cached_graph.get("edges") or [])
                    ]
                    return {
                        "graph_id": cached_graph.get("graphId", graph_id),
                        "root_package": cached_graph.get("rootPackage", root_meta.name),
                        "root_version": cached_graph.get("rootVersion", root_meta.version),
                        "nodes": cached_graph["nodes"],
                        "edges": norm_edges,
                        "blast_radius_scope": cached_graph.get("blastRadiusScope", BLAST_RADIUS_SCOPE),
                    }
        except Exception:
            logger.debug("Dependency graph cache lookup skipped for %s", graph_id)

        nodes: List[Dict[str, Any]] = []
        edges: List[Dict[str, str]] = []
        edge_set: Set[Tuple[str, str]] = set()
        visited: Set[str] = set()
        node_index: Dict[str, str] = {}

        def _add_edge(src: Optional[str], dst: Optional[str]) -> None:
            if not src or not dst:
                return
            key = (src, dst)
            if key not in edge_set:
                edge_set.add(key)
                edges.append({"source": src, "target": dst})

        def _add_node(
            name: str,
            ver: str,
            risk_label: str,
            risk_score: float,
            *,
            version_spec: Optional[str] = None,
            scanned: bool = True,
        ) -> str:
            norm = _norm_pkg(name)
            node_key = f"{norm}@{ver}"
            if node_key in node_index:
                return node_index[node_key]
            # Also reuse normalized package node if same package already added with generic 'latest'/'cached'
            latest_key = f"{norm}@latest"
            if latest_key in node_index:
                return node_index[latest_key]

            node_id = f"n{len(nodes) + 1}"
            node_index[node_key] = node_id
            node_index.setdefault(f"{norm}@latest", node_id)
            nodes.append(
                {
                    "id": node_id,
                    "label": name,
                    "packageName": name,
                    "version": ver,
                    "versionSpec": version_spec or (f"=={ver}" if ver and ver not in ("unknown", "cached") else None),
                    "scanned": scanned,
                    "riskLevel": risk_label,
                    "riskScore": risk_score,
                    "risk_color": RISK_COLORS.get(risk_label, RISK_COLORS["unknown"]),
                }
            )
            return node_id

        async def _walk(
            name: str,
            ver: Optional[str],
            current_depth: int,
            parent_id: Optional[str],
            req_spec: Optional[str] = None,
        ) -> None:
            if current_depth > depth_limit or len(nodes) >= max_nodes:
                return

            norm = _norm_pkg(name)
            visit_key = f"{norm}@{ver or 'latest'}"
            if visit_key in visited or f"{norm}@latest" in visited:
                child_id = node_index.get(visit_key) or node_index.get(f"{norm}@latest")
                _add_edge(parent_id, child_id)
                return
            visited.add(visit_key)
            if ver is None:
                visited.add(f"{norm}@latest")

            child_deps: List[Tuple[str, Optional[str]]] = []
            node_id: Optional[str] = None

            async with worker_sem:
                if len(nodes) >= max_nodes:
                    return
                try:
                    cached = await self._firebase.get_package_cache(norm, ver or "")
                    if cached:
                        risk_label = cached.get("riskLabel") or cached.get("riskLevel", "safe")
                        risk_score = float(cached.get("riskScore", 0.0))
                        node_id = _add_node(
                            name,
                            ver or "cached",
                            risk_label,
                            risk_score,
                            version_spec=req_spec,
                            scanned=risk_label != "unknown",
                        )
                        _add_edge(parent_id, node_id)
                        if current_depth < depth_limit:
                            try:
                                meta = await asyncio.wait_for(
                                    self._pypi.fetch_metadata(name, ver),
                                    timeout=per_item_timeout,
                                )
                                for dep in (meta.requires_dist or [])[:8]:
                                    clean_dep, raw_spec = _extract_dep_name_and_spec(dep)
                                    if clean_dep:
                                        child_deps.append((clean_dep, raw_spec))
                            except Exception:
                                pass
                    elif (time.monotonic() - started_monotonic) > total_budget_seconds:
                        # Time budget reached: emit partial metadata node without blocking the HTTP response
                        node_id = _add_node(
                            name,
                            ver or "unknown",
                            "unknown",
                            0.0,
                            version_spec=req_spec,
                            scanned=False,
                        )
                        _add_edge(parent_id, node_id)
                        return
                    else:
                        analysis, downloaded = await asyncio.wait_for(
                            self._scan_service.analyze_package(name, ver),
                            timeout=per_item_timeout,
                        )
                        self._pypi.cleanup(downloaded)
                        node_id = _add_node(
                            analysis.package_name,
                            analysis.package_version,
                            analysis.prediction.risk_label,
                            analysis.prediction.risk_score,
                            version_spec=req_spec or f"=={analysis.package_version}",
                            scanned=True,
                        )
                        node_index[visit_key] = node_id
                        _add_edge(parent_id, node_id)

                        if current_depth < depth_limit:
                            dep_specs: Dict[str, str] = {}
                            try:
                                meta = await asyncio.wait_for(
                                    self._pypi.fetch_metadata(analysis.package_name, analysis.package_version),
                                    timeout=per_item_timeout,
                                )
                                for raw_dep in (meta.requires_dist or []):
                                    dep_name, raw_spec = _extract_dep_name_and_spec(raw_dep)
                                    if dep_name:
                                        dep_specs.setdefault(dep_name, raw_spec)
                            except Exception:
                                pass

                            for dep in analysis.dependencies[:12]:
                                norm_dep = _norm_pkg(dep)
                                child_deps.append((dep, dep_specs.get(norm_dep)))
                except PackageNotFoundError:
                    node_id = _add_node(
                        name,
                        ver or "unknown",
                        "unknown",
                        0.0,
                        version_spec=req_spec,
                        scanned=False,
                    )
                    _add_edge(parent_id, node_id)
                    return
                except Exception:
                    logger.exception("Graph walk failed for %s", name)
                    node_id = _add_node(
                        name,
                        ver or "unknown",
                        "unknown",
                        0.0,
                        version_spec=req_spec,
                        scanned=False,
                    )
                    _add_edge(parent_id, node_id)
                    return

            if child_deps and node_id and len(nodes) < max_nodes:
                await asyncio.gather(
                    *[
                        _walk(dep, None, current_depth + 1, node_id, req_spec=spec)
                        for dep, spec in child_deps
                    ]
                )

        await _walk(root_meta.name, root_meta.version, 0, None, req_spec=f"=={root_meta.version}")

        # Compute in-degree, NetworkX degree centrality, tree depth, and blast-radius criticality
        compute_graph_centrality(nodes, edges, root_package=root_meta.name)

        graph_doc = {
            "graphId": graph_id,
            "rootPackage": root_meta.name,
            "rootVersion": root_meta.version,
            "nodes": nodes,
            "edges": edges,
            "blastRadiusScope": BLAST_RADIUS_SCOPE,
            "generatedAt": datetime.now(timezone.utc),
        }
        await self._firebase.save_dependency_graph(graph_doc)

        return {
            "graph_id": graph_id,
            "root_package": root_meta.name,
            "root_version": root_meta.version,
            "nodes": nodes,
            "edges": edges,
            "blast_radius_scope": BLAST_RADIUS_SCOPE,
        }
