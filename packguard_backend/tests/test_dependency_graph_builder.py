"""Tests for DependencyGraphBuilder cycle handling, deduplication, and error resilience."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

from app.core.config import Settings
from app.services.dependency_graph_builder import DependencyGraphBuilder
from app.services.firebase_service import FirebaseService
from app.services.pypi_client import PackageNotFoundError


def _make_meta(name: str, version: str, requires_dist: list[str]):
    return SimpleNamespace(name=name, version=version, requires_dist=requires_dist)


def test_build_graph_handles_cycles_and_deduplicates_normalized_names():
    settings = Settings(firebase_credentials_path=None, dependency_graph_max_depth=3)
    fb = FirebaseService(settings)
    fb._db = None

    async def _seed():
        await fb.upsert_package_cache("pkg-a", "1.0.0", 2.0, "safe", "test-user")
        await fb.upsert_package_cache("pkg-b", "", 25.0, "suspicious", "test-user")

    asyncio.run(_seed())

    pypi = MagicMock()

    async def _fetch_meta(name: str, version=None):
        norm = name.lower().replace("_", "-")
        if norm == "pkg-a":
            return _make_meta("pkg-a", "1.0.0", ["pkg_b>=1.0"])
        if norm == "pkg-b":
            return _make_meta("pkg-b", "1.0.0", ["Pkg-A>=1.0"])  # circular back-edge with mixed case
        raise PackageNotFoundError(name)

    pypi.fetch_metadata = AsyncMock(side_effect=_fetch_meta)
    scan_service = MagicMock()

    builder = DependencyGraphBuilder(settings, pypi, scan_service, fb)
    result = asyncio.run(builder.build_graph("pkg-a"))

    names = [n["packageName"].lower().replace("_", "-") for n in result["nodes"]]
    assert len(names) == 2
    assert set(names) == {"pkg-a", "pkg-b"}
    assert len(result["edges"]) == 2  # A->B and B->A


def test_build_graph_handles_missing_dependency_gracefully():
    settings = Settings(firebase_credentials_path=None, dependency_graph_max_depth=2)
    fb = FirebaseService(settings)
    fb._db = None

    asyncio.run(fb.upsert_package_cache("root-pkg", "1.0.0", 1.0, "safe", "test-user"))

    pypi = MagicMock()

    async def _fetch_meta(name: str, version=None):
        if name.lower() == "root-pkg":
            return _make_meta("root-pkg", "1.0.0", ["missing-dep>=0.1"])
        raise PackageNotFoundError(name)

    pypi.fetch_metadata = AsyncMock(side_effect=_fetch_meta)
    scan_service = MagicMock()
    scan_service.analyze_package = AsyncMock(side_effect=PackageNotFoundError("missing-dep"))

    builder = DependencyGraphBuilder(settings, pypi, scan_service, fb)
    result = asyncio.run(builder.build_graph("root-pkg"))

    assert len(result["nodes"]) == 2
    missing_node = [n for n in result["nodes"] if n["packageName"] == "missing-dep"][0]
    assert missing_node["riskLevel"] == "unknown"
    assert missing_node["scanned"] is False


def test_build_graph_returns_cached_graph_without_rescanning():
    settings = Settings(firebase_credentials_path=None, dependency_graph_max_depth=2)
    fb = FirebaseService(settings)
    fb._db = None

    asyncio.run(fb.upsert_package_cache("fast-pkg", "1.0.0", 3.0, "safe", "test-user"))

    pypi = MagicMock()
    pypi.fetch_metadata = AsyncMock(return_value=_make_meta("fast-pkg", "1.0.0", []))
    scan_service = MagicMock()

    builder = DependencyGraphBuilder(settings, pypi, scan_service, fb)
    first = asyncio.run(builder.build_graph("fast-pkg"))
    assert len(first["nodes"]) == 1

    # Second call hits dependency_graphs cache without walking children again
    pypi.fetch_metadata.reset_mock()
    second = asyncio.run(builder.build_graph("fast-pkg"))
    assert second["graph_id"] == first["graph_id"]
    assert second["nodes"][0]["riskScore"] == 3.0
    assert pypi.fetch_metadata.call_count == 1


def test_build_graph_returns_partial_data_when_upstream_times_out():
    settings = Settings(firebase_credentials_path=None, dependency_graph_max_depth=2)
    fb = FirebaseService(settings)
    fb._db = None
    fb._memory["dependency_graphs"].clear()

    asyncio.run(fb.upsert_package_cache("partial-root", "1.0.0", 1.0, "safe", "test-user"))

    pypi = MagicMock()

    async def _fetch_meta(name: str, version=None):
        if name.lower() == "partial-root":
            return _make_meta("partial-root", "1.0.0", ["slow-dep>=1.0", "good-dep>=1.0"])
        raise TimeoutError("Upstream PyPI timed out")

    pypi.fetch_metadata = AsyncMock(side_effect=_fetch_meta)
    scan_service = MagicMock()

    async def _analyze(name: str, version=None):
        if name == "slow-dep":
            raise TimeoutError("Timed out")
        return (
            SimpleNamespace(
                package_name=name,
                package_version="1.0.0",
                prediction=SimpleNamespace(risk_label="safe", risk_score=2.0),
                dependencies=[],
            ),
            None,
        )

    scan_service.analyze_package = AsyncMock(side_effect=_analyze)

    builder = DependencyGraphBuilder(settings, pypi, scan_service, fb)
    result = asyncio.run(builder.build_graph("partial-root"))

    names = {n["packageName"] for n in result["nodes"]}
    assert {"partial-root", "slow-dep", "good-dep"} == names
    slow_node = [n for n in result["nodes"] if n["packageName"] == "slow-dep"][0]
    assert slow_node["riskLevel"] == "unknown"
    assert slow_node["scanned"] is False
    good_node = [n for n in result["nodes"] if n["packageName"] == "good-dep"][0]
    assert good_node["riskLevel"] == "safe"
    assert good_node["scanned"] is True
