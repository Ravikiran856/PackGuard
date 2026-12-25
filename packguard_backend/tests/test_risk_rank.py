"""Unit tests for the risk_rank module."""

import os
import tempfile
import matplotlib
matplotlib.use("Agg")
import matplotlib.figure
import matplotlib.pyplot as plt
import pytest
from app.services.risk_rank import show_risk_rank, _normalize_risks, _get_risk_level_and_color


@pytest.fixture(autouse=True)
def cleanup_figures():
    yield
    plt.close("all")


def test_normalize_risks_from_dict():
    data = {"requests": 14.5, "malicious-demo": 95.0}
    norm = _normalize_risks(data)
    assert len(norm) == 2
    assert ("requests", 14.5) in norm
    assert ("malicious-demo", 95.0) in norm


def test_normalize_risks_from_pairs():
    data = [("pkgA", 80), ("pkgB", 20)]
    norm = _normalize_risks(data)
    assert norm == [("pkgA", 80.0), ("pkgB", 20.0)]


def test_risk_level_and_color_cutoffs():
    # red = high, orange = medium, yellow = low, green = very low
    level, color = _get_risk_level_and_color(85.0, 100.0)
    assert level == "high" and color == "#FF4757"

    level, color = _get_risk_level_and_color(50.0, 100.0)
    assert level == "medium" and color == "#FFB020"

    level, color = _get_risk_level_and_color(25.0, 100.0)
    assert level == "low" and color == "#F5D061"

    level, color = _get_risk_level_and_color(10.0, 100.0)
    assert level == "very low" and color == "#00FF9C"


def test_show_risk_rank_sorting_and_save():
    risks = {
        "low_pkg": 12.0,
        "high_pkg": 88.0,
        "med_pkg": 45.0,
    }
    with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tmp:
        tmp_path = tmp.name

    try:
        fig = show_risk_rank(
            risks,
            title="Test Risk Rank",
            max_score=100,
            top_n=2,
            save_path=tmp_path,
            show=False,
        )
        assert isinstance(fig, matplotlib.figure.Figure)
        assert os.path.exists(tmp_path)
        assert os.path.getsize(tmp_path) > 0
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
