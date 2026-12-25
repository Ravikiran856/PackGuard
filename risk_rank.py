"""
risk_rank.py
============
Reusable visualization module for ranking risks as a colored horizontal bar chart.

Exposes:
    show_risk_rank(risks, title="Risk Rank", max_score=100, top_n=None,
                   save_path=None, show=True)
"""

from __future__ import annotations

import logging
import os
from typing import Any, Dict, List, Optional, Tuple, Union

import matplotlib
import matplotlib.patches as mpatches
import matplotlib.pyplot as plt

logger = logging.getLogger(__name__)


def _normalize_risks(
    risks: Union[Dict[str, float], List[Tuple[str, float]], List[Dict[str, Any]]]
) -> List[Tuple[str, float]]:
    """Convert dict or various list formats into a list of (name, score) tuples."""
    if isinstance(risks, dict):
        return [(str(k), float(v)) for k, v in risks.items()]

    normalized: List[Tuple[str, float]] = []
    if isinstance(risks, (list, tuple)):
        for item in risks:
            if isinstance(item, (tuple, list)) and len(item) >= 2:
                normalized.append((str(item[0]), float(item[1])))
            elif isinstance(item, dict):
                name = (
                    item.get("name")
                    or item.get("packageName")
                    or item.get("package_name")
                    or "unknown"
                )
                raw_score = (
                    item.get("score")
                    if item.get("score") is not None
                    else item.get("riskScore", item.get("risk_score", 0.0))
                )
                normalized.append((str(name), float(raw_score)))
    return normalized


def _get_risk_level_and_color(score: float, max_score: float = 100.0) -> Tuple[str, str]:
    """
    Maps a risk score to risk level and corresponding color:
      - red: high risk (score >= 60% of max_score)
      - orange: medium risk (40% <= score < 60%)
      - yellow: low risk (20% <= score < 40%)
      - green: very low risk (score < 20%)
    """
    pct = (score / max_score) * 100.0 if max_score > 0 else score
    if pct >= 60.0:
        return "high", "#FF4757"  # red
    elif pct >= 40.0:
        return "medium", "#FFB020"  # orange
    elif pct >= 20.0:
        return "low", "#F5D061"  # yellow
    else:
        return "very low", "#00FF9C"  # green


def show_risk_rank(
    risks: Union[Dict[str, float], List[Tuple[str, float]], List[Dict[str, Any]]],
    title: str = "Risk Rank",
    max_score: float = 100,
    top_n: Optional[int] = None,
    save_path: Optional[str] = None,
    show: bool = True,
) -> matplotlib.figure.Figure:
    """
    Visualize risk ranking as a horizontal bar chart sorted by score.

    Parameters:
      - risks: dict {name: score} or list of (name, score) pairs
      - title: Chart title
      - max_score: Maximum scale score (default: 100)
      - top_n: If set, limits output to top N highest risks
      - save_path: Optional file path to save the generated image (.png, .jpg, .svg)
      - show: Whether to trigger interactive display (plt.show())

    Returns:
      - matplotlib Figure object
    """
    items = _normalize_risks(risks)

    # Sort descending by risk score (Rank 1 with highest score on top)
    items.sort(key=lambda x: x[1], reverse=True)

    if top_n is not None and top_n > 0:
        items = items[:top_n]

    fig_height = max(4.0, min(14.0, 0.45 * len(items) + 2.0)) if items else 4.0
    fig, ax = plt.subplots(figsize=(10, fig_height), dpi=100)

    # Theme colors consistent with PackGuard design system
    fig.patch.set_facecolor("#0D1117")
    ax.set_facecolor("#161B22")
    ax.tick_params(colors="#E6EDF3", labelsize=10)
    ax.xaxis.label.set_color("#E6EDF3")
    ax.yaxis.label.set_color("#E6EDF3")
    ax.title.set_color("#E6EDF3")
    for spine in ax.spines.values():
        spine.set_color("#30363D")
    ax.grid(axis="x", color="#30363D", linestyle="--", alpha=0.6)

    if not items:
        ax.text(
            0.5,
            0.5,
            "No risk data available to rank",
            ha="center",
            va="center",
            color="#8B949E",
            fontsize=12,
            transform=ax.transAxes,
        )
        ax.set_xlim(0, max_score)
        ax.set_yticks([])
    else:
        names = [x[0] for x in items]
        scores = [float(x[1]) for x in items]
        colors = [_get_risk_level_and_color(s, max_score)[1] for s in scores]

        y_positions = list(range(len(items)))
        bars = ax.barh(
            y_positions,
            scores,
            color=colors,
            edgecolor="#30363D",
            height=0.6,
            align="center",
        )

        # Invert y-axis so Rank 1 (highest score) appears at the top
        ax.invert_yaxis()
        ax.set_yticks(y_positions)
        ax.set_yticklabels(
            [f"#{i+1}  {name}" for i, name in enumerate(names)],
            fontsize=10,
            fontfamily="monospace",
            color="#E6EDF3",
        )

        # Draw data score value labels beside each bar
        for bar, score in zip(bars, scores):
            width = bar.get_width()
            ax.text(
                width + (max_score * 0.015),
                bar.get_y() + bar.get_height() / 2,
                f"{score:.1f}",
                va="center",
                ha="left",
                fontsize=9,
                fontweight="bold",
                color="#E6EDF3",
                fontfamily="monospace",
            )

        ax.set_xlim(0, max_score * 1.1)

    ax.set_xlabel(f"Risk Score (0 - {max_score})", fontsize=11, labelpad=8)
    ax.set_title(title, fontsize=14, fontweight="bold", pad=14)

    # Legend indicating risk levels
    legend_elements = [
        mpatches.Patch(facecolor="#FF4757", edgecolor="#30363D", label="High Risk (≥60)"),
        mpatches.Patch(facecolor="#FFB020", edgecolor="#30363D", label="Medium Risk (40-59)"),
        mpatches.Patch(facecolor="#F5D061", edgecolor="#30363D", label="Low Risk (20-39)"),
        mpatches.Patch(facecolor="#00FF9C", edgecolor="#30363D", label="Very Low (<20)"),
    ]
    legend = ax.legend(
        handles=legend_elements,
        loc="lower right",
        facecolor="#1F2630",
        edgecolor="#30363D",
        fontsize=9,
        title="Risk Severity",
        title_fontsize=9,
    )
    plt.setp(legend.get_texts(), color="#E6EDF3")
    plt.setp(legend.get_title(), color="#E6EDF3")

    plt.tight_layout()

    if save_path:
        save_dir = os.path.dirname(os.path.abspath(save_path))
        if save_dir:
            os.makedirs(save_dir, exist_ok=True)
        fig.savefig(save_path, bbox_inches="tight", dpi=150, facecolor=fig.get_facecolor())
        logger.info("Risk rank chart saved to %s", save_path)

    if show:
        try:
            plt.show()
        except Exception as exc:
            logger.debug("plt.show() ignored or unavailable: %s", exc)

    return fig


if __name__ == "__main__":
    # Demonstration / verification sample run
    sample_risks = {
        "malicious-payload-demo": 94.5,
        "requests-utils": 72.0,
        "urllib3-helper": 48.2,
        "flask-cors-dev": 28.0,
        "requests": 14.2,
        "certifi": 6.0,
    }
    print("Generating demo Risk Rank chart...")
    chart_output = os.path.join(os.path.dirname(__file__), "risk_rank_demo.png")
    fig = show_risk_rank(
        sample_risks,
        title="PackGuard PyPI Risk Rank — Demo",
        max_score=100,
        save_path=chart_output,
        show=False,
    )
    print(f"Chart successfully saved to {chart_output}")
