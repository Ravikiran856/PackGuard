"""Top-level backend re-export of risk_rank."""

from app.services.risk_rank import show_risk_rank

__all__ = ["show_risk_rank"]


if __name__ == "__main__":
    from app.services.risk_rank import show_risk_rank as _show
    sample_risks = [
        ("malicious-payload-demo", 94.5),
        ("requests-utils", 72.0),
        ("urllib3-helper", 48.2),
        ("flask-cors-dev", 28.0),
        ("requests", 14.2),
        ("certifi", 6.0),
    ]
    _show(sample_risks, title="PackGuard PyPI Risk Rank", save_path="risk_rank_demo.png", show=False)
    print("Saved risk_rank_demo.png")
