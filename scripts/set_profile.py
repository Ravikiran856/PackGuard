"""Switch PackGuard runtime profile between 'dev' (Phase 1 compat) and 'secure' (Phase 2).

Never writes generated secrets to disk. When switching to 'secure', preserves any
existing valid SESSION_JWT_SECRET in .env or leaves the 'change-me' placeholder
and prints the command for you to generate and paste your own secret.

Usage:
    python scripts/set_profile.py dev
    python scripts/set_profile.py secure
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
ENV_PATH = ROOT / "packguard_backend" / ".env"

PROFILES = {
    "dev": {
        "SESSION_REQUIRED": "false",
        "POLICY_MODE": "strict",
        "ALLOW_BEARER_AGENT_FALLBACK": "true",
        "ALLOW_DEV_AUTH_BYPASS": "true",
        "DEBUG": "true",
    },
    "secure": {
        "SESSION_REQUIRED": "true",
        "POLICY_MODE": "approval",
        "ALLOW_BEARER_AGENT_FALLBACK": "false",
        "ALLOW_DEV_AUTH_BYPASS": "false",
        "DEBUG": "false",
    },
}


def apply_profile(profile_name: str, env_file: Path = ENV_PATH) -> None:
    target = PROFILES[profile_name]
    lines: list[str] = []
    if env_file.exists():
        lines = env_file.read_text(encoding="utf-8").splitlines()

    existing: dict[str, str] = {}
    out_lines: list[str] = []
    seen_keys: set[str] = set()

    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            out_lines.append(line)
            continue
        k, v = stripped.split("=", 1)
        key = k.strip()
        existing[key] = v.strip()
        if key in target:
            out_lines.append(f"{key}={target[key]}")
            seen_keys.add(key)
        else:
            out_lines.append(line)

    for key, val in target.items():
        if key not in seen_keys:
            out_lines.append(f"{key}={val}")

    if profile_name == "secure" and "SESSION_JWT_SECRET" not in existing:
        out_lines.append("SESSION_JWT_SECRET=change-me")

    env_file.parent.mkdir(parents=True, exist_ok=True)
    env_file.write_text("\n".join(out_lines) + "\n", encoding="utf-8")

    print(f"[PackGuard] Applied '{profile_name}' profile to {env_file}")
    if profile_name == "secure":
        secret_val = existing.get("SESSION_JWT_SECRET", "change-me")
        if not secret_val or secret_val.lower().startswith("change-me") or len(secret_val) < 32:
            print(
                "\nACTION REQUIRED before starting the server in 'secure' profile:\n"
                "  1) Generate a strong secret:\n"
                "       python -c \"import secrets; print(secrets.token_urlsafe(48))\"\n"
                "  2) Paste it as SESSION_JWT_SECRET=<value> in packguard_backend/.env\n"
                "  3) Never commit .env to Git, and use a DIFFERENT secret for hosted deployments.\n"
            )


def main() -> int:
    parser = argparse.ArgumentParser(description="Switch PackGuard backend profile (dev | secure)")
    parser.add_argument("profile", choices=["dev", "secure"])
    args = parser.parse_args()
    apply_profile(args.profile)
    return 0


if __name__ == "__main__":
    sys.exit(main())
