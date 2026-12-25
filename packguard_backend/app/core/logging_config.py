"""Structured logging configuration with automatic secret/token redaction."""

from __future__ import annotations

import json
import logging
import re
import sys
from datetime import datetime, timezone

_BEARER_RE = re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]+")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b")
_KV_SECRET_RE = re.compile(
    r"(?i)(session_jwt_secret|agent_token|device_code|x-packguard-signature|authorization|password|secret|private_key)"
    r"(\s*[=:]\s*['\"]?)([^\s'\",}]+)"
)


def redact_secrets(text: str) -> str:
    """Redact Bearer tokens, JWTs, and common secret/token key-value pairs."""
    if not text:
        return text
    text = _BEARER_RE.sub(r"\1[REDACTED]", text)
    text = _JWT_RE.sub("[REDACTED_JWT]", text)
    text = _KV_SECRET_RE.sub(r"\1\2[REDACTED]", text)
    return text


class SecretRedactingFilter(logging.Filter):
    """Logging filter that scrubs tokens and secrets from log messages and args."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
            scrubbed = redact_secrets(rendered)
            if scrubbed != rendered:
                record.msg = scrubbed
                record.args = ()
        except Exception:
            pass
        return True


class StructuredJsonFormatter(logging.Formatter):
    """Structured JSON log formatter for production observability without secret leaks."""

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_secrets(record.getMessage()),
        }
        if record.exc_info:
            payload["exc"] = redact_secrets(self.formatException(record.exc_info))
        return json.dumps(payload, ensure_ascii=True)


def setup_logging(debug: bool = False, structured_json: bool = False) -> None:
    level = logging.DEBUG if debug else logging.INFO
    handler = logging.StreamHandler(sys.stdout)
    handler.addFilter(SecretRedactingFilter())
    if structured_json:
        handler.setFormatter(StructuredJsonFormatter())
    else:
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s [%(name)s] %(message)s"))

    root = logging.getLogger()
    root.setLevel(level)
    root.handlers.clear()
    root.addHandler(handler)
