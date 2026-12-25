"""Pure-Python RFC 8032 Ed25519 JWT signature & claim verification for PackGuard Agent."""

from __future__ import annotations

import base64
import hashlib
import json
import time
from typing import Any, Dict, Optional, Tuple

_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = (4 * pow(5, _Q - 2, _Q)) % _Q
_BX = _xrecover(_BY)
_B = (_BX % _Q, _BY % _Q, 1, (_BX * _BY) % _Q)


def _point_add(p: Tuple[int, int, int, int], q: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _Q
    b = ((y1 + x1) * (y2 + x2)) % _Q
    c = (t1 * 2 * _D * t2) % _Q
    d = (z1 * 2 * z2) % _Q
    e = b - a
    f = d - c
    g = d + c
    h = b + a
    return (e * f) % _Q, (g * h) % _Q, (f * g) % _Q, (e * h) % _Q


def _point_mul(s: int, p: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _point_add(q, p)
        p = _point_add(p, p)
        s >>= 1
    return q


def _encode_point(p: Tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = p
    zi = pow(z, _Q - 2, _Q)
    x = (x * zi) % _Q
    y = (y * zi) % _Q
    bits = y | ((x & 1) << 255)
    return bits.to_bytes(32, "little")


def _decode_point(b: bytes) -> Tuple[int, int, int, int]:
    if len(b) != 32:
        raise ValueError("Invalid Ed25519 public key length")
    y = int.from_bytes(b, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= _Q:
        raise ValueError("Invalid y coordinate")
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if (x * x - xx) % _Q != 0:
        raise ValueError("Point not on Ed25519 curve")
    if (x & 1) != sign:
        if x == 0:
            raise ValueError("Invalid sign bit for x=0")
        x = _Q - x
    return (x, y, 1, (x * y) % _Q)


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        a_point = _decode_point(public_key)
        r_bytes = signature[:32]
        r_point = _decode_point(r_bytes)
        s = int.from_bytes(signature[32:], "little")
        if s >= _L:
            return False
        k_digest = hashlib.sha512(r_bytes + public_key + message).digest()
        k = int.from_bytes(k_digest, "little") % _L
        lhs = _point_mul(s, _B)
        rhs = _point_add(r_point, _point_mul(k, a_point))
        return _encode_point(lhs) == _encode_point(rhs)
    except Exception:
        return False


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


def _secret_expand(seed: bytes) -> Tuple[int, bytes]:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def ed25519_public_key(seed: bytes) -> bytes:
    a, _ = _secret_expand(seed)
    return _encode_point(_point_mul(a, _B))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    a, prefix = _secret_expand(seed)
    pk = _encode_point(_point_mul(a, _B))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_point = _encode_point(_point_mul(r, _B))
    k = int.from_bytes(hashlib.sha512(r_point + pk + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_point + s.to_bytes(32, "little")


class SessionTokenError(ValueError):
    """Raised when cached session JWT signature, expiry, or agent_id binding fails."""


def verify_session_token(
    token: str,
    verify_key_b64: str,
    *,
    expected_agent_id: Optional[str] = None,
    now_ts: Optional[float] = None,
) -> Dict[str, Any]:
    """Verify EdDSA JWT signature, expiry, and optional agent_id binding locally."""
    if not token or not verify_key_b64:
        raise SessionTokenError("Missing session token or verification key")

    parts = token.strip().split(".")
    if len(parts) != 3:
        raise SessionTokenError("Malformed session JWT")

    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(b64u_decode(header_b64))
        payload = json.loads(b64u_decode(payload_b64))
        sig = b64u_decode(sig_b64)
        pk = b64u_decode(verify_key_b64)
    except Exception as exc:
        raise SessionTokenError(f"Invalid JWT encoding: {exc}") from exc

    if header.get("alg") != "EdDSA":
        raise SessionTokenError("Unsupported session JWT algorithm")

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    if not ed25519_verify(pk, signing_input, sig):
        raise SessionTokenError("Session JWT signature verification failed")

    exp = payload.get("exp")
    if exp is None:
        raise SessionTokenError("Missing exp claim in session JWT")
    now = time.time() if now_ts is None else now_ts
    if float(exp) <= now:
        raise SessionTokenError("Session has expired")

    if expected_agent_id and payload.get("agent_id") != expected_agent_id:
        raise SessionTokenError("Session token belongs to a different agent_id")

    return payload
