"""Minimal HS256 signed-token helpers shared by the OBO and OIDC code (stdlib only)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Any


class TokenError(Exception):
    pass


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def sign_hs256(claims: dict[str, Any], secret: str) -> str:
    header = b64url(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = b64url(json.dumps(claims, separators=(",", ":")).encode())
    sig = hmac.new(secret.encode(), f"{header}.{body}".encode(), hashlib.sha256).digest()
    return f"{header}.{body}.{b64url(sig)}"


def verify_hs256(token: str | None, secret: str) -> dict[str, Any]:
    """Check structure, algorithm and signature. Callers check claims (exp, aud, sub...)."""
    if not secret:
        raise TokenError("signing secret not configured")
    if not token or token.count(".") != 2:
        raise TokenError("malformed token")
    h, b, s = token.split(".")
    try:
        if json.loads(b64url_decode(h)).get("alg") != "HS256":
            raise TokenError("unsupported algorithm")
        expected = hmac.new(secret.encode(), f"{h}.{b}".encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(expected, b64url_decode(s)):
            raise TokenError("bad signature")
        return json.loads(b64url_decode(b))
    except TokenError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise TokenError("undecodable token") from exc
