"""L1 / control 1 (OIDC auth), L3 / control 9 (ReBAC), L4 / control 12 (OBO principal)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from functools import lru_cache

from .. import config


class AuthError(Exception):
    pass


class PermissionDenied(Exception):
    pass


@dataclass(frozen=True)
class Principal:
    """The end user on whose behalf every tool call runs (OBO) — never a service identity."""
    sub: str
    role: str
    name: str
    accounts: tuple[str, ...]

    def can_view(self, account_id: str) -> bool:
        return "*" in self.accounts or account_id in self.accounts


@lru_cache(maxsize=1)
def _directory() -> dict:
    return json.loads((config.DATA_DIR / "investigators.json").read_text(encoding="utf-8"))["users"]


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def issue_dev_token(sub: str, ttl: int = 3600) -> str:
    """Dev/test only (AUTH_MODE=dev_hs256): HS256 JWT signed with OIDC_DEV_SECRET."""
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    now = int(time.time())
    body = _b64(json.dumps({"sub": sub, "iss": config.OIDC_ISSUER, "aud": config.OIDC_AUDIENCE,
                            "iat": now, "exp": now + ttl}).encode())
    sig = hmac.new(config.OIDC_DEV_SECRET.encode(), f"{header}.{body}".encode(), hashlib.sha256).digest()
    return f"{header}.{body}.{_b64(sig)}"


def _verify_dev(token: str) -> dict:
    try:
        header, body, sig = token.split(".")
        expect = hmac.new(config.OIDC_DEV_SECRET.encode(), f"{header}.{body}".encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(expect, _unb64(sig)):
            raise AuthError("bad signature")
        claims = json.loads(_unb64(body))
    except AuthError:
        raise
    except Exception as exc:
        raise AuthError("malformed token") from exc
    if claims.get("exp", 0) < time.time():
        raise AuthError("token expired")
    if claims.get("aud") != config.OIDC_AUDIENCE or claims.get("iss") != config.OIDC_ISSUER:
        raise AuthError("bad audience/issuer")
    return claims


def _verify_oidc(token: str) -> dict:  # pragma: no cover - needs a live IdP
    import jwt  # PyJWT

    jwks = jwt.PyJWKClient(f"{config.OIDC_ISSUER.rstrip('/')}/.well-known/jwks.json")
    key = jwks.get_signing_key_from_jwt(token).key
    return jwt.decode(token, key, algorithms=["RS256", "ES256"], audience=config.OIDC_AUDIENCE,
                      issuer=config.OIDC_ISSUER)


def authenticate(authorization: str | None) -> Principal:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise AuthError("missing bearer token")
    token = authorization.split(" ", 1)[1].strip()
    claims = _verify_oidc(token) if config.AUTH_MODE == "oidc" else _verify_dev(token)
    user = _directory().get(claims.get("sub", ""))
    if not user:
        raise AuthError("unknown subject")
    return Principal(claims["sub"], user["role"], user["name"], tuple(user["accounts"]))


def require_account_access(principal: Principal, account_id: str) -> None:
    """ReBAC: investigator may only see accounts they are related to (assigned)."""
    if not principal.can_view(account_id):
        raise PermissionDenied(f"{principal.sub} has no relationship to {account_id}")
