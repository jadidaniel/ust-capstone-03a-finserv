"""L1 AI gateway helpers.

Control 1  OIDC authentication and scoped virtual API keys (the raw provider key never leaves the router)
Control 2  RPM and TPM limits, token and dollar budgets (the circuit breaker lives in app/llm_router.py)
Control 3  ZDR and private-endpoint enforcement

``OIDCVerifier`` here validates HS256 demo tokens. For production, supply a verifier with the same
``verify(token, expected_sub)`` method that checks RS256 signatures against your identity provider's JWKS.
"""

from __future__ import annotations

import hashlib
import ipaddress
import secrets
import threading
import time
from collections import defaultdict, deque
from typing import Any, Callable, Mapping
from urllib.parse import urlparse

from app.guardrails.tokens import TokenError, sign_hs256, verify_hs256


class GatewayAuthError(Exception):
    pass


# --------------------------------------------------------------------------- control 1
class VirtualKeyStore:
    """Scoped, expiring, revocable virtual keys. Only SHA-256 hashes are stored."""

    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self.clock = clock
        self._keys: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _h(raw: str) -> str:
        return hashlib.sha256(raw.encode()).hexdigest()

    def issue(self, *, user_id: str, tenant_id: str, scopes: tuple[str, ...] = ("llm:invoke",), ttl_s: int = 3600) -> str:
        raw = "vk-" + secrets.token_urlsafe(24)
        with self._lock:
            self._keys[self._h(raw)] = {"user": user_id, "tenant": tenant_id, "scopes": set(scopes),
                                        "exp": self.clock() + ttl_s, "revoked": False}
        return raw

    def revoke(self, raw: str) -> None:
        with self._lock:
            if self._h(raw) in self._keys:
                self._keys[self._h(raw)]["revoked"] = True

    def verify(self, raw: str | None, *, user_id: str, tenant_id: str, scope: str = "llm:invoke") -> None:
        if not raw:
            raise GatewayAuthError("virtual key missing")
        with self._lock:
            rec = self._keys.get(self._h(raw))
        if rec is None or rec["revoked"]:
            raise GatewayAuthError("virtual key unknown or revoked")
        if rec["exp"] <= self.clock():
            raise GatewayAuthError("virtual key expired")
        if rec["user"] != user_id or rec["tenant"] != tenant_id:
            raise GatewayAuthError("virtual key not issued to this user")
        if scope not in rec["scopes"]:
            raise GatewayAuthError(f"virtual key lacks scope {scope}")


class OIDCVerifier:
    """Validates issuer, audience, expiry, and subject of an OIDC ID token (HS256 demo signing)."""

    def __init__(self, *, issuer: str, audience: str, secret: str, clock: Callable[[], float] = time.time) -> None:
        self.issuer, self.audience, self.secret, self.clock = issuer, audience, secret, clock

    def issue_demo_token(self, subject: str, ttl_s: int = 300) -> str:
        now = int(self.clock())
        return sign_hs256({"iss": self.issuer, "aud": self.audience, "sub": subject, "iat": now, "exp": now + ttl_s}, self.secret)

    def verify(self, token: str | None, expected_sub: str) -> Mapping[str, Any]:
        try:
            claims = verify_hs256(token, self.secret)
        except TokenError as exc:
            raise GatewayAuthError(f"invalid OIDC token: {exc}") from None
        if claims.get("iss") != self.issuer or claims.get("aud") != self.audience:
            raise GatewayAuthError("OIDC issuer or audience mismatch")
        if not isinstance(claims.get("exp"), (int, float)) or claims["exp"] <= self.clock():
            raise GatewayAuthError("OIDC token expired")
        if claims.get("sub") != expected_sub:
            raise GatewayAuthError("OIDC subject mismatch")
        return claims


# --------------------------------------------------------------------------- control 2
class RateLimiter:
    """Sliding 60-second window per user, limiting requests (RPM) and tokens (TPM)."""

    def __init__(self, rpm: int, tpm: int, clock: Callable[[], float] = time.time) -> None:
        self.rpm, self.tpm, self.clock = rpm, tpm, clock
        self._req: dict[str, deque[float]] = defaultdict(deque)
        self._tok: dict[str, deque[tuple[float, int]]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str, tokens: int = 0) -> str | None:
        """Return None if allowed (and record it), else the reason it was refused."""
        now = self.clock()
        with self._lock:
            rq, tk = self._req[key], self._tok[key]
            while rq and now - rq[0] >= 60:
                rq.popleft()
            while tk and now - tk[0][0] >= 60:
                tk.popleft()
            if len(rq) >= self.rpm:
                return "request rate limit (RPM) exceeded"
            if sum(t for _, t in tk) + tokens > self.tpm:
                return "token rate limit (TPM) exceeded"
            rq.append(now)
            tk.append((now, tokens))
            return None


class BudgetTracker:
    """Per-user daily (UTC) token and dollar budget."""

    def __init__(self, daily_tokens: int, daily_usd: float, usd_per_1k_tokens: float,
                 clock: Callable[[], float] = time.time) -> None:
        self.daily_tokens, self.daily_usd, self.rate, self.clock = daily_tokens, daily_usd, usd_per_1k_tokens, clock
        self._used: dict[tuple[str, str], int] = defaultdict(int)
        self._lock = threading.Lock()

    def _key(self, user: str) -> tuple[str, str]:
        return user, time.strftime("%Y-%m-%d", time.gmtime(self.clock()))

    def cost(self, tokens: int) -> float:
        return tokens / 1000.0 * self.rate

    def check(self, user: str, tokens: int) -> str | None:
        with self._lock:
            used = self._used[self._key(user)]
        if used + tokens > self.daily_tokens:
            return "daily token budget exceeded"
        if self.cost(used + tokens) > self.daily_usd:
            return "daily dollar budget exceeded"
        return None

    def commit(self, user: str, tokens: int) -> None:
        with self._lock:
            self._used[self._key(user)] += tokens

    def used(self, user: str) -> int:
        with self._lock:
            return self._used[self._key(user)]


# --------------------------------------------------------------------------- control 3
_PRIVATE_NETS = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"))


def _is_private_host(host: str) -> bool:
    if host in {"localhost", "host.docker.internal"}:
        return True
    try:
        ip = ipaddress.ip_address(host)
        # Explicit ranges only. ip.is_private also covers documentation ranges such as 203.0.113.0/24.
        return ip.is_loopback or ip.is_link_local or any(ip in n for n in _PRIVATE_NETS if ip.version == n.version)
    except ValueError:
        return False


def endpoint_violations(claude_url: str, ollama_url: str, *, allowed_hosts: tuple[str, ...] = (),
                        zdr_required: bool = False, zdr_header: tuple[str, str] | None = None) -> list[str]:
    """Return reasons the configured model endpoints are not acceptable (empty list means OK)."""
    problems: list[str] = []
    c, o = urlparse(claude_url), urlparse(ollama_url)
    chost, ohost = (c.hostname or "").lower(), (o.hostname or "").lower()
    if c.scheme != "https" and not _is_private_host(chost):
        problems.append("Claude endpoint must use https unless it is a private address")
    if allowed_hosts and chost not in allowed_hosts and not _is_private_host(chost):
        problems.append("Claude endpoint host is not in the allowed LLM hosts")
    if not _is_private_host(ohost) and ohost not in allowed_hosts:
        problems.append("Ollama fallback must be a private or explicitly allowed endpoint")
    if zdr_required and not (zdr_header and zdr_header[0] and zdr_header[1]):
        problems.append("Zero Data Retention is required but no ZDR header is configured")
    return problems
