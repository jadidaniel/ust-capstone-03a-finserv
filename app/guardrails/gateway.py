"""L1 / controls 1-3: virtual keys, RPM + token/$ budgets, ZDR attestation."""
from __future__ import annotations

import secrets
import threading
import time
from collections import defaultdict, deque

from .. import config


class RateLimited(Exception):
    pass


class BudgetExceeded(Exception):
    pass


class Gateway:
    def __init__(self, rpm: int | None = None, daily_tokens: int | None = None) -> None:
        self.rpm = rpm or config.RPM_LIMIT
        self.daily_tokens = daily_tokens or config.DAILY_TOKEN_BUDGET
        self._hits: dict[str, deque] = defaultdict(deque)
        self._tokens: dict[tuple[str, str], int] = defaultdict(int)
        self._vkeys: dict[str, str] = {}
        self._lock = threading.Lock()

    # virtual keys: callers never hold the raw Anthropic key
    def issue_virtual_key(self, sub: str) -> str:
        vk = "vk-" + secrets.token_urlsafe(24)
        self._vkeys[vk] = sub
        return vk

    def resolve_virtual_key(self, vk: str) -> str | None:
        return self._vkeys.get(vk)

    def check_rate(self, sub: str) -> None:
        now = time.monotonic()
        with self._lock:
            q = self._hits[sub]
            while q and now - q[0] > 60:
                q.popleft()
            if len(q) >= self.rpm:
                raise RateLimited(f"rate limit {self.rpm}/min exceeded")
            q.append(now)

    def check_budget(self, sub: str, estimated_tokens: int = 0) -> None:
        day = time.strftime("%Y-%m-%d")
        if self._tokens[(sub, day)] + estimated_tokens > self.daily_tokens:
            raise BudgetExceeded("daily token budget exceeded")

    def record_tokens(self, sub: str, tokens: int) -> None:
        self._tokens[(sub, time.strftime("%Y-%m-%d"))] += tokens

    @staticmethod
    def zdr_status() -> dict:
        """ZDR is a contractual/org-level setting; we only record the operator's attestation and
        keep Ollama as the private-endpoint path."""
        return {"zdr_attested": config.ZDR_ATTESTED, "private_fallback": config.FALLBACK_MODEL}
