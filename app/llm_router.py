"""LLM router: Claude primary -> Ollama local fallback behind a real circuit breaker (control 2).

All LLM traffic in this service goes through `call_llm`. The Ollama endpoint is a private
(air-gapped capable) path, which is also how ZDR / private-endpoint continuity (control 3) is met.
"""
from __future__ import annotations

import os
import threading
import time
from typing import Callable

import httpx

from . import config
from .guardrails.sandbox import egress_allowed

PRIMARY_MODEL = config.PRIMARY_MODEL
FALLBACK_MODEL = config.FALLBACK_MODEL
OLLAMA_URL = config.OLLAMA_URL
LATENCY_TRIP_SECONDS = 15.0


class LLMUnavailable(RuntimeError):
    pass


class CircuitBreaker:
    """closed -> (N consecutive failures) -> open -> (after reset_after) -> half_open -> closed/open."""

    def __init__(self, failure_threshold: int = 3, reset_after: float = 30.0, clock: Callable[[], float] = time.monotonic):
        self.failure_threshold, self.reset_after, self._clock = failure_threshold, reset_after, clock
        self._failures, self._opened_at, self._lock = 0, None, threading.Lock()

    @property
    def state(self) -> str:
        with self._lock:
            if self._opened_at is None:
                return "closed"
            return "half_open" if self._clock() - self._opened_at >= self.reset_after else "open"

    def allow(self) -> bool:
        return self.state in ("closed", "half_open")

    def record_success(self) -> None:
        with self._lock:
            self._failures, self._opened_at = 0, None

    def record_failure(self) -> None:
        with self._lock:
            self._failures += 1
            if self._failures >= self.failure_threshold or self._opened_at is not None:
                self._opened_at = self._clock()


BREAKER = CircuitBreaker()
_mock_responder: Callable[[str, str], str] | None = None


def set_mock_responder(fn: Callable[[str, str], str] | None) -> None:
    """Dev/CI hook used when LLM_MODE=mock (or by tests) to script LLM replies."""
    global _mock_responder
    _mock_responder = fn


def _call_claude(system_prompt: str, user_prompt: str, max_tokens: int) -> tuple[str, int]:
    from anthropic import Anthropic

    client = Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"], timeout=20.0, max_retries=0)
    resp = client.messages.create(model=PRIMARY_MODEL, max_tokens=max_tokens, system=system_prompt,
                                  messages=[{"role": "user", "content": user_prompt}])
    used = getattr(getattr(resp, "usage", None), "input_tokens", 0) + getattr(getattr(resp, "usage", None), "output_tokens", 0)
    return resp.content[0].text, used


def _call_ollama(system_prompt: str, user_prompt: str) -> str:
    if not egress_allowed(OLLAMA_URL):
        raise LLMUnavailable("ollama endpoint not in egress allowlist")
    payload = {"model": FALLBACK_MODEL, "stream": False,
               "messages": [{"role": "system", "content": system_prompt}, {"role": "user", "content": user_prompt}]}
    r = httpx.post(OLLAMA_URL, json=payload, timeout=30.0)
    r.raise_for_status()
    return r.json()["message"]["content"]


def call_llm(system_prompt: str, user_prompt: str, max_tokens: int = 1200, breaker: CircuitBreaker | None = None) -> dict:
    breaker = breaker or BREAKER
    if config.LLM_MODE == "mock" or _mock_responder is not None:
        text = (_mock_responder or (lambda s, u: "MOCK_LLM_NO_RESPONDER"))(system_prompt, user_prompt)
        return {"provider": "mock", "model": "mock-llm", "text": text, "tokens": 0}

    reason = "circuit_open"
    if breaker.allow():
        started = time.monotonic()
        try:
            text, used = _call_claude(system_prompt, user_prompt, max_tokens)
            if time.monotonic() - started > LATENCY_TRIP_SECONDS:  # latency spike counts toward tripping
                breaker.record_failure()
            else:
                breaker.record_success()
            return {"provider": "claude", "model": PRIMARY_MODEL, "text": text, "tokens": used}
        except Exception as exc:  # 429 / 5xx / timeout / network / missing key
            breaker.record_failure()
            reason = f"{type(exc).__name__}: {exc}"[:300]
    try:
        text = _call_ollama(system_prompt, user_prompt)
    except Exception as exc:
        raise LLMUnavailable(f"primary failed ({reason}); fallback failed ({type(exc).__name__}: {exc})") from exc
    return {"provider": "ollama_fallback", "model": FALLBACK_MODEL, "fallback_reason": reason, "text": text,
            "tokens": 0}
