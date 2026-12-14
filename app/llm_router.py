"""LLM router: Claude is the primary provider, local Ollama is the fallback.

Every LLM call in this project must go through this module (see CLAUDE.md).

Behaviour
---------
* Primary: Anthropic Messages API, authenticated with ``ANTHROPIC_API_KEY``.
* Fallback: Ollama at ``OLLAMA_URL`` (default ``http://localhost:11434/api/chat``).
* ANY failure on the primary path (missing key, API error, rate limit, network
  error, timeout, empty answer, SDK not installed) triggers the fallback.
* The result always says which provider answered (``LLMResponse.provider``).
* If the fallback also fails, ``LLMRouterError`` is raised.

Privacy
-------
Prompts and responses are never logged. Only provider names, model names,
exception class names and latency are logged. Callers must run the guardrail
middleware (``app/guardrails/middleware.py``) first so PII is masked before
anything reaches either provider.

Environment variables
---------------------
ANTHROPIC_API_KEY      required for the primary provider (never hard-code it)
ANTHROPIC_BASE_URL     optional gateway/proxy URL (``ANTHROPIC_ENDPOINT`` also accepted)
CLAUDE_MODEL           default ``claude-sonnet-5-gama``
CLAUDE_TIMEOUT_S       default 30
CLAUDE_MAX_RETRIES     default 1  (SDK-level retries before falling back)
OLLAMA_URL             default ``http://localhost:11434/api/chat``
OLLAMA_MODEL           default ``llama3.1``
OLLAMA_TIMEOUT_S       default 120
"""

from __future__ import annotations

import inspect
import logging
import os
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

logger = logging.getLogger(__name__)

PROVIDER_CLAUDE = "claude"
PROVIDER_OLLAMA = "ollama"

DEFAULT_CLAUDE_MODEL = "claude-sonnet-5-gama"
DEFAULT_OLLAMA_URL = "http://localhost:11434/api/chat"
DEFAULT_OLLAMA_MODEL = "llama3.1"

Message = Mapping[str, str]


class LLMRouterError(RuntimeError):
    """Raised when neither Claude nor Ollama could produce an answer."""


class _ProviderError(Exception):
    """Internal: a provider could not answer. Message never contains prompt text."""


class CircuitBreaker:
    """Control C02: trips on 429/5xx/timeout/connection errors or slow replies.

    closed -> open (after ``threshold`` consecutive failures; requests skip Claude and go
    straight to Ollama) -> half_open after ``cooldown_s`` (one probe request) -> closed on success.
    """

    def __init__(self, threshold: int = 3, cooldown_s: float = 30.0, latency_limit_s: float = 20.0,
                 clock=time.monotonic) -> None:
        self.threshold, self.cooldown_s, self.latency_limit_s, self._clock = threshold, cooldown_s, latency_limit_s, clock
        self._fails = 0
        self._opened_at: float | None = None
        self._probing = False
        self._lock = threading.Lock()

    @property
    def state(self) -> str:
        with self._lock:
            if self._opened_at is None:
                return "closed"
            return "half_open" if self._clock() - self._opened_at >= self.cooldown_s else "open"

    def allow(self) -> bool:
        with self._lock:
            if self._opened_at is None:
                return True
            if self._clock() - self._opened_at >= self.cooldown_s and not self._probing:
                self._probing = True  # one probe at a time
                return True
            return False

    def release(self) -> None:
        with self._lock:
            self._probing = False

    def success(self, latency_s: float = 0.0) -> None:
        if latency_s > self.latency_limit_s:
            self.failure()
            return
        with self._lock:
            self._fails, self._opened_at, self._probing = 0, None, False

    def failure(self) -> None:
        with self._lock:
            self._fails += 1
            self._probing = False
            if self._fails >= self.threshold or self._opened_at is not None:
                self._opened_at = self._clock()


@dataclass(frozen=True)
class LLMResponse:
    text: str
    provider: str  # "claude" | "ollama"
    model: str
    fallback_used: bool
    fallback_reason: str | None
    latency_ms: int
    usage: dict[str, int] = field(default_factory=dict)


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


@dataclass(frozen=True)
class RouterConfig:
    claude_model: str = DEFAULT_CLAUDE_MODEL
    claude_timeout_s: float = 30.0
    claude_max_retries: int = 1
    ollama_url: str = DEFAULT_OLLAMA_URL
    ollama_model: str = DEFAULT_OLLAMA_MODEL
    ollama_timeout_s: float = 120.0

    @classmethod
    def from_env(cls) -> "RouterConfig":
        return cls(
            claude_model=os.environ.get("CLAUDE_MODEL", DEFAULT_CLAUDE_MODEL),
            claude_timeout_s=_env_float("CLAUDE_TIMEOUT_S", 30.0),
            claude_max_retries=_env_int("CLAUDE_MAX_RETRIES", 1),
            ollama_url=os.environ.get("OLLAMA_URL", DEFAULT_OLLAMA_URL),
            ollama_model=os.environ.get("OLLAMA_MODEL", DEFAULT_OLLAMA_MODEL),
            ollama_timeout_s=_env_float("OLLAMA_TIMEOUT_S", 120.0),
        )


def _clean_messages(messages: Sequence[Message]) -> list[dict[str, str]]:
    cleaned: list[dict[str, str]] = []
    for m in messages:
        role = str(m.get("role", "")).strip()
        content = m.get("content", "")
        if role not in {"user", "assistant", "system"} or not isinstance(content, str):
            raise ValueError("messages must have role user/assistant/system and string content")
        cleaned.append({"role": role, "content": content})
    if not cleaned:
        raise ValueError("messages must not be empty")
    return cleaned


class LLMRouter:
    """Claude primary, Ollama fallback."""

    def __init__(self, config: RouterConfig | None = None, breaker: CircuitBreaker | None = None) -> None:
        self.config = config or RouterConfig.from_env()
        self.breaker = breaker or CircuitBreaker()

    # ------------------------------------------------------------------ public
    def generate(
        self,
        messages: Sequence[Message],
        *,
        system: str | None = None,
        max_tokens: int = 1024,
        temperature: float = 0.0,
    ) -> LLMResponse:
        msgs = _clean_messages(messages)
        sys_parts = [system] if system else []
        sys_parts += [m["content"] for m in msgs if m["role"] == "system"]
        system_text = "\n\n".join(p for p in sys_parts if p) or None
        chat_msgs = [m for m in msgs if m["role"] != "system"]
        if not chat_msgs:
            raise ValueError("at least one user/assistant message is required")

        started = time.monotonic()
        reason = "circuit open"
        try:
            if not self.breaker.allow():
                raise _ProviderError("circuit open")
            try:
                text, usage = self._call_claude(chat_msgs, system_text, max_tokens, temperature)
            except _ProviderError:
                self.breaker.release()
                raise  # config problems (no key, empty reply) do not count as outages
            except Exception:
                self.breaker.failure()
                raise
            self.breaker.success(time.monotonic() - started)
            return LLMResponse(
                text=text,
                provider=PROVIDER_CLAUDE,
                model=self.config.claude_model,
                fallback_used=False,
                fallback_reason=None,
                latency_ms=int((time.monotonic() - started) * 1000),
                usage=usage,
            )
        except Exception as exc:  # noqa: BLE001 - any primary failure must fall back
            reason = f"{type(exc).__name__}"
            if isinstance(exc, _ProviderError):
                reason = str(exc)
            logger.warning("Claude unavailable (%s); falling back to Ollama", reason)

        fb_started = time.monotonic()
        try:
            text, usage = self._call_ollama(chat_msgs, system_text, max_tokens, temperature)
        except Exception as exc:  # noqa: BLE001
            logger.error("Ollama fallback failed (%s)", type(exc).__name__)
            raise LLMRouterError(
                f"All providers failed (claude: {reason}; ollama: {type(exc).__name__})"
            ) from None
        return LLMResponse(
            text=text,
            provider=PROVIDER_OLLAMA,
            model=self.config.ollama_model,
            fallback_used=True,
            fallback_reason=reason,
            latency_ms=int((time.monotonic() - fb_started) * 1000),
            usage=usage,
        )

    # --------------------------------------------------------------- providers
    def _call_claude(
        self,
        messages: list[dict[str, str]],
        system: str | None,
        max_tokens: int,
        temperature: float,
    ) -> tuple[str, dict[str, int]]:
        api_key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
        if not api_key:
            raise _ProviderError("ANTHROPIC_API_KEY not set")

        import anthropic  # imported lazily so the fallback works without the SDK

        base_url = (
            os.environ.get("ANTHROPIC_BASE_URL", "").strip()
            or os.environ.get("ANTHROPIC_ENDPOINT", "").strip()
        )
        client_kwargs: dict[str, Any] = {
            "api_key": api_key,
            "timeout": self.config.claude_timeout_s,
            "max_retries": self.config.claude_max_retries,
        }
        if base_url:
            client_kwargs["base_url"] = base_url.rstrip("/")
        zdr_name = os.environ.get("ZDR_HEADER_NAME", "").strip()
        if zdr_name:  # control C03: zero-data-retention header agreed with the gateway
            client_kwargs["default_headers"] = {zdr_name: os.environ.get("ZDR_HEADER_VALUE", "true")}
        client = anthropic.Anthropic(**client_kwargs)
        kwargs: dict[str, Any] = {
            "model": self.config.claude_model,
            "max_tokens": max_tokens,
            "messages": messages,
        }
        # Newer SDK versions no longer accept `temperature`; send it only when the installed SDK does.
        try:
            if "temperature" in inspect.signature(client.messages.create).parameters:
                kwargs["temperature"] = temperature
        except (TypeError, ValueError):
            pass
        if system:
            kwargs["system"] = system
        resp = client.messages.create(**kwargs)

        text = "".join(
            getattr(block, "text", "") for block in resp.content if getattr(block, "type", "") == "text"
        ).strip()
        if not text:
            raise _ProviderError("empty response from Claude")
        usage = {
            "input_tokens": int(getattr(resp.usage, "input_tokens", 0) or 0),
            "output_tokens": int(getattr(resp.usage, "output_tokens", 0) or 0),
        }
        return text, usage

    def _call_ollama(
        self,
        messages: list[dict[str, str]],
        system: str | None,
        max_tokens: int,
        temperature: float,
    ) -> tuple[str, dict[str, int]]:
        import httpx

        chat = ([{"role": "system", "content": system}] if system else []) + messages
        payload = {
            "model": self.config.ollama_model,
            "messages": chat,
            "stream": False,
            "options": {"temperature": temperature, "num_predict": max_tokens},
        }
        with httpx.Client(timeout=self.config.ollama_timeout_s) as client:
            r = client.post(self.config.ollama_url, json=payload)
            r.raise_for_status()
            data = r.json()
        text = str((data.get("message") or {}).get("content", "")).strip()
        if not text:
            raise _ProviderError("empty response from Ollama")
        usage = {
            "input_tokens": int(data.get("prompt_eval_count", 0) or 0),
            "output_tokens": int(data.get("eval_count", 0) or 0),
        }
        return text, usage


_default_router: LLMRouter | None = None


def get_breaker() -> CircuitBreaker:
    """The breaker used by the shared router, so middleware can report its state (C02)."""
    global _default_router
    if _default_router is None:
        _default_router = LLMRouter()
    return _default_router.breaker


def generate(
    messages: Sequence[Message],
    *,
    system: str | None = None,
    max_tokens: int = 1024,
    temperature: float = 0.0,
) -> LLMResponse:
    """Module-level convenience wrapper around a shared ``LLMRouter``."""
    global _default_router
    if _default_router is None:
        _default_router = LLMRouter()
    return _default_router.generate(
        messages, system=system, max_tokens=max_tokens, temperature=temperature
    )
