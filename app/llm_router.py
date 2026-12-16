"""Single entry point for every LLM call in the project.

Claude is the primary provider. If the Claude call fails for any API, network
or timeout reason (or no API key is configured), the same conversation is sent
to a local Ollama server instead. The returned ``LLMResponse.provider`` says
which one answered, and ``fallback_reason`` says why Claude was skipped.

Nothing in this module logs prompt or response content: only provider names,
model ids, error classes and status codes.

Environment variables
    ANTHROPIC_API_KEY   Claude API key (required for the primary path)
    ANTHROPIC_BASE_URL  Claude endpoint or proxy (read by the Anthropic SDK itself)
    ANTHROPIC_MODEL     Claude model id          (default: claude-sonnet-5-5)
                        CLAUDE_MODEL is accepted as an older alias.
    CLAUDE_TIMEOUT_S    Claude request timeout   (default: 120)
    OLLAMA_BASE_URL     Ollama server            (default: http://localhost:11434)
                        OLLAMA_URL (full /api/chat endpoint) overrides it.
    OLLAMA_MODEL        Ollama model name        (default: llama3.1)
    OLLAMA_TIMEOUT_S    Ollama request timeout   (default: 120)
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Mapping, Sequence

import anthropic
import httpx
from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger("finserv.llm_router")

PROVIDER_CLAUDE = "claude"
PROVIDER_OLLAMA = "ollama"

# claude-sonnet-4-5 was retired from the Claude API on 2026-11-30, so the
# default is the current Sonnet. Override with ANTHROPIC_MODEL if needed.
DEFAULT_CLAUDE_MODEL = "claude-sonnet-5-5"
DEFAULT_OLLAMA_BASE_URL = "http://localhost:11434"
OLLAMA_CHAT_PATH = "/api/chat"
DEFAULT_OLLAMA_MODEL = "llama3.1"
DEFAULT_MAX_TOKENS = 16000

# If Claude's safety classifiers decline a request, the API re-runs it on a
# fallback Claude model inside the same call.
_FALLBACK_BETA = "server-side-fallback-2026-07-01"

Message = Mapping[str, Any]


@dataclass(frozen=True)
class LLMResponse:
    """The answer plus which provider produced it."""

    text: str
    provider: str  # "claude" or "ollama"
    model: str
    fallback_reason: str | None = None  # why Claude was skipped; None if Claude answered
    stop_reason: str | None = None
    usage: dict[str, int] = field(default_factory=dict)

    @property
    def used_fallback(self) -> bool:
        return self.provider != PROVIDER_CLAUDE


class LLMRouterError(RuntimeError):
    """Raised when both Claude and the Ollama fallback fail."""


class _ClaudeUnavailable(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


def _env_str(*names: str, default: str) -> str:
    """First non-empty value among ``names``, else ``default``."""
    for name in names:
        value = os.environ.get(name, "").strip()
        if value:
            return value
    return default


def claude_model() -> str:
    return _env_str("ANTHROPIC_MODEL", "CLAUDE_MODEL", default=DEFAULT_CLAUDE_MODEL)


def ollama_chat_url() -> str:
    explicit = _env_str("OLLAMA_URL", default="")
    if explicit:
        return explicit
    base = _env_str("OLLAMA_BASE_URL", default=DEFAULT_OLLAMA_BASE_URL).rstrip("/")
    return base if base.endswith(OLLAMA_CHAT_PATH) else base + OLLAMA_CHAT_PATH


def ollama_model() -> str:
    return _env_str("OLLAMA_MODEL", default=DEFAULT_OLLAMA_MODEL)


@lru_cache(maxsize=4)
def _claude_client(api_key: str, timeout: float) -> anthropic.Anthropic:
    return anthropic.Anthropic(api_key=api_key, timeout=timeout, max_retries=2)


def _call_claude(messages: Sequence[Message], system: str | None, max_tokens: int) -> LLMResponse:
    api_key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
    if not api_key:
        raise _ClaudeUnavailable("missing_api_key")

    model = claude_model()
    client = _claude_client(api_key, _env_float("CLAUDE_TIMEOUT_S", 120.0))
    kwargs: dict[str, Any] = {
        "model": model,
        "max_tokens": max_tokens,
        "messages": list(messages),
        "betas": [_FALLBACK_BETA],
        "fallbacks": "default",
    }
    if system:
        kwargs["system"] = system

    try:
        response = client.beta.messages.create(**kwargs)
    except anthropic.APITimeoutError as exc:
        raise _ClaudeUnavailable("timeout") from exc
    except anthropic.APIConnectionError as exc:
        raise _ClaudeUnavailable("network_error") from exc
    except anthropic.RateLimitError as exc:
        raise _ClaudeUnavailable("rate_limited") from exc
    except anthropic.APIStatusError as exc:
        raise _ClaudeUnavailable(f"api_status_{exc.status_code}") from exc
    except anthropic.APIError as exc:
        raise _ClaudeUnavailable(f"api_error_{type(exc).__name__}") from exc

    text = "".join(block.text for block in response.content if block.type == "text")
    return LLMResponse(
        text=text,
        provider=PROVIDER_CLAUDE,
        model=response.model,
        stop_reason=response.stop_reason,
        usage={
            "input_tokens": response.usage.input_tokens,
            "output_tokens": response.usage.output_tokens,
        },
    )


def _plain_text(content: Any) -> str:
    """Ollama takes string content; flatten Claude-style content blocks."""
    if isinstance(content, str):
        return content
    parts = []
    for block in content or []:
        if isinstance(block, Mapping) and block.get("type") == "text":
            parts.append(str(block.get("text", "")))
    return "\n".join(parts)


def _call_ollama(
    messages: Sequence[Message], system: str | None, fallback_reason: str
) -> LLMResponse:
    url = ollama_chat_url()
    model = ollama_model()
    payload_messages = [{"role": "system", "content": system}] if system else []
    payload_messages += [
        {"role": m["role"], "content": _plain_text(m["content"])} for m in messages
    ]

    try:
        reply = httpx.post(
            url,
            json={"model": model, "messages": payload_messages, "stream": False},
            timeout=_env_float("OLLAMA_TIMEOUT_S", 120.0),
        )
        reply.raise_for_status()
        data = reply.json()
        text = data["message"]["content"]
    except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
        raise LLMRouterError(
            f"Claude unavailable ({fallback_reason}) and Ollama fallback failed "
            f"({type(exc).__name__})"
        ) from exc

    return LLMResponse(
        text=text,
        provider=PROVIDER_OLLAMA,
        model=data.get("model", model),
        fallback_reason=fallback_reason,
        stop_reason=data.get("done_reason"),
        usage={
            "input_tokens": int(data.get("prompt_eval_count") or 0),
            "output_tokens": int(data.get("eval_count") or 0),
        },
    )


def chat(
    messages: Sequence[Message],
    *,
    system: str | None = None,
    max_tokens: int = DEFAULT_MAX_TOKENS,
) -> LLMResponse:
    """Send a conversation to Claude, falling back to local Ollama on failure.

    ``messages`` uses the Claude Messages format:
    ``[{"role": "user", "content": "..."}, ...]``.

    Raises ``LLMRouterError`` only if both providers fail.
    """
    try:
        return _call_claude(messages, system, max_tokens)
    except _ClaudeUnavailable as exc:
        reason = exc.reason
    logger.warning("Claude unavailable (%s); falling back to Ollama", reason)
    return _call_ollama(messages, system, reason)


def ask(prompt: str, *, system: str | None = None, max_tokens: int = DEFAULT_MAX_TOKENS) -> LLMResponse:
    """Convenience wrapper for a single user prompt."""
    return chat([{"role": "user", "content": prompt}], system=system, max_tokens=max_tokens)
