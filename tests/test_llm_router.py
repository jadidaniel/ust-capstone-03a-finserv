"""Router tests. Both providers are mocked: no live Claude or Ollama calls."""

from __future__ import annotations

from types import SimpleNamespace
from unittest import mock

import anthropic
import httpx
import httpx2
import pytest

from app import llm_router as r

ENV_VARS = (
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_MODEL",
    "CLAUDE_MODEL",
    "OLLAMA_URL",
    "OLLAMA_BASE_URL",
    "OLLAMA_MODEL",
)
MESSAGES = [{"role": "user", "content": "ping"}]


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    # The router loads .env on import; isolate every test from the real values.
    for name in ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-not-a-real-key")


class OllamaReply:
    def raise_for_status(self):
        pass

    def json(self):
        return {"model": "llama3.1:8b", "message": {"content": "from ollama"}, "eval_count": 2}


def claude_client(*, returns=None, raises=None):
    client = mock.MagicMock()
    client.beta.messages.create.return_value = returns
    client.beta.messages.create.side_effect = raises
    return client


def claude_message(text="from claude", model="claude-sonnet-5-5"):
    return SimpleNamespace(
        content=[SimpleNamespace(type="text", text=text)],
        model=model,
        stop_reason="end_turn",
        usage=SimpleNamespace(input_tokens=1, output_tokens=2),
    )


# ---------------------------------------------------------------- settings


def test_model_defaults():
    assert r.claude_model() == "claude-sonnet-5-5"
    assert r.ollama_model() == "llama3.1"
    assert r.ollama_chat_url() == "http://localhost:11434/api/chat"


def test_anthropic_model_wins_over_claude_model(monkeypatch):
    monkeypatch.setenv("CLAUDE_MODEL", "older-alias")
    assert r.claude_model() == "older-alias"
    monkeypatch.setenv("ANTHROPIC_MODEL", "claude-opus-5-5")
    assert r.claude_model() == "claude-opus-5-5"


def test_blank_values_fall_back_to_defaults(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_MODEL", "  ")
    monkeypatch.setenv("OLLAMA_MODEL", "")
    assert r.claude_model() == "claude-sonnet-5-5"
    assert r.ollama_model() == "llama3.1"


@pytest.mark.parametrize(
    "base, expected",
    [
        ("http://gpu-box:11434", "http://gpu-box:11434/api/chat"),
        ("http://gpu-box:11434/", "http://gpu-box:11434/api/chat"),
        ("http://gpu-box:11434/api/chat", "http://gpu-box:11434/api/chat"),
    ],
)
def test_ollama_base_url(monkeypatch, base, expected):
    monkeypatch.setenv("OLLAMA_BASE_URL", base)
    assert r.ollama_chat_url() == expected


def test_ollama_url_overrides_base_url(monkeypatch):
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://ignored:11434")
    monkeypatch.setenv("OLLAMA_URL", "http://other:9999/api/chat")
    assert r.ollama_chat_url() == "http://other:9999/api/chat"


# ---------------------------------------------------------------- routing


def test_claude_answers_with_configured_model(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_MODEL", "claude-opus-5-5")
    client = claude_client(returns=claude_message(model="claude-opus-5-5"))
    with mock.patch.object(r, "_claude_client", return_value=client):
        out = r.chat(MESSAGES, system="sys")
    assert (out.provider, out.text, out.fallback_reason) == ("claude", "from claude", None)
    sent = client.beta.messages.create.call_args.kwargs
    assert sent["model"] == "claude-opus-5-5" and sent["system"] == "sys"


def _api_errors():
    request = httpx2.Request("POST", "http://test")
    return [
        (anthropic.APITimeoutError(request=request), "timeout"),
        (anthropic.APIConnectionError(request=request), "network_error"),
        (
            anthropic.AuthenticationError(
                "bad key", response=httpx2.Response(401, request=request), body=None
            ),
            "api_status_401",
        ),
        (
            anthropic.InternalServerError(
                "boom", response=httpx2.Response(500, request=request), body=None
            ),
            "api_status_500",
        ),
    ]


@pytest.mark.parametrize("error, reason", _api_errors())
def test_falls_back_to_ollama_on_claude_errors(monkeypatch, error, reason):
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://gpu-box:11434")
    monkeypatch.setenv("OLLAMA_MODEL", "llama3.1:8b")
    with mock.patch.object(r, "_claude_client", return_value=claude_client(raises=error)), \
         mock.patch.object(httpx, "post", return_value=OllamaReply()) as post:
        out = r.chat(MESSAGES, system="sys")
    assert (out.provider, out.fallback_reason, out.text) == ("ollama", reason, "from ollama")
    assert post.call_args.args[0] == "http://gpu-box:11434/api/chat"
    payload = post.call_args.kwargs["json"]
    assert payload["model"] == "llama3.1:8b"
    assert payload["messages"][0] == {"role": "system", "content": "sys"}


def test_missing_key_goes_straight_to_ollama(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    with mock.patch.object(r, "_claude_client") as make_client, \
         mock.patch.object(httpx, "post", return_value=OllamaReply()):
        out = r.chat(MESSAGES)
    make_client.assert_not_called()
    assert (out.provider, out.fallback_reason) == ("ollama", "missing_api_key")


def test_both_providers_down_raises():
    request = httpx2.Request("POST", "http://test")
    down = anthropic.APIConnectionError(request=request)
    with mock.patch.object(r, "_claude_client", return_value=claude_client(raises=down)), \
         mock.patch.object(httpx, "post", side_effect=httpx.ConnectError("down")):
        with pytest.raises(r.LLMRouterError, match="network_error"):
            r.chat(MESSAGES)
