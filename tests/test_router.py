import pytest

from app import llm_router as r


@pytest.fixture
def live(monkeypatch):
    monkeypatch.setattr(r.config, "LLM_MODE", "live")
    return r.CircuitBreaker(failure_threshold=2, reset_after=30)


def test_claude_primary(monkeypatch, live):
    monkeypatch.setattr(r, "_call_claude", lambda *a: ("hello", 10))
    out = r.call_llm("s", "u", breaker=live)
    assert out["provider"] == "claude" and out["text"] == "hello"


def test_falls_back_to_ollama_and_reports_reason(monkeypatch, live):
    def boom(*a): raise TimeoutError("429 rate limited")
    monkeypatch.setattr(r, "_call_claude", boom)
    monkeypatch.setattr(r, "_call_ollama", lambda *a: "local answer")
    out = r.call_llm("s", "u", breaker=live)
    assert out["provider"] == "ollama_fallback" and "429" in out["fallback_reason"]


def test_breaker_opens_and_skips_claude(monkeypatch, live):
    calls = {"claude": 0}

    def boom(*a):
        calls["claude"] += 1
        raise RuntimeError("503")
    monkeypatch.setattr(r, "_call_claude", boom)
    monkeypatch.setattr(r, "_call_ollama", lambda *a: "local")
    for _ in range(4):
        r.call_llm("s", "u", breaker=live)
    assert calls["claude"] == 2 and live.state == "open"
    assert r.call_llm("s", "u", breaker=live)["fallback_reason"] == "circuit_open"


def test_half_open_recovers():
    t = [0.0]
    b = r.CircuitBreaker(failure_threshold=1, reset_after=5, clock=lambda: t[0])
    b.record_failure()
    assert b.state == "open"
    t[0] = 6
    assert b.state == "half_open" and b.allow()
    b.record_success()
    assert b.state == "closed"


def test_both_down_raises(monkeypatch, live):
    monkeypatch.setattr(r, "_call_claude", lambda *a: (_ for _ in ()).throw(RuntimeError("x")))
    monkeypatch.setattr(r, "_call_ollama", lambda *a: (_ for _ in ()).throw(RuntimeError("y")))
    with pytest.raises(r.LLMUnavailable):
        r.call_llm("s", "u", breaker=live)


def test_ollama_blocked_by_egress_allowlist(monkeypatch, live):
    monkeypatch.setattr(r, "_call_claude", lambda *a: (_ for _ in ()).throw(RuntimeError("x")))
    monkeypatch.setattr(r, "OLLAMA_URL", "http://evil.example.com/api/chat")
    with pytest.raises(r.LLMUnavailable):
        r.call_llm("s", "u", breaker=live)
