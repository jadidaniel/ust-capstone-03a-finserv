"""Check the Claude gateway call. Prints status only, never the key."""
import os

import anthropic

key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
base = (os.environ.get("ANTHROPIC_BASE_URL") or os.environ.get("ANTHROPIC_ENDPOINT") or "").strip()
model = os.environ.get("CLAUDE_MODEL", "").strip()
print("key set:", bool(key), "| key length:", len(key), "| base url:", base, "| model:", model)
try:
    c = anthropic.Anthropic(api_key=key, base_url=base or None, timeout=60)
    r = c.messages.create(model=model, max_tokens=20, messages=[{"role": "user", "content": "hi"}])
    print("OK", r.stop_reason)
except Exception as e:
    print(type(e).__name__, getattr(e, "status_code", None), str(e)[:200])
