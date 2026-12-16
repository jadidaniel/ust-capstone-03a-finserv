#!/usr/bin/env python3
"""Claude Code PreToolUse hook: stop card numbers, personal identifiers, and secrets
from going into tool calls.

Reads the hook JSON from stdin. If any string in ``tool_input`` contains a real-looking
card number (Luhn-valid), Aadhaar, PAN, SSN, passport, driving licence, email, phone,
or a secret key, the tool call is BLOCKED (exit code 2) and Claude is told, in stderr,
which kinds were found and to retry with masked placeholders such as [REDACTED-CARD].
The sensitive values themselves are never printed or stored.

Why block instead of silently rewriting: returning "allow" with a rewritten input would
also skip the user's permission prompt. Blocking keeps the person in control.

Fails closed: any unexpected error also blocks the call.

Well-known synthetic test values (for example the 4111... test card) and addresses at
example.com/.org/.net are allowed, so test fixtures can still be edited.

Wired up in .claude/settings.json.
"""

from __future__ import annotations

import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Iterator

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.guardrails.middleware import _PII_PATTERNS  # noqa: E402

_SECRET_RES = [
    re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}\b"),
]

# Published or obviously synthetic values used in this project's fixtures and tests.
_ALLOWED = {
    "4111111111111111", "5555555555554444", "378282246310005", "6011111111111117", "4012888888881881",
    "123-45-6789", "abcde1234f", "234567890123", "a1234567", "+919876543210", "9876543210",
}
_ALLOWED_EMAIL_DOMAINS = ("example.com", "example.org", "example.net")


def _norm(s: str) -> str:
    return re.sub(r"[\s-]", "", s).lower()


_ALLOWED_NORMALIZED = {_norm(v) for v in _ALLOWED}


def strings(obj: Any) -> Iterator[str]:
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from strings(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from strings(v)


def scan(text: str) -> Counter:
    """Count sensitive findings by label. Returns labels only, never values."""
    found: Counter = Counter()
    for label, pattern, validator in _PII_PATTERNS:
        for m in pattern.finditer(text):
            raw = m.group(0)
            if validator is not None and not validator(raw):
                continue
            if _norm(raw) in _ALLOWED_NORMALIZED:
                continue
            if label == "EMAIL" and raw.lower().endswith(_ALLOWED_EMAIL_DOMAINS):
                continue
            found[label] += 1
    for p in _SECRET_RES:
        found["SECRET"] += len(p.findall(text))
    return +found  # drops zero counts


def scan_obj(obj: Any) -> Counter:
    total: Counter = Counter()
    for s in strings(obj):
        total.update(scan(s))
    return total


def main() -> int:
    try:
        event = json.load(sys.stdin)
        findings = scan_obj(event.get("tool_input", {}))
    except Exception as exc:  # noqa: BLE001 - fail closed
        print(f"PII hook error ({type(exc).__name__}); tool call blocked for safety.", file=sys.stderr)
        return 2

    if findings:
        kinds = ", ".join(f"{k} x{v}" for k, v in sorted(findings.items()))
        print(
            f"Blocked by PCI/PII guardrail: the tool input contains {kinds}. "
            "Do not include real card numbers, identifiers, or secrets in tool calls. "
            "Retry using masked placeholders such as [REDACTED-CARD] or an internal ID (ACC-9042, TXN-0041).",
            file=sys.stderr,
        )
        return 2

    # Remember when this tool call started, so the PostToolUse hook can compute a duration.
    tool_use_id = event.get("tool_use_id")
    if tool_use_id and re.fullmatch(r"[A-Za-z0-9_-]{1,80}", str(tool_use_id)):
        try:
            import time

            d = ROOT / "logs" / ".span_start"
            d.mkdir(parents=True, exist_ok=True)
            (d / str(tool_use_id)).write_text(str(time.time_ns()), encoding="utf-8")
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
