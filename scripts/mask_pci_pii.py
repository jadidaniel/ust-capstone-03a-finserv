"""PreToolUse hook: block tool calls whose input still contains unmasked PII.

Claude Code sends the hook event as JSON on stdin. Every string in
``tool_input`` is checked with the same L2.2 detectors the guardrail middleware
uses (Luhn-checked cards, mod-97 IBANs, SSN, Aadhaar, PAN, contact details).

Exit code 2 blocks the tool call and shows the message to Claude. The matched
value is never printed or logged; only the category names are.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.guardrails.middleware import GuardrailMiddleware  # noqa: E402


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []


def find_pii_categories(tool_input: Any) -> set[str]:
    guard = GuardrailMiddleware()
    found: set[str] = set()
    for text in _strings(tool_input):
        result = guard.redact_pii(text)
        if result.action == "redact":
            # detail looks like "CARD=1, IBAN=2"; keep only the category names.
            found.update(part.split("=")[0] for part in result.detail.split(", ") if "=" in part)
    return found


def main() -> int:
    try:
        event = json.load(sys.stdin)
    except json.JSONDecodeError:
        # Fail closed: an unreadable hook event is not allowed through.
        print("PII hook could not read the tool event; blocking the call.", file=sys.stderr)
        return 2

    categories = find_pii_categories(event.get("tool_input", {}))
    if categories:
        print(
            "Blocked: unmasked PII in tool input ("
            + ", ".join(sorted(categories))
            + "). Mask it first; see CLAUDE.md rule 1.",
            file=sys.stderr,
        )
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
