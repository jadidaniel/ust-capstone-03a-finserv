"""Masking applied to transaction data before it is shown or sent to an LLM.

Card numbers never leave the data layer: the ``card_number`` column is not
loaded at all (see ``app.agents.aml_analyzer``), and free text goes through
the same L2.2/L2.3 detectors the guardrail middleware uses.
"""

from __future__ import annotations

import re

from app.guardrails.middleware import GuardrailMiddleware

_DETECTORS = GuardrailMiddleware()
_PAN_SHAPE = re.compile(r"\d(?:[ -]?\d){12,18}")


def mask_text(text: str | None) -> str:
    """Redact PII (Luhn-checked card numbers included) and secrets."""
    if not text:
        return ""
    return _DETECTORS.redact_secrets(_DETECTORS.redact_pii(text).value).value


def mask_account_number(value: str | None) -> str:
    """External account numbers: keep only the last 4 characters."""
    if not value:
        return ""
    clean = value.strip()
    return "****" + clean[-4:] if len(clean) > 4 else "****"


def contains_unmasked_pan(text: str) -> bool:
    """True if ``text`` still holds a Luhn-valid card-length number."""
    from app.guardrails.middleware import _luhn_ok

    for match in _PAN_SHAPE.finditer(text or ""):
        digits = re.sub(r"\D", "", match.group())
        if 13 <= len(digits) <= 19 and _luhn_ok(digits):
            return True
    return False
