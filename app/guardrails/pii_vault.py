"""L2 / control 4 — PII & secret redaction with a pseudonymisation vault.

Entities (checksum-validated where applicable): CARD (Luhn), IBAN (mod-97), AADHAAR (Verhoeff),
SSN, PAN_IN (Indian PAN format), EMAIL, PHONE, API keys / bearer tokens.
Original values live only in the in-memory vault and are never sent to an LLM.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from .checksums import digits_only, iban_check, luhn_check, verhoeff_check

# (type, compiled regex, validator, priority — lower wins on overlap)
_SECRET = re.compile(r"(sk-ant-[A-Za-z0-9_\-]{10,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._\-]{20,})")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b")
_CARD = re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?!\d)")
_AADHAAR = re.compile(r"(?<![\d-])[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?![\d-])")
_SSN = re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")
_PAN_IN = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")
_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
_PHONE = re.compile(r"(?<![\w-])\+\d{1,3}[ -]?\d{6,12}(?!\d)")

_DETECTORS = [
    ("SECRET", _SECRET, None, 0),
    ("IBAN", _IBAN, iban_check, 1),
    ("CARD", _CARD, luhn_check, 2),
    ("AADHAAR", _AADHAAR, verhoeff_check, 3),
    ("SSN", _SSN, None, 4),
    ("PAN_IN", _PAN_IN, None, 5),
    ("EMAIL", _EMAIL, None, 6),
    ("PHONE", _PHONE, lambda s: 8 <= len(digits_only(s)) <= 14, 7),
]


@dataclass
class RedactionResult:
    text: str
    entities: list[dict] = field(default_factory=list)  # {type, token} only — never the value

    @property
    def count(self) -> int:
        return len(self.entities)


class PIIVault:
    """Consistent pseudonymisation: same value -> same token within a vault instance."""

    def __init__(self) -> None:
        self._token_by_value: dict[tuple[str, str], str] = {}
        self._value_by_token: dict[str, str] = {}
        self._counters: dict[str, int] = {}

    def _token(self, etype: str, value: str) -> str:
        key = (etype, re.sub(r"[\s-]", "", value))
        if key not in self._token_by_value:
            n = self._counters.get(etype, 0) + 1
            self._counters[etype] = n
            tok = f"[{etype}_{n}]"
            self._token_by_value[key] = tok
            self._value_by_token[tok] = value
        return self._token_by_value[key]

    def redact(self, text: str) -> RedactionResult:
        if not text:
            return RedactionResult(text or "")
        spans: list[tuple[int, int, str, int]] = []
        for etype, rx, validator, prio in _DETECTORS:
            for m in rx.finditer(text):
                if validator is None or validator(m.group(0)):
                    spans.append((m.start(), m.end(), etype, prio))
        # resolve overlaps: lowest priority number wins, then longest
        spans.sort(key=lambda s: (s[3], -(s[1] - s[0])))
        chosen: list[tuple[int, int, str, int]] = []
        for s in spans:
            if all(s[1] <= c[0] or s[0] >= c[1] for c in chosen):
                chosen.append(s)
        chosen.sort()
        out, last, entities = [], 0, []
        for start, end, etype, _ in chosen:
            tok = self._token(etype, text[start:end])
            out.append(text[last:start])
            out.append(tok)
            entities.append({"type": etype, "token": tok})
            last = end
        out.append(text[last:])
        return RedactionResult("".join(out), entities)

    def restore(self, text: str) -> str:
        """Reverse tokens — ONLY for authorised, in-process display. Never used before an LLM call."""
        for tok, val in self._value_by_token.items():
            text = text.replace(tok, val)
        return text


def contains_pii(text: str) -> bool:
    return PIIVault().redact(text).count > 0
