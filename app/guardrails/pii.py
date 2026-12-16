"""Control 4: PII and secret redaction with checksum validation and a pseudonymisation vault.

Entity types (25): CARD (Luhn), IBAN (mod-97), AADHAAR (Verhoeff), SSN, PAN, PASSPORT,
DRIVING_LICENSE, GSTIN, IFSC, UPI_ID, EMAIL, PHONE, IPV4, VOTER_ID, CVV, PIN, BANK_ACCOUNT,
DATE_OF_BIRTH, SWIFT_BIC, plus secrets: ANTHROPIC_KEY, API_KEY, AWS_KEY, PRIVATE_KEY, JWT,
GENERIC_SECRET.

The vault replaces each value with a stable token such as ``[CARD_1a2b3c4d]`` (keyed HMAC,
so the same value gets the same token within a process and cross-references still work).
By default the vault does NOT keep the raw values. Set ``store_values=True`` only when an
authorised reveal is needed; values then live in memory only, expire, and can be purged.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import threading
import time
from typing import Callable

# --------------------------------------------------------------------------- checksums
_D = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
      [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
      [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
      [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]
_P = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
      [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
      [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]
_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def verhoeff_ok(num: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_check_digit(num: str) -> str:
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _D[c][_P[(i + 1) % 8][int(ch)]]
    return str(_INV[c])


def iban_ok(raw: str) -> bool:
    s = re.sub(r"\s", "", raw).upper()
    if not 15 <= len(s) <= 34 or not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]+", s):
        return False
    moved = s[4:] + s[:4]
    return int("".join(str(int(c, 36)) for c in moved)) % 97 == 1


def _card_ok(raw: str) -> bool:
    d = re.sub(r"\D", "", raw)
    return 13 <= len(d) <= 19 and luhn_ok(d)


def _aadhaar_ok(raw: str) -> bool:
    d = re.sub(r"\D", "", raw)
    return len(d) == 12 and d[0] in "23456789" and verhoeff_ok(d)


# --------------------------------------------------------------------------- entities
def _c(p: str) -> re.Pattern[str]:
    return re.compile(p)


Validator = Callable[[str], bool] | None
# (label, regex, validator, kind)
ENTITIES: list[tuple[str, re.Pattern[str], Validator, str]] = [
    ("CVV", _c(r"(?i)\b(?:cvv2?|cvc2?|cid)\s*[:=#]?\s*\d{3,4}\b"), None, "pii"),
    ("PIN", _c(r"(?i)\b(?:atm\s+)?pin\s*[:=#]\s*\d{4,6}\b"), None, "pii"),
    ("BANK_ACCOUNT", _c(r"(?i)\b(?:bank\s+)?(?:account|a/c|acct)\s*(?:no\.?|number|num|#)\s*[:=]?\s*\d{9,18}\b"), None, "pii"),
    ("DATE_OF_BIRTH", _c(r"(?i)\b(?:dob|date\s+of\s+birth|born\s+on)\s*[:=]?\s*\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4}\b"), None, "pii"),
    ("SWIFT_BIC", _c(r"(?i:swift(?:/bic)?(?:\s+code)?)\s*[:=]\s*[A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?\b"), None, "pii"),
    ("CARD", _c(r"(?<![\w-])(?:\d[ -]?){13,19}(?![\w-])"), _card_ok, "pii"),
    ("IBAN", _c(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b"), iban_ok, "pii"),
    ("AADHAAR", _c(r"(?<![\w-])[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?![\w-])"), _aadhaar_ok, "pii"),
    ("SSN", _c(r"(?<![\w-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\w-])"), None, "pii"),
    ("GSTIN", _c(r"\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b"), None, "pii"),
    ("PAN", _c(r"\b[A-Z]{5}\d{4}[A-Z]\b"), None, "pii"),
    ("PASSPORT", _c(r"\b[A-PR-WY][1-9]\d{6}\b"), None, "pii"),
    ("DRIVING_LICENSE", _c(r"\b[A-Z]{2}[ -]?\d{2}[ -]?\d{4}[ -]?\d{7}\b"), None, "pii"),
    ("IFSC", _c(r"\b[A-Z]{4}0[A-Z0-9]{6}\b"), None, "pii"),
    ("UPI_ID", _c(r"\b[\w.-]{2,}@(?:upi|ybl|ibl|axl|apl|paytm|okaxis|okhdfcbank|oksbi|okicici)\b"), None, "pii"),
    ("EMAIL", _c(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), None, "pii"),
    ("PHONE", _c(r"(?<![\w-])(?:\+91[ -]?)?[6-9]\d{9}(?![\w-])"), None, "pii"),
    ("IPV4", _c(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"), None, "pii"),
    ("VOTER_ID", _c(r"\b[A-Z]{3}\d{7}\b"), None, "pii"),
    # secrets
    ("ANTHROPIC_KEY", _c(r"sk-ant-[A-Za-z0-9_-]{20,}"), None, "secret"),
    ("API_KEY", _c(r"\bsk-[A-Za-z0-9]{20,}"), None, "secret"),
    ("AWS_KEY", _c(r"\bAKIA[0-9A-Z]{16}\b"), None, "secret"),
    ("PRIVATE_KEY", _c(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), None, "secret"),
    ("JWT", _c(r"\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}\b"), None, "secret"),
    ("GENERIC_SECRET", _c(r"(?i)\b(?:api[_-]?key|secret|password|passwd|token)\s*[:=]\s*\S{6,}"), None, "secret"),
]

# Shapes kept for callers (for example scripts/mask_pci_pii.py) that unpack (label, regex, validator).
PII_PATTERNS = [(label, rx, val) for label, rx, val, kind in ENTITIES if kind == "pii"]
SECRET_PATTERNS = [rx for _, rx, _, kind in ENTITIES if kind == "secret"]
ENTITY_TYPES = [label for label, *_ in ENTITIES]


# --------------------------------------------------------------------------- vault
class PseudonymVault:
    def __init__(self, key: bytes | None = None, *, store_values: bool = False, ttl_s: int = 900,
                 clock: Callable[[], float] = time.time) -> None:
        env = os.environ.get("PSEUDONYM_KEY", "")
        self._key = key or (bytes.fromhex(env) if re.fullmatch(r"[0-9a-fA-F]{32,}", env) else secrets.token_bytes(32))
        self.store_values = store_values
        self.ttl_s = ttl_s
        self.clock = clock
        self._map: dict[str, tuple[str, float]] = {}
        self._lock = threading.Lock()

    def token(self, label: str, value: str) -> str:
        norm = re.sub(r"[\s-]", "", value).lower()
        digest = hmac.new(self._key, f"{label}:{norm}".encode(), hashlib.sha256).hexdigest()[:8]
        tok = f"[{label}_{digest}]"
        if self.store_values:
            with self._lock:
                self._map[tok] = (value, self.clock() + self.ttl_s)
        return tok

    def reveal(self, token: str, roles: tuple[str, ...]) -> str | None:
        """Return the original value only for a compliance officer, only if stored and not expired."""
        if "compliance_officer" not in roles:
            return None
        with self._lock:
            item = self._map.get(token)
            if not item or item[1] < self.clock():
                self._map.pop(token, None)
                return None
            return item[0]

    def purge(self) -> int:
        with self._lock:
            n = len(self._map)
            self._map.clear()
            return n


# --------------------------------------------------------------------------- redaction
def redact_sensitive(text: str, vault: PseudonymVault | None = None, *, kinds: tuple[str, ...] = ("pii", "secret")
                     ) -> tuple[str, dict[str, int]]:
    counts: dict[str, int] = {}

    def make(label: str, validator: Validator):
        def _sub(m: re.Match[str]) -> str:
            raw = m.group(0)
            if validator is not None and not validator(raw):
                return raw
            counts[label] = counts.get(label, 0) + 1
            return vault.token(label, raw) if vault else f"[REDACTED-{label}]"
        return _sub

    for label, pattern, validator, kind in ENTITIES:
        if kind in kinds:
            text = pattern.sub(make(label, validator), text)
    return text, counts


def redact_pii(text: str) -> tuple[str, dict[str, int]]:
    return redact_sensitive(text, None, kinds=("pii",))


def redact_secrets(text: str) -> tuple[str, int]:
    n = 0
    for rx in SECRET_PATTERNS:
        text, k = rx.subn("[REDACTED-SECRET]", text)
        n += k
    return text, n
