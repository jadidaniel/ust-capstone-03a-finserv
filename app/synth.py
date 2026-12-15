"""Runtime synthesis of checksum-valid TEST identifiers.

Card/Aadhaar/PAN/IBAN/SSN-looking values are never stored in files in this repo: data files carry
placeholders like {{SYNTH_PAN_1}} and these helpers expand them in memory when the ledger is loaded
or when tests need a value. All outputs are fictional test data.
"""
from __future__ import annotations

import re

from .guardrails.checksums import luhn_complete, verhoeff_complete


def synth_pan(n: int = 1) -> str:
    return luhn_complete("4000" + f"{n:02d}", 16)


def synth_aadhaar(n: int = 1) -> str:
    return verhoeff_complete("2345678" + f"{n:04d}")


def synth_pan_in(n: int = 1) -> str:
    return "ABCDE" + f"{1230 + n:04d}" + "F"


def synth_ssn(n: int = 1) -> str:
    return f"9{n % 10:02d}-12-34{n % 100:02d}"  # 9xx area numbers are never issued


def synth_iban(n: int = 1) -> str:
    bban = "WEST" + f"{12345698765432 + n}"
    numeric = "".join(str(int(c, 36)) for c in bban + "GB00")
    check = 98 - int(numeric) % 97
    return f"GB{check:02d}{bban}"


_GEN = {"PAN": synth_pan, "AADHAAR": synth_aadhaar, "PAN_IN": synth_pan_in, "SSN": synth_ssn, "IBAN": synth_iban}
_PLACEHOLDER = re.compile(r"\{\{SYNTH_(PAN_IN|PAN|AADHAAR|SSN|IBAN)_(\d+)\}\}")


def expand_placeholders(text: str) -> str:
    return _PLACEHOLDER.sub(lambda m: _GEN[m.group(1)](int(m.group(2))), text)
