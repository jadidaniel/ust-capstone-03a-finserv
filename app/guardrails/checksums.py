"""Checksum validators/generators: Luhn (cards), Verhoeff (Aadhaar), mod-97 (IBAN)."""
from __future__ import annotations

import re

_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]
_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def digits_only(s: str) -> str:
    return re.sub(r"\D", "", s)


def luhn_check(number: str) -> bool:
    ds = [int(c) for c in digits_only(number)]
    if not 13 <= len(ds) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(ds)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def luhn_complete(prefix: str, length: int = 16) -> str:
    """Return a Luhn-valid number of `length` digits starting with `prefix` (test-data helper)."""
    body = digits_only(prefix).ljust(length - 1, "0")[: length - 1]
    for check in range(10):
        cand = f"{body}{check}"
        if luhn_check(cand):
            return cand
    raise ValueError("unreachable")


def verhoeff_check(number: str) -> bool:
    ds = digits_only(number)
    if len(ds) != 12:
        return False
    c = 0
    for i, ch in enumerate(reversed(ds)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_complete(first11: str) -> str:
    """Append a Verhoeff check digit to 11 digits -> 12-digit valid number (test-data helper)."""
    c = 0
    for i, ch in enumerate(reversed(digits_only(first11))):
        c = _D[c][_P[(i + 1) % 8][int(ch)]]
    return digits_only(first11) + str(_INV[c])


def iban_check(iban: str) -> bool:
    compact = re.sub(r"\s", "", iban).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", compact):
        return False
    rearranged = compact[4:] + compact[:4]
    numeric = "".join(str(int(ch, 36)) for ch in rearranged)
    return int(numeric) % 97 == 1
