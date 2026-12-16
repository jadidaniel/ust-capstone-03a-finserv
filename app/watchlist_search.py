"""Watchlist screening of customer KYC attributes: name, address and an opaque ID token.

Dummy regulatory-board watchlist (synthetic, fictional entries) vs the KYC record of each account.

How it works (rule-based text processing, no ML model):
- Name: regex cleanup, title removal, Indian-spelling normalisation (kh/k, v/w, ph/f, ee/i, oo/u, doubled
  letters), token-order independence, initials ("A K Kesarwani"), alias list, fuzzy similarity (difflib).
- Address: regex abbreviation expansion (rd->road, nr->near ...), 6-digit PIN and house/flat number extraction,
  token overlap + sequence similarity.
- ID: exact match on an opaque vault token (for example TOK-ID-9002). Raw government ID numbers are never
  handled here; the PII vault turns them into tokens upstream.

A hit is only a possible match. It is UNVERIFIED, needs human verification, and never changes the risk score.
Hits carry IDs, matched attribute names and scores only, never the name or address text.
"""

from __future__ import annotations

import csv
import re
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any

NAME_THRESHOLD = 0.86
ADDRESS_THRESHOLD = 0.72
TOKEN_RE = re.compile(r"^TOK-ID-[A-Za-z0-9]{1,16}$")
ALLOWED_SOURCES = ("SYNTHETIC-TEST",)

_TITLES = {"mr", "mrs", "ms", "miss", "shri", "smt", "sri", "dr", "prof", "mohd", "md", "sh", "kumari"}
_ADDR_ABBR = {
    "rd": "road", "st": "street", "nr": "near", "apt": "apartment", "flt": "flat", "blk": "block",
    "ct": "court", "dr": "drive", "ln": "lane", "sec": "sector", "opp": "opposite", "bldg": "building",
    "hse": "house", "gurgaon": "gurugram", "bombay": "mumbai", "bangalore": "bengaluru", "madras": "chennai",
    "calcutta": "kolkata", "no": "", "plot": "plot",
}
_PIN_RE = re.compile(r"\b[1-9][0-9]{5}\b")
_NUM_RE = re.compile(r"\b\d{1,4}[a-z]?\b")


class WatchlistError(ValueError):
    pass


def _phonetic(word: str) -> str:
    w = word.lower()
    for a, b in (("ph", "f"), ("kh", "k"), ("gh", "g"), ("sh", "s"), ("ch", "c"), ("th", "t"), ("dh", "d"),
                 ("bh", "b"), ("w", "v"), ("z", "j"), ("ee", "i"), ("oo", "u"), ("y", "i"), ("q", "k")):
        w = w.replace(a, b)
    w = re.sub(r"(.)\1+", r"\1", w)  # doubled letters
    return w


def name_tokens(name: str) -> list[str]:
    cleaned = re.sub(r"[^a-z\s]", " ", (name or "").lower())
    toks = [t for t in cleaned.split() if t not in _TITLES]
    return [_phonetic(t) for t in toks]


def _ratio(a: str, b: str) -> float:
    return SequenceMatcher(None, a, b).ratio()


def name_score(a: str, b: str) -> float:
    ta, tb = name_tokens(a), name_tokens(b)
    if not ta or not tb:
        return 0.0
    full = _ratio(" ".join(sorted(ta)), " ".join(sorted(tb)))  # order independent
    # Initials ("A K Kesarwani") are set aside; they only reduce the score if they match no letter on the other side.
    la, lb = [t for t in ta if len(t) > 1], [t for t in tb if len(t) > 1]
    if not la or not lb:
        return round(full, 3)
    firsts_a, firsts_b = {t[0] for t in ta}, {t[0] for t in tb}
    conflict = any(t not in firsts_b for t in (x for x in ta if len(x) == 1)) or \
        any(t not in firsts_a for t in (x for x in tb if len(x) == 1))
    used: set[int] = set()
    total = 0.0
    for x in la:
        best, bi = 0.0, -1
        for i, y in enumerate(lb):
            if i not in used and _ratio(x, y) > best:
                best, bi = _ratio(x, y), i
        if bi >= 0:
            used.add(bi)
        total += best
    ini_a = {x for x in ta if len(x) == 1}
    ini_b = {x for x in tb if len(x) == 1}
    covered = sum(1 for i, y in enumerate(lb) if i not in used and y[0] in ini_a)  # initials stand for these tokens
    unused_a = [x for x in la if _ratio(x, max(lb, key=lambda y: _ratio(x, y))) < 0.5]
    covered += sum(1 for x in unused_a if x[0] in ini_b)
    paired = total / max(1, max(len(la), len(lb)) - covered)
    if conflict:
        paired *= 0.8
    return round(max(full, paired), 3)


def address_norm(addr: str) -> list[str]:
    s = re.sub(r"[^a-z0-9\s]", " ", (addr or "").lower())
    toks = []
    for t in s.split():
        t = _ADDR_ABBR.get(t, t)
        if t:
            toks.append(_phonetic(t) if t.isalpha() else t)
    return toks


def address_score(a: str, b: str) -> float:
    ta, tb = address_norm(a), address_norm(b)
    if not ta or not tb:
        return 0.0
    sa, sb = set(ta), set(tb)
    overlap = len(sa & sb) / min(len(sa), len(sb))
    seq = _ratio(" ".join(ta), " ".join(tb))
    score = 0.6 * overlap + 0.4 * seq
    pa, pb = set(_PIN_RE.findall(a or "")), set(_PIN_RE.findall(b or ""))
    if pa and pb:
        score = min(1.0, score + 0.15) if pa & pb else score * 0.6
    return round(score, 3)


def _read(path: Path) -> list[dict[str, str]]:
    with open(path, newline="", encoding="utf-8") as fh:
        return [{k: (v or "").strip() for k, v in row.items()} for row in csv.DictReader(fh)]


class WatchlistScreener:
    def __init__(self, watchlist_csv: str | Path, kyc_csv: str | Path, allowed_sources: tuple[str, ...] = ALLOWED_SOURCES):
        self.entries = _read(Path(watchlist_csv))
        self.kyc = {r["account_id"]: r for r in _read(Path(kyc_csv))}
        for e in self.entries:
            if e.get("list_source") not in allowed_sources:
                raise WatchlistError(f"Watchlist entry {e.get('entry_id')} has a source that is not allowed.")
            if e.get("id_token") and not TOKEN_RE.match(e["id_token"]):
                raise WatchlistError(f"Watchlist entry {e.get('entry_id')} id_token must be an opaque TOK-ID-... token.")
        for r in self.kyc.values():
            if r.get("id_token") and not TOKEN_RE.match(r["id_token"]):
                raise WatchlistError(f"KYC record {r.get('account_id')} id_token must be an opaque TOK-ID-... token.")

    def screen_record(self, account_id: str, name: str, address: str, id_token: str) -> list[dict[str, Any]]:
        hits: list[dict[str, Any]] = []
        for e in self.entries:
            names = [e.get("name", "")] + [a for a in e.get("aliases", "").split("|") if a.strip()]
            ns = max((name_score(name, n) for n in names), default=0.0)
            ads = address_score(address, e.get("address", ""))
            idm = bool(id_token and e.get("id_token") and id_token == e["id_token"])
            matched = []
            if ns >= NAME_THRESHOLD:
                matched.append("name")
            if ads >= ADDRESS_THRESHOLD:
                matched.append("address")
            if idm:
                matched.append("id_token")
            if not matched:
                continue
            if idm or ("name" in matched and "address" in matched):
                conf = "HIGH"
            elif "name" in matched:
                conf = "MEDIUM"
            else:
                conf = "LOW"
            hits.append({
                "match_id": f"WLM-{account_id}-{e['entry_id']}",
                "account_id": account_id, "entry_id": e["entry_id"], "category": e.get("category", ""),
                "list_source": e.get("list_source", ""), "matched_on": matched, "confidence": conf,
                "name_score": ns, "address_score": ads, "id_match": idm,
                "status": "UNVERIFIED", "requires_human_verification": True,
            })
        order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
        return sorted(hits, key=lambda h: (order[h["confidence"]], -h["name_score"], h["entry_id"]))

    def screen_account(self, account_id: str) -> list[dict[str, Any]]:
        r = self.kyc.get(account_id)
        if not r:
            return []
        return self.screen_record(account_id, r.get("name", ""), r.get("address", ""), r.get("id_token", ""))

    def entry_label(self, entry_id: str) -> str:
        for e in self.entries:
            if e["entry_id"] == entry_id:
                return f"{e['entry_id']} ({e.get('category', '')}; source {e.get('list_source', '')}; {e.get('reason', '')})"
        return entry_id
