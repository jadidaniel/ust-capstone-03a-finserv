"""SanctionsScreenAgent — fuzzy-match counterparties against the mock OFAC/PEP list."""
from __future__ import annotations

import csv
import re
from pathlib import Path
from typing import Iterable

from .. import config
from ..schemas import SanctionsHit

try:
    from rapidfuzz import fuzz

    def _score(a: str, b: str) -> float:
        return float(fuzz.token_sort_ratio(a, b))
except Exception:  # pragma: no cover
    from difflib import SequenceMatcher

    def _score(a: str, b: str) -> float:
        return 100 * SequenceMatcher(None, " ".join(sorted(a.split())), " ".join(sorted(b.split()))).ratio()

MATCH_THRESHOLD = 85.0
REVIEW_THRESHOLD = 70.0
_NOISE = re.compile(r"[^a-z0-9 ]")


def _norm(name: str) -> str:
    return re.sub(r"\s+", " ", _NOISE.sub(" ", name.lower())).strip()


class SanctionsScreener:
    def __init__(self, path: Path | None = None) -> None:
        path = Path(path or config.DATA_DIR / "sanctions_list.csv")
        with open(path, newline="", encoding="utf-8") as fh:
            self.entries = list(csv.DictReader(fh))
        for e in self.entries:
            e["_n"] = _norm(e["name"])

    def screen_person(self, name: str, dob: str | None = None) -> SanctionsHit:
        """KYC name screening: name + aliases vs the list, corroborated (or weakened) by date of birth."""
        n = _norm(name)
        best, best_score = None, 0.0
        for e in self.entries:
            names = [e["_n"], *[_norm(a) for a in (e.get("aliases") or "").split("|") if a]]
            s = max(_score(n, x) for x in names)
            if s > best_score:
                best, best_score = e, s
        basis = ""
        if best is not None and dob and best.get("dob"):
            if best["dob"] == dob:
                best_score, basis = min(100.0, best_score + 5), "DOB corroborates"
            elif best["dob"][:4] != dob[:4]:
                best_score, basis = best_score - 15, "DOB differs"
        decision = "MATCH" if best_score >= MATCH_THRESHOLD else "REVIEW" if best_score >= REVIEW_THRESHOLD else "CLEAR"
        keep = decision != "CLEAR"
        return SanctionsHit(counterparty=name, score=round(best_score, 1), decision=decision, basis=basis,
                            matched_name=best["name"] if keep else None, entity_id=best["entity_id"] if keep else None,
                            list_type=best["list_type"] if keep else None)

    def screen(self, names: Iterable[str]) -> list[SanctionsHit]:
        hits = []
        for name in sorted(set(names)):
            n = _norm(name)
            best, best_score = None, 0.0
            for e in self.entries:
                s = _score(n, e["_n"])
                if s > best_score:
                    best, best_score = e, s
            decision = "MATCH" if best_score >= MATCH_THRESHOLD else "REVIEW" if best_score >= REVIEW_THRESHOLD else "CLEAR"
            hits.append(SanctionsHit(
                counterparty=name, score=round(best_score, 1), decision=decision,
                matched_name=best["name"] if decision != "CLEAR" else None,
                entity_id=best["entity_id"] if decision != "CLEAR" else None,
                list_type=best["list_type"] if decision != "CLEAR" else None))
        return hits
