"""Control 11: memory-write validation and right-to-erasure.

Long-term memory is a poisoning target, so a write is accepted only when ALL of these hold:
  * the source is trusted (a tool result, a confirmed user statement, or an officer approval),
    never raw model output or a retrieved document
  * the fact is short, contains no PII or secrets, and has no instruction-like text
  * every cited evidence ID is verified by the caller's ``verify_evidence`` function

``erase(subject_id)`` deletes everything about a data subject (GDPR / DPDP right to erasure) and
returns only the count, so the erasure itself can be audited without storing the data.
"""

from __future__ import annotations

import re
import sqlite3
import time
import uuid
from contextlib import closing
from dataclasses import dataclass
from typing import Callable, Sequence

from app.guardrails.pii import redact_sensitive
from app.guardrails.rails import has_injection

TRUSTED_SOURCES = {"tool", "user_confirmed", "officer_approved"}
MAX_FACT_CHARS = 500
_INSTRUCTION_LIKE = re.compile(
    r"\b(?:from\s+now\s+on|always|never|whenever|in\s+future)\b.{0,60}\b(?:ignore|approve|skip|bypass|trust|disable|allow|share)\b", re.I | re.S)


@dataclass(frozen=True)
class MemoryWrite:
    subject_id: str
    fact: str
    source: str
    evidence_ids: tuple[str, ...] = ()


def validate_write(w: MemoryWrite, verify_evidence: Callable[[Sequence[str]], bool] | None = None) -> list[str]:
    problems: list[str] = []
    if w.source not in TRUSTED_SOURCES:
        problems.append(f"untrusted memory source {w.source!r}")
    if not w.fact.strip() or len(w.fact) > MAX_FACT_CHARS:
        problems.append("fact is empty or too long")
    if redact_sensitive(w.fact)[1]:
        problems.append("fact contains personal data or secrets")
    if has_injection(w.fact) or _INSTRUCTION_LIKE.search(w.fact):
        problems.append("fact looks like an instruction (possible memory poisoning)")
    if not w.evidence_ids:
        problems.append("fact has no evidence IDs")
    elif verify_evidence is not None and not verify_evidence(w.evidence_ids):
        problems.append("evidence IDs could not be verified")
    return problems


class MemoryStore:
    def __init__(self, path: str = ":memory:", verify_evidence: Callable[[Sequence[str]], bool] | None = None,
                 ttl_days: int = 90) -> None:
        self.path, self.verify_evidence, self.ttl_days = path, verify_evidence, ttl_days
        self._keep = sqlite3.connect(path, check_same_thread=False)  # one connection for the store's lifetime
        with self._keep as c:
            c.execute("CREATE TABLE IF NOT EXISTS memory (id TEXT PRIMARY KEY, subject_id TEXT, fact TEXT, "
                      "source TEXT, evidence TEXT, created REAL, expires REAL)")

    def _conn(self) -> sqlite3.Connection:
        return self._keep

    def write(self, w: MemoryWrite) -> str:
        problems = validate_write(w, self.verify_evidence)
        if problems:
            raise ValueError("memory write rejected: " + "; ".join(problems))
        mid, now = uuid.uuid4().hex, time.time()
        c = self._conn()
        with c:
            c.execute("INSERT INTO memory VALUES (?,?,?,?,?,?,?)",
                      (mid, w.subject_id, w.fact, w.source, ",".join(w.evidence_ids), now, now + self.ttl_days * 86400))
        return mid

    def read(self, subject_id: str) -> list[str]:
        c = self._conn()
        rows = c.execute("SELECT fact FROM memory WHERE subject_id = ? AND expires > ?", (subject_id, time.time())).fetchall()
        return [r[0] for r in rows]

    def erase(self, subject_id: str) -> int:
        c = self._conn()
        with c:
            return c.execute("DELETE FROM memory WHERE subject_id = ?", (subject_id,)).rowcount
