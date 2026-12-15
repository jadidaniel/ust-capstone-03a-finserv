"""L3 controls 10 (document sanitiser + spotlighting) and 11 (memory-write validation & erasure)."""
from __future__ import annotations

import json
import re
import threading
from pathlib import Path

from .. import config
from .input_rails import injection_check, normalize, spotlight
from .pii_vault import contains_pii

_HTML_COMMENT = re.compile(r"<!--.*?-->", re.S)
_TAGS = re.compile(r"<\s*/?\s*(script|style|iframe|object|embed)[^>]*>", re.I)
_HIDDEN_LINE = re.compile(r"^\s*(system|assistant|instruction)s?\s*:.*$", re.I | re.M)


def sanitize_document(text: str) -> str:
    """Strip hidden instructions/HTML comments, neutralise injection lines, then spotlight."""
    t = _HTML_COMMENT.sub("", text)
    t = _TAGS.sub("", t)
    t = _HIDDEN_LINE.sub("[removed instruction-like line]", t)
    cleaned_lines = []
    for line in t.splitlines():
        cleaned_lines.append(line if injection_check(line).allowed else "[removed suspected injection]")
    return spotlight("\n".join(cleaned_lines), "untrusted_document")


class MemoryError_(ValueError):
    pass


class AgentMemory:
    """Long-term investigation notes. Writes are validated so poisoned/PII/unsupported facts are rejected."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or (config.LOG_DIR / "agent_memory.json")
        self._lock = threading.Lock()
        self._facts: list[dict] = []
        if self.path.exists():
            try:
                self._facts = json.loads(self.path.read_text(encoding="utf-8"))
            except Exception:
                self._facts = []

    def write(self, account_id: str, fact: str, txn_ids: list[str], known_txn_ids: set[str], author: str) -> dict:
        fact_n = normalize(fact)
        if not txn_ids:
            raise MemoryError_("fact must cite at least one txn_id")
        unknown = [t for t in txn_ids if t not in known_txn_ids]
        if unknown:
            raise MemoryError_(f"unverified txn_ids: {unknown}")
        if contains_pii(fact_n):
            raise MemoryError_("PII not allowed in memory")
        if not injection_check(fact_n).allowed:
            raise MemoryError_("instruction-like content rejected (memory poisoning)")
        rec = {"account_id": account_id, "fact": fact_n, "txn_ids": txn_ids, "author": author}
        with self._lock:
            self._facts.append(rec)
            self._flush()
        return rec

    def read(self, account_id: str) -> list[dict]:
        return [f for f in self._facts if f["account_id"] == account_id]

    def erase(self, account_id: str) -> int:
        """GDPR / DPDP right-to-erasure for a subject account."""
        with self._lock:
            before = len(self._facts)
            self._facts = [f for f in self._facts if f["account_id"] != account_id]
            self._flush()
            return before - len(self._facts)

    def _flush(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self._facts, indent=2), encoding="utf-8")
