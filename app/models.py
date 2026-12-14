"""Plain data models shared by analytics, narrative drafting, and the UI."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping


def band(score: int) -> str:
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


@dataclass(frozen=True)
class Finding:
    finding_id: str
    typology: str  # STRUCTURING | PASS_THROUGH | ROUND_TRIP | VOLUME_SPIKE | SANCTIONS
    account_id: str
    score: int
    summary: str  # factual sentence with figures, no citations, no personal data
    txn_ids: tuple[str, ...]
    metrics: Mapping[str, Any] = field(default_factory=dict)

    @property
    def band(self) -> str:
        return band(self.score)


@dataclass
class CaseFile:
    account_id: str
    findings: list[Finding]
    transactions: list[dict[str, Any]]  # narration already masked
    profile: dict[str, Any] = field(default_factory=dict)

    @property
    def txn_ids(self) -> set[str]:
        return {t["txn_id"] for t in self.transactions}
