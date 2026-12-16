"""Grounded SAR narrative drafting.

The drafter builds an evidence pack from masked transactions and analysis
findings, sends it through the guardrail middleware (which calls
``app.llm_router``), and checks the draft:

* every cited ``TXN-#####`` exists in the evidence pack,
* every flagged transaction is cited,
* every dollar amount in the draft appears in the evidence,
* no card number survives.

If no LLM is reachable or the LLM output is blocked by a guardrail, a
deterministic template narrative built only from the findings is used instead.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable

from app.agents.aml_analyzer import AccountAnalysis, Finding
from app.guardrails.middleware import (
    AI_LABEL,
    GROUNDEDNESS_WARNING,
    Document,
    GuardrailMiddleware,
    GuardrailRequest,
    GuardrailViolation,
)
from app.llm_router import LLMRouterError
from app.masking import contains_unmasked_pan

TXN_ID = re.compile(r"\bTXN-\d{5}\b")
MONEY = re.compile(r"\$\s?(\d{1,3}(?:,\d{3})+|\d+)(?:\.(\d{1,2}))?")

TYPOLOGY_LABELS = {
    "structuring": "structuring",
    "smurfing": "smurfing (structuring across multiple branches)",
    "rapid_movement": "rapid movement of funds (layering)",
    "velocity_spike": "an unusual spike in transaction velocity",
    "cross_border_wire": "cross-border wire activity",
}

DRAFT_INSTRUCTIONS = """Draft a Suspicious Activity Report (SAR) narrative for account {account_id}.

Follow the 5Ws structure: an opening summary, then Who, What, When, Where, Why and How, then
a short conclusion. Rules:
- Use only facts found in the case documents. If a fact is not in them, write "not known".
- Cite the transaction ID in square brackets, for example [TXN-00012], for every transaction
  you mention. Cite each of these flagged transactions at least once: {flagged}.
- Only use dollar amounts that appear in the case documents. Do not calculate new totals or
  differences.
- State facts, not conclusions about guilt: say the activity "is consistent with" a typology.
- Do not include card numbers, government ID numbers or other personal identifiers.
- Plain prose, third person, past tense, 300 to 600 words, no markdown headings."""


@dataclass
class CitationCheck:
    cited_ids: list[str]
    invalid_ids: list[str]  # cited but not in the evidence pack
    missing_ids: list[str]  # flagged but never cited
    unsupported_amounts: list[str]  # dollar amounts not found in evidence
    pan_detected: bool

    @property
    def passed(self) -> bool:
        return bool(self.cited_ids) and not (
            self.invalid_ids or self.missing_ids or self.unsupported_amounts or self.pan_detected
        )

    @property
    def issues(self) -> list[str]:
        out = []
        if not self.cited_ids:
            out.append("The draft cites no transaction IDs.")
        if self.invalid_ids:
            out.append("Cites transaction IDs not in the evidence: " + ", ".join(self.invalid_ids))
        if self.missing_ids:
            out.append("Does not cite flagged transactions: " + ", ".join(self.missing_ids))
        if self.unsupported_amounts:
            out.append("Amounts not found in the evidence: " + ", ".join(self.unsupported_amounts))
        if self.pan_detected:
            out.append("A card number appears in the draft.")
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "cited_ids": self.cited_ids,
            "invalid_ids": self.invalid_ids,
            "missing_ids": self.missing_ids,
            "unsupported_amounts": self.unsupported_amounts,
            "pan_detected": self.pan_detected,
            "issues": self.issues,
        }


@dataclass
class EvidencePack:
    account_id: str
    documents: list[Document]
    transaction_ids: list[str]
    flagged_ids: list[str]
    amounts: set[float] = field(default_factory=set)


@dataclass
class SARDraft:
    account_id: str
    narrative: str
    provider: str  # claude | ollama | template
    model: str | None
    fallback_reason: str | None
    groundedness: float | None
    audit_id: str | None
    check: CitationCheck
    evidence_ids: list[str]
    flagged_ids: list[str]


def _money(amount: float) -> str:
    return f"${amount:,.2f}"


def _amount_value(match: re.Match[str]) -> float:
    whole = match.group(1).replace(",", "")
    cents = (match.group(2) or "0").ljust(2, "0")
    return round(float(f"{whole}.{cents}"), 2)


def _finding_amounts(finding: Finding) -> set[float]:
    keys = ("total", "outflow", "inflow", "window_total", "baseline", "amount")
    return {round(float(finding.metrics[k]), 2) for k in keys if finding.metrics.get(k) is not None}


def build_evidence(
    analysis: AccountAnalysis, transactions: list[dict[str, Any]], reporting_threshold: float
) -> EvidencePack:
    """Masked evidence documents: one per transaction, plus findings and screening."""
    docs: list[Document] = []
    amounts: set[float] = {round(reporting_threshold, 2)}
    acc = analysis.account_id
    for t in transactions:
        amounts.add(round(float(t["amount"]), 2))
        parts = [
            f"Transaction {t['transaction_id']} on account {acc}",
            f"date {t['timestamp']}",
            f"type {t['txn_type']} ({t['direction'].lower()}) via {t['channel'] or 'not known'}",
            f"amount {_money(float(t['amount']))} {t['currency']}",
        ]
        if t["branch"]:
            parts.append(f"branch {t['branch']}")
        if t["country"]:
            parts.append(f"country {t['country']}")
        if t["counterparty"]:
            parts.append(f"counterparty {t['counterparty']}")
        if t["counterparty_account"]:
            parts.append(f"counterparty account {t['counterparty_account']}")
        if t["memo"]:
            parts.append(f"memo: {t['memo']}")
        docs.append(Document(f"{acc}-{t['transaction_id']}", "; ".join(parts) + "."))

    profile = (
        f"Account {acc} held by {analysis.account_holder}. {analysis.transaction_count} "
        f"transactions between {analysis.first_ts} and {analysis.last_ts}. "
        f"Assessed risk: {analysis.risk}."
    )
    docs.append(Document(f"{acc}-PROFILE", profile))

    for i, f in enumerate(analysis.findings, 1):
        amounts |= _finding_amounts(f)
        docs.append(
            Document(
                f"{acc}-FINDING-{i}",
                f"Finding: {TYPOLOGY_LABELS.get(f.typology, f.typology)} (severity {f.severity}). "
                f"{f.summary} Transactions: {', '.join(f.transaction_ids)}.",
            )
        )
    for i, m in enumerate(analysis.screening, 1):
        cites = f" Transactions: {', '.join(m.transaction_ids)}." if m.transaction_ids else ""
        docs.append(
            Document(
                f"{acc}-SCREEN-{i}",
                f"Screening: {m.role.replace('_', ' ')} '{m.screened_name}' matches "
                f"{m.list_type} list entry {m.entity_id} ({m.entity_name}, program {m.program}); "
                f"match type {m.match_type}, score {m.score:.2f}.{cites}",
            )
        )
    return EvidencePack(
        account_id=acc,
        documents=docs,
        transaction_ids=[t["transaction_id"] for t in transactions],
        flagged_ids=analysis.flagged_transaction_ids,
        amounts=amounts,
    )


def check_citations(text: str, evidence: EvidencePack) -> CitationCheck:
    cited = sorted(set(TXN_ID.findall(text)))
    known = set(evidence.transaction_ids)
    unsupported = []
    for match in MONEY.finditer(text):
        if _amount_value(match) not in evidence.amounts:
            unsupported.append(match.group(0).strip())
    return CitationCheck(
        cited_ids=cited,
        invalid_ids=[c for c in cited if c not in known],
        missing_ids=[f for f in evidence.flagged_ids if f not in cited],
        unsupported_amounts=sorted(set(unsupported)),
        pan_detected=contains_unmasked_pan(text),
    )


def _cite(ids: list[str]) -> str:
    return " ".join(f"[{i}]" for i in ids)


def template_narrative(analysis: AccountAnalysis) -> str:
    """Deterministic 5Ws narrative built only from the findings."""
    acc = analysis.account_id
    by_type = {f.typology: f for f in analysis.findings}
    typologies = [TYPOLOGY_LABELS.get(f.typology, f.typology) for f in analysis.findings]
    hits = [m for m in analysis.screening if m.match_type in ("exact", "alias")]
    if hits:
        typologies.append("exposure to a screening-list counterparty")
    activity = ", ".join(dict.fromkeys(typologies)) or "no specific typology"

    paras = [
        f"Summary: Between {analysis.first_ts} and {analysis.last_ts}, account {acc} showed "
        f"activity consistent with {activity}. This narrative is drafted for review by a "
        f"Compliance Officer.",
        f"Who: The subject is account {acc}, held by {analysis.account_holder}."
        + "".join(
            f" The {m.role.replace('_', ' ')} {m.screened_name} matches {m.list_type} list entry "
            f"{m.entity_id} ({m.match_type} match) {_cite(m.transaction_ids)}."
            for m in analysis.screening
        ),
    ]
    what = [f"{f.summary} {_cite(f.transaction_ids)}" for f in analysis.findings]
    paras.append("What: " + (" ".join(what) if what else "No typology findings were recorded."))
    paras.append(f"When: The reviewed activity took place between {analysis.first_ts} and {analysis.last_ts}.")
    where = [by_type[k] for k in ("smurfing", "cross_border_wire") if k in by_type]
    paras.append(
        "Where: "
        + (" ".join(f"{f.summary} {_cite(f.transaction_ids)}" for f in where) if where else "Location details are not known beyond the transaction records.")
    )
    why = []
    if "structuring" in by_type:
        why.append(
            "Each cash deposit was below the reporting threshold, and the deposits were "
            f"repeated over consecutive days {_cite(by_type['structuring'].transaction_ids)}."
        )
    if "velocity_spike" in by_type:
        why.append(f"{by_type['velocity_spike'].summary} {_cite(by_type['velocity_spike'].transaction_ids)}")
    if hits:
        why.append(
            "A counterparty matches the institution's screening list "
            f"{_cite(sorted({i for m in hits for i in m.transaction_ids}))}."
        )
    paras.append("Why: " + (" ".join(why) if why else "The activity departs from the account's expected profile."))
    if "rapid_movement" in by_type:
        f = by_type["rapid_movement"]
        paras.append(f"How: Funds were placed and then moved out shortly afterwards. {f.summary} {_cite(f.transaction_ids)}")
    else:
        paras.append("How: The method is not known beyond the transactions described above.")
    paras.append(
        "Conclusion: The activity remains unexplained by the account's normal behaviour and is "
        "referred for Compliance Officer review. Supporting records: "
        + ", ".join(analysis.flagged_transaction_ids)
        + "."
    )
    return "\n\n".join(paras)


class SARDrafter:
    def __init__(
        self,
        middleware: GuardrailMiddleware,
        llm: Callable[..., Any] | None = None,
        reporting_threshold: float = 10_000.0,
    ) -> None:
        self.middleware = middleware
        self.llm = llm
        self.reporting_threshold = reporting_threshold

    def _request(self, api_key: str, evidence: EvidencePack) -> GuardrailRequest:
        prompt = DRAFT_INSTRUCTIONS.format(
            account_id=evidence.account_id, flagged=", ".join(evidence.flagged_ids) or "none"
        )
        return GuardrailRequest(api_key=api_key, prompt=prompt, documents=evidence.documents)

    def draft(
        self,
        api_key: str,
        analysis: AccountAnalysis,
        transactions: list[dict[str, Any]],
        *,
        mode: str = "llm",
    ) -> SARDraft:
        """Draft through the guardrails. ``mode`` is ``llm`` or ``template``.

        Raises ``GuardrailViolation`` if the request itself is blocked (L1-L5).
        """
        evidence = build_evidence(analysis, transactions, self.reporting_threshold)
        request = self._request(api_key, evidence)
        fallback_reason = None

        if mode == "llm":
            try:
                out = self.middleware.run(request, self.llm)
                meta = getattr(out, "provider", None)
                return self._finish(evidence, out, meta, None)
            except LLMRouterError:
                fallback_reason = "no LLM provider reachable"
            except GuardrailViolation as exc:
                if not exc.result.control_id.startswith("L6"):
                    raise
                fallback_reason = f"LLM output blocked by {exc.result.control_id}"
        elif mode != "template":
            raise ValueError("mode must be 'llm' or 'template'")

        narrative = template_narrative(analysis)

        def deterministic(messages, system=None):
            return _TemplateResponse(narrative)

        out = self.middleware.run(request, deterministic)
        return self._finish(evidence, out, "template", fallback_reason)

    def _finish(self, evidence, out, provider, fallback_reason) -> SARDraft:
        body = out.text.replace(AI_LABEL, "").replace(GROUNDEDNESS_WARNING, "")
        return SARDraft(
            account_id=evidence.account_id,
            narrative=out.text,
            provider=provider or "unknown",
            model=getattr(out, "model", None),
            fallback_reason=fallback_reason,
            groundedness=out.groundedness,
            audit_id=out.audit_id,
            check=check_citations(body, evidence),
            evidence_ids=evidence.transaction_ids,
            flagged_ids=evidence.flagged_ids,
        )


@dataclass
class _TemplateResponse:
    text: str
    provider: str = "template"
    usage: dict[str, int] = field(default_factory=dict)
