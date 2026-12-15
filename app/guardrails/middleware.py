"""Composable guardrail entry points used by the service: check_input (L2) and check_output (L6)."""
from __future__ import annotations

from dataclasses import dataclass, field

from .. import audit
from ..schemas import SARDraft
from . import input_rails as ir
from . import output_rails as orl
from .errors import GuardrailViolation
from .pii_vault import PIIVault


@dataclass
class GuardedInput:
    notes: str
    vault: PIIVault
    redactions: int = 0
    events: list[str] = field(default_factory=list)


def check_input(notes: str, principal_sub: str = "?") -> GuardedInput:
    """Injection (5) -> harmful (7) -> business rule pack (8) -> topic (6) -> PII redaction (4)."""
    events: list[str] = []
    if notes and notes.strip():
        for rail, fn in (("injection", ir.injection_check), ("harmful", ir.harmful_check),
                         ("rule_pack", ir.rule_pack_check), ("topic", ir.topic_check)):
            res = fn(notes)
            if not res.allowed:
                audit.security_event("guardrail.block", "high", rail=rail, code=res.code, sub=principal_sub)
                raise GuardrailViolation(res.code, res.message)
            events.append(f"{rail}:pass")
    vault = PIIVault()
    red = vault.redact(ir.normalize(notes or ""))
    if red.count:
        events.append(f"pii_redacted:{red.count}")
    return GuardedInput(red.text, vault, red.count, events)


def check_output(draft: dict, canary: str, allowed_ids: set[str], allowed_amounts: set[float],
                 allowed_dates: set[str]) -> tuple[SARDraft, list[str]]:
    """Canary (21) -> exfil (19) -> DLP (18) -> groundedness (20) -> schema (22) -> encoding (22)."""
    events: list[str] = []
    flat = str(draft)
    if orl.canary_leaked(flat, canary):
        audit.security_event("guardrail.canary_leak", "critical")
        raise GuardrailViolation("CANARY_LEAK", "System-prompt canary leaked in output; response blocked.")

    def _clean(s: str) -> str:
        s, f1 = orl.exfil_filter(s)
        s, f2 = orl.output_dlp(s)
        events.extend(f1 + f2)
        return s

    draft = orl.map_strings(draft, _clean)

    n = draft["narrative"]
    text = " ".join(str(n.get(k, "")) for k in ("who", "what", "when", "where", "why"))
    g = orl.groundedness(text, n.get("cited_txn_ids", []), allowed_ids, allowed_amounts, allowed_dates)
    draft["groundedness"] = g
    if not g["grounded"]:
        audit.security_event("guardrail.ungrounded", "high", detail=str(g))
        raise GuardrailViolation("GROUNDEDNESS_FAILED", f"Narrative cites unverified facts: {g}")

    draft = orl.ai_label(draft, draft["provider"], draft["model"])
    validated = SARDraft(**draft)  # schema: raises on missing/invalid fields
    out = validated.model_dump()
    out["narrative"] = orl.map_strings(out["narrative"], lambda s: s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))
    out["guardrail_events"] = sorted(set(events))
    return SARDraft(**out), sorted(set(events))
