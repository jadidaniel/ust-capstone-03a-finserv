"""LangGraph pipeline: analyze -> screen -> draft. Falls back to sequential execution if LangGraph is absent."""
from __future__ import annotations

from typing import Any, TypedDict

from .. import audit
from ..schemas import SanctionsHit
from .kyc_screen import KYCScreener
from .sanctions_screen import MATCH_THRESHOLD, SanctionsScreener
from .sar_drafter import draft_sar
from .txn_analyzer import analyze


class State(TypedDict, total=False):
    ctx: dict          # ledger, screener, principal, vault, notes, canary, guidelines
    account_id: str
    days: int
    analysis: dict
    sanctions: list
    kyc: object
    drafted: dict


def _analyze(s: State) -> State:
    c = s["ctx"]
    with audit.span("agent.txn_analyzer", account_id=s["account_id"], obo_sub=c["principal"].sub):
        return {"analysis": analyze(c["ledger"], c["principal"], s["account_id"], s["days"], c["vault"])}


def _screen(s: State) -> State:
    c = s["ctx"]
    with audit.span("agent.sanctions_screen", account_id=s["account_id"]):
        hits: list[SanctionsHit] = c["screener"].screen(s["analysis"]["counterparties"])
    bonus = sum(25 if h.decision == "MATCH" else 10 for h in hits if h.decision != "CLEAR")
    s["analysis"]["risk_score"] = min(100, s["analysis"]["risk_score"] + bonus)
    return {"sanctions": hits, "analysis": s["analysis"]}


def _kyc(s: State) -> State:
    c = s["ctx"]
    res = c["kyc_screener"].screen(c["principal"], s["account_id"])
    s["analysis"]["kyc"] = res
    s["analysis"]["risk_score"] = min(100, s["analysis"]["risk_score"] + int(res.kyc_risk_score * 0.4))
    return {"kyc": res, "analysis": s["analysis"]}


def _draft(s: State) -> State:
    c = s["ctx"]
    with audit.span("agent.sar_drafter", account_id=s["account_id"]):
        out = draft_sar(s["account_id"], s["analysis"], s["sanctions"], c["vault"], c["notes"], c["canary"], c.get("guidelines", ""))
    return {"drafted": out}


def build_graph():
    try:
        from langgraph.graph import END, StateGraph
    except Exception:  # pragma: no cover
        return None
    g = StateGraph(State)
    g.add_node("analyze", _analyze)
    g.add_node("screen", _screen)
    g.add_node("kyc", _kyc)
    g.add_node("draft", _draft)
    g.set_entry_point("analyze")
    g.add_edge("analyze", "screen")
    g.add_edge("screen", "kyc")
    g.add_edge("kyc", "draft")
    g.add_edge("draft", END)
    return g.compile()


_GRAPH = build_graph()


def run_pipeline(ctx: dict, account_id: str, days: int) -> dict[str, Any]:
    state: State = {"ctx": ctx, "account_id": account_id, "days": days}
    if _GRAPH is not None:
        return _GRAPH.invoke(state)
    for node in (_analyze, _screen, _kyc, _draft):  # pragma: no cover
        state.update(node(state))
    return state


__all__ = ["run_pipeline", "SanctionsScreener", "MATCH_THRESHOLD"]
