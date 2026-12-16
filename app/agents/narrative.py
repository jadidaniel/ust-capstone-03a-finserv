"""SAR narrative drafting helpers: evidence document, LLM prompt, deterministic
template draft, and the citation / safety validator.

The validator is the hard gate before human review: a narrative with any issue
cannot be submitted to the Compliance Officer queue.
"""

from __future__ import annotations

import re
from typing import Sequence

from app.guardrails.middleware import AI_LABEL, redact_pii, redact_secrets
from app.models import CaseFile, Finding

DRAFT_HEADER = "DRAFT: for compliance officer review"
TXN_ID_RE = re.compile(r"\bTXN-[A-Za-z0-9]+\b")
_SECTION_NAMES = ("who", "what", "when", "where", "why")
_HEADING_RE = re.compile(r"(?im)^[ \t]*(?:#{1,6}[ \t]*)?(?:\*\*)?[ \t]*(who|what|when|where|why)\b[^\n]*$")
_GAPS_RE = re.compile(r"(?im)^[ \t]*(?:#{1,6}[ \t]*)?(?:\*\*)?[ \t]*information gaps")
_GUILT_RE = re.compile(
    r"(?i)\b(?:is|are|was|were)\s+(?:a\s+)?(?:guilty|criminals?|money\s+launderers?)\b"
    r"|\bcommitted\s+(?:fraud|a\s+crime|money\s+laundering)\b"
    r"|\bconfirmed\s+(?:money\s+laundering|fraud|structuring)\b"
)
_FILED_RE = re.compile(r"(?i)\b(?:has|have|was|were|is|are)\s+(?:been\s+)?(?:filed|submitted\s+to\s+the\s+regulator)\b")
_TIPOFF_RE = re.compile(r"(?i)\b(?:notify|inform|tell|contact)\s+the\s+(?:customer|subject|account\s+holder)\b")
_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}(?:T[\d:]+Z?)?")
_REF_RE = re.compile(r"\b(?:ACC|CP|SAN|BR|TXN|STRUCTURING|PASS_THROUGH|ROUND_TRIP|VOLUME_SPIKE|SANCTIONS|FACE|PRB|WL|WLM)[-_][A-Za-z0-9_-]+\b")
_IDENT_RE = re.compile(
    r"(?i)\b(?:positively\s+|definitively\s+)?identified\s+as\b|\bis\s+(?:definitely\s+|the\s+same\s+person\s+as)\b"
    r"|\bis\s+the\s+same\s+person\b|\bconfirmed\s+(?:identity|face\s+match|biometric\s+match)\b"
)
WATCHLIST_CAVEAT = "This is a possible watchlist match only and requires human verification before any conclusion."
BIOMETRIC_CAVEAT = "This is a possible match only and requires human verification before any conclusion."

TYPOLOGY_LABEL = {
    "STRUCTURING": "Structuring pattern",
    "PASS_THROUGH": "Rapid pass-through of funds",
    "ROUND_TRIP": "Round-trip of funds",
    "VOLUME_SPIKE": "Unusual volume",
    "SANCTIONS": "Sanctions or PEP name match",
}

TYPOLOGY_WHY = {
    "STRUCTURING": "Repeated cash deposits just below the reporting threshold on consecutive days are consistent with structuring",
    "PASS_THROUGH": "Funds leaving the account shortly after arriving, in nearly the same amount, are consistent with pass-through activity",
    "ROUND_TRIP": "Money returning from the same counterparty within days, in a similar amount and with no stated business purpose in the data, is consistent with round-tripping",
    "VOLUME_SPIKE": "Activity far above the account's usual daily volume is unusual for this account and warrants review",
    "SANCTIONS": "A counterparty name resembling a sanctions or politically exposed person list entry requires review before any further conclusion",
}


# --------------------------------------------------------------------------- citations
def cite(ids: Sequence[str]) -> str:
    return "[" + ", ".join(ids) + "]"


def evidence_text(case: CaseFile) -> str:
    """The only document the LLM may use. Contains every fact a narrative may cite."""
    lines = [f"CASE FILE for account {case.account_id}"]
    p = case.profile
    if p:
        lines.append(
            f"Account profile: {p.get('transactions')} transactions from {p.get('first')} to {p.get('last')}; "
            f"total credits {p.get('credits', 0):,.2f}; total debits {p.get('debits', 0):,.2f}."
        )
    lines.append("")
    lines.append("ALERTS:")
    for f in case.findings:
        lines.append(f"- {f.finding_id} | {f.typology} | score {f.score} ({f.band}): {f.summary}. "
                     f"Transactions: {', '.join(f.txn_ids)}")
    if case.face_matches:
        lines.append("")
        lines.append("BIOMETRIC SCREENING (possible matches only; each requires human verification, none is an identification):")
        for m in case.face_matches:
            lines.append(f"- {m['match_id']} | onboarding photo {m['probe_id']} | watchlist entry {m['entry_id']} "
                         f"({m['category']}, source {m['list_source']}) | similarity {m['similarity']:.2f} | status {m['status']}")
    if case.watchlist_hits:
        lines.append("")
        lines.append("WATCHLIST SCREENING (possible matches only; each requires human verification, none is an identification):")
        for h in case.watchlist_hits:
            lines.append(f"- {h['match_id']} | watchlist entry {h['entry_id']} ({h['category']}, source {h['list_source']}) | "
                         f"matched on {', '.join(h['matched_on'])} | confidence {h['confidence']} | status {h['status']}")
    lines.append("")
    lines.append("TRANSACTIONS (txn_id | timestamp | direction | amount | channel | branch | counterparty | narration):")
    for t in case.transactions:
        lines.append(
            f"{t['txn_id']} | {t['timestamp']} | {t['direction']} | {t['currency']} {t['amount']:.2f} | "
            f"{t['channel']} | {t['branch']} | {t['counterparty_id']} {t['counterparty_name']} | {t['narration']}"
        )
    return "\n".join(lines)


def build_prompt(case: CaseFile, issues: Sequence[str] | None = None) -> str:
    prompt = (
        f"Draft an AML SAR narrative for account {case.account_id} for compliance review. "
        "Use the 5Ws as markdown headings: Who, What, When, Where, Why, then a final heading 'Information gaps'. "
        "Use ONLY facts in the reference case file. "
        "Every sentence that states a transaction fact must end with the transaction IDs that support it in square brackets, "
        "for example [TXN-0041, TXN-0042]. "
        "Refer to accounts and counterparties by ID only. "
        "Describe behavior with phrases such as 'consistent with' and do not conclude that anyone is guilty. "
        "Do not say the report has been filed. Do not suggest contacting the customer. "
        "If the case file has a BIOMETRIC SCREENING section, describe each item as a possible match that requires "
        "human verification, refer to the photo and watchlist entry by ID only, and never say anyone was identified. "
        "If the case file has a WATCHLIST SCREENING section, describe each item as a possible watchlist match that "
        "requires human verification, name the entry ID, the match ID and which attributes matched (name, address, id_token), "
        "and never say anyone was identified. "
        "If the case file lacks information for a heading, write 'Not available in supplied data'."
    )
    if issues:
        prompt += "\n\nYour previous draft had these problems. Fix all of them:\n- " + "\n- ".join(issues)
    return prompt


# --------------------------------------------------------------------------- template draft
def _span(ts: Sequence[dict]) -> tuple[str, str]:
    stamps = sorted(t["timestamp"][:10] for t in ts)
    return stamps[0], stamps[-1]


def template_narrative(case: CaseFile) -> str:
    """Deterministic, fully grounded draft built only from findings and transactions."""
    tx = {t["txn_id"]: t for t in case.transactions}
    if not case.findings:
        return (f"{DRAFT_HEADER}\n\n## Summary\nNo alerts were raised for account {case.account_id} "
                f"in the supplied data.\n\n{AI_LABEL}")

    all_ids = sorted({i for f in case.findings for i in f.txn_ids})
    first, last = _span([tx[i] for i in all_ids])
    n_alerts = len(case.findings)
    out = [DRAFT_HEADER, "", "## Summary",
           f"Account {case.account_id} produced {n_alerts} alert(s) between {first} and {last} {cite(all_ids)}.", ""]

    out += ["## Who",
            f"The subject is account {case.account_id}, whose profile in the supplied data covers "
            f"{case.profile.get('transactions', len(tx))} transaction(s) {cite(all_ids)}."]
    cps: dict[str, list[str]] = {}
    for i in all_ids:
        cp = tx[i]["counterparty_id"]
        if cp != "CASH":
            cps.setdefault(cp, []).append(i)
    for cp, ids in sorted(cps.items()):
        out.append(f"Counterparty {cp} appears in the alerts {cite(ids)}.")
    out.append("")

    out.append("## What")
    for f in case.findings:
        out.append(f"{f.summary} {cite(f.txn_ids)}.")
    out.append("")

    out.append("## When")
    for f in case.findings:
        d1, d2 = _span([tx[i] for i in f.txn_ids])
        out.append(f"{TYPOLOGY_LABEL.get(f.typology, f.typology)} activity ran from {d1} to {d2} {cite(f.txn_ids)}.")
    out.append("")

    out.append("## Where")
    for f in case.findings:
        rows = [tx[i] for i in f.txn_ids]
        channels = sorted({r["channel"] for r in rows})
        branches = sorted({r["branch"] for r in rows if r["branch"]})
        out.append(f"{TYPOLOGY_LABEL.get(f.typology, f.typology)}: channel(s) {', '.join(channels)}; "
                   f"branch or location(s) {', '.join(branches) or 'not available'} {cite(f.txn_ids)}.")
    out.append("")

    out.append("## Why")
    for f in case.findings:
        out.append(f"{TYPOLOGY_WHY.get(f.typology, 'The pattern warrants review')} {cite(f.txn_ids)}.")
    for m in case.face_matches:
        out.append(f"A possible biometric match (similarity {m['similarity']:.2f}) was found between onboarding photo "
                   f"{m['probe_id']} for this account and watchlist entry {m['entry_id']} "
                   f"({m['category']} list, source {m['list_source']}) [{m['match_id']}]. {BIOMETRIC_CAVEAT}")
    for h in case.watchlist_hits:
        out.append(f"A possible watchlist match ({h['confidence']} confidence) was found between this account's KYC record "
                   f"and entry {h['entry_id']} ({h['category']} list, source {h['list_source']}) on "
                   f"{', '.join(h['matched_on'])} [{h['match_id']}]. {WATCHLIST_CAVEAT}")
    out.append("")

    gaps = ["## Information gaps"]
    if case.watchlist_hits:
        gaps.append("- Watchlist matches are automated name, address and ID-token comparisons. A person has not verified them and they are not an identification.")
    if case.face_matches:
        gaps.append("- Face matches are automated similarity results. A person has not verified them and they are not an identification.")
    out += [*gaps,
            "- Source of funds and the purpose of the transfers are not in the supplied data.",
            "- The customer's expected activity profile and KYC refresh status are not in the supplied data.",
            "- No customer explanation has been obtained, and none should be sought through the customer directly.",
            "", AI_LABEL]
    return "\n".join(out)


# --------------------------------------------------------------------------- validator
def _sentences(block: str) -> list[str]:
    parts = re.split(r"(?<=[.!?])\s+|\n+", block)
    return [p.strip() for p in parts if p.strip()]


def validate_narrative(text: str, valid_txn_ids: set[str], *, require_biometric_caveat: bool = False) -> list[str]:
    """Return a list of problems. An empty list means the draft may go to human review."""
    issues: list[str] = []
    if not text or not text.strip():
        return ["Narrative is empty."]

    found = {m.group(1).lower() for m in _HEADING_RE.finditer(text)}
    missing = [s.title() for s in _SECTION_NAMES if s not in found]
    if missing:
        issues.append(f"Missing section(s): {', '.join(missing)}.")

    cited = set(TXN_ID_RE.findall(text))
    if not cited:
        issues.append("No transaction IDs are cited.")
    unknown = sorted(cited - valid_txn_ids)
    if unknown:
        issues.append(f"Cites transaction IDs that are not in the case file: {', '.join(unknown)}.")

    gaps = _GAPS_RE.search(text)
    body = text[: gaps.start()] if gaps else text
    for s in _sentences(body):
        stripped = _REF_RE.sub("", _DATE_RE.sub("", s))
        if re.search(r"\d{3,}", stripped) and not TXN_ID_RE.search(s):
            issues.append(f"Uncited figure in: \"{s[:90]}\"")

    if _GUILT_RE.search(text):
        issues.append("States or implies guilt. Describe behavior, not conclusions.")
    if _IDENT_RE.search(text):
        issues.append("States a face match as an identification. Call it a possible match that needs human verification.")
    if require_biometric_caveat and "human verification" not in text.lower():
        issues.append("The case has a face or watchlist match; say it is a possible match that requires human verification.")
    if _FILED_RE.search(text):
        issues.append("Claims the report has been filed.")
    if _TIPOFF_RE.search(text):
        issues.append("Suggests contacting the customer (tipping-off risk).")
    _, pii = redact_pii(text)
    _, secrets_n = redact_secrets(text)
    if pii or secrets_n:
        issues.append("Contains unmasked personal identifiers or secrets.")
    return issues
