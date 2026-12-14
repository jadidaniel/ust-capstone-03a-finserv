"""Narrative validator, template draft, and HITL workflow tests (no DuckDB needed)."""

from __future__ import annotations

import csv
import sqlite3
from pathlib import Path

import pytest

from app.agents.narrative import (
    TXN_ID_RE, build_prompt, evidence_text, template_narrative, validate_narrative,
)
from app.guardrails.middleware import AuditLog, redact_pii, verify_audit_chain
from app.hitl import APPROVED, DRAFT, PENDING, REJECTED, Actor, CaseStore, HITLError
from app.models import CaseFile, Finding

ROOT = Path(__file__).resolve().parents[1]


def _case_9042() -> CaseFile:
    with (ROOT / "data" / "aml_transactions.csv").open(encoding="utf-8") as fh:
        rows = [r for r in csv.DictReader(fh) if r["account_id"] == "ACC-9042"]
    txns = []
    for r in rows:
        txns.append({
            "txn_id": r["txn_id"], "timestamp": r["timestamp"], "account_id": r["account_id"],
            "counterparty_id": r["counterparty_id"], "counterparty_name": r["counterparty_name"],
            "amount": float(r["amount"]), "currency": r["currency"], "direction": r["direction"],
            "channel": r["channel"], "branch": r["branch"], "narration": redact_pii(r["narration"])[0],
        })
    deposits = ("TXN-0041", "TXN-0042", "TXN-0043", "TXN-0044")
    findings = [
        Finding("STRUCTURING-ACC-9042-1", "STRUCTURING", "ACC-9042", 80,
                "4 cash deposits between USD 9,800.00 and USD 9,800.00, each below the USD 10,000.00 reporting "
                "threshold, totaled USD 39,200.00 over 4 calendar day(s) from 2026-03-02 to 2026-03-05",
                deposits, {"currency": "USD", "threshold": 10000.0}),
        Finding("PASS_THROUGH-ACC-9042-1", "PASS_THROUGH", "ACC-9042", 90,
                "An outgoing wire of USD 38,500.00 to CP-8801 on 2026-03-06 equaled 98% of the USD 39,200.00 "
                "credited in the preceding 7 days (4 credits, of which USD 39,200.00 was cash)",
                deposits + ("TXN-0045",), {}),
    ]
    ids = sorted({i for f in findings for i in f.txn_ids})
    return CaseFile("ACC-9042", findings, [t for t in txns if t["txn_id"] in ids],
                    {"transactions": 10, "first": "2026-03-01", "last": "2026-03-12", "credits": 41100.0, "debits": 38732.8})


@pytest.fixture()
def case():
    return _case_9042()


# ------------------------------------------------------------------ template + validator

def test_template_draft_passes_validation(case):
    text = template_narrative(case)
    assert validate_narrative(text, case.txn_ids) == []
    assert text.startswith("DRAFT: for compliance officer review")
    for section in ("## Who", "## What", "## When", "## Where", "## Why", "## Information gaps"):
        assert section in text


def test_template_cites_only_known_ids(case):
    assert set(TXN_ID_RE.findall(template_narrative(case))) <= case.txn_ids


def test_evidence_and_prompt_contain_no_raw_pii(case):
    blob = evidence_text(case) + build_prompt(case)
    assert not redact_pii(blob)[1]
    assert "TXN-0041" in blob


def test_validator_flags_unknown_txn_id(case):
    bad = template_narrative(case).replace("TXN-0045", "TXN-9999")
    assert any("TXN-9999" in i for i in validate_narrative(bad, case.txn_ids))


def test_validator_flags_missing_sections(case):
    text = template_narrative(case).replace("## Why", "## Reasoning")
    assert any("Why" in i for i in validate_narrative(text, case.txn_ids))


def test_validator_flags_uncited_figures(case):
    text = template_narrative(case) + "\nThe customer moved USD 55,000 abroad.\n"
    # appended after the gaps heading is not checked, so insert before it
    text = template_narrative(case).replace("## Information gaps", "The customer moved USD 55,000 abroad.\n\n## Information gaps")
    assert any("Uncited figure" in i for i in validate_narrative(text, case.txn_ids))


@pytest.mark.parametrize("phrase,needle", [
    ("The account holder is a money launderer.", "guilt"),
    ("This report has been filed with the regulator.", "filed"),
    ("Analysts should contact the customer to ask about the deposits.", "contacting"),
])
def test_validator_flags_unsafe_language(case, phrase, needle):
    text = template_narrative(case).replace("## Information gaps", phrase + "\n\n## Information gaps")
    assert any(needle in i.lower() for i in validate_narrative(text, case.txn_ids))


def test_validator_flags_unmasked_pii(case):
    text = template_narrative(case).replace("## Information gaps", "Holder card 4111 1111 1111 1111 [TXN-0041].\n\n## Information gaps")
    assert any("personal identifiers" in i for i in validate_narrative(text, case.txn_ids))


def test_validator_rejects_empty():
    assert validate_narrative("  ", set()) == ["Narrative is empty."]


# ------------------------------------------------------------------ HITL workflow

ANALYST = Actor("analyst1", ("analyst",))
OFFICER1 = Actor("officer1", ("compliance_officer",))
OFFICER2 = Actor("officer2", ("compliance_officer",))


@pytest.fixture()
def store(tmp_path):
    audit = AuditLog(tmp_path / "audit.jsonl")
    return CaseStore(tmp_path / "cases.db", audit), tmp_path / "audit.jsonl"


def _pending(store_obj, narrative="Draft text TXN-0041"):
    cid = store_obj.create_draft("ACC-9042", narrative, ANALYST, source="template")
    store_obj.submit(cid, ANALYST, [])
    return cid


def test_full_approval_flow_and_export(store):
    s, audit_path = store
    cid = _pending(s)
    assert s.get(cid)["status"] == PENDING
    row = s.approve(cid, OFFICER1, "Reviewed against evidence")
    assert row["status"] == APPROVED and row["approver"] == "officer1"
    exported = s.export_approved(cid, ANALYST)
    assert "NOT FILED" in exported and "Draft text TXN-0041" in exported
    assert verify_audit_chain(audit_path)


def test_cannot_submit_with_validation_issues(store):
    s, _ = store
    cid = s.create_draft("ACC-9042", "x", ANALYST, source="template")
    with pytest.raises(HITLError):
        s.submit(cid, ANALYST, ["Missing section(s): Why."])
    assert s.get(cid)["status"] == DRAFT


def test_analyst_cannot_approve(store):
    s, _ = store
    cid = _pending(s)
    with pytest.raises(HITLError, match="Compliance Officer"):
        s.approve(cid, Actor("analyst2", ("analyst",)), "ok")
    assert s.get(cid)["status"] == PENDING


def test_four_eyes_author_officer_cannot_approve_own_draft(store):
    s, _ = store
    cid = s.create_draft("ACC-9042", "text TXN-0041", OFFICER1, source="template")
    s.submit(cid, OFFICER1, [])
    with pytest.raises(HITLError, match="four-eyes"):
        s.approve(cid, OFFICER1, "self approval")
    assert s.approve(cid, OFFICER2, "independent review")["status"] == APPROVED


def test_approval_requires_note(store):
    s, _ = store
    cid = _pending(s)
    with pytest.raises(HITLError, match="note"):
        s.approve(cid, OFFICER1, "   ")


def test_cannot_approve_unsubmitted_or_twice(store):
    s, _ = store
    cid = s.create_draft("ACC-9042", "text", ANALYST, source="template")
    with pytest.raises(HITLError, match="not pending"):
        s.approve(cid, OFFICER1, "ok")
    cid2 = _pending(s)
    s.approve(cid2, OFFICER1, "ok")
    with pytest.raises(HITLError, match="not pending"):
        s.approve(cid2, OFFICER2, "again")


def test_reject_then_edit_returns_to_draft_and_clears_approval(store):
    s, _ = store
    cid = _pending(s)
    assert s.reject(cid, OFFICER1, "Needs source of funds")["status"] == REJECTED
    edited = s.update_narrative(cid, "Better text TXN-0041", ANALYST)
    assert edited["status"] == DRAFT and edited["approver"] is None


def test_cannot_edit_pending_or_approved(store):
    s, _ = store
    cid = _pending(s)
    with pytest.raises(HITLError, match="cannot edit"):
        s.update_narrative(cid, "sneaky", ANALYST)
    s.approve(cid, OFFICER1, "ok")
    with pytest.raises(HITLError, match="cannot edit"):
        s.update_narrative(cid, "sneaky", ANALYST)


def test_export_refused_when_not_approved(store):
    s, _ = store
    cid = _pending(s)
    with pytest.raises(HITLError, match="not approved"):
        s.export_approved(cid, ANALYST)


def test_export_refused_if_text_tampered_after_approval(store, tmp_path):
    s, _ = store
    cid = _pending(s)
    s.approve(cid, OFFICER1, "ok")
    with sqlite3.connect(s.path) as conn:
        conn.execute("UPDATE sar_cases SET narrative = 'changed after approval' WHERE case_id = ?", (cid,))
    with pytest.raises(HITLError, match="changed after approval"):
        s.export_approved(cid, ANALYST)


def test_audit_failure_rolls_back_state_change(tmp_path):
    class BrokenAudit:
        def append(self, event):
            raise OSError("disk full")

    good = CaseStore(tmp_path / "cases.db", AuditLog(tmp_path / "a.jsonl"))
    cid = _pending(good)
    broken = CaseStore(tmp_path / "cases.db", BrokenAudit())
    with pytest.raises(HITLError, match="audit log unavailable"):
        broken.approve(cid, OFFICER1, "ok")
    assert good.get(cid)["status"] == PENDING


def test_audit_log_has_no_narrative_text(store):
    s, audit_path = store
    _pending(s, "Highly specific narrative marker TXN-0041")
    assert "specific narrative marker" not in audit_path.read_text(encoding="utf-8")
