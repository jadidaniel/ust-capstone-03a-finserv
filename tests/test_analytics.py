"""DuckDB analytics and end-to-end service tests. Skipped when duckdb is not installed."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("duckdb")

from app.agents.narrative import template_narrative  # noqa: E402
from app.analytics import AMLAnalyzer, name_similarity  # noqa: E402
from app.hitl import HITLError  # noqa: E402
from app.service import InvestigationService  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
TX = ROOT / "data" / "aml_transactions.csv"
SAN = ROOT / "data" / "sanctions_list.csv"


@pytest.fixture(scope="module")
def az():
    a = AMLAnalyzer(TX, SAN)
    yield a
    a.close()


def by_type(az, typology, account=None):
    return [f for f in az.all_findings() if f.typology == typology and (account is None or f.account_id == account)]


def test_loads_50_rows_and_masks_cards(az):
    assert az.overview()["transactions"] == 50 and az.overview()["accounts"] == 5
    assert az.load_report["masked_values"] >= 6
    blob = " ".join(t["narration"] for t in az.account_transactions("ACC-3310"))
    for raw in ("4111111111111111", "5555 5555 5555 4444", "378282246310005", "6011-1111-1111-1117", "4012888888881881"):
        assert raw not in blob
    assert "4111111111111112" in blob  # fails Luhn, so it is not a card


def test_structuring_found_only_for_acc_9042(az):
    s = by_type(az, "STRUCTURING")
    assert [f.account_id for f in s] == ["ACC-9042"]
    assert set(s[0].txn_ids) == {"TXN-0041", "TXN-0042", "TXN-0043", "TXN-0044"}
    assert s[0].band == "high"


def test_pass_through_found_for_acc_9042(az):
    p = by_type(az, "PASS_THROUGH")
    assert [f.account_id for f in p] == ["ACC-9042"]
    assert "TXN-0045" in p[0].txn_ids


def test_round_trip_found_for_acc_1001(az):
    r = by_type(az, "ROUND_TRIP")
    assert [f.account_id for f in r] == ["ACC-1001"]
    assert set(r[0].txn_ids) == {"TXN-0005", "TXN-0006"}


def test_volume_spike_includes_acc_9042_wire_day(az):
    assert any("TXN-0045" in f.txn_ids for f in by_type(az, "VOLUME_SPIKE", "ACC-9042"))


def test_sanctions_hit_is_only_txn_0015(az):
    s = by_type(az, "SANCTIONS")
    assert len(s) == 1 and s[0].txn_ids == ("TXN-0015",) and s[0].account_id == "ACC-2205"
    assert s[0].score == 100


def test_name_similarity_handles_suffixes_and_typos():
    assert name_similarity("Halcyon Reach Exports LLC", "Halcyon Reach Exports") == 1.0
    assert name_similarity("Halcyon Reach Export", "Halcyon Reach Exports") > 0.9
    assert name_similarity("Fresh Mart", "Halcyon Reach Exports") < 0.5


def test_clean_accounts_have_no_structuring_or_roundtrip(az):
    for acct in ("ACC-3310", "ACC-4478", "ACC-2205"):
        assert not by_type(az, "STRUCTURING", acct) and not by_type(az, "ROUND_TRIP", acct)


def test_account_risk_ranks_9042_first(az):
    assert az.account_risk()[0]["account_id"] == "ACC-9042"


def test_case_file_cites_only_existing_transactions(az):
    case = az.build_case("ACC-9042")
    assert {i for f in case.findings for i in f.txn_ids} <= case.txn_ids


# ------------------------------------------------------------------ service end to end

@pytest.fixture()
def svc(tmp_path):
    holder = {}

    def grounded_llm(messages, *, system=None, max_tokens=1024):
        # Build the draft from the service's own analyzer so it sees the same screening results
        # (face and watchlist matches) as the validator does.
        case = holder["svc"].analyzer.build_case("ACC-9042")
        return SimpleNamespace(text=template_narrative(case), provider="claude")

    holder["svc"] = InvestigationService(
        audit_path=tmp_path / "audit.jsonl", db_path=tmp_path / "app.db",
        llm_call=grounded_llm, obo_secret="unit-test-secret",
    )
    return holder["svc"]


def test_llm_draft_goes_through_guardrails_and_hitl(svc):
    out = svc.draft("analyst1", "ACC-9042", mode="llm")
    assert out.ok and out.provider == "claude" and not out.issues
    assert {r.control_id for r in out.guard_results} == {f"C{i:02d}" for i in range(1, 25)}
    svc.submit("analyst1", out.case_id)
    with pytest.raises(HITLError):
        svc.approve("analyst1", out.case_id, "analyst may not approve")
    svc.approve("officer1", out.case_id, "Reviewed against evidence")
    assert "NOT FILED" in svc.export("officer2", out.case_id)
    assert svc.audit_ok()


def test_limited_analyst_is_blocked_by_rebac(svc):
    out = svc.draft("analyst2", "ACC-9042", mode="llm")
    assert not out.ok and out.blocked_by == "C09"
    assert not svc.draft("analyst2", "ACC-9042", mode="template").ok


def test_llm_outage_returns_clear_error(tmp_path):
    def down(messages, *, system=None, max_tokens=1024):
        raise RuntimeError("both providers down")

    s = InvestigationService(audit_path=tmp_path / "a.jsonl", db_path=tmp_path / "app.db",
                             llm_call=down, obo_secret="unit-test-secret")
    out = s.draft("analyst1", "ACC-9042", mode="llm")
    assert not out.ok and "template mode" in out.message
