"""Watchlist screening tests. Synthetic, fictional data only."""
from pathlib import Path

import pytest

from app.models import CaseFile
from app.watchlist_search import (
    WatchlistError, WatchlistScreener, address_score, name_score,
)

ROOT = Path(__file__).resolve().parents[1]
WL = ROOT / "data" / "regulatory_watchlist.csv"
KYC = ROOT / "data" / "customer_kyc.csv"


@pytest.fixture(scope="module")
def screener():
    return WatchlistScreener(WL, KYC)


def test_name_variants_match():
    assert name_score("Mr. Arvind Kesarwani", "Arvind Kessarwani") >= 0.9   # title, doubled letter
    assert name_score("Kessarwani Arvind", "Arvind Kessarwani") >= 0.9      # token order
    assert name_score("A K Kesarwani", "Arvind Kessarwani") >= 0.8          # initials


def test_name_non_match():
    assert name_score("Priya Nair", "Arvind Kessarwani") < 0.6
    assert name_score("Meenakshi Rajput", "Meenakshi Rajvanshi") < 0.86


def test_address_abbreviations_and_pin():
    assert address_score("Flat 14, Lotus Ct, Marine Dr Rd, Bombay 400020",
                         "14 Lotus Court, Marine Drive Road, Mumbai 400020") >= 0.72
    assert address_score("8 Green Park Apartments, Kochi 682016", "14 Lotus Court, Marine Drive Road, Mumbai 400020") < 0.5


def test_demo_accounts(screener):
    h = screener.screen_account("ACC-9042")
    assert h[0]["entry_id"] == "WL-0001" and h[0]["confidence"] == "HIGH" and h[0]["matched_on"] == ["name", "address"]
    h = screener.screen_account("ACC-2205")
    assert h[0]["id_match"] and h[0]["confidence"] == "HIGH"
    h = screener.screen_account("ACC-3310")
    assert h[0]["matched_on"] == ["address"] and h[0]["confidence"] == "LOW"
    assert screener.screen_account("ACC-1001") == []
    assert screener.screen_account("ACC-4478") == []        # near miss is not flagged
    assert screener.screen_account("ACC-0000") == []


def test_hits_are_unverified_and_hold_no_personal_text(screener):
    for acc in ("ACC-9042", "ACC-2205", "ACC-3310"):
        for h in screener.screen_account(acc):
            assert h["status"] == "UNVERIFIED" and h["requires_human_verification"] is True
            flat = " ".join(str(v) for v in h.values()).lower()
            assert "kesarwani" not in flat and "lotus" not in flat and "bhaduri" not in flat


def test_rejects_non_token_ids(tmp_path):
    bad = tmp_path / "kyc.csv"
    bad.write_text("account_id,name,address,id_token\nACC-1,A B,Somewhere 400001,1234 5678 9012\n")
    with pytest.raises(WatchlistError):
        WatchlistScreener(WL, bad)


def test_rejects_unapproved_source(tmp_path):
    bad = tmp_path / "wl.csv"
    bad.write_text("entry_id,name,aliases,address,id_token,category,list_source,reason\n"
                   "WL-9,A B,,,,X,REAL-LIST,r\n")
    with pytest.raises(WatchlistError):
        WatchlistScreener(bad, KYC)


def test_narrative_flags_and_validates(screener):
    pytest.importorskip("duckdb")
    from app.agents.narrative import template_narrative, validate_narrative
    from app.models import Finding
    f = Finding("F-1", "STRUCTURING", "ACC-9042", 80, "Repeated deposits just under a limit", ("TXN-0001",))
    tx = [{"txn_id": "TXN-0001", "timestamp": "2026-03-01T09:12:00Z", "direction": "credit", "currency": "USD",
           "amount": 9500.0, "channel": "cash", "branch": "HQ-01", "counterparty_id": "CP-1",
           "counterparty_name": "X", "narration": "deposit"}]
    case = CaseFile("ACC-9042", [f], tx, {}, [], screener.screen_account("ACC-9042"))
    text = template_narrative(case)
    assert "WLM-ACC-9042-WL-0001" in text and "human verification" in text
    assert validate_narrative(text, case.txn_ids, require_biometric_caveat=True) == []
    assert validate_narrative(text.replace("human verification", "review"), case.txn_ids,
                              require_biometric_caveat=True)
