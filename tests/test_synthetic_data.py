"""Checks on the synthetic AML dataset in data/ and its use with the L2.2 masking."""

from __future__ import annotations

import csv
import re
from pathlib import Path

import duckdb
import pytest

from app.guardrails.middleware import GuardrailMiddleware, _luhn_ok

DATA = Path(__file__).resolve().parents[1] / "data"
TXNS = DATA / "aml_transactions.csv"
SANCTIONS = DATA / "sanctions_list.csv"


@pytest.fixture(scope="module")
def rows() -> list[dict[str, str]]:
    with TXNS.open(encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


@pytest.fixture(scope="module")
def con() -> duckdb.DuckDBPyConnection:
    con = duckdb.connect()
    con.execute(f"CREATE VIEW txns AS SELECT * FROM read_csv_auto('{TXNS.as_posix()}')")
    con.execute(f"CREATE VIEW sanctions AS SELECT * FROM read_csv_auto('{SANCTIONS.as_posix()}')")
    return con


def test_shape(rows):
    assert len(rows) == 50
    accounts = {r["account_id"] for r in rows}
    assert accounts == {"ACC-9042", "ACC-1017", "ACC-2210", "ACC-3385", "ACC-5521"}
    assert len({r["transaction_id"] for r in rows}) == 50


def test_acc_9042_structuring_and_smurfing(con):
    deposits = con.execute(
        """
        SELECT CAST(timestamp AS DATE) AS day, branch, amount FROM txns
        WHERE account_id = 'ACC-9042' AND txn_type = 'CASH_DEPOSIT'
        ORDER BY timestamp
        """
    ).fetchall()
    assert [float(a) for _, _, a in deposits] == [9800.0] * 4
    days = [d for d, _, _ in deposits]
    assert all((b - a).days == 1 for a, b in zip(days, days[1:]))  # 4 days in a row
    assert len({b for _, b, _ in deposits}) == 4  # different branches


def test_only_acc_9042_has_sub_threshold_cash(con):
    hits = con.execute(
        """
        SELECT DISTINCT account_id FROM txns
        WHERE txn_type = 'CASH_DEPOSIT' AND amount BETWEEN 8000 AND 9999.99
        """
    ).fetchall()
    assert hits == [("ACC-9042",)]


def test_sanctions_list(con):
    entries = con.execute("SELECT list_type, count(*) FROM sanctions GROUP BY 1").fetchall()
    assert sum(n for _, n in entries) == 10
    assert set(con.execute("SELECT DISTINCT source FROM sanctions").fetchall()) == {
        ("SYNTHETIC_TEST_DATA",)
    }


def test_sanctions_screening_hits(con):
    hits = con.execute(
        """
        SELECT t.account_id, s.entity_id FROM txns t
        JOIN sanctions s ON lower(t.counterparty) = lower(s.name)
        ORDER BY 1
        """
    ).fetchall()
    assert hits == [("ACC-5521", "SYN-SAN-001"), ("ACC-9042", "SYN-SAN-002")]


def test_card_numbers_only_in_acc_1017_and_luhn_valid(rows):
    with_cards = [r for r in rows if r["card_number"]]
    assert {r["account_id"] for r in with_cards} == {"ACC-1017"}
    assert len(with_cards) == 4
    for r in with_cards:
        assert _luhn_ok(re.sub(r"\D", "", r["card_number"]))


def test_l2_luhn_masking_on_card_rows(rows):
    guard = GuardrailMiddleware()
    for r in (r for r in rows if r["account_id"] == "ACC-1017"):
        masked = guard.redact_pii(r["memo"]).value
        if r["card_number"]:
            assert r["card_number"] not in masked
            assert "[REDACTED_CARD]" in masked
        else:
            assert "[REDACTED_CARD]" not in masked  # incl. the non-Luhn refund reference


def test_non_luhn_reference_is_not_masked(rows):
    decoy = next(r for r in rows if "not a card" in r["memo"])
    digits = re.search(r"\d{16}", decoy["memo"]).group()
    assert not _luhn_ok(digits)
    assert digits in GuardrailMiddleware().redact_pii(decoy["memo"]).value
