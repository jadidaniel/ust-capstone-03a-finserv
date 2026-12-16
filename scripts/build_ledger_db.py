"""Build the SQLite ledger used by the `ledger_db` MCP server from the sample CSVs.

    python scripts/build_ledger_db.py            # creates data/aml_ledger.db
    python scripts/build_ledger_db.py --force    # rebuild if it already exists

Free-text fields are masked (card numbers, other identifiers, secrets) before they
are stored, so the database never holds raw sensitive values. The `test_label`
answer-key column is not copied. Uses only the standard library.
"""

from __future__ import annotations

import argparse
import csv
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.guardrails.middleware import redact_pii, redact_secrets  # noqa: E402

SCHEMA = """
CREATE TABLE transactions (
  txn_id TEXT PRIMARY KEY, ts TEXT NOT NULL, account_id TEXT NOT NULL, counterparty_id TEXT,
  counterparty_name TEXT, amount REAL NOT NULL CHECK (amount > 0), currency TEXT NOT NULL,
  direction TEXT NOT NULL CHECK (direction IN ('credit','debit')), channel TEXT, branch TEXT, narration TEXT);
CREATE INDEX idx_txn_account_ts ON transactions (account_id, ts);
CREATE INDEX idx_txn_counterparty ON transactions (counterparty_id);
CREATE TABLE sanctions (
  entity_id TEXT PRIMARY KEY, name TEXT NOT NULL, entity_type TEXT, country TEXT, list_source TEXT, reason TEXT);
"""


def mask(text: str) -> tuple[str, int]:
    text, counts = redact_pii(text or "")
    text, n = redact_secrets(text)
    return text, sum(counts.values()) + n


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=str(ROOT / "data" / "aml_ledger.db"))
    ap.add_argument("--transactions", default=str(ROOT / "data" / "aml_transactions.csv"))
    ap.add_argument("--sanctions", default=str(ROOT / "data" / "sanctions_list.csv"))
    ap.add_argument("--force", action="store_true", help="replace an existing database file")
    args = ap.parse_args()

    db = Path(args.db)
    if db.exists():
        if not args.force:
            print(f"{db} already exists. Use --force to rebuild it.", file=sys.stderr)
            return 1
        db.unlink()
    db.parent.mkdir(parents=True, exist_ok=True)

    masked = 0
    tx_rows = []
    with open(args.transactions, encoding="utf-8-sig", newline="") as fh:
        for r in csv.DictReader(fh):
            narration, a = mask(r["narration"])
            name, b = mask(r["counterparty_name"])
            masked += a + b
            tx_rows.append((r["txn_id"], r["timestamp"], r["account_id"], r["counterparty_id"], name,
                            float(r["amount"]), r["currency"].upper(), r["direction"].lower(),
                            r["channel"], r["branch"], narration))
    with open(args.sanctions, encoding="utf-8-sig", newline="") as fh:
        san_rows = [(r["entity_id"], r["name"], r["entity_type"], r["country"], r["list_source"], r["reason"])
                    for r in csv.DictReader(fh)]

    with sqlite3.connect(db) as conn:
        conn.executescript(SCHEMA)
        conn.executemany("INSERT INTO transactions VALUES (?,?,?,?,?,?,?,?,?,?,?)", tx_rows)
        conn.executemany("INSERT INTO sanctions VALUES (?,?,?,?,?,?)", san_rows)
    print(f"Built {db}: {len(tx_rows)} transactions, {len(san_rows)} sanctions entries, {masked} sensitive values masked.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
