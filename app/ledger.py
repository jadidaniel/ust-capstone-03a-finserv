"""DuckDB-backed ledger. Every read is OBO-scoped: a Principal is required and ReBAC is enforced."""
from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

import duckdb

from . import audit, config
from .guardrails.auth import Principal, require_account_access
from .synth import expand_placeholders


class Ledger:
    def __init__(self, csv_path: Path | None = None) -> None:
        path = Path(csv_path or config.DATA_DIR / "aml_transactions.csv")
        self.con = duckdb.connect(":memory:")
        self.con.execute(
            "CREATE TABLE txns AS SELECT txn_id, CAST(timestamp AS TIMESTAMP) AS ts, account_id, direction, channel,"
            " CAST(amount AS DOUBLE) AS amount, currency, counterparty_name, counterparty_country,"
            " COALESCE(memo, '') AS memo FROM read_csv_auto(?, header=true, all_varchar=true)",
            [str(path)],
        )
        # expand {{SYNTH_*}} placeholders in memory only (nothing sensitive-looking is stored on disk)
        for txn_id, memo in self.con.execute("SELECT txn_id, memo FROM txns WHERE memo LIKE '%{{%'").fetchall():
            self.con.execute("UPDATE txns SET memo=? WHERE txn_id=?", [expand_placeholders(memo), txn_id])

    # -- metadata -----------------------------------------------------------------------------
    def as_of(self) -> datetime:
        return self.con.execute("SELECT max(ts) FROM txns").fetchone()[0]

    def known_txn_ids(self) -> set[str]:
        return {r[0] for r in self.con.execute("SELECT txn_id FROM txns").fetchall()}

    def accounts_for(self, principal: Principal) -> list[str]:
        ids = [r[0] for r in self.con.execute("SELECT DISTINCT account_id FROM txns ORDER BY 1").fetchall()]
        return [a for a in ids if principal.can_view(a)]

    # -- OBO-scoped reads -------------------------------------------------------------------------
    def fetch(self, principal: Principal, account_id: str, days: int = 30) -> list[dict]:
        require_account_access(principal, account_id)
        start = self.as_of() - timedelta(days=days)
        with audit.span("ledger.read", obo_sub=principal.sub, account_id=account_id, days=days):
            cur = self.con.execute(
                "SELECT txn_id, ts, account_id, direction, channel, amount, currency, counterparty_name,"
                " counterparty_country, memo FROM txns WHERE account_id=? AND ts>=? ORDER BY ts, txn_id",
                [account_id, start],
            )
            cols = [c[0] for c in cur.description]
            return [dict(zip(cols, row)) for row in cur.fetchall()]

    def sql(self, principal: Principal, account_id: str, query: str, params: list) -> list[tuple]:
        """Parametrised SQL helper for analyzers; `query` MUST use `account_id=?` as its first param."""
        require_account_access(principal, account_id)
        return self.con.execute(query, [account_id, *params]).fetchall()
